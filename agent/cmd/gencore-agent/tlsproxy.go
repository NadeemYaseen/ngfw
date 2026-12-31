package main

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gencore/ngfw/agent/internal/access"
	"github.com/gencore/ngfw/agent/internal/api"
	"github.com/gencore/ngfw/agent/internal/configstore"
	"github.com/gencore/ngfw/agent/internal/render"
	"github.com/gencore/ngfw/agent/internal/tlsproxy"
)

// runTLSProxy is the TLS inspection proxy (gencore-tlsproxy.service, ADR-0181): it decrypts
// what VPP steers to it with the inspection CA, asks the agent for names' web categories and
// hands it the records.
func runTLSProxy(args []string, _, stderr *os.File) int {
	fs := flag.NewFlagSet("tlsproxy", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", render.TLSProxyConfigPath, "proxy file the agent renders")
	certPath := fs.String("ca-cert", render.TLSProxyDir+"/ca.pem", "inspection CA certificate (PEM)")
	keyPath := fs.String("ca-key", render.TLSProxyDir+"/ca.key", "inspection CA key (PEM)")
	if err := fs.Parse(args); err != nil {
		return exitConfig
	}
	log := slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo})).With("component", "tlsproxy")
	b, err := os.ReadFile(*path)
	if err != nil {
		fmt.Fprintln(stderr, "tlsproxy:", err)
		return exitConfig
	}
	var pc render.TLSProxyConfig
	if err := json.Unmarshal(b, &pc); err != nil || pc.Listen == "" || pc.Socket == "" {
		fmt.Fprintln(stderr, "tlsproxy: the configuration names no address or socket", err)
		return exitConfig
	}
	certPEM, err1 := os.ReadFile(*certPath)
	keyPEM, err2 := os.ReadFile(*keyPath)
	if err1 != nil || err2 != nil {
		fmt.Fprintln(stderr, "tlsproxy: inspection CA:", err1, err2)
		return exitConfig
	}
	ca, err := tlsproxy.LoadCA(certPEM, keyPEM)
	if err != nil {
		fmt.Fprintln(stderr, "tlsproxy: inspection CA:", err)
		return exitConfig
	}
	minter, err := tlsproxy.NewMinter(ca, time.Now)
	if err != nil {
		fmt.Fprintln(stderr, "tlsproxy:", err)
		return exitConfig
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	link := &tlsproxy.Link{Path: pc.Socket, Logger: log}
	go link.Run(ctx)
	cats := map[string]bool{}
	for _, c := range pc.BypassCategories {
		cats[c] = true
	}
	p := &tlsproxy.Proxy{
		Minter: minter,
		Policy: &tlsproxy.WebPolicy{Domains: pc.BypassDomains, Categories: cats, Lookup: link.Categories},
		Log: func(r tlsproxy.Record) {
			if !pc.LogURLs {
				r.URL = hostOnly(r.URL)
			}
			link.Record(r)
		},
		Logger: log,
		// IPv4 servers from the TAP's address when the agent says source NAT carries it: the
		// connections are then VPP transit traffic, not the host's (ADR-0181 addendum 2026-12-31).
		Source4: link.Source4,
	}
	// The decrypted copy for Suricata (ADR-0182), for the clients it inspects.
	if pc.IDSCopy != "" {
		cp := &tlsproxy.Copier{Addr: pc.IDSCopy, Logger: log}
		for _, s := range pc.IDSSources {
			if pf, err := netip.ParsePrefix(s); err == nil {
				cp.Sources = append(cp.Sources, pf)
			}
		}
		go cp.Run(ctx)
		go cp.Report(ctx, 5*time.Minute)
		p.Copy = cp
		log.Info("decrypted copy for the IDS/IPS", "address", pc.IDSCopy, "sources", pc.IDSSources)
	}
	// The addresses are on the proxy's TAP, which the agent creates with VPP: wait for them.
	// IPv6 is served beside IPv4 once its address exists (ADR-0181 addendum 2026-12-31); an
	// IPv4 failure stops the proxy, an IPv6 one is logged.
	l := listenWhenUp(ctx, log, "tcp4", pc.Listen)
	if l == nil {
		return 0
	}
	if pc.Listen6 != "" {
		go func() {
			if l6 := listenWhenUp(ctx, log, "tcp6", pc.Listen6); l6 != nil {
				log.Info("TLS inspection proxy listening", "address", pc.Listen6)
				if err := p.Serve(ctx, l6); err != nil && ctx.Err() == nil {
					log.Error("TLS inspection proxy stopped serving IPv6", "err", err)
				}
			}
		}()
	}
	log.Info("TLS inspection proxy listening", "address", pc.Listen, "bypass_domains", len(pc.BypassDomains), "bypass_categories", pc.BypassCategories)
	if err := p.Serve(ctx, l); err != nil && ctx.Err() == nil {
		log.Error("TLS inspection proxy stopped", "err", err)
		return exitRunFailed
	}
	return 0
}

// listenWhenUp listens on addr, retrying every 2 s while the address does not exist yet (an
// IPv6 address is also unusable while duplicate address detection runs). nil: ctx ended.
func listenWhenUp(ctx context.Context, log *slog.Logger, network, addr string) net.Listener {
	for {
		l, err := net.Listen(network, addr)
		if err == nil {
			return l
		}
		log.Warn("waiting for the proxy's address", "address", addr, "error", err)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(2 * time.Second):
		}
	}
}

// hostOnly keeps a URL's scheme and host: the path and query can carry personal data, recorded
// only with log_urls.
func hostOnly(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host + "/"
}

// tlsInspectionCA returns the inspection CA from the secret store, made the first time
// (ADR-0181 §4).
func tlsInspectionCA(sec tlsproxy.SecretStore) (string, string, error) {
	return tlsproxy.StoredCA(sec, tlsCAName(), time.Now())
}

// tlsCAName names the appliance in a CA it makes ("Gencore NGFW <host>"; NewCA adds
// " TLS inspection CA").
func tlsCAName() string {
	name := "Gencore NGFW"
	if h, err := os.Hostname(); err == nil && h != "" {
		name += " " + h
	}
	return name
}

// serveTLSProxy answers the TLS inspection proxy: names' web categories, its records, and the
// source of its IPv4 connections to servers.
func (dp *dataplaneLink) serveTLSProxy(ctx context.Context, log *slog.Logger) {
	for ctx.Err() == nil {
		err := tlsproxy.ServeLink(ctx, render.TLSProxySocket, access.GroupID("gencore-tlsproxy"),
			tlsproxy.LinkHandlers{Categories: dp.urlcats.Categories, Records: dp.tlsRecords, Upstream: dp.r.TLSUpstreamSource})
		if ctx.Err() != nil {
			return
		}
		log.Warn("TLS inspection proxy socket", "error", err)
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Second):
		}
	}
}

// tlsRecords hands the proxy's records to the sink, dropping them until telemetry is up.
func (dp *dataplaneLink) tlsRecords(rs []tlsproxy.Record) {
	if f := dp.tlsSink.Load(); f != nil {
		(*f)(rs)
	}
}

// tlsControl is the API's TLS inspection control: the CA in the secret store; a changed CA
// commits the running document again so the proxy restarts with it.
type tlsControl struct {
	sec   tlsproxy.SecretStore
	store *configstore.Store
}

func caInfo(certPEM string) (api.TLSInspectionCA, error) {
	b, _ := pem.Decode([]byte(certPEM))
	if b == nil {
		return api.TLSInspectionCA{}, errors.New("the stored CA certificate is not PEM")
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return api.TLSInspectionCA{}, err
	}
	sum := sha256.Sum256(c.Raw)
	return api.TLSInspectionCA{PEM: certPEM, Subject: c.Subject.String(), SHA256: hex.EncodeToString(sum[:]), Expires: c.NotAfter.UTC()}, nil
}

func (t tlsControl) CA() (api.TLSInspectionCA, error) {
	c, _, err := tlsInspectionCA(t.sec)
	if err != nil {
		return api.TLSInspectionCA{}, err
	}
	return caInfo(c)
}

// reapply re-renders while inspection is on (the proxy holds the CA only then).
func (t tlsControl) reapply(ctx context.Context, message string) error {
	doc, _ := t.store.Running()
	if !render.TLSInspecting(doc) {
		return nil
	}
	_, err := t.store.CommitDocument(ctx, doc, configstore.CommitOptions{Author: "api", Source: "system", Message: message})
	return err
}

func (t tlsControl) Import(ctx context.Context, certPEM, keyPEM string) (api.TLSInspectionCA, error) {
	if err := tlsproxy.ImportCA(t.sec, certPEM, keyPEM); err != nil {
		return api.TLSInspectionCA{}, err
	}
	if err := t.reapply(ctx, "TLS inspection CA imported"); err != nil {
		return api.TLSInspectionCA{}, fmt.Errorf("stored, but the proxy was not restarted: %w", err)
	}
	return caInfo(certPEM)
}

func (t tlsControl) Renew(ctx context.Context) (api.TLSInspectionCA, error) {
	ca, err := tlsproxy.NewCA(tlsCAName(), time.Now())
	if err != nil {
		return api.TLSInspectionCA{}, err
	}
	c, k, err := ca.PEM()
	if err != nil {
		return api.TLSInspectionCA{}, err
	}
	return t.Import(ctx, string(c), string(k))
}
