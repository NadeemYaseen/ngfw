package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gencore/ngfw/agent/internal/access"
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
	}
	// The address is on the proxy's TAP, which the agent creates with VPP: wait for it.
	var l net.Listener
	for {
		if l, err = net.Listen("tcp4", pc.Listen); err == nil {
			break
		}
		log.Warn("waiting for the proxy's address", "address", pc.Listen, "error", err)
		select {
		case <-ctx.Done():
			return 0
		case <-time.After(2 * time.Second):
		}
	}
	log.Info("TLS inspection proxy listening", "address", pc.Listen, "bypass_domains", len(pc.BypassDomains), "bypass_categories", pc.BypassCategories)
	if err := p.Serve(ctx, l); err != nil && ctx.Err() == nil {
		log.Error("TLS inspection proxy stopped", "err", err)
		return exitRunFailed
	}
	return 0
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
	name := "Gencore NGFW"
	if h, err := os.Hostname(); err == nil && h != "" {
		name += " " + h
	}
	return tlsproxy.StoredCA(sec, name+" TLS inspection CA", time.Now())
}

// serveTLSProxy answers the TLS inspection proxy: names' web categories and its records.
func (dp *dataplaneLink) serveTLSProxy(ctx context.Context, log *slog.Logger) {
	for ctx.Err() == nil {
		err := tlsproxy.ServeLink(ctx, render.TLSProxySocket, access.GroupID("gencore-tlsproxy"), dp.urlcats.Categories, dp.tlsRecords)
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
