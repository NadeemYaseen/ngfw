package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gencore/ngfw/agent/internal/agentcfg"
	"github.com/gencore/ngfw/agent/internal/api"
	"github.com/gencore/ngfw/agent/internal/audit"
	"github.com/gencore/ngfw/agent/internal/configstore"
	"github.com/gencore/ngfw/agent/internal/ipdrfeed"
	"github.com/gencore/ngfw/agent/internal/ipfix"
	"github.com/gencore/ngfw/agent/internal/pppoesrv"
	"github.com/gencore/ngfw/agent/internal/radius"
	"github.com/gencore/ngfw/agent/internal/version"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/chquery"
	"github.com/gencore/ngfw/pkg/ipdr"
	"github.com/gencore/ngfw/pkg/ipfixseq"
	"github.com/gencore/ngfw/pkg/logins"
	"github.com/gencore/ngfw/pkg/policy"
)

// ipdrSigningKey is the secret that signs evidence (ADR-0183 §8).
const ipdrSigningKey = "ipdr-signing" // #nosec G101 -- a name

// ipdrLink is the appliance's IPDR side: the feed that writes the history, and the service that
// answers from it (nil without a local analytics store: Central has the records then).
type ipdrLink struct {
	feed    *ipdrfeed.Feed
	lost    *ipfixseq.Detector
	svc     *ipdr.Service
	flows   *ipfix.Collector // set by setupTelemetry before the feed runs
	device  string
	mapping func(ctx context.Context) ([]ipdrfeed.Mapping, error)
	log     *slog.Logger
}

func newIPDRLink(cfg agentcfg.Config, log *slog.Logger, store *configstore.Store, dp *dataplaneLink, table *radius.Table, pppoe *pppoeServerLink, booted func() (time.Time, error)) (*ipdrLink, error) {
	if cfg.Telemetry.Disabled {
		return nil, nil
	}
	log = log.With("component", "ipdr")
	l := &ipdrLink{lost: ipfixseq.New(), device: deviceIDOrEmpty(cfg.DataDir), log: log}
	running := func() *appconfig.Config { c, _ := store.Running(); return c }
	leases := dhcpLeases(log, store)
	o := ipdrfeed.Options{Device: l.device, Dir: cfg.DataDir, Log: log, Lost: l.lost, Booted: booted,
		Leases: func(ctx context.Context) ([]logins.Login, error) {
			ls, err := leases(ctx)
			out := make([]logins.Login, 0, len(ls))
			for _, x := range ls {
				a, err := netip.ParseAddr(x.IP)
				if err != nil {
					continue
				}
				out = append(out, logins.Login{MAC: x.MAC, Addr: a, NASPort: x.Interface, Hostname: x.Hostname})
			}
			return out, err
		},
		Activity: func() (time.Time, time.Time, uint64) {
			if l.flows == nil {
				return time.Time{}, time.Time{}, 0
			}
			return l.flows.Activity()
		}}
	if dp != nil {
		fw := firewallSource{dp: dp}
		l.mapping = func(ctx context.Context) ([]ipdrfeed.Mapping, error) {
			if dp.current.Load() == nil {
				return nil, errors.New("data plane not connected")
			}
			st, err := fw.CGNAT(ctx)
			if err != nil {
				return nil, err
			}
			var out []ipdrfeed.Mapping
			for _, m := range st.Mappings {
				in, err1 := netip.ParsePrefix(m.Subscribers)
				pool, err2 := netip.ParsePrefix(m.Pool)
				if m.Installed && err1 == nil && err2 == nil {
					out = append(out, ipdrfeed.Mapping{CGNATMapping: policy.CGNATMapping{Inside: in, Outside: pool}, Rule: m.Rule})
				}
			}
			return out, nil
		}
		o.Mappings = l.mapping
	}
	pw, local := clickhouseCredentials(cfg, log)
	var ch *chquery.ClickHouse
	if local && cfg.Telemetry.ClickHouseURL != "" {
		ch = &chquery.ClickHouse{URL: cfg.Telemetry.ClickHouseURL, Username: cfg.Telemetry.Username, Password: pw, Timeout: 25 * time.Minute, MaxRows: 300000}
		o.Restore = func(ctx context.Context) ([]logins.OpenRow, error) {
			ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			var rows []logins.OpenRow
			return rows, ch.Query(ctx, logins.OpenSQL, map[string]string{"ids": "['" + l.device + "']"}, &rows)
		}
	}
	l.feed = ipdrfeed.New(o)
	table.SetHistory(&radius.History{Tracker: l.feed.Tracker, Device: l.device, Describe: l.feed.Describe, Skip: "pppoe"})
	if pppoe != nil {
		f := l.pppoe
		pppoe.record.Store(&f)
		// Sessions that began before this moment.
		for _, s := range pppoe.svc.Sessions() {
			if s.Notice == "" {
				l.feed.Tracker.Confirm(l.device, "pppoe", "", logins.Login{Session: pppoesrv.SessionID(s), User: s.User, MAC: s.MAC, Addr: s.Address, Profile: s.Profile, Start: s.Since}, time.Now())
			}
		}
	}
	if ch == nil {
		return l, nil
	}
	sec, err := openSecrets(cfg)
	if err != nil {
		return l, err
	}
	key, err := sec.Get(ipdrSigningKey)
	if err != nil {
		if sec.Exists(ipdrSigningKey) {
			return l, fmt.Errorf("evidence signing key: %w", err)
		}
		if key, err = ipdr.NewSigningKey(); err != nil {
			return l, err
		}
		if err := sec.Set(ipdrSigningKey, key); err != nil {
			return l, err
		}
	}
	signer, err := ipdr.NewSigner(key)
	if err != nil {
		return l, err
	}
	files, err := ipdr.OpenFileStore(filepath.Join(cfg.DataDir, "ipdr"))
	if err != nil {
		return l, err
	}
	scope := &localScope{ch: ch, device: l.device, name: func() string { return running().System.Hostname }}
	disk := retentionFor(cfg, log)
	l.svc = ipdr.New(ipdr.Host{Engine: &ipdr.Engine{Q: ch}, Store: files, Signer: signer, Scope: scope.scope, Name: scope.name, Version: version.Version, Logger: log,
		TimeZone: func() *time.Location {
			if z, err := time.LoadLocation(running().System.Timezone); err == nil {
				return z
			}
			return time.UTC
		},
		Users: func(context.Context) ([]string, error) {
			out := []string{}
			for _, u := range running().System.AdminUsers {
				if !u.Disabled && (u.Role == appconfig.RoleIPDR || u.Role == appconfig.RoleAdmin) {
					out = append(out, u.Name)
				}
			}
			return out, nil
		},
		Attention: func(ctx context.Context) []ipdr.Attention {
			if disk == nil {
				return nil
			}
			st, err := disk.Status(ctx, running().Telemetry.Retention)
			if err != nil {
				return nil
			}
			return retentionAttention(st, running().Telemetry.Retention.IPDRDays)
		}})
	return l, nil
}

// pppoe takes the PPPoE server's accounting records into the login history.
func (l *ipdrLink) pppoe(r pppoesrv.Record) {
	a, err := netip.ParseAddr(r.Address)
	if err != nil || r.Notice != "" && r.Type != "stop" { // notice mode reaches only the notice page
		return
	}
	x := logins.Login{Session: r.SessionID, User: r.User, MAC: r.MAC, Addr: a, Profile: r.Profile, Start: r.Since, In: r.InBytes, Out: r.OutBytes}
	if r.Type == "stop" {
		l.feed.Tracker.End(l.device, "pppoe", "", x, r.Time, r.Cause)
		return
	}
	l.feed.Tracker.Confirm(l.device, "pppoe", "", x, r.Time)
}

// backfill records the mappings of the time before the feed existed, once the data plane says
// which are in force.
func (l *ipdrLink) backfill(ctx context.Context, walk func(func(audit.Entry) bool) error) {
	if l == nil || l.mapping == nil || !l.feed.NeedsBackfill() {
		return
	}
	for {
		if ms, err := l.mapping(ctx); err == nil {
			now := time.Now()
			rules := map[string]string{}
			var cur []policy.CGNATMapping
			for _, m := range ms {
				cur = append(cur, m.CGNATMapping)
				rules[m.Inside.String()+m.Outside.String()] = m.Rule
			}
			spans, err := api.CGNATSpans(cur, now, walk)
			if err != nil {
				l.log.Warn("earlier CGNAT mappings could not be read from the audit log", "err", err)
				return
			}
			out := make([]ipdrfeed.Span, 0, len(spans))
			for _, s := range spans {
				x := ipdrfeed.Span{Mapping: ipdrfeed.Mapping{CGNATMapping: s.CGNATMapping, Rule: rules[s.Inside.String()+s.Outside.String()]}, From: s.From, To: s.To}
				if s.To.UnixMilli() == now.UnixMilli() && slices.Contains(cur, s.CGNATMapping) {
					x.To = time.Time{}
				}
				out = append(out, x)
			}
			l.feed.Backfill(out)
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(15 * time.Second):
		}
	}
}

// reminders are the due dates to mail now.
func (l *ipdrLink) reminders(ctx context.Context) []string {
	rs, err := l.svc.Reminders(ctx)
	if err != nil {
		l.log.Warn("IPDR case reminders", "err", err)
	}
	out := make([]string, 0, len(rs))
	for _, r := range rs {
		out = append(out, r.Text)
	}
	return out
}

func (l *ipdrLink) service() *ipdr.Service {
	if l == nil {
		return nil
	}
	return l.svc
}

// localScope is everything in the appliance's own store: its records, and those it wrote under
// an earlier device id (before a reinstallation).
type localScope struct {
	ch     ipdr.Querier
	device string
	name   func() string

	mu    sync.Mutex
	at    time.Time
	known ipdr.Scope
}

func (s *localScope) scope(ctx context.Context) (ipdr.Scope, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.known.Devices != nil && time.Since(s.at) < time.Hour {
		s.known.Names[s.device] = s.name()
		return s.known, nil
	}
	sc := ipdr.Scope{Devices: []string{s.device}, Names: map[string]string{s.device: s.name()}, Former: map[string]bool{}}
	var rows []struct {
		ID string `json:"id"`
	}
	qctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := s.ch.Query(qctx, `SELECT DISTINCT toString(device_id) AS id FROM (SELECT DISTINCT device_id FROM device_health UNION ALL SELECT DISTINCT device_id FROM logins) LIMIT 20`, nil, &rows); err != nil {
		return sc, nil //nolint:nilerr // the store is being upgraded or busy: this appliance's records at least
	}
	for _, r := range rows {
		if r.ID != s.device {
			sc.Devices = append(sc.Devices, r.ID)
			sc.Former[r.ID] = true
			sc.Names[r.ID] = s.name() + " (earlier installation " + strings.SplitN(r.ID, "-", 2)[0] + ")"
		}
	}
	s.known, s.at = sc, time.Now()
	return sc, nil
}
