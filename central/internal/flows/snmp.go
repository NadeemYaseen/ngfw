package flows

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/internal/tenancy"
)

// IF-MIB columns.
const (
	oidIfDescr     = ".1.3.6.1.2.1.2.2.1.2"
	oidIfName      = ".1.3.6.1.2.1.31.1.1.1.1"
	oidIfHighSpeed = ".1.3.6.1.2.1.31.1.1.1.15"
	oidIfAlias     = ".1.3.6.1.2.1.31.1.1.1.18"
	maxInterfaces  = 10000
)

// SNMPCreds are a source's SNMP settings with the secrets opened.
type SNMPCreds struct {
	Target    string // host or address
	Port      int
	Version   string // "2c" or "3"
	Community string
	User      string
	AuthProto string // SHA, SHA256, SHA512
	AuthPass  string
	PrivProto string // AES, AES256
	PrivPass  string
	Timeout   time.Duration
}

func (c SNMPCreds) client(ctx context.Context) (*gosnmp.GoSNMP, error) {
	g := &gosnmp.GoSNMP{Target: c.Target, Port: uint16(max(c.Port, 0)), Context: ctx, Timeout: c.Timeout, Retries: 2,
		MaxOids: gosnmp.MaxOids, MaxRepetitions: 25}
	if g.Port == 0 {
		g.Port = 161
	}
	if g.Timeout == 0 {
		g.Timeout = 3 * time.Second
	}
	switch c.Version {
	case "2c":
		g.Version, g.Community = gosnmp.Version2c, c.Community
	case "3":
		auth := map[string]gosnmp.SnmpV3AuthProtocol{"SHA": gosnmp.SHA, "SHA256": gosnmp.SHA256, "SHA512": gosnmp.SHA512}[c.AuthProto]
		priv := map[string]gosnmp.SnmpV3PrivProtocol{"AES": gosnmp.AES, "AES256": gosnmp.AES256}[c.PrivProto]
		if auth == 0 || priv == 0 {
			return nil, errors.New("snmp v3 needs auth SHA/SHA256/SHA512 and priv AES/AES256")
		}
		g.Version, g.SecurityModel, g.MsgFlags = gosnmp.Version3, gosnmp.UserSecurityModel, gosnmp.AuthPriv
		g.SecurityParameters = &gosnmp.UsmSecurityParameters{UserName: c.User,
			AuthenticationProtocol: auth, AuthenticationPassphrase: c.AuthPass,
			PrivacyProtocol: priv, PrivacyPassphrase: c.PrivPass}
	default:
		return nil, fmt.Errorf("snmp version %q", c.Version)
	}
	return g, nil
}

// PollInterfaces reads the IF-MIB names, aliases and speeds of a device, keyed by ifIndex.
func PollInterfaces(ctx context.Context, c SNMPCreds) (map[string]store.SNMPInterface, error) {
	g, err := c.client(ctx)
	if err != nil {
		return nil, err
	}
	if err := g.Connect(); err != nil {
		return nil, fmt.Errorf("snmp connect: %w", err)
	}
	defer g.Conn.Close()
	out := map[string]store.SNMPInterface{}
	walk := func(oid string, set func(*store.SNMPInterface, gosnmp.SnmpPDU)) error {
		pdus, err := g.BulkWalkAll(oid)
		if err != nil {
			return err
		}
		for _, p := range pdus {
			idx, ok := strings.CutPrefix(p.Name, oid+".")
			if !ok {
				continue
			}
			if _, err := strconv.ParseUint(idx, 10, 32); err != nil {
				continue
			}
			i, have := out[idx]
			if !have && len(out) >= maxInterfaces {
				continue
			}
			set(&i, p)
			out[idx] = i
		}
		return nil
	}
	str := func(p gosnmp.SnmpPDU) string {
		if b, ok := p.Value.([]byte); ok {
			return strings.TrimSpace(strings.ToValidUTF8(string(b), ""))
		}
		return ""
	}
	if err := walk(oidIfName, func(i *store.SNMPInterface, p gosnmp.SnmpPDU) { i.Name = str(p) }); err != nil {
		return nil, fmt.Errorf("snmp ifName: %w", err)
	}
	// Devices without IF-MIB's ifXTable: ifDescr names them. Errors past ifName are not fatal.
	_ = walk(oidIfDescr, func(i *store.SNMPInterface, p gosnmp.SnmpPDU) {
		if i.Name == "" {
			i.Name = str(p)
		}
	})
	_ = walk(oidIfAlias, func(i *store.SNMPInterface, p gosnmp.SnmpPDU) { i.Alias = str(p) })
	_ = walk(oidIfHighSpeed, func(i *store.SNMPInterface, p gosnmp.SnmpPDU) { i.Mbps = gosnmp.ToBigInt(p.Value).Uint64() })
	if len(out) == 0 {
		return nil, errors.New("snmp: the device reported no interfaces")
	}
	return out, nil
}

// SNMPStore is what the poller needs from PostgreSQL.
type SNMPStore interface {
	FlowSources(ctx context.Context) ([]store.FlowSource, error)
	RecordSNMPPoll(ctx context.Context, id string, ifs map[string]store.SNMPInterface, pollErr string) error
}

// Opener opens sealed SNMP secrets of a source.
type Opener func(sourceID string, set *store.SNMPSettings) (SNMPCreds, error)

// SNMPPoller polls the sources that have SNMP every Interval and on demand.
type SNMPPoller struct {
	Store    SNMPStore
	Open     Opener
	Interval time.Duration // default 6 h
	Log      *slog.Logger
	// After is called when a poll changed names (the collector reloads them).
	After func(ctx context.Context)
	kick  chan string
}

// Kick polls a source now (asynchronously).
func (p *SNMPPoller) Kick(id string) {
	select {
	case p.kick <- id:
	default:
	}
}

// Run polls until ctx ends.
func (p *SNMPPoller) Run(ctx context.Context) {
	if p.Interval == 0 {
		p.Interval = 6 * time.Hour
	}
	if p.Log == nil {
		p.Log = slog.Default()
	}
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	p.due(ctx, "")
	for {
		select {
		case <-ctx.Done():
			return
		case id := <-p.kick:
			p.due(ctx, id)
		case <-t.C:
			p.due(ctx, "")
		}
	}
}

// NewSNMPPoller builds a poller.
func NewSNMPPoller(st SNMPStore, open Opener, log *slog.Logger) *SNMPPoller {
	return &SNMPPoller{Store: st, Open: open, Log: log, kick: make(chan string, 16)}
}

// due polls source only (when set) or every source whose last poll is older than Interval.
func (p *SNMPPoller) due(ctx context.Context, only string) {
	// The poller serves every tenant; each source's results are written in its tenant's scope.
	list, err := p.Store.FlowSources(tenancy.AllTenants(ctx))
	if err != nil {
		p.Log.Warn("snmp: flow sources not loaded", "err", err)
		return
	}
	changed := false
	for _, f := range list {
		if f.SNMP == nil || !f.Enabled || (only != "" && f.ID != only) {
			continue
		}
		if only == "" && f.SNMPPolledAt != nil && time.Since(*f.SNMPPolledAt) < p.Interval {
			continue
		}
		creds, err := p.Open(f.ID, f.SNMP)
		var ifs map[string]store.SNMPInterface
		if err == nil {
			if creds.Target == "" && len(f.Addresses) > 0 {
				creds.Target = f.Addresses[0]
			}
			pctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			ifs, err = PollInterfaces(pctx, creds)
			cancel()
		}
		msg := ""
		if err != nil {
			msg = err.Error()
			p.Log.Warn("snmp poll failed", "source", f.Name, "err", err)
		} else {
			changed = true
		}
		if err := p.Store.RecordSNMPPoll(tenancy.Tenant(ctx, f.TenantID), f.ID, ifs, msg); err != nil {
			p.Log.Warn("snmp poll not recorded", "source", f.Name, "err", err)
		}
	}
	if changed && p.After != nil {
		p.After(ctx)
	}
}
