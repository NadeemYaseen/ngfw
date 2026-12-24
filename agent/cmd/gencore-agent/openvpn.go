package main

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"path/filepath"
	"strings"
	"sync/atomic"

	"github.com/gencore/ngfw/agent/internal/agentcfg"
	"github.com/gencore/ngfw/agent/internal/api"
	"github.com/gencore/ngfw/agent/internal/authn"
	"github.com/gencore/ngfw/agent/internal/openvpn"
	"github.com/gencore/ngfw/agent/internal/radius"
	"github.com/gencore/ngfw/agent/internal/render"
	"github.com/gencore/ngfw/agent/internal/secrets"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// openvpnLink is the OpenVPN server in the agent (DP-20, ADR-0113): the service deciding logins
// over the management socket, and the API's view.
type openvpnLink struct {
	svc     *openvpn.Service
	secrets *secrets.Store
	// running and audit are set once the configuration store and the audit log exist.
	running atomic.Pointer[func() *appconfig.Config]
	audit   atomic.Pointer[func(action, user, client string, ok bool, detail string)]
}

var errNoSecrets = errors.New("the secret store is not available")

func newOpenVPNLink(cfg agentcfg.Config, log *slog.Logger, logins *radius.Table) *openvpnLink {
	l := &openvpnLink{}
	var secret func(string) (string, error)
	if sec, err := secrets.Open(filepath.Join(cfg.DataDir, "secrets")); err == nil {
		l.secrets, secret = sec, sec.Resolve
	}
	l.svc = openvpn.NewService(openvpn.Options{
		Socket: render.OpenVPNManagement,
		Config: l.config,
		Check:  &authn.Checker{Secret: secret, Log: log.With("component", "openvpn")},
		Log:    log.With("component", "openvpn"),
		Audit: func(action, user, client string, ok bool, detail string) {
			if f := l.audit.Load(); f != nil {
				(*f)(action, user, client, ok, detail)
			}
		},
		// Clients join the login table by their pool address: user rules and flows know them.
		OnClients: func(cs []openvpn.Client) {
			m := map[netip.Addr]string{}
			for _, c := range cs {
				if c.Virtual.IsValid() {
					m[c.Virtual] = c.User
				}
			}
			logins.SyncSource("openvpn", m)
		},
	})
	return l
}

func (l *openvpnLink) config() *appconfig.Config {
	if f := l.running.Load(); f != nil {
		return (*f)()
	}
	return nil
}

func (l *openvpnLink) run(ctx context.Context) { l.svc.Run(ctx) }

// Status implements api.OpenVPNControl.
func (l *openvpnLink) Status() api.OpenVPNStatus {
	cfg := l.config()
	st := api.OpenVPNStatus{Configured: cfg != nil && render.OpenVPNWanted(cfg), Clients: []api.OpenVPNClient{}}
	cs := l.svc.Clients()
	st.Running = st.Configured && cs != nil
	for _, c := range cs {
		x := api.OpenVPNClient{ID: c.CID, User: c.User, Address: c.Real.String(), BytesIn: c.BytesIn, BytesOut: c.BytesOut, Since: c.Since, Cipher: c.Cipher}
		if c.Virtual.IsValid() {
			x.Virtual = c.Virtual.String()
		}
		st.Clients = append(st.Clients, x)
	}
	return st
}

// Profile implements api.OpenVPNControl.
func (l *openvpnLink) Profile() ([]byte, string, error) {
	cfg := l.config()
	if cfg == nil || !render.OpenVPNWanted(cfg) {
		return nil, "", api.ErrOpenVPNOff
	}
	if l.secrets == nil {
		return nil, "", errNoSecrets
	}
	o := cfg.VPN.OpenVPN
	k, err := openvpn.Keys(l.secrets, o)
	if err != nil {
		return nil, "", err
	}
	p, err := openvpn.Profile(o, k)
	if err != nil {
		return nil, "", err
	}
	name := strings.Map(func(r rune) rune {
		if r == '.' || r == '-' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
			return r
		}
		return '_'
	}, o.ServerName)
	return p, name + ".ovpn", nil
}

// Disconnect implements api.OpenVPNControl.
func (l *openvpnLink) Disconnect(ctx context.Context, cid uint64) error {
	return l.svc.Disconnect(ctx, cid)
}

// openvpnLinkFor is the data plane's OpenVPN link; nil without a data plane.
func openvpnLinkFor(dp *dataplaneLink) *openvpnLink {
	if dp == nil {
		return nil
	}
	return dp.openvpn
}

// api is the API's control; a nil interface without a data plane.
func (l *openvpnLink) api() api.OpenVPNControl {
	if l == nil {
		return nil
	}
	return l
}
