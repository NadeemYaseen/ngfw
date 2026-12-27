package main

import (
	"context"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/gencore/ngfw/agent/internal/access"
	"github.com/gencore/ngfw/agent/internal/agentcfg"
	"github.com/gencore/ngfw/agent/internal/api"
	"github.com/gencore/ngfw/agent/internal/authn"
	"github.com/gencore/ngfw/agent/internal/macmap"
	"github.com/gencore/ngfw/agent/internal/radius"
	"github.com/gencore/ngfw/agent/internal/render"
	"github.com/gencore/ngfw/agent/internal/vpprender"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// accessLink is network access control in the agent (FW-15, ADR-0112): the store of approvals
// and portal sessions, the service the portal asks, and the passes that apply them.
type accessLink struct {
	store   *access.Store
	svc     *access.Service
	devices *macmap.Tracker
	// running and audit are set once the configuration store and the audit log exist.
	running atomic.Pointer[func() *appconfig.Config]
	audit   atomic.Pointer[func(action, user, client string, ok bool, detail string)]
	kick    chan struct{}
}

func newAccessLink(cfg agentcfg.Config, log *slog.Logger, devices *macmap.Tracker, directory authn.LDAP) *accessLink {
	path := filepath.Join(cfg.DataDir, "access", "state.json")
	st, err := access.Open(path, nil)
	if err != nil {
		// A damaged file is kept aside: starting empty restricts every device again, which is
		// the safe side; the operator can restore the approvals from it.
		aside := path + ".damaged-" + time.Now().UTC().Format("20060102T150405")
		_ = os.Rename(path, aside)
		log.Error("network access state unreadable; starting with no approvals", "err", err, "kept", aside)
		st, _ = access.Open(path, nil)
	}
	l := &accessLink{store: st, devices: devices, kick: make(chan struct{}, 1)}
	sec, _ := openSecrets(cfg)
	var secret func(string) (string, error)
	if sec != nil {
		secret = sec.Resolve
	}
	l.svc = access.NewService(access.Options{
		Store:    st,
		Config:   l.config,
		MACOf:    devices.MACOf,
		Seen:     devices.Devices,
		Networks: accessNetworks,
		Secret:   secret,
		LDAP:     directory,
		Log:      log.With("component", "access"),
		Audit: func(action, user, client string, ok bool, detail string) {
			if f := l.audit.Load(); f != nil {
				(*f)(action, user, client, ok, detail)
			}
		},
	})
	st.OnChange(func() {
		select {
		case l.kick <- struct{}{}:
		default:
		}
	})
	return l
}

func (l *accessLink) config() *appconfig.Config {
	if f := l.running.Load(); f != nil {
		return (*f)()
	}
	return nil
}

// accessNetworks are the controlled networks of cfg.
func accessNetworks(cfg *appconfig.Config) []netip.Prefix {
	if cfg == nil {
		return nil
	}
	var out []netip.Prefix
	for _, n := range render.PortalPlan(&render.Context{Config: cfg, Net: render.NewNetInfo(cfg)}) {
		out = append(out, n.Network)
	}
	return out
}

// authorized are the addresses the firewall lets out of the controlled zones.
func (l *accessLink) authorized() []netip.Addr { return l.store.Authorized(l.devices.Lookup) }

// run applies changes: a change of approvals or sessions recompiles the firewall at once (the
// 5-second target, ADR-0112 §3) and updates the login table; every 30 s sessions are renewed
// there, expired ones dropped and those of users no longer admitted ended.
func (l *accessLink) run(ctx context.Context, log *slog.Logger, r *vpprender.Renderer, logins *radius.Table) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	sync := func() { logins.SyncSource("portal", l.store.Logins(l.devices.Lookup)) }
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			l.svc.Maintain() // a change kicks the loop below
			sync()
			continue
		case <-l.kick:
		}
		sync()
		rctx, cancel := context.WithTimeout(ctx, 50*time.Second)
		if ops, err := r.Resync(rctx); err != nil {
			log.Warn("applying a network access change failed; retrying", "err", err)
			time.AfterFunc(5*time.Second, func() {
				select {
				case l.kick <- struct{}{}:
				default:
				}
			})
		} else {
			log.Info("network access changed; firewall updated", "authorized", len(l.authorized()), "operations", len(ops))
		}
		cancel()
	}
}

// serve answers the portal on its socket, restarting after an error.
func (l *accessLink) serve(ctx context.Context, log *slog.Logger) {
	for ctx.Err() == nil {
		if err := l.svc.Serve(ctx, render.PortalSocket, access.GroupID("gencore-portal")); err != nil {
			log.Warn("portal socket failed; retrying", "err", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
		}
	}
}

// The API's view (api.AccessSource).
func (l *accessLink) Devices() []access.AccessDevice   { return l.svc.Devices() }
func (l *accessLink) Sessions() []access.PortalSession { return l.store.Sessions() }
func (l *accessLink) Approve(mac, name, by string, expires time.Time) (access.DeviceApproval, error) {
	return l.store.Approve(mac, name, by, expires)
}
func (l *accessLink) Revoke(mac string) error { return l.store.Revoke(mac) }
func (l *accessLink) Logout(id string) error  { return l.store.Logout(id) }

// MACs are the devices the tracker must follow for access control.
func (l *accessLink) MACs() []string { return l.store.MACs() }

// accessFor is the data plane's access link; nil without a data plane.
func accessFor(dp *dataplaneLink) *accessLink {
	if dp == nil {
		return nil
	}
	return dp.access
}

// api is the API's source; a nil interface without a data plane.
func (l *accessLink) api() api.AccessSource {
	if l == nil {
		return nil
	}
	return l
}
