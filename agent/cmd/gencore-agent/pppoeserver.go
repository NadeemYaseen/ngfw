package main

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"path/filepath"
	"sort"
	"sync/atomic"
	"time"

	"github.com/gencore/ngfw/agent/internal/agentcfg"
	"github.com/gencore/ngfw/agent/internal/api"
	"github.com/gencore/ngfw/agent/internal/events"
	"github.com/gencore/ngfw/agent/internal/pppoe"
	"github.com/gencore/ngfw/agent/internal/pppoesrv"
	"github.com/gencore/ngfw/agent/internal/radius"
	"github.com/gencore/ngfw/agent/internal/render"
	"github.com/gencore/ngfw/agent/internal/secrets"
	"github.com/gencore/ngfw/agent/internal/vpprender"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// pppoeServerLink ties the PPPoE server (DP-17, ADR-0092) together: the agent's RADIUS service
// that pppd asks, the engine that renders pppoe-server's files, and the VPP renderer that
// carries the sessions.
type pppoeServerLink struct {
	svc *pppoesrv.Service
	// running is the running configuration, once the store is open.
	running atomic.Pointer[func() *appconfig.Config]
	// created counts control taps VPP created; started is the count pppoe-server last started
	// with. pppoe-server binds the tap at start, so a new tap needs a restart.
	created, started atomic.Uint64
}

func newPPPoEServerLink(cfg agentcfg.Config, log *slog.Logger) (*pppoeServerLink, error) {
	sec, err := secrets.Open(filepath.Join(cfg.DataDir, "secrets"))
	if err != nil {
		return nil, err
	}
	l := &pppoeServerLink{}
	l.svc = pppoesrv.New(pppoesrv.Options{
		Config: func() *appconfig.Config {
			if f := l.running.Load(); f != nil {
				return (*f)()
			}
			return nil
		},
		Secret:     sec.Resolve,
		Netns:      netnsPath(cfg),
		Probe:      pppoe.NetnsProbe{Path: netnsPath(cfg)},
		SecretFile: filepath.Join(cfg.DataDir, "pppoe-server", "radius.secret"),
		Log:        log.With("component", "pppoe-server"),
	})
	return l, nil
}

// engine is the render engine for the pipeline.
func (l *pppoeServerLink) engine() render.PPPoEServer {
	return render.PPPoEServer{Device: vpprender.PPPoEServerHostIf, Secret: l.svc.RadiusSecret,
		AuthPort: pppoesrv.AuthPort, AcctPort: pppoesrv.AcctPort,
		Recreated: func() bool { return l.created.Load() != l.started.Load() },
		Restarted: func() { l.started.Store(l.created.Load()) }}
}

// sessions are the live sessions for the VPP renderer.
func (l *pppoeServerLink) sessions() []vpprender.PPPoEServerSession {
	var out []vpprender.PPPoEServerSession
	for _, s := range l.svc.Sessions() {
		out = append(out, vpprender.PPPoEServerSession{ID: s.ID, MAC: s.MAC, Address: s.Address})
	}
	return out
}

// tapCreated is the VPP renderer's hook: outside a commit (VPP restarted) a running
// pppoe-server is restarted onto the new tap; in a commit the engine pipeline does it.
func (l *pppoeServerLink) tapCreated(log *slog.Logger, renderers bool) {
	l.created.Add(1)
	if !renderers {
		return
	}
	go func() {
		unit := render.PPPoEServer{}.Unit()
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := (render.Systemd{Runner: render.ExecRunner{}}).TryRestart(ctx, unit); err != nil {
			log.Warn("PPPoE server control tap recreated but the server could not be restarted", "unit", unit, "err", err)
			return
		}
		l.started.Store(l.created.Load())
	}()
}

// run serves RADIUS and follows the sessions: a change reaches the login table and VPP within
// two seconds; revocations (user disabled, expired, password changed) end sessions at the same
// pace.
func (l *pppoeServerLink) run(ctx context.Context, log *slog.Logger, r *vpprender.Renderer, logins *radius.Table, bus *events.Bus) {
	go func() {
		backoff := time.Second
		for ctx.Err() == nil {
			err := l.svc.Serve(ctx)
			if err == nil {
				return
			}
			log.Debug("PPPoE server RADIUS not serving yet", "err", err) // the namespace comes with VPP
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff = min(2*backoff, 30*time.Second)
		}
	}()
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	var applied, warned uint64
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		l.svc.Refresh()
		v := l.svc.Version()
		if v == applied {
			continue
		}
		live := l.svc.Sessions()
		m := map[netip.Addr]string{}
		for _, s := range live {
			m[s.Address] = s.User
		}
		logins.SyncSource("pppoe", m)
		rctx, cancel := context.WithTimeout(ctx, 50*time.Second)
		ops, err := r.Resync(rctx)
		cancel()
		if err != nil {
			if warned != v {
				log.Warn("applying a PPPoE server session change failed; retrying", "err", err)
				warned = v
			}
			continue
		}
		applied = v
		log.Info("PPPoE server sessions changed", "sessions", len(live), "operations", len(ops))
		bus.Publish("network", map[string]any{"pppoe_server": len(live)})
	}
}

// Status implements api.PPPoEServerControl.
func (l *pppoeServerLink) Status() api.PPPoEServerStatus {
	st := api.PPPoEServerStatus{State: "off", Sessions: []api.PPPoEServerSession{}, Errors: l.svc.Errors()}
	if f := l.running.Load(); f != nil {
		if c := (*f)(); c != nil && c.Network.PPPoEServer != nil {
			st.State = "running"
			if c.Network.PPPoEServer.Disabled {
				st.State = "disabled"
			}
		}
	}
	for _, s := range l.svc.Sessions() {
		st.Sessions = append(st.Sessions, api.PPPoEServerSession{Interface: s.Interface, User: s.User, MAC: s.MAC, Address: s.Address.String(),
			Profile: s.Profile, SessionID: s.ID, Since: s.Since})
	}
	sort.Slice(st.Sessions, func(i, j int) bool { return st.Sessions[i].User < st.Sessions[j].User })
	return st
}

// Disconnect implements api.PPPoEServerControl.
func (l *pppoeServerLink) Disconnect(iface string) error {
	err := l.svc.Disconnect(iface)
	if errors.Is(err, pppoesrv.ErrNoSession) {
		return api.ErrNoPPPoESession
	}
	return err
}
