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
	"github.com/gencore/ngfw/agent/internal/pppoesrv"
	"github.com/gencore/ngfw/agent/internal/radius"
	"github.com/gencore/ngfw/agent/internal/render"
	"github.com/gencore/ngfw/agent/internal/vppconn"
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
	// stats and current give the sessions' byte counters (ADR-0093 §2); set before run.
	stats   *vppconn.Stats
	current *atomic.Pointer[vpprender.GoVPP]
	// notify mails subscriber events once the notifier exists; bus carries them too (set by
	// run before anything reports).
	notify atomic.Pointer[func(string)]
	bus    *events.Bus
	// record takes accounting records into the login history (ADR-0183), once it is open.
	record atomic.Pointer[func(pppoesrv.Record)]
}

func newPPPoEServerLink(cfg agentcfg.Config, log *slog.Logger) (*pppoeServerLink, error) {
	sec, err := openSecrets(cfg)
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
		Probe:      pppoeProbe(cfg),
		SecretFile: filepath.Join(cfg.DataDir, "pppoe-server", "radius.secret"),
		StateDir:   filepath.Join(cfg.DataDir, "pppoe-server"),
		Counters:   l.counters,
		OnRecord: func(r pppoesrv.Record) {
			if f := l.record.Load(); f != nil {
				(*f)(r)
			}
		},
		Notify: func(line string) {
			if f := l.notify.Load(); f != nil {
				(*f)(line)
			}
			if l.bus != nil {
				l.bus.Publish("subscribers", map[string]string{"message": line})
			}
		},
		Log: log.With("component", "pppoe-server"),
	})
	return l, nil
}

// counters reads the sessions' VPP counters; nil while VPP or its stats are unavailable.
func (l *pppoeServerLink) counters() map[uint16]pppoesrv.Counters {
	if l.stats == nil || l.current == nil {
		return nil
	}
	g := l.current.Load()
	if g == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cs, err := l.stats.InterfaceCounters(ctx)
	if err != nil {
		return nil
	}
	out := map[uint16]pppoesrv.Counters{}
	for _, c := range cs {
		if _, id, ok := vpprender.ParseSessionInterface(g.Name(c.Index)); ok {
			out[id] = pppoesrv.Counters{In: c.RxBytes, Out: c.TxBytes}
		}
	}
	return out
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
		out = append(out, vpprender.PPPoEServerSession{ID: s.ID, MAC: s.MAC, Address: s.Address, Profile: s.Profile, Notice: s.Notice != ""})
	}
	return out
}

// tapCreated is the VPP renderer's hook: outside a commit (VPP restarted) a running
// pppoe-server is restarted onto the new tap; in a commit the engine pipeline does it.
func (l *pppoeServerLink) tapCreated(log *slog.Logger, renderers bool, units render.Systemd) {
	l.created.Add(1)
	if !renderers {
		return
	}
	go func() {
		unit := render.PPPoEServer{}.Unit()
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := units.TryRestart(ctx, unit); err != nil {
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
	l.bus = bus
	go l.svc.ServeNotice(ctx)
	go l.svc.SendAccounting(ctx)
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
			if s.Notice == "" { // a session in notice mode reaches only the notice page
				m[s.Address] = s.User
			}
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
			Profile: s.Profile, SessionID: s.ID, Since: s.Since, Notice: s.Notice})
	}
	sort.Slice(st.Sessions, func(i, j int) bool { return st.Sessions[i].User < st.Sessions[j].User })
	return st
}

// Usage implements api.PPPoEServerControl.
func (l *pppoeServerLink) Usage() []api.PPPoEUsage {
	out := []api.PPPoEUsage{}
	for _, u := range l.svc.UsageReport() {
		r := api.PPPoEUsage{User: u.User, Profile: u.Profile, Current: u.Current, Notice: u.Notice, Online: u.Online,
			Day: u.Day, DayBytes: u.DayBytes, DaySeconds: u.DaySeconds, Month: u.Month, MonthBytes: u.MonthBytes, MonthSeconds: u.MonthSeconds}
		if q := u.Quota; q != nil {
			r.DailyMB, r.MonthlyMB, r.DailyMinutes, r.MonthlyMinutes = q.DailyMB, q.MonthlyMB, q.DailyMinutes, q.MonthlyMinutes
		}
		out = append(out, r)
	}
	return out
}

// Accounting implements api.PPPoEServerControl.
func (l *pppoeServerLink) Accounting(from, to time.Time, user string) ([]api.PPPoEAccountingRecord, error) {
	rs, err := l.svc.Records(from, to, user)
	if err != nil {
		return nil, err
	}
	out := make([]api.PPPoEAccountingRecord, 0, len(rs))
	for _, r := range rs {
		out = append(out, api.PPPoEAccountingRecord(r))
	}
	return out, nil
}

// AccountingCSV implements api.PPPoEServerControl.
func (l *pppoeServerLink) AccountingCSV(from, to time.Time, user string) ([]byte, error) {
	rs, err := l.svc.Records(from, to, user)
	if err != nil {
		return nil, err
	}
	return pppoesrv.CSV(rs), nil
}

// Disconnect implements api.PPPoEServerControl.
func (l *pppoeServerLink) Disconnect(iface string) error {
	err := l.svc.Disconnect(iface)
	if errors.Is(err, pppoesrv.ErrNoSession) {
		return api.ErrNoPPPoESession
	}
	return err
}
