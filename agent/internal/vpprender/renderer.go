package vpprender

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/gencore/ngfw/agent/internal/hostroute"
	"github.com/gencore/ngfw/agent/internal/radv"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// Dataplane reads and changes owned VPP state. The govpp adapter implements it for real VPP.
type Dataplane interface {
	// Dump returns the owned objects currently in VPP (ADR-0026 §3).
	Dump(ctx context.Context) (*State, error)
	// Exec carries out one operation.
	Exec(ctx context.Context, op Op) error
}

// ErrUnavailable means VPP is not connected; Apply reports it as dataplane.unavailable.
var ErrUnavailable = errors.New("vpprender: data plane not connected")

// Options configures a Renderer.
type Options struct {
	Ports map[string]Port
	// Dataplane returns the current adapter, or ErrUnavailable while VPP is down.
	Dataplane func() (Dataplane, error)
	Logger    *slog.Logger
	// Registerer receives the renderer's metrics; nil disables registration.
	Registerer prometheus.Registerer
	// OnDrift is called after drift was found and repaired (events bus).
	OnDrift func(ops []Op)
	// Flows enables flow export to the agent's collector (ADR-0029).
	Flows FlowOptions
	// OnIDSCreated is called after a reconcile outside a commit (VPP reconnect, drift repair) that
	// (re)created the IDS capture TAPs (the SPAN mirror or the gsteer pair): an IDS engine already
	// capturing on the previous TAP must reopen it (af-packet stays bound to the deleted interface;
	// lab run 2026-11-26, ADR-0033 addendum). In a commit the engine pipeline restarts the engine
	// itself (CaptureGen). It runs with the renderer's lock held, so it must return quickly and
	// not call back into the renderer.
	OnIDSCreated func()
	// OnZeekCreated is OnIDSCreated for the Zeek sensor's TAP (ADR-0126).
	OnZeekCreated func()
	// OnCGNATMapping is called for each det44 mapping added to or removed from VPP: RFC 7422
	// §3 requires a record whenever the deterministic mapping changes (ADR-0140). It runs with
	// the renderer's lock held and must return quickly.
	OnCGNATMapping func(add bool, m policy.CGNATMapping)
	// IPSMemif selects the memif transport for gsteer (Suricata DPDK, IDS-03) instead of the TAP
	// pair (agent config dataplane.ips.transport).
	IPSMemif bool
	// Secret resolves secret:// references (WireGuard private keys); nil makes them an error.
	Secret SecretFunc
	// FQDN returns the current addresses of a host name (FQDN address objects, FW-04).
	FQDN func(name string) []netip.Addr
	// MAC returns the addresses a device holds now (MAC address objects, FW-13).
	MAC func(mac string) []netip.Addr
	// WANHealth reports whether a multi-WAN link is healthy (ADR-0073 §2); nil: every link is.
	WANHealth func(link string) bool
	// TLSProxyUp reports whether the TLS inspection proxy runs (ADR-0181); nil: it does.
	TLSProxyUp func() bool
	// HAHold reports the HA preempt hold (ADR-0147); Resync after it ends. nil: no hold.
	HAHold func() bool
	// Geo returns the prefixes of a country (country address objects, FW-04); nil: no GeoIP data.
	Geo func(cc string) []netip.Prefix
	// Feed returns the current networks of an IP feed (feed address objects, ADR-0088).
	Feed func(name string) []netip.Prefix
	// URLDB returns the URL category database to load (ADR-0089): path and build id, 0 = none.
	URLDB func() (path string, id uint64)
	// Learned returns the routes FRR learned (ADR-0048); nil: none.
	Learned func() []LearnedRoute
	// Users resolves rule users to addresses (ADR-0050); nil: nobody is logged in.
	Users func(names []string) []netip.Addr
	// Authorized returns the addresses of approved and portal-logged-in devices (network access
	// control, ADR-0112); nil: none.
	Authorized func() []netip.Addr
	// PPPoE returns the session of a PPPoE interface (ADR-0051); nil: no sessions.
	PPPoE func(name string) (PPPoESession, bool)
	// PPPoEServer returns the PPPoE server's live sessions (ADR-0092); nil: none.
	PPPoEServer func() []PPPoEServerSession
	// OnPPPoEServerCreated is called after a reconcile that (re)created the PPPoE server's
	// control tap: pppoe-server, bound to the previous tap, must restart. It runs with the
	// renderer's lock held, so it must return quickly.
	OnPPPoEServerCreated func()
	// Logins returns the logged-in addresses and users (ADR-0050), for per-user bandwidth
	// limits (ADR-0057); nil: nobody is logged in.
	Logins func() map[netip.Addr]string
	// HostRoutes mirrors routes into the data-plane namespace's kernel table for the appliance's
	// own traffic (DP-14; hostroute.SyncNetns); nil: not mirrored. Its failure does not fail the
	// reconcile: it is reported in Status and retried on the next resync. rules are the
	// multi-WAN links' source rules (ADR-0073 §2).
	HostRoutes func(want []hostroute.Route, rules []hostroute.Rule) error
	// Tunnels keeps the namespace's tunnel devices (OpenVPN's tun, ADR-0113 §3); nil: none.
	Tunnels func(want []hostroute.Tunnel) error
}

// Status is the renderer's last reconcile, for health checks and the API.
type Status struct {
	LastReconcile time.Time `json:"last_reconcile,omitzero"`
	LastError     string    `json:"last_error,omitempty"`
	Operations    int       `json:"operations" jsonschema:"description=Operations executed by the last reconcile"`
	DriftRepairs  int       `json:"drift_repairs"`
	// HostRoutesError is why routes could not be mirrored for the appliance's own traffic.
	HostRoutesError string `json:"host_routes_error,omitempty"`
	// TunnelsError is why the namespace's tunnel devices could not be set up (ADR-0113 §3).
	TunnelsError string `json:"tunnels_error,omitempty"`
}

// Renderer is the VPP stage of the configuration pipeline; it implements configstore.Applier.
type Renderer struct {
	opts Options
	log  *slog.Logger

	mu        sync.Mutex // serialises reconciles
	running   *appconfig.Config
	status    Status
	observed  atomic.Pointer[map[string]bool]
	zones     atomic.Pointer[map[string]string]
	origins   atomic.Pointer[appliedRules]
	noDPI     atomic.Bool   // warned that DPI is configured but VPP has no gdpi plugin
	noQoS     atomic.Bool   // warned that rules limit bandwidth but gdpi cannot
	noQueues  atomic.Bool   // warned that queues are configured but gdpi predates them
	noGFW     atomic.Bool   // warned that deny logging is configured but VPP has no gfw plugin
	noGfwV2   atomic.Bool   // warned that gfw v2 is configured but VPP has none
	spanDup   atomic.Bool   // warned that the SPAN fallback mirrors traffic between inspected interfaces twice
	noLLDP    atomic.Bool   // warned that LLDP is configured but VPP has no lldp plugin
	noACLTO   atomic.Bool   // warned that VPP's ACL plugin cannot take the session timeouts
	noVRRP    atomic.Bool   // warned that HA is configured but VPP has no vrrp plugin
	noShape   atomic.Bool   // warned that shapers are configured but VPP has no gshape plugin
	noWAN     atomic.Bool   // warned that multi-WAN links fall back to FIB routes
	noCapture atomic.Bool   // warned that capture is configured but gdpi cannot capture
	gsteer    atomic.Int32  // VPP had gsteer at the last reconcile: 0 not known yet, 1 no, 2 yes
	capGen    atomic.Uint64 // incremented whenever the IDS capture TAPs are (re)created
	zeekGen   atomic.Uint64 // incremented whenever the Zeek TAP is (re)created
	zeekIfs   atomic.Pointer[[]string]
	wan       atomic.Pointer[[]WANInfo]
	// tlsUp: the TLS inspection proxy's IPv4 connections enter VPP from its TAP (ADR-0181
	// addendum 2026-12-31), as of the last converged reconcile.
	tlsUp atomic.Bool
	// wanHost are the links' kernel routes and rules last mirrored (under mu).
	wanHost      []hostroute.Route
	wanHostRules []hostroute.Rule
	// access is network access control as last applied (under mu), for the cuts (ADR-0169);
	// accessKnown is set once a reconcile has applied it.
	access      AccessState
	accessKnown bool
	noCut       atomic.Bool // warned that a device's access ended but gdpi cannot end its flows
	// ra are the router advertisements of the configuration last applied (ADR-0074).
	ra atomic.Pointer[[]radv.Interface]
	// ha is the HA pair of the configuration last applied (ADR-0122).
	ha atomic.Pointer[HAInfo]
	// ipsec is the IPsec plan of the configuration last applied (ADR-0077).
	ipsec atomic.Pointer[IPsecPlan]
	// v6dyn are the IPv6 addresses VPP learned from the ISP or a delegation at the last
	// readback (ADR-0079), a compile input (DryRun reads it without mu); v6watch the interfaces
	// that learn them, with their static addresses, for the watcher (under mu).
	v6dyn   atomic.Pointer[map[string][]netip.Prefix]
	dhcpDNS atomic.Pointer[map[string][]netip.Addr]
	v6watch map[string][]netip.Prefix

	opsTotal    prometheus.Counter
	driftTotal  prometheus.Counter
	errorsTotal prometheus.Counter
}

// New creates a renderer.
func New(opts Options) *Renderer {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	r := &Renderer{opts: opts, log: opts.Logger.With("component", "vpprender"),
		opsTotal:    prometheus.NewCounter(prometheus.CounterOpts{Name: "gencore_vpp_render_operations_total", Help: "VPP operations executed by the renderer"}),
		driftTotal:  prometheus.NewCounter(prometheus.CounterOpts{Name: "gencore_vpp_drift_repairs_total", Help: "Reconciles that found VPP different from the configuration"}),
		errorsTotal: prometheus.NewCounter(prometheus.CounterOpts{Name: "gencore_vpp_render_errors_total", Help: "Failed VPP reconciles"}),
	}
	if opts.Registerer != nil {
		opts.Registerer.MustRegister(r.opsTotal, r.driftTotal, r.errorsTotal)
	}
	return r
}

// DryRun implements configstore.Applier: compile only, VPP is not touched.
func (r *Renderer) DryRun(_ context.Context, desired *appconfig.Config) (appconfig.Problems, error) {
	_, probs := CompileWith(desired, r.opts.Ports, r.compileOptions())
	return probs, nil
}

// Apply implements configstore.Applier.
func (r *Renderer) Apply(ctx context.Context, desired, _ *appconfig.Config) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, err := r.reconcile(ctx, desired, true); err != nil {
		return err
	}
	r.running = desired
	return nil
}

// Resync reconciles the running configuration again: after a VPP (re)connect, and on the drift
// timer. It returns the operations that were needed.
func (r *Renderer) Resync(ctx context.Context) ([]Op, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.running == nil {
		return nil, nil
	}
	return r.reconcile(ctx, r.running, false)
}

// SetRunning records the running document without applying it (agent start-up, before VPP is
// connected; the connect hook then reconciles it).
func (r *Renderer) SetRunning(cfg *appconfig.Config) {
	r.mu.Lock()
	r.running = cfg
	r.mu.Unlock()
}

// RunningConfig returns the running document the renderer holds (nil before the first one).
func (r *Renderer) RunningConfig() *appconfig.Config {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.running
}

// Observed reports whether flowprobe observes an interface, so the collector can drop the second
// record of a packet seen on two observed interfaces (ADR-0029 §2).
func (r *Renderer) Observed(name string) bool {
	m := r.observed.Load()
	return m != nil && (*m)[name]
}

// Zone returns the policy zone of an interface as last applied ("" when unzoned or unknown).
func (r *Renderer) Zone(name string) string {
	m := r.zones.Load()
	if m == nil {
		return ""
	}
	return (*m)[name]
}

// Gsteer reports whether VPP had the gsteer plugin at the last reconcile, so Suricata captures
// the gsteer TAP pair rather than the SPAN mirror (ADR-0035). The VPP renderer applies before the
// engines in a commit. known is false until a reconcile has read VPP back.
func (r *Renderer) Gsteer() (on, known bool) {
	v := r.gsteer.Load()
	return v == 2, v != 0
}

// CaptureGen counts the (re)creations of the IDS capture TAPs. An IDS engine that last started
// at an older count captures on deleted interfaces and must restart, not reload.
func (r *Renderer) CaptureGen() uint64 { return r.capGen.Load() }

// ZeekGen is CaptureGen for the Zeek sensor's TAP (ADR-0126).
func (r *Renderer) ZeekGen() uint64 { return r.zeekGen.Load() }

// ZeekInterfaces are the interfaces mirrored to the Zeek sensor by the last successful
// reconcile (ADR-0126).
func (r *Renderer) ZeekInterfaces() []string {
	if p := r.zeekIfs.Load(); p != nil {
		return slices.Clone(*p)
	}
	return []string{}
}

// GsteerPlugin is where the gencore-vpp-plugin-gsteer package installs the plugin: before VPP was
// read back, its presence is the best guess of what VPP loads.
const GsteerPlugin = "/usr/lib/x86_64-linux-gnu/vpp_plugins/gsteer_plugin.so"

// Status returns the last reconcile result.
func (r *Renderer) Status() Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.status
}

func (r *Renderer) reconcile(ctx context.Context, cfg *appconfig.Config, commit bool) (ops []Op, err error) {
	defer func() {
		r.status.LastReconcile = time.Now()
		r.status.Operations = len(ops)
		r.status.LastError = ""
		if err != nil {
			r.status.LastError = err.Error()
			r.errorsTotal.Inc()
		}
	}()
	build := func() (*State, appconfig.Problems) {
		want, probs := CompileWith(cfg, r.opts.Ports, r.compileOptions())
		if probs.HasErrors() {
			return nil, probs
		}
		compileFlows(want, r.opts.Flows)
		want.IPS.Memif = want.IPS.Enabled && r.opts.IPSMemif
		return want, nil
	}
	want, probs := build()
	if probs != nil {
		return nil, probs
	}
	defer func() {
		if err == nil {
			obs, zones := want.Flows.Observe, want.Zones
			r.observed.Store(&obs)
			r.zones.Store(&zones)
			r.origins.Store(newAppliedRules(cfg, want))
			zeekIfs := sortedKeys(want.Zeek.Mirror)
			r.zeekIfs.Store(&zeekIfs)
			if r.opts.OnPPPoEServerCreated != nil && slices.ContainsFunc(ops, func(o Op) bool { return o.Kind == OpAddPPPoESrvCP }) {
				r.opts.OnPPPoEServerCreated()
			}
			if slices.ContainsFunc(ops, func(o Op) bool { return o.Kind == OpAddIDS || o.Kind == OpAddIPS }) {
				r.capGen.Add(1)
				if !commit && r.opts.OnIDSCreated != nil {
					r.opts.OnIDSCreated()
				}
			}
			if slices.ContainsFunc(ops, func(o Op) bool { return o.Kind == OpAddZeek }) {
				r.zeekGen.Add(1)
				if !commit && r.opts.OnZeekCreated != nil {
					r.opts.OnZeekCreated()
				}
			}
		}
	}()
	dp, err := r.opts.Dataplane()
	if err != nil {
		return nil, appconfig.Problems{problem("/network", "dataplane.unavailable", "the data plane (VPP) is not running; the configuration cannot be applied: %v", err)}
	}
	// Other writers change VPP asynchronously: linux-nl replays the host links when the first
	// linux-cp pair opens its netlink socket and can overwrite an MTU just set. So read back after
	// applying and repeat until VPP matches (ADR-0026 §5).
	var withdrawn []hostroute.Route // kernel routes taken out in this reconcile (settleKernelRoutes)
	for pass := range len(settleDelays) + 1 {
		cur, err := dp.Dump(ctx)
		if err != nil {
			return ops, fmt.Errorf("vpprender: read back VPP state: %w", err)
		}
		dns := maps.Clone(cur.DHCPDNS)
		r.dhcpDNS.Store(&dns)
		// Addresses VPP learned from the ISP or a delegation are a compile input (ADR-0079 §4):
		// when they differ from the ones compiled with, compile again.
		if dyn := V6DynamicOf(cur, want); !sameV6(dyn, r.learnedV6()) {
			r.v6dyn.Store(&dyn)
			if want, probs = build(); probs != nil {
				return ops, probs
			}
		}
		if cur.NoDPI && len(want.AppRules) > 0 {
			// Without gdpi a deny-with-apps rule would silently not be enforced (ADR-0034).
			return ops, appconfig.Problems{problem("/policy/rules", "dataplane.app_needs_gdpi", "rules match applications, but VPP has no gdpi plugin (gencore-vpp-plugin-gdpi); install it or remove the apps from the rules")}
		}
		if cur.NoSteer {
			r.gsteer.Store(1)
		} else {
			r.gsteer.Store(2)
		}
		lowerIPSPolicy(want, cur.NoDPI)
		if lowerQoS(want, cur.NoDPI || cur.NoQoS) && !r.noQoS.Swap(true) {
			r.log.Warn("rules limit bandwidth or mark DSCP, but VPP's gdpi plugin cannot (missing or older than ADR-0057); the rules are enforced without limits")
		}
		if lowerQueues(want, cur.NoQueues) && !r.noQueues.Swap(true) {
			r.log.Warn("queues are configured (policy.queues), but VPP's gdpi plugin predates them (ADR-0066); clients are not limited by queues")
		}
		if lowerCapture(want, cur.NoDPI || cur.NoCapture) && !r.noCapture.Swap(true) {
			r.log.Warn("rules capture packets, but VPP's gdpi cannot (missing or older than ADR-0060); the rules are enforced without capture")
		}
		if lowerWAN(want, cur) && !r.noWAN.Swap(true) {
			r.log.Warn("multi-WAN links are configured, but gdpi cannot pin connections (DPI off, or VPP's gdpi missing or older than ADR-0073); the links share traffic by plain routes: weights per packet flow hash, no stickiness through a recovery, no policy routes")
		}
		if lowerVRRP(want, cur.NoVRRP) && !r.noVRRP.Swap(true) {
			r.log.Error("an HA pair is configured (ha.vrrp), but VPP has no vrrp plugin; this node holds no virtual address and cannot take over")
		}
		if want.ACLTimeouts != ([3]uint32{}) && cur.NoACLTimeouts {
			want.ACLTimeouts = [3]uint32{}
			if !r.noACLTO.Swap(true) {
				r.log.Warn("VPP's ACL plugin has no session timeout API (patch 0020): the v1 firewall's sessions keep VPP's timeouts (TCP 24 h, UDP 600 s), not policy.defaults.session_timeouts")
			}
		}
		if lowerLLDP(want, cur.NoLLDP) && !r.noLLDP.Swap(true) {
			r.log.Warn("LLDP is configured (network.lldp), but VPP has no lldp plugin; the appliance does not announce itself")
		}
		if lowerShapers(want, cur.NoShape) && !r.noShape.Swap(true) {
			r.log.Warn("interfaces are shaped (network.shapers), but VPP has no gshape plugin (gencore-vpp-plugin-gshape); traffic is forwarded unshaped")
		}
		if lowerDenyLog(want, cur.NoGFW) && !r.noGFW.Swap(true) {
			r.log.Warn("rules log denied connections, but VPP has no gfw plugin (gencore-vpp-plugin-gfw); denies are enforced but not logged")
		}
		if lowerGfwV2(want, cur.NoGfwV2) && !r.noGfwV2.Swap(true) {
			r.log.Warn("security.firewall_engine is v2-shadow, but VPP's gfw plugin has no v2 (gencore-vpp-plugin-gfw 0.2); v1 enforces alone and nothing is compared")
		}
		if probs := lowerInspection(want, cur.NoSteer); probs != nil {
			return ops, probs
		}
		// SPAN mirrors whole interfaces: a connection between two of them reaches Suricata at
		// both, twice. gsteer copies each packet once (TestLiveIPSCopyOnce).
		if len(want.IDS.Mirror) > 1 && !r.spanDup.Swap(true) {
			r.log.Warn("IDS mirrors several interfaces with SPAN because VPP has no gsteer plugin (gencore-vpp-plugin-gsteer): traffic between them reaches Suricata twice",
				"interfaces", sortedKeys(want.IDS.Mirror))
		}
		if probs := lowerCustomApps(want, cur.NoCustomApps); probs != nil {
			return ops, probs
		}
		if cur.NoDPI && len(want.DPI) > 0 && !r.noDPI.Swap(true) {
			r.log.Warn("DPI is configured but VPP has no gdpi plugin (gencore-vpp-plugin-gdpi); applications are not classified")
		}
		step := Diff(cur, want)
		if len(step) == 0 {
			if len(ops) > 0 {
				r.log.Info("data plane reconciled", "operations", len(ops), "passes", pass)
			}
			wr, wrules := wanHostRoutes(want)
			r.wanHost, r.wanHostRules = wr, wrules
			r.syncTunnels(tunnels(want))
			r.syncHostRoutes(append(HostRoutes(cur), wr...), wrules)
			if left, err := settleKernelRoutes(ctx, dp, withdrawn); len(left) > 0 || err != nil {
				r.log.Warn("linux-cp still holds withdrawn kernel routes in VPP", "routes", left, "error", err)
			}
			ops = r.cutAccess(ctx, dp, cur, want, ops)
			infos := wanInfos(want, len(want.WAN.Links) > 0)
			r.wan.Store(&infos)
			r.tlsUp.Store(tlsUpstreamNATed(want, cur))
			r.v6watch = v6Watched(want)
			wc := want.Clone()
			r.ra.Store(&wc.RA)
			r.ipsec.Store(&wc.IPsec)
			r.ha.Store(&HAInfo{Mode: cfg.HA.Mode, Role: cfg.HA.Role, Peer: cfg.HA.PeerAddr, Groups: len(want.VRRP)})
			return ops, nil
		}
		if pass == 0 {
			// The links' tables and rules that stay, before VPP changes (as keptHostRoutes).
			wr, wrules := wanHostRoutes(want)
			wr = slices.DeleteFunc(slices.Clone(r.wanHost), func(x hostroute.Route) bool { return !slices.Contains(wr, x) })
			wrules = slices.DeleteFunc(slices.Clone(r.wanHostRules), func(x hostroute.Rule) bool { return !slices.Contains(wrules, x) })
			kept := keptHostRoutes(cur, want)
			r.syncHostRoutes(append(kept, wr...), wrules)
			withdrawn = slices.DeleteFunc(HostRoutes(cur), func(x hostroute.Route) bool { return slices.Contains(kept, x) })
			withdrawn = append(withdrawn, slices.DeleteFunc(slices.Clone(r.wanHost), func(x hostroute.Route) bool { return slices.Contains(wr, x) })...)
		}
		if pass == len(settleDelays) {
			detail := ""
			if n := step[0].Interface.Name; n != "" && step[0].Kind == OpSetInterface {
				c := cur.Interfaces[n]
				detail = fmt.Sprintf(" (VPP reports mtu %d up %t table %d mac %q dhcp %t)", c.MTU, c.Up, c.Table, c.MAC, c.DHCP)
			}
			return ops, fmt.Errorf("vpprender: VPP did not converge after %d passes; still needed: %s%s", pass, step[0], detail)
		}
		if pass > 0 {
			r.log.Warn("VPP changed while being reconciled; repeating", "pass", pass, "first", step[0].String())
		}
		for _, op := range step {
			if err := dp.Exec(ctx, op); err != nil {
				return ops, fmt.Errorf("vpprender: %s: %w", op, err)
			}
			r.opsTotal.Inc()
			ops = append(ops, op)
			if op.NAT.Kind == NATDetMap && r.opts.OnCGNATMapping != nil {
				r.opts.OnCGNATMapping(op.Kind == OpAddNAT, policy.CGNATMapping{Inside: op.NAT.Prefix, Outside: op.NAT.Pool})
			}
		}
		select {
		case <-ctx.Done():
			return ops, ctx.Err()
		case <-time.After(settleDelays[pass]):
		}
	}
	return ops, nil
}

// syncHostRoutes mirrors routes into the namespace's kernel (ADR-0026 addendum 2026-12-04).
func (r *Renderer) syncHostRoutes(want []hostroute.Route, rules []hostroute.Rule) {
	if r.opts.HostRoutes == nil {
		return
	}
	msg := ""
	if err := r.opts.HostRoutes(want, rules); err != nil {
		msg = err.Error()
	}
	if msg != r.status.HostRoutesError && msg != "" {
		r.log.Warn("routes for the appliance's own traffic are incomplete; retrying on the next resync", "error", msg)
	}
	r.status.HostRoutesError = msg
}

// syncTunnels keeps the namespace's tunnel devices; a failure is reported like the routes'.
func (r *Renderer) syncTunnels(want []hostroute.Tunnel) {
	if r.opts.Tunnels == nil {
		return
	}
	msg := ""
	if err := r.opts.Tunnels(want); err != nil {
		msg = err.Error()
	}
	if msg != r.status.TunnelsError && msg != "" {
		r.log.Warn("the namespace's tunnel devices are incomplete; retrying on the next resync", "error", msg)
	}
	r.status.TunnelsError = msg
}

// settleDelays are the pauses before each verification pass.
var settleDelays = []time.Duration{50 * time.Millisecond, 250 * time.Millisecond, time.Second}

// RunDriftCheck resyncs every interval until ctx ends (ADR-0026 §5). A resync that changes
// anything after the configuration was applied is drift.
func (r *Renderer) RunDriftCheck(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			r.checkDrift(ctx)
		}
	}
}

func (r *Renderer) checkDrift(ctx context.Context) {
	ops, err := r.Resync(ctx)
	if err != nil {
		var probs appconfig.Problems
		if !errors.As(err, &probs) { // an unavailable data plane is reported by the VPP health check
			r.log.Warn("drift check failed", "err", err)
		}
		return
	}
	if len(ops) == 0 {
		return
	}
	r.driftTotal.Inc()
	r.mu.Lock()
	r.status.DriftRepairs++
	r.mu.Unlock()
	r.log.Warn("data plane drifted from the configuration; repaired", "operations", len(ops), "first", ops[0].String())
	if r.opts.OnDrift != nil {
		r.opts.OnDrift(ops)
	}
}

// FQDNNames returns the host names of the running configuration's FQDN address objects, for the
// resolver to refresh (FW-04).
func (r *Renderer) FQDNNames() []string { return r.objectValues(policy.AddressFQDN) }

// MACs returns the MAC addresses of the running configuration's MAC address objects, whose
// address changes recompile the firewall (FW-13).
func (r *Renderer) MACs() []string { return r.objectValues(policy.AddressMAC) }

func (r *Renderer) objectValues(t policy.AddressType) []string {
	r.mu.Lock()
	cfg := r.running
	r.mu.Unlock()
	if cfg == nil || cfg.Policy == nil {
		return nil
	}
	var out []string
	for _, a := range cfg.Policy.AddressObjects {
		if a.Type != t {
			continue
		}
		for _, v := range a.Values {
			out = append(out, strings.TrimSuffix(strings.TrimSpace(v), "."))
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (r *Renderer) compileOptions() CompileOptions {
	o := CompileOptions{Secret: r.opts.Secret, FQDN: r.opts.FQDN, MAC: r.opts.MAC, Geo: r.opts.Geo, Feed: r.opts.Feed, URLDB: r.opts.URLDB, Users: r.opts.Users, Authorized: r.opts.Authorized, PPPoE: r.opts.PPPoE, PPPoEServer: r.opts.PPPoEServer, Logins: r.opts.Logins,
		WANHealth: r.opts.WANHealth, TLSProxyUp: r.opts.TLSProxyUp, HAHold: r.opts.HAHold}
	if p := r.v6dyn.Load(); p != nil {
		o.V6Dynamic = *p
	}
	if r.opts.Learned != nil {
		o.Learned = r.opts.Learned()
	}
	return o
}

// HAInfo is the HA pair as last applied: Groups counts the virtual routers rendered (none
// without VPP's vrrp plugin).
type HAInfo struct {
	Mode, Role, Peer string
	Groups           int
}

// HA is the HA pair of the configuration last applied.
func (r *Renderer) HA() HAInfo {
	if p := r.ha.Load(); p != nil {
		return *p
	}
	return HAInfo{}
}

// WANLinks are the multi-WAN links as last applied (ADR-0073), by name; nil before the first
// reconcile.
func (r *Renderer) WANLinks() []WANInfo {
	if p := r.wan.Load(); p != nil {
		return *p
	}
	return nil
}

// DHCPDNS returns, per interface with a bound DHCP lease, the lease's DNS servers as of the last
// read-back of VPP (ADR-0151); nil before the first.
func (r *Renderer) DHCPDNS() map[string][]netip.Addr {
	if p := r.dhcpDNS.Load(); p != nil {
		return *p
	}
	return nil
}

// learnedV6 returns the IPv6 addresses learned at the last readback.
func (r *Renderer) learnedV6() map[string][]netip.Prefix {
	if p := r.v6dyn.Load(); p != nil {
		return *p
	}
	return nil
}

// sameV6 compares two sets of learned addresses.
func sameV6(a, b map[string][]netip.Prefix) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || !slices.Equal(v, w) {
			return false
		}
	}
	return true
}

// v6Watched lists the interfaces that learn IPv6 addresses, with their static ones.
func v6Watched(want *State) map[string][]netip.Prefix {
	out := map[string][]netip.Prefix{}
	for n, i := range want.Interfaces {
		if i.V6Auto || i.V6From != "" {
			out[n] = slices.Clone(i.Addresses)
		}
	}
	return out
}

// V6Reader reads the IPv6 addresses of named interfaces, cheaper than a full Dump; the watcher
// of learned addresses uses it when the adapter has it (ADR-0079).
type V6Reader interface {
	V6Addresses(ctx context.Context, names []string) (map[string][]netip.Prefix, error)
}

// RunIPv6Watch re-applies the configuration within interval of VPP learning, renumbering or
// losing IPv6 addresses from the ISP or a delegation (ADR-0079 §4): the zones' address sets, the
// appliance's own addresses and the router advertisements follow. It does nothing while no
// interface learns IPv6.
func (r *Renderer) RunIPv6Watch(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		r.mu.Lock()
		watch, known := maps.Clone(r.v6watch), r.learnedV6()
		r.mu.Unlock()
		if len(watch) == 0 {
			continue
		}
		dp, err := r.opts.Dataplane()
		if err != nil {
			continue
		}
		rd, ok := dp.(V6Reader)
		if !ok {
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		live, err := rd.V6Addresses(cctx, slices.Sorted(maps.Keys(watch)))
		cancel()
		if err != nil {
			r.log.Debug("reading learned IPv6 addresses failed", "err", err)
			continue
		}
		now := map[string][]netip.Prefix{}
		for n, as := range live {
			for _, a := range as {
				if !a.Addr().IsLinkLocalUnicast() && !slices.Contains(watch[n], a) {
					now[n] = append(now[n], a)
				}
			}
			sortPrefixes(now[n])
		}
		if sameV6(now, known) {
			continue
		}
		cctx, cancel = context.WithTimeout(ctx, 50*time.Second)
		ops, err := r.Resync(cctx)
		cancel()
		if err != nil {
			r.log.Warn("applying learned IPv6 addresses failed", "err", err)
			continue
		}
		r.log.Info("IPv6 addresses from the ISP changed; firewall and router advertisements updated", "addresses", fmt.Sprint(now), "operations", len(ops))
	}
}

// TLSUpstreamSource is the address the TLS inspection proxy dials IPv4 servers from: its TAP
// address when source NAT translates every IPv4 default-route egress (its connections are then
// VPP transit traffic, not the host's), else invalid (the namespace's default route).
func (r *Renderer) TLSUpstreamSource() netip.Addr {
	if r.tlsUp.Load() {
		return TLSHostAddr.Addr()
	}
	return netip.Addr{}
}

// RouterAdverts are the IPv6 router advertisements of the configuration last applied
// (ADR-0074); nil before the first reconcile.
func (r *Renderer) RouterAdverts() []radv.Interface {
	if p := r.ra.Load(); p != nil {
		return *p
	}
	return nil
}

// IPsec returns the IPsec plan of the configuration last converged (ADR-0077): the ipsec
// service loads it into charon.
func (r *Renderer) IPsec() IPsecPlan {
	if p := r.ipsec.Load(); p != nil {
		return p.clone()
	}
	return IPsecPlan{}
}

// ActiveSchedules returns the active schedules of the running configuration at now (see the
// package function): the agent re-applies when it changes, to enforce time-based rules.
func (r *Renderer) ActiveSchedules(now time.Time) string {
	r.mu.Lock()
	cfg := r.running
	r.mu.Unlock()
	return ActiveSchedules(cfg, now)
}

// cutAccess ends the established flows of devices whose network access ended since the last
// reconcile (ADR-0169): revoked, signed out, expired, or no longer admitted. It runs once VPP
// matches, so the firewall already restricts their new connections. Flows with the appliance's
// own addresses continue: a restricted device still reaches the appliance. A device allowed
// again has its cut removed, so a flow that outlived the cut (a ping) passes again.
func (r *Renderer) cutAccess(ctx context.Context, dp Dataplane, cur, want *State, ops []Op) []Op {
	cuts, uncuts, all := AccessChanges(r.access, want.Access, r.accessKnown)
	r.access = AccessState{On: want.Access.On, Allowed: slices.Clone(want.Access.Allowed)}
	r.accessKnown = true
	if cur.NoDPI || len(want.DPI) == 0 {
		if len(cuts) > 0 && !r.noCut.Swap(true) {
			r.log.Warn("network access of devices ended, but gdpi does not run (security.dpi.disabled, or no gdpi plugin); their established connections continue until they end", "devices", len(cuts))
		}
		return ops
	}
	var todo []Op
	if all {
		todo = append(todo, Op{Kind: OpUncutAddr})
	}
	for _, a := range uncuts {
		todo = append(todo, Op{Kind: OpUncutAddr, Cut: a})
	}
	keep := OwnAddresses(want)
	for _, a := range cuts {
		todo = append(todo, Op{Kind: OpCutAddr, Cut: a, Keep: keep})
	}
	for _, op := range todo {
		err := dp.Exec(ctx, op)
		if errors.Is(err, ErrNoCut) {
			if len(cuts) > 0 && !r.noCut.Swap(true) {
				r.log.Warn("network access of devices ended, but VPP's gdpi cannot end their established connections (older than ADR-0169)", "devices", len(cuts))
			}
			return ops
		}
		if err != nil {
			r.log.Warn("could not change a device's cut", "op", op.String(), "error", err)
			continue
		}
		r.opsTotal.Inc()
		ops = append(ops, op)
		if op.Kind == OpCutAddr {
			r.log.Info("network access ended: the device's established connections are ended", "addr", op.Cut)
		}
	}
	return ops
}
