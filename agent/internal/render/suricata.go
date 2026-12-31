package render

import (
	"context"
	"errors"
	"fmt"
	"github.com/gencore/ngfw/agent/internal/ctlsock"
	"github.com/gencore/ngfw/agent/internal/hostroute"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gencore/ngfw/pkg/policy"
)

// Suricata renders the stage-1 IDS (ADR-0033, IDS-03 stage 1). Suricata captures the VPP
// mirror TAP (gc-ids, in the dataplane netns) with af-packet and streams EVE to the agent. The
// unit (engines/suricata/gencore-suricata.service) runs it in that netns. The inline memif
// variant replaces the capture section with IDS-02.
type Suricata struct {
	// ConfigDir defaults to /etc/gencore/suricata.
	ConfigDir string
	// RulesDir holds the managed ruleset (gencore.rules, IDS-06) and the operator's local.rules;
	// default /var/lib/gencore/suricata/rules.
	RulesDir string
	// EVESocket is the agent's EVE consumer socket (telemetry.eve_socket). Required when IDS is on.
	EVESocket string
	// Threads is the af-packet capture thread count (default 1: one TAP, one queue).
	Threads int
	// Gsteer reports whether VPP steers inspected traffic through gsteer (ADR-0035): Suricata
	// then runs af-packet in copy-mode ips between the gsteer TAP pair, and its drop rules drop.
	// Otherwise (nil or false) it captures the SPAN mirror TAP (ADR-0033).
	Gsteer func() bool
	// Recreated reports that VPP recreated the capture TAPs since Suricata last (re)started, and
	// Restarted records that it did: the pipeline then restarts instead of reloading, since
	// af-packet stays bound to deleted interfaces (ADR-0033 addendum). Both optional.
	Recreated func() bool
	Restarted func()
	// Memif: with gsteer, capture over VPP memif with DPDK (net_memif, IDS-03) instead of the TAP
	// pair: one interface Suricata echoes on, one packet thread and memif queue per WorkerCPUs
	// entry (default the last two CPUs, ADR-0099), ManagementCPU the rest (agent config
	// dataplane.ips).
	Memif         bool
	WorkerCPUs    []int
	ManagementCPU int
	// AlertDir is the agent's alert spool (eve.Options.AlertDir, ADR-0036): alerts are written
	// there as rotated files instead of to the socket. Empty: alerts go over the socket.
	AlertDir string
}

// SuricataCommandSocket is Suricata's unix command socket (the ruleset manager reloads through it).
const SuricataCommandSocket = ctlsock.SuricataCtrl

// MPMCacheDir keeps Suricata's compiled pattern databases between starts.
const MPMCacheDir = "/var/lib/gencore/suricata/cache"

// AlertRotateInterval is how often Suricata starts a new alert spool file.
const AlertRotateInterval = "10m"

// GsteerSocket is VPP's memif socket for gsteer (vpprender.GsteerSocket).
const GsteerSocket = "/run/vpp/gsteer.sock"

func (s Suricata) workers() []int {
	if len(s.WorkerCPUs) > 0 {
		return slices.Compact(slices.Sorted(slices.Values(s.WorkerCPUs)))
	}
	n := runtime.NumCPU()
	if n < 3 {
		return []int{n - 1} // one packet thread on a tiny machine
	}
	return []int{n - 2, n - 1}
}

// memifThreads is the number of packet threads, and so of memif queues (ADR-0099). VPP sends a
// flow's packets on the queue of the worker that owns it in gdpi, so both directions reach one
// Suricata thread. Without DPI, VPP handles each direction on the worker that received it, and
// Suricata's stream tracking needs both in one thread: one queue then.
func (s Suricata) memifThreads(c *Context) int {
	if c.Config.Security.DPI.Disabled {
		return 1
	}
	return len(s.workers())
}

func joinInts(v []int) string {
	out := make([]string, len(v))
	for i, x := range v {
		out[i] = strconv.Itoa(x)
	}
	return strings.Join(out, ", ")
}

// IDSCaptureIf is the host end of the VPP mirror TAP (vpprender.IDSHostIf); IPSTxIf and IPSRxIf
// are the host ends of the gsteer TAP pair (vpprender.IPSTxHostIf, IPSRxHostIf).
const (
	IDSCaptureIf = "gc-ids"
	// MirrorBlockSize is the af-packet tpacket-v3 block size on the mirror: room for a 64 KiB
	// GSO super-frame and its headers (IDS-11).
	MirrorBlockSize = 131072
	IPSTxIf         = "gc-ips0"
	IPSRxIf         = "gc-ips1"
)

// The decrypted copy of TLS inspection (ADR-0182): the proxy sends it as VXLAN to TLSCopyAddr,
// gc-tlscopy decapsulates it in the data-plane namespace, and Suricata captures gc-tlscopy. With
// gsteer, Suricata's af-packet is in IPS mode and will not mix modes: gc-tlscopy is an IPS
// interface whose copy-iface is gc-tlssink, a dummy device. The VPP renderer keeps both with
// the proxy's TAP (hostroute.TLSCopyTunnels).
const (
	TLSCopyIf = hostroute.TLSCopyIf
	TLSSinkIf = hostroute.TLSSinkIf
)

// TLSCopyAddr is where the proxy sends the copy.
var TLSCopyAddr = netip.AddrPortFrom(hostroute.TLSCopyLocal, hostroute.TLSCopyPort).String()

// TakesTLSCopy reports whether Suricata's capture can take the decrypted copy: not with the
// memif transport, whose DPDK runmode captures no kernel device (ADR-0182 §3).
func (s Suricata) TakesTLSCopy() bool { return !s.Memif || s.Gsteer == nil || !s.Gsteer() }

// TLSCopySources returns the networks whose decrypted traffic goes to Suricata: TLS inspection
// is on, and an enabled allow rule with an IDS or IPS profile has the zone, or any zone, as a
// source (ADR-0182 §3). nil: none.
func TLSCopySources(c *Context) []string {
	cfg := c.Config
	if !TLSInspecting(cfg) || cfg.Policy == nil {
		return nil
	}
	profiles := map[string]bool{}
	for _, p := range cfg.Security.IPSProfiles {
		if p.Mode == "ids" || p.Mode == "ips" {
			profiles[p.Name] = true
		}
	}
	zones := map[string]bool{}
	for _, r := range cfg.Policy.Rules {
		if r.Enabled && r.Action == policy.ActionAllow && profiles[r.IPSProfile] {
			for _, z := range r.From {
				zones[z] = true
			}
		}
	}
	if zones[policy.AnyZone] {
		return []string{"0.0.0.0/0", "::/0"}
	}
	var nets []string
	for _, z := range cfg.Policy.Zones {
		if !zones[z.Name] {
			continue
		}
		for _, n := range z.Interfaces {
			for _, p := range c.Net.Addresses(n) {
				nets = append(nets, p.Masked().String())
			}
		}
	}
	slices.Sort(nets)
	return slices.Compact(nets)
}

// RestartNeeded implements RestartChecker: af-packet and DPDK open their interfaces at start, so
// a changed interface list or capture method needs a restart; rules and the rest reload.
func (s Suricata) RestartNeeded(path string, old, new []byte) bool {
	switch filepath.Base(path) {
	case "capture.env":
		return true
	case "suricata.yaml":
		return !slices.Equal(captureLines(old), captureLines(new))
	}
	return false
}

// captureLines are the lines that name capture interfaces and DPDK devices.
func captureLines(y []byte) []string {
	var out []string
	for l := range strings.SplitSeq(string(y), "\n") {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "- interface:") || strings.HasPrefix(t, "copy-iface:") || strings.HasPrefix(t, "vdev:") {
			out = append(out, t)
		}
	}
	return out
}

func (s Suricata) Owns() []Owned { return []Owned{{Path: s.dir() + "/"}} }

func (s Suricata) dir() string {
	if s.ConfigDir != "" {
		return s.ConfigDir
	}
	return "/etc/gencore/suricata"
}

func (s Suricata) rules() string {
	if s.RulesDir != "" {
		return s.RulesDir
	}
	return "/var/lib/gencore/suricata/rules"
}

// Name implements Engine.
func (Suricata) Name() string { return "suricata" }

// Unit implements Engine.
func (Suricata) Unit() string { return "gencore-suricata.service" }

// Section implements Engine.
func (Suricata) Section() string { return "/security/ips_profiles" }

// HTTPBodyLimit is how much of each HTTP request and response body Suricata tracks: the rules
// inspect it, and files are hashed up to it (ADR-0150).
const HTTPBodyLimit = "100 KiB"

// idsScope returns the zones that enabled allow rules with an ids-mode profile select, and the
// SIDs those profiles suppress (the same selection as the VPP side, vpprender.compileIDS), for
// ids- and ips-mode profiles.
func idsScope(c *Context) (zones map[string]bool, suppress []uint32) {
	cfg := c.Config
	if cfg.Policy == nil {
		return nil, nil
	}
	profiles := map[string]int{}
	for i, p := range cfg.Security.IPSProfiles {
		if p.Mode == "ids" || p.Mode == "ips" {
			profiles[p.Name] = i
		}
	}
	zones = map[string]bool{}
	used := map[int]bool{}
	for _, r := range cfg.Policy.Rules {
		i, ok := profiles[r.IPSProfile]
		if !r.Enabled || !ok || r.Action != policy.ActionAllow {
			continue
		}
		used[i] = true
		for _, z := range append(slices.Clone(r.From), r.To...) {
			zones[z] = true
		}
	}
	for i := range used {
		suppress = append(suppress, cfg.Security.IPSProfiles[i].Suppress...)
	}
	slices.Sort(suppress)
	return zones, slices.Compact(suppress)
}

// homeNet is the subnets of the inspected zones' interfaces, without outside zones (the egress
// zone of a source-NAT rule): those are the networks the IDS protects. RFC 1918 when none are
// known.
func homeNet(c *Context, zones map[string]bool) []string {
	outside := map[string]bool{}
	for _, n := range c.Config.Policy.NATRules {
		if n.Enabled && n.Type == policy.NATSource && n.Match.ToZone != "" && n.Match.ToZone != policy.AnyZone {
			outside[n.Match.ToZone] = true
		}
	}
	var nets []netip.Prefix
	for _, z := range c.Config.Policy.Zones {
		if (!zones[z.Name] && !zones[policy.AnyZone]) || outside[z.Name] {
			continue
		}
		for _, n := range z.Interfaces {
			for _, p := range c.Net.Addresses(n) {
				nets = append(nets, p.Masked())
			}
		}
	}
	if len(nets) == 0 {
		return []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}
	}
	slices.SortFunc(nets, func(a, b netip.Prefix) int { return strings.Compare(a.String(), b.String()) })
	nets = slices.Compact(nets)
	out := make([]string, len(nets))
	for i, p := range nets {
		out[i] = p.String()
	}
	return out
}

// Render implements Engine.
func (s Suricata) Render(c *Context) (*Output, error) {
	zones, suppress := idsScope(c)
	if len(zones) == 0 {
		return &Output{Enabled: false}, nil
	}
	if s.EVESocket == "" {
		return nil, fmt.Errorf("IDS is on but the agent has no EVE socket (telemetry.eve_socket), so alerts would be lost")
	}
	for _, p := range []string{s.EVESocket, s.dir(), s.rules(), s.AlertDir} {
		if p == "" {
			continue // AlertDir is optional
		}
		if !filepath.IsAbs(p) || strings.ContainsAny(p, " \t\n\"'#:{}[]") {
			return nil, fmt.Errorf("path %q is not a plain absolute path", p)
		}
	}
	threads := s.Threads
	if threads <= 0 {
		threads = 1
	}
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	w("%%YAML 1.1")
	w("---")
	w("# Generated by gencore-agent (ADR-0033). Do not edit: changes are overwritten on commit.")
	if s.Gsteer != nil && s.Gsteer() {
		w("# Stage-1 IPS: the inspected zones through VPP gsteer (ADR-0035); drop rules drop.")
	} else {
		w("# Stage-1 IDS: the VPP mirror of the inspected zones, detection only.")
	}
	w("vars:")
	w("  address-groups:")
	w("    HOME_NET: \"[%s]\"", strings.Join(homeNet(c, zones), ","))
	w("    EXTERNAL_NET: \"!$HOME_NET\"")
	// The server and port groups public rulesets (ET Open) use, as in Suricata's default
	// configuration: servers are the protected networks (ADR-0037).
	for _, g := range []string{"HTTP_SERVERS", "SMTP_SERVERS", "SQL_SERVERS", "DNS_SERVERS", "TELNET_SERVERS", "AIM_SERVERS",
		"DC_SERVERS", "DNP3_SERVER", "DNP3_CLIENT", "MODBUS_CLIENT", "MODBUS_SERVER", "ENIP_CLIENT", "ENIP_SERVER"} {
		w("    %s: \"$HOME_NET\"", g)
	}
	w("  port-groups:")
	for _, g := range [][2]string{{"HTTP_PORTS", "80"}, {"SHELLCODE_PORTS", "!80"}, {"ORACLE_PORTS", "1521"}, {"SSH_PORTS", "22"},
		{"DNP3_PORTS", "20000"}, {"MODBUS_PORTS", "502"}, {"FILE_DATA_PORTS", "[$HTTP_PORTS,110,143]"}, {"FTP_PORTS", "21"},
		{"GENEVE_PORTS", "6081"}, {"VXLAN_PORTS", "4789"}, {"TEREDO_PORTS", "3544"}, {"SIP_PORTS", "[5060,5061]"}} {
		w("    %s: \"%s\"", g[0], g[1])
	}
	w("default-log-dir: /var/log/gencore-suricata")
	w("logging:")
	w("  default-log-level: notice")
	w("  outputs:")
	w("    - console:")
	w("        enabled: no")
	w("    - file:")
	w("        enabled: yes")
	w("        level: info")
	w("        filename: suricata.log")
	gsteer := s.Gsteer != nil && s.Gsteer()
	tlsCopy := s.TakesTLSCopy() && len(TLSCopySources(c)) > 0
	capture := "--af-packet"
	if gsteer && s.Memif {
		// memif (IDS-03): VPP is the server; DPDK's net_memif0/1 connect as clients, ids 0 and 1
		// on VPP's gsteer socket. Copy-mode ips between them as on the TAP pair. No hugepages:
		// the memif regions are memfd.
		capture = "--dpdk"
		w("dpdk:")
		w("  eal-params:")
		w("    proc-type: primary")
		w("    file-prefix: gencore-suricata")
		w("    no-huge:")
		w("    m: 512")
		// One memif, echoed on itself (ADR-0099): a second interface for the way back would need
		// as many threads again, busy polling (DPDK's memif has no receive interrupts), for a
		// direction VPP never sends on.
		w("    vdev: [\"net_memif0,role=client,socket=%s,socket-abstract=no,id=0\"]", GsteerSocket)
		w("  interfaces:")
		w("    - interface: net_memif0")
		w("      threads: %d", s.memifThreads(c))
		w("      mempool-size: auto")
		w("      mempool-cache-size: auto")
		w("      rx-descriptors: 1024")
		w("      tx-descriptors: 1024")
		w("      copy-mode: ips")
		w("      copy-iface: net_memif0")
		w("      checksum-checks: false")
		w("stream:")
		w("  inline: auto")
		w("  midstream: true")
		// The DPDK runmode needs pinned packet threads: one per CPU.
		w("threading:")
		w("  set-cpu-affinity: yes")
		w("  cpu-affinity:")
		w("    management-cpu-set:")
		w("      cpu: [ %d ]", s.ManagementCPU)
		w("    worker-cpu-set:")
		w("      cpu: [ %s ]", joinInts(s.workers()[:s.memifThreads(c)]))
		w("      mode: exclusive")
	}
	// With memif there is no af-packet section: the unit waits for the interfaces it names.
	switch {
	case gsteer && s.Memif:
	case gsteer:
		w("af-packet:")
		// gsteer (ADR-0035): what VPP sends on gc-ips0 goes back to VPP on gc-ips1 if Suricata
		// passes it; VPP never sends on gc-ips1. Copy-mode zones are inspected the same way, and
		// gsteer frees their echoes. Suricata refuses to mix IPS and IDS interfaces.
		for k, pair := range [][2]string{{IPSTxIf, IPSRxIf}, {IPSRxIf, IPSTxIf}} {
			w("  - interface: %s", pair[0])
			w("    threads: %d", threads)
			w("    cluster-id: %d", 97+k)
			w("    cluster-type: cluster_flow")
			w("    copy-mode: ips")
			w("    copy-iface: %s", pair[1])
			w("    checksum-checks: no")
		}
		if tlsCopy {
			// The decrypted copy (ADR-0182): IPS like the pair, echoed into a dummy device.
			for k, pair := range [][2]string{{TLSCopyIf, TLSSinkIf}, {TLSSinkIf, TLSCopyIf}} {
				w("  - interface: %s", pair[0])
				w("    threads: 1")
				w("    cluster-id: %d", 95+k)
				w("    cluster-type: cluster_flow")
				w("    copy-mode: ips")
				w("    copy-iface: %s", pair[1])
				w("    checksum-checks: no")
			}
		}
		w("stream:")
		w("  inline: auto")
		w("  midstream: true")
	default:
		w("af-packet:")
		w("  - interface: %s", IDSCaptureIf)
		w("    threads: %d", threads)
		w("    cluster-id: 99")
		w("    cluster-type: cluster_flow")
		w("    defrag: yes")
		// The mirror is a GSO TAP (IDS-11): TCP super-frames of up to 64 KiB arrive whole. In
		// tpacket-v3 the kernel cuts a packet only at the block size (default 32 KiB), so a
		// block holds the largest one; about 3 MiB of ring per thread, as blocks fill with
		// packets of their real size.
		w("    tpacket-v3: yes")
		w("    block-size: %d", MirrorBlockSize)
		// The mirror carries VPP's view: checksums of locally offloaded packets are not filled in.
		w("    checksum-checks: no")
		if tlsCopy {
			// The decrypted copy (ADR-0182).
			w("  - interface: %s", TLSCopyIf)
			w("    threads: 1")
			w("    cluster-id: 96")
			w("    cluster-type: cluster_flow")
			w("    checksum-checks: no")
		}
	}
	w("outputs:")
	w("  - eve-log:")
	w("      enabled: yes")
	if s.AlertDir != "" {
		// Every EVE record goes to time-rotated files the agent reads from a cursor, as log
		// shippers tail eve.json, so nothing is lost while the agent restarts (ADR-0036).
		w("      filetype: regular")
		w("      filename: %s", filepath.Join(s.AlertDir, "eve-%Y-%m-%d-%H%M%S.json"))
		w("      rotate-interval: %s", AlertRotateInterval)
	} else {
		w("      filetype: unix_stream")
		w("      filename: %s", s.EVESocket)
	}
	w("      types:")
	w("        - alert:")
	w("            tagged-packets: no")
	w("        - dns")
	// Extended: Suricata's basic TLS record has only the certificate's subject and issuer,
	// which TLS 1.3 encrypts (lab, 2026-12-24: every tls_events row was empty), and its basic
	// HTTP record has no method, status or length. The agent maps the extended fields (SNI,
	// version, JA3/JA4, validity; method, status, length).
	w("        - tls:")
	w("            extended: yes")
	w("        - http:")
	w("            extended: yes")
	// E-mail metadata (TEL-14, ADR-0149): the envelope and From/To/Cc/attachments come by
	// default; Subject and Message-ID only through the custom header list (Suricata 8.0.8,
	// checked on a captured session).
	w("        - smtp:")
	w("            custom: [subject, message-id]")
	// File transfer metadata (IDS-05, ADR-0150): name, type, size, state and SHA-256 of each
	// file Suricata tracks; no file is stored.
	w("        - files:")
	w("            force-magic: yes")
	w("            force-hash: [sha256]")
	// HTTP bodies are tracked and inspected up to 100 KiB, Suricata's packaged default. Without
	// this the compiled-in limit applies: 4 KiB inspected, and a larger file reported as closed
	// at 4 KiB with the hash of that part (Suricata 8.0.8, captured downloads, ADR-0150).
	w("app-layer:")
	w("  protocols:")
	w("    http:")
	w("      enabled: yes")
	w("      libhtp:")
	w("        default-config:")
	w("          request-body-limit: %s", HTTPBodyLimit)
	w("          response-body-limit: %s", HTTPBodyLimit)
	// Vectorscan (Hyperscan) pattern matching, as Suricata's tuning guide recommends: the full
	// ET Open loads in 449 MB instead of over 720 MB with the default matcher (lab, ADR-0037
	// addendum). Its compiled databases are cached so restarts skip most of the compile.
	w("mpm-algo: hs")
	w("spm-algo: hs")
	w("detect:")
	w("  sgh-mpm-caching: yes")
	w("  sgh-mpm-caching-path: %s", MPMCacheDir)
	w("default-rule-path: %s", s.rules())
	w("rule-files:")
	for _, f := range ruleFiles {
		w("  - %s", f)
	}
	w("classification-file: /etc/suricata/classification.config")
	w("reference-config-file: /etc/suricata/reference.config")
	w("threshold-file: %s", filepath.Join(s.dir(), "threshold.config"))
	w("unix-command:")
	w("  enabled: yes")
	w("  filename: %s", SuricataCommandSocket)

	var t strings.Builder
	t.WriteString("# Generated by gencore-agent from security.ips_profiles[].suppress and security.suppressions.\n")
	for _, sid := range suppress {
		fmt.Fprintf(&t, "suppress gen_id 1, sig_id %d\n", sid)
	}
	// Per-host suppressions (ADR-0105): one line per address, as Suricata takes one ip each.
	for _, sp := range c.Config.Security.Suppressions {
		gid := max(sp.GID, 1)
		if sp.Track == "" {
			fmt.Fprintf(&t, "suppress gen_id %d, sig_id %d\n", gid, sp.SID)
			continue
		}
		for _, ip := range sp.IPs {
			fmt.Fprintf(&t, "suppress gen_id %d, sig_id %d, track %s, ip %s\n", gid, sp.SID, sp.Track, ip)
		}
	}
	return &Output{Enabled: true, Restart: s.Recreated != nil && s.Recreated(), Applied: s.Restarted, Files: []File{
		{Path: filepath.Join(s.dir(), "suricata.yaml"), Content: []byte(b.String()), Mode: 0o644},
		{Path: filepath.Join(s.dir(), "threshold.config"), Content: []byte(t.String()), Mode: 0o644},
		// The unit passes this to suricata: the capture method follows the transport.
		{Path: filepath.Join(s.dir(), "capture.env"), Content: []byte("GENCORE_SURICATA_CAPTURE=" + capture + "\n"), Mode: 0o644},
	}}, nil
}

// ruleFiles are the rule files suricata.yaml loads from RulesDir.
var ruleFiles = []string{"gencore.rules", "local.rules"}

// Validate implements Engine: suricata -T against the staged files, with the installed rule
// files copied next to them (an absent file is staged empty, as the unit creates it at start;
// suricata -T fails on a missing rule file).
func (s Suricata) Validate(ctx context.Context, run Runner, root string, _ *Output) error {
	staged := filepath.Join(root, s.rules())
	if err := os.MkdirAll(staged, 0o755); err != nil {
		return err
	}
	for _, f := range ruleFiles {
		b, err := os.ReadFile(filepath.Join(s.rules(), f))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if err := os.WriteFile(filepath.Join(staged, f), b, 0o644); err != nil {
			return err
		}
	}
	// default-log-dir is created by the unit (LogsDirectory), so it may not exist before the first
	// start; suricata -T refuses a missing log directory.
	logs := filepath.Join(root, "log")
	if err := os.MkdirAll(logs, 0o755); err != nil {
		return err
	}
	args := []string{"-T", "-l", logs, "-c", filepath.Join(root, s.dir(), "suricata.yaml"),
		"--set", "threshold-file=" + filepath.Join(root, s.dir(), "threshold.config"),
		"--set", "default-rule-path=" + staged}
	return runValidator(ctx, run, "suricata", append(args, s.ValidateSet()...)...)
}

// ValidateTimeout implements SlowValidator: suricata -T loads and compiles the whole ruleset,
// which takes tens of seconds for ET Open on a small appliance.
func (Suricata) ValidateTimeout() time.Duration { return 3 * time.Minute }

// ValidateSet are the --set options a validation run (suricata -T) adds: it must not create a
// file in the agent's alert spool, which the spool would take for a rotation (ADR-0036; lab run
// 2026-11-26).
func (s Suricata) ValidateSet() []string {
	if s.AlertDir == "" {
		return nil
	}
	return []string{"--set", "outputs.0.eve-log.enabled=no"}
}
