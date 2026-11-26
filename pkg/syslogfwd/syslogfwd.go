// Package syslogfwd forwards audit entries and IDS alerts to remote syslog/SIEM targets: the
// appliance's system.logging.remote (TEL-11) and Central's audit forwarding (CEN-08).
//
// Formats: RFC 5424 with a structured-data element, ArcSight CEF, or one JSON object per line.
// Transports: UDP (one message per datagram, truncated to 2048 bytes), TCP and TLS with
// octet-counting framing (RFC 6587 §3.4.1; TLS verifies the server certificate against the system
// roots). Each target has a bounded queue; when a target is slow or down the oldest messages are
// dropped and counted, so a SIEM outage never blocks the agent.
package syslogfwd

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// Severity follows RFC 5424 (0 emergency … 7 debug).
type Severity int

const (
	SevCritical Severity = 2
	SevError    Severity = 3
	SevWarning  Severity = 4
	SevNotice   Severity = 5
	SevInfo     Severity = 6
)

// Message is one event to forward.
type Message struct {
	Time     time.Time
	Severity Severity
	// Kind is the event class: "audit", "ids" or "nat" (only to targets with nat_events).
	Kind string
	// ID is a stable event identifier (audit action, Suricata SID).
	ID string
	// Text is the human-readable summary.
	Text string
	// Fields are flat key/value details (sorted on output).
	Fields map[string]string
}

// Format renders messages.
type Format string

const (
	FormatRFC5424 Format = "rfc5424"
	FormatCEF     Format = "cef"
	FormatJSON    Format = "json"
)

// sdID is the RFC 5424 structured-data id; "@32473" is the IANA example PEN until Gencore's is
// assigned (OPEN-QUESTIONS Q7).
const sdID = "gencore@32473"

// Encode renders m in format f as gencore-agent. host and version identify the appliance.
func Encode(f Format, m Message, host, version string) []byte {
	return EncodeAs(f, m, host, version, "gencore-agent", "NGFW")
}

// EncodeAs renders m with an explicit syslog APP-NAME and CEF device product.
func EncodeAs(f Format, m Message, host, version, app, product string) []byte {
	keys := make([]string, 0, len(m.Fields))
	for k := range m.Fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	ts := m.Time.UTC().Format("2006-01-02T15:04:05.000Z")
	switch f {
	case FormatCEF:
		// CEF:Version|Device Vendor|Device Product|Device Version|Signature ID|Name|Severity|Extension
		sev := map[Severity]int{SevCritical: 10, SevError: 8, SevWarning: 6, SevNotice: 4, SevInfo: 2}[m.Severity]
		var ext strings.Builder
		fmt.Fprintf(&ext, "rt=%d dvchost=%s cat=%s", m.Time.UnixMilli(), cefExt(host), cefExt(m.Kind))
		for _, k := range keys {
			fmt.Fprintf(&ext, " %s=%s", cefKey(k), cefExt(m.Fields[k]))
		}
		return []byte(fmt.Sprintf("CEF:0|Gencore|%s|%s|%s|%s|%d|%s", cefHdr(product), cefHdr(version), cefHdr(m.ID), cefHdr(m.Text), sev, ext.String()))
	case FormatJSON:
		obj := map[string]any{"ts": ts, "host": host, "app": app, "kind": m.Kind, "id": m.ID, "severity": int(m.Severity), "msg": m.Text}
		if len(m.Fields) > 0 {
			obj["fields"] = m.Fields
		}
		b, _ := json.Marshal(obj)
		return b
	default:
		// <PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID [SD] MSG ; facility 13 (log audit) for audit,
		// 4 (security/auth) for IDS.
		facility := 4
		if m.Kind == "audit" {
			facility = 13
		}
		pri := facility*8 + int(m.Severity)
		var sd strings.Builder
		if len(keys) == 0 {
			sd.WriteString("-")
		} else {
			sd.WriteString("[" + sdID)
			for _, k := range keys {
				fmt.Fprintf(&sd, ` %s="%s"`, sdName(k), sdValue(m.Fields[k]))
			}
			sd.WriteString("]")
		}
		return []byte(fmt.Sprintf("<%d>1 %s %s %s - %s %s %s", pri, ts, header(host), header(app), header(m.ID), sd.String(), oneLine(m.Text)))
	}
}

func header(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 33 || r > 126 {
			return '_'
		}
		return r
	}, s)
	if s == "" {
		return "-"
	}
	if len(s) > 48 {
		s = s[:48]
	}
	return s
}

func sdName(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 33 || r > 126 || r == '=' || r == ']' || r == '"' || r == ' ' {
			return '_'
		}
		return r
	}, s)
	if len(s) > 32 {
		s = s[:32]
	}
	return s
}

func sdValue(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, `]`, `\]`, "\n", " ", "\r", " ").Replace(s)
}

func oneLine(s string) string { return strings.NewReplacer("\n", " ", "\r", " ").Replace(s) }

func cefHdr(s string) string {
	return strings.NewReplacer(`\`, `\\`, `|`, `\|`, "\n", " ", "\r", " ").Replace(s)
}

func cefExt(s string) string {
	return strings.NewReplacer(`\`, `\\`, `=`, `\=`, "\n", `\n`, "\r", `\r`).Replace(s)
}

func cefKey(s string) string {
	return strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			return r
		}
		return -1
	}, s)
}

// target is one running forwarder.
type target struct {
	cfg    appconfig.SyslogTarget
	queue  chan []byte
	cancel context.CancelFunc
	done   chan struct{}
}

// Options configures the forwarder.
type Options struct {
	Hostname   string
	Version    string
	QueueSize  int // per target (default 10000)
	Logger     *slog.Logger
	Registerer prometheus.Registerer
	// Dial overrides connection setup (tests).
	Dial func(ctx context.Context, proto, addr string) (net.Conn, error)
	// TLSConfig for tls targets (default: system roots, TLS 1.2+).
	TLSConfig *tls.Config
	// AppName and Product identify the sender (default gencore-agent / NGFW).
	AppName, Product string
}

// Forwarder fans messages out to the configured targets.
type Forwarder struct {
	opts    Options
	log     *slog.Logger
	mu      sync.Mutex
	targets map[string]*target
	host    string

	mSent    *prometheus.CounterVec
	mDropped *prometheus.CounterVec
	mErrors  *prometheus.CounterVec
}

// New creates a forwarder with no targets.
func New(opts Options) *Forwarder {
	if opts.QueueSize <= 0 {
		opts.QueueSize = 10000
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Hostname == "" {
		opts.Hostname, _ = os.Hostname()
	}
	if opts.AppName == "" {
		opts.AppName = "gencore-agent"
	}
	if opts.Product == "" {
		opts.Product = "NGFW"
	}
	f := &Forwarder{opts: opts, log: opts.Logger.With("component", "syslogfwd"), targets: map[string]*target{}, host: opts.Hostname}
	f.mSent = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "gencore_syslog_sent_total", Help: "Messages delivered per target."}, []string{"target"})
	f.mDropped = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "gencore_syslog_dropped_total", Help: "Messages dropped because a target's queue was full."}, []string{"target"})
	f.mErrors = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "gencore_syslog_errors_total", Help: "Connection or write errors per target."}, []string{"target"})
	if opts.Registerer != nil {
		opts.Registerer.MustRegister(f.mSent, f.mDropped, f.mErrors)
	}
	return f
}

func key(t appconfig.SyslogTarget) string {
	p, fm := t.Protocol, t.Format
	if p == "" {
		p = "udp"
	}
	if fm == "" {
		fm = string(FormatRFC5424)
	}
	k := p + "://" + t.Address + "#" + fm
	if t.NATEvents {
		k += "+nat"
	}
	return k
}

// Configure starts forwarders for new targets and stops removed ones. hostname is the appliance
// hostname used in messages.
func (f *Forwarder) Configure(hostname string, targets []appconfig.SyslogTarget) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if hostname != "" {
		f.host = hostname
	}
	want := map[string]appconfig.SyslogTarget{}
	for _, t := range targets {
		want[key(t)] = t
	}
	for k, t := range f.targets {
		if _, ok := want[k]; !ok {
			t.cancel()
			<-t.done
			delete(f.targets, k)
			f.log.Info("syslog target removed", "target", k)
		}
	}
	for k, cfg := range want {
		if _, ok := f.targets[k]; ok {
			continue
		}
		ctx, cancel := context.WithCancel(context.Background())
		t := &target{cfg: cfg, queue: make(chan []byte, f.opts.QueueSize), cancel: cancel, done: make(chan struct{})}
		f.targets[k] = t
		go f.run(ctx, k, t)
		f.log.Info("syslog target added", "target", k)
	}
}

// Send encodes m for every target and enqueues it without blocking.
func (f *Forwarder) Send(m Message) {
	if m.Time.IsZero() {
		m.Time = time.Now()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for k, t := range f.targets {
		if m.Kind == "nat" && !t.cfg.NATEvents {
			continue
		}
		format := Format(t.cfg.Format)
		if format == "" {
			format = FormatRFC5424
		}
		b := EncodeAs(format, m, f.host, f.opts.Version, f.opts.AppName, f.opts.Product)
		select {
		case t.queue <- b:
		default:
			// Queue full: drop the oldest message to make room for the newest.
			select {
			case <-t.queue:
				f.mDropped.WithLabelValues(k).Inc()
			default:
			}
			select {
			case t.queue <- b:
			default:
				f.mDropped.WithLabelValues(k).Inc()
			}
		}
	}
}

// Close stops all targets.
func (f *Forwarder) Close() { f.Configure("", nil) }

func (f *Forwarder) dial(ctx context.Context, cfg appconfig.SyslogTarget) (net.Conn, error) {
	proto := cfg.Protocol
	if proto == "" {
		proto = "udp"
	}
	if f.opts.Dial != nil {
		return f.opts.Dial(ctx, proto, cfg.Address)
	}
	d := net.Dialer{Timeout: 10 * time.Second}
	switch proto {
	case "tls":
		host, _, _ := net.SplitHostPort(cfg.Address)
		tc := f.opts.TLSConfig
		if tc == nil {
			tc = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		tc = tc.Clone()
		if tc.ServerName == "" {
			tc.ServerName = host
		}
		td := tls.Dialer{NetDialer: &d, Config: tc}
		return td.DialContext(ctx, "tcp", cfg.Address)
	case "tcp":
		return d.DialContext(ctx, "tcp", cfg.Address)
	default:
		return d.DialContext(ctx, "udp", cfg.Address)
	}
}

func (f *Forwarder) run(ctx context.Context, name string, t *target) {
	defer close(t.done)
	stream := t.cfg.Protocol == "tcp" || t.cfg.Protocol == "tls"
	var conn net.Conn
	backoff := time.Second
	defer func() {
		if conn != nil {
			_ = conn.Close()
		}
	}()
	var pending []byte
	for {
		if pending == nil {
			select {
			case <-ctx.Done():
				return
			case pending = <-t.queue:
			}
		}
		if conn == nil {
			c, err := f.dial(ctx, t.cfg)
			if err != nil {
				f.mErrors.WithLabelValues(name).Inc()
				f.log.Debug("syslog connect failed", "target", name, "err", err)
				select {
				case <-ctx.Done():
					return
				case <-time.After(backoff):
				}
				backoff = min(2*backoff, time.Minute)
				continue
			}
			conn, backoff = c, time.Second
		}
		msg := pending
		if stream {
			msg = append([]byte(strconv.Itoa(len(pending))+" "), pending...)
		} else if len(msg) > 2048 {
			msg = msg[:2048]
		}
		_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if _, err := conn.Write(msg); err != nil {
			f.mErrors.WithLabelValues(name).Inc()
			_ = conn.Close()
			conn = nil
			continue // retry the same message on a fresh connection
		}
		f.mSent.WithLabelValues(name).Inc()
		pending = nil
	}
}

// AuditMessage maps an audit entry (fields kept generic to avoid an import cycle).
func AuditMessage(ts time.Time, seq uint64, action, result, actor, role, method, srcIP, target string, status int, text string) Message {
	sev := SevNotice
	if result != "success" {
		sev = SevWarning
	}
	f := map[string]string{"seq": strconv.FormatUint(seq, 10), "result": result}
	for k, v := range map[string]string{"actor": actor, "role": role, "method": method, "src": srcIP, "target": target} {
		if v != "" {
			f[k] = v
		}
	}
	if status != 0 {
		f["status"] = strconv.Itoa(status)
	}
	return Message{Time: ts, Severity: sev, Kind: "audit", ID: action, Text: text, Fields: f}
}

// NATMessage maps a NAT event (ADR-0039) to a message: informational, one per create/delete.
func NATMessage(ts time.Time, event string, proto uint8, src string, sport uint16, natSrc string, natSport uint16) Message {
	return Message{Time: ts, Severity: SevInfo, Kind: "nat", ID: event,
		Text: fmt.Sprintf("NAT %s %s:%d -> %s:%d proto %d", event, src, sport, natSrc, natSport, proto),
		Fields: map[string]string{"event": event, "proto": strconv.Itoa(int(proto)), "src": src, "sport": strconv.Itoa(int(sport)),
			"nat_src": natSrc, "nat_sport": strconv.Itoa(int(natSport))}}
}

// IDSSeverity maps Suricata severity (1 most severe) to syslog severity.
func IDSSeverity(s uint8) Severity {
	switch s {
	case 1:
		return SevCritical
	case 2:
		return SevError
	case 3:
		return SevWarning
	}
	return SevNotice
}
