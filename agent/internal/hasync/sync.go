package hasync

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// maxBody bounds a sync message.
const maxBody = 32 << 20

// push is what the primary sends.
type push struct {
	// From identifies the primary (its device ID); Seq is its running version: a secondary
	// applies a primary's pushes in order.
	From    string                     `json:"from"`
	Seq     uint64                     `json:"seq"`
	Shared  map[string]json.RawMessage `json:"shared"`
	Secrets map[string]string          `json:"secrets,omitempty"`
}

// ack is the secondary's answer.
type ack struct {
	Seq     uint64 `json:"seq"`
	InSync  bool   `json:"in_sync"`
	Applied bool   `json:"applied,omitempty"` // a version was committed for this push
	Version uint64 `json:"version,omitempty"` // the secondary's running version
	Error   string `json:"error,omitempty"`
}

// Options configure a Node.
type Options struct {
	// Running is the node's running document and its version.
	Running func() (*appconfig.Config, uint64)
	// Commit commits a merged document (source ha-sync).
	Commit func(ctx context.Context, doc *appconfig.Config, message string) (uint64, error)
	// Secret resolves a secret:// reference; SetSecret stores one.
	Secret    func(ref string) (string, error)
	SetSecret func(ref, value string) error
	DeviceID  string
	// Listen opens the sync listener and Dial connects to the peer, both in the data-plane
	// namespace, where the sync link is.
	Listen func(addr string) (net.Listener, error)
	Dial   func(ctx context.Context, network, addr string) (net.Conn, error)
	// StateFile keeps the last applied push per primary across restarts.
	StateFile string
	// Interval is how often the primary pushes when nothing changed (default 1 min); Tick how
	// often the node checks its configuration (default 10 s).
	Interval, Tick time.Duration
	// Sessions is gfw v2's session table for session sync (AGT-11; nil: no session sync);
	// HAState is the node's HA state (hastate: active, standby, ...). SessionInterval is how
	// often the active node sends new connections (default 1 s), SessionFull how often all
	// of them (default 30 s).
	Sessions SessionTable
	// NAT is the NAT session table, synced with the connections (nil: not synced).
	NAT                          NATTable
	HAState                      func() string
	SessionInterval, SessionFull time.Duration
	// PreemptHold is how long, at most, a node that has just started holds preempt off until
	// it has imported a full session sync from the active peer (ADR-0147; default 60 s,
	// negative: no hold); OnHoldEnd is called once when the hold ends (to re-render the VRs).
	PreemptHold time.Duration
	OnHoldEnd   func()
	Logger      *slog.Logger
	Now         func() time.Time
}

// Status is the sync state of the node.
type Status struct {
	Role string `json:"role,omitempty"`
	// Listening is the sync listener's address (empty: not listening).
	Listening string `json:"listening,omitempty"`
	// Primary: the last push and the peer's answer.
	LastPush *time.Time `json:"last_push,omitempty"`
	LastAck  *time.Time `json:"last_ack,omitempty"`
	InSync   bool       `json:"in_sync"`
	// PeerVersion is the secondary's running version after the last push.
	PeerVersion uint64 `json:"peer_version,omitempty"`
	// Secondary: the last push received and the version it was committed as.
	LastReceived *time.Time `json:"last_received,omitempty"`
	LastApplied  uint64     `json:"last_applied_version,omitempty"`
	Error        string     `json:"error,omitempty"`
}

// Node syncs the shared configuration of an HA pair.
type Node struct {
	o    Options
	kick chan struct{}

	mu       sync.Mutex
	st       Status
	listener net.Listener
	addr     string
	sealKey  string
	seal     *sealer
	lastSeq  map[string]uint64 // per primary
	pushedAt time.Time
	applyMu  sync.Mutex // one push applied at a time
	// Session sync: the connections last sent, when all were, and the status.
	sent    map[Session]bool
	natSent map[NATSession]bool
	fullAt  time.Time
	ss      SessionStatus
	// Preempt hold (ADR-0147): until when, and whether it has ended.
	holdUntil time.Time
	holdOver  bool
	holdEnd   sync.Once
}

// New returns a Node; Run starts it.
func New(o Options) *Node {
	if o.Interval <= 0 {
		o.Interval = time.Minute
	}
	if o.Tick <= 0 {
		o.Tick = 10 * time.Second
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.SessionInterval <= 0 {
		o.SessionInterval = time.Second
	}
	if o.SessionFull <= 0 {
		o.SessionFull = 30 * time.Second
	}
	if o.PreemptHold == 0 {
		o.PreemptHold = time.Minute
	}
	if o.HAState == nil {
		o.HAState = func() string { return "" }
	}
	if o.Listen == nil {
		o.Listen = func(addr string) (net.Listener, error) { return net.Listen("tcp", addr) }
	}
	if o.Dial == nil {
		var d net.Dialer
		o.Dial = d.DialContext
	}
	n := &Node{o: o, kick: make(chan struct{}, 1), lastSeq: map[string]uint64{}}
	n.holdUntil = o.Now().Add(o.PreemptHold)
	n.holdOver = o.PreemptHold < 0 || (o.Sessions == nil && o.NAT == nil)
	n.loadState()
	return n
}

// Kick asks for a push now (a commit happened).
func (n *Node) Kick() {
	select {
	case n.kick <- struct{}{}:
	default:
	}
}

// Status is the node's sync state.
func (n *Node) Status() Status {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.st
}

// Run syncs until ctx ends.
func (n *Node) Run(ctx context.Context) {
	t := time.NewTicker(n.o.Tick)
	defer t.Stop()
	defer n.closeListener()
	if n.o.Sessions != nil || n.o.NAT != nil {
		go n.runSessions(ctx)
	}
	if !n.HoldPreempt() {
		n.endHold("")
	} else {
		hold := time.AfterFunc(n.o.PreemptHold, func() { n.endHold("timeout") })
		defer hold.Stop()
	}
	kicked := true
	for {
		n.Step(ctx, kicked)
		kicked = false
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-n.kick:
			kicked = true
		}
	}
}

// Step brings the listener in line with the configuration and, on the primary, pushes when
// kicked, when the last push is older than the interval, or until the peer is in sync.
func (n *Node) Step(ctx context.Context, kicked bool) {
	cfg, _ := n.o.Running()
	if cfg == nil || cfg.HA.Mode != "active-passive" {
		n.closeListener()
		n.mu.Lock()
		n.st = Status{}
		n.mu.Unlock()
		return
	}
	if err := n.prepare(cfg); err != nil {
		n.fail(cfg.HA.Role, err)
		return
	}
	n.mu.Lock()
	n.st.Role = cfg.HA.Role
	due := kicked || !n.st.InSync || n.o.Now().Sub(n.pushedAt) >= n.o.Interval
	n.mu.Unlock()
	if cfg.HA.Role == appconfig.HAPrimary && due {
		if err := n.Push(ctx); err != nil {
			n.fail(cfg.HA.Role, err)
		}
	}
}

func (n *Node) fail(role string, err error) {
	n.mu.Lock()
	n.st.Role, n.st.Error, n.st.InSync = role, err.Error(), false
	n.mu.Unlock()
}

// prepare derives the sealing key and opens the listener on the sync address.
func (n *Node) prepare(cfg *appconfig.Config) error {
	key, err := n.o.Secret(cfg.HA.PairKey)
	if err != nil {
		return fmt.Errorf("pair_key: %w", err)
	}
	own, _, ok := cfg.SyncAddr()
	if !ok {
		return fmt.Errorf("peer_addr %s is not on a subnet of this node", cfg.HA.PeerAddr)
	}
	addr := netip.AddrPortFrom(own, appconfig.HASyncPort).String()
	n.mu.Lock()
	defer n.mu.Unlock()
	if key != n.sealKey || n.seal == nil {
		s, err := newSealer(key, n.o.Now)
		if err != nil {
			return fmt.Errorf("pair_key: %w", err)
		}
		n.seal, n.sealKey = s, key
	}
	if n.listener != nil && n.addr == addr {
		return nil
	}
	if n.listener != nil {
		_ = n.listener.Close()
		n.listener, n.st.Listening = nil, ""
	}
	l, err := n.o.Listen(addr)
	if err != nil {
		// The sync interface may not exist yet (VPP starting): retried at the next tick.
		return fmt.Errorf("sync listener on %s: %w", addr, err)
	}
	n.listener, n.addr, n.st.Listening = l, addr, addr
	srv := &http.Server{Handler: n.handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: time.Minute, WriteTimeout: 2 * time.Minute}
	go func() { _ = srv.Serve(l) }()
	return nil
}

func (n *Node) closeListener() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.listener != nil {
		_ = n.listener.Close()
		n.listener, n.addr = nil, ""
	}
}

// Push sends the shared part to the peer and records its answer.
func (n *Node) Push(ctx context.Context) error {
	cfg, ver := n.o.Running()
	shared, err := SharedPart(cfg)
	if err != nil {
		return err
	}
	p := push{From: n.o.DeviceID, Seq: ver, Shared: shared, Secrets: map[string]string{}}
	for _, ref := range Refs(shared) {
		v, err := n.o.Secret(ref)
		if err != nil {
			return fmt.Errorf("%s is used by the shared configuration but not set on this node: %w", ref, err)
		}
		p.Secrets[ref] = v
	}
	n.mu.Lock()
	s := n.seal
	n.mu.Unlock()
	body, err := s.seal(dirPush, p)
	if err != nil {
		return err
	}
	peer, err := netip.ParseAddr(cfg.HA.PeerAddr)
	if err != nil {
		return err
	}
	url := "http://" + netip.AddrPortFrom(peer, appconfig.HASyncPort).String() + "/v1/sync"
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Transport: &http.Transport{DialContext: n.o.Dial, DisableKeepAlives: true}}
	now := n.o.Now()
	n.mu.Lock()
	n.pushedAt, n.st.LastPush = now, &now
	n.mu.Unlock()
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("peer %s: %w", cfg.HA.PeerAddr, err)
	}
	defer resp.Body.Close()
	rb, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("peer %s: %s: %s", cfg.HA.PeerAddr, resp.Status, bytes.TrimSpace(rb))
	}
	var a ack
	if err := s.open(dirAck, rb, &a); err != nil {
		return fmt.Errorf("peer %s: %w", cfg.HA.PeerAddr, err)
	}
	if a.Seq != p.Seq {
		return fmt.Errorf("peer %s acknowledged version %d, not %d", cfg.HA.PeerAddr, a.Seq, p.Seq)
	}
	at := n.o.Now()
	n.mu.Lock()
	n.st.LastAck, n.st.PeerVersion, n.st.InSync, n.st.Error = &at, a.Version, a.InSync, a.Error
	n.mu.Unlock()
	if a.Applied {
		n.o.Logger.Info("shared configuration synced to the HA peer", "peer", cfg.HA.PeerAddr, "version", p.Seq, "peer_version", a.Version)
	}
	if a.Error != "" {
		return fmt.Errorf("peer %s did not apply version %d: %s", cfg.HA.PeerAddr, p.Seq, a.Error)
	}
	return nil
}

// handler serves POST /v1/sync and POST /v1/sessions.
func (n *Node) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/sessions", n.sessionsHandler)
	mux.HandleFunc("POST /v1/sync", func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
		if err != nil {
			http.Error(w, "message too large", http.StatusRequestEntityTooLarge)
			return
		}
		n.mu.Lock()
		s := n.seal
		n.mu.Unlock()
		if s == nil {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		var p push
		if err := s.open(dirPush, b, &p); err != nil {
			n.o.Logger.Warn("rejected an HA sync message", "from", r.RemoteAddr, "err", err)
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		a := n.apply(r.Context(), p)
		out, err := s.seal(dirAck, a)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(out)
	})
	return mux
}

// apply merges a push into the running document and commits it when it changes anything.
func (n *Node) apply(ctx context.Context, p push) ack {
	n.applyMu.Lock()
	defer n.applyMu.Unlock()
	now := n.o.Now()
	cfg, ver := n.o.Running()
	a := ack{Seq: p.Seq, Version: ver}
	record := func(err error) ack {
		n.mu.Lock()
		n.st.LastReceived = &now
		if err != nil {
			n.st.Error, a.Error = err.Error(), err.Error()
		} else {
			n.st.Error = ""
			n.st.LastApplied = a.Version
			n.st.InSync = a.InSync
		}
		n.mu.Unlock()
		return a
	}
	if cfg == nil || cfg.HA.Role != appconfig.HASecondary {
		return record(errors.New("this node is not the secondary of the pair (ha.role)"))
	}
	n.mu.Lock()
	last := n.lastSeq[p.From]
	n.mu.Unlock()
	if p.Seq < last {
		return record(fmt.Errorf("version %d is older than version %d already applied from this primary", p.Seq, last))
	}
	mine, err := SharedPart(cfg)
	if err != nil {
		return record(err)
	}
	secretsChanged := false
	for ref, v := range p.Secrets {
		if cur, err := n.o.Secret(ref); err != nil || cur != v {
			secretsChanged = true
		}
	}
	if Equal(mine, p.Shared) && !secretsChanged {
		a.InSync = true
		n.remember(p)
		return record(nil)
	}
	merged, err := Merge(cfg, p.Shared)
	if err != nil {
		return record(err)
	}
	if probs := appconfig.Validate(merged); probs.HasErrors() {
		return record(fmt.Errorf("the merged configuration is not valid here: %s", probs.Errors()[0].Message))
	}
	// Secrets first: the commit renders with them.
	for ref, v := range p.Secrets {
		if cur, err := n.o.Secret(ref); err == nil && cur == v {
			continue
		}
		if err := n.o.SetSecret(ref, v); err != nil {
			return record(fmt.Errorf("storing %s: %w", ref, err))
		}
	}
	merged.Metadata.Source = "ha-sync"
	v, err := n.o.Commit(ctx, merged, "shared configuration from the primary, version "+strconv.FormatUint(p.Seq, 10))
	if err != nil {
		return record(fmt.Errorf("commit: %w", err))
	}
	a.Applied, a.InSync, a.Version = true, true, v
	n.remember(p)
	n.o.Logger.Info("applied the shared configuration from the HA primary", "primary_version", p.Seq, "version", v)
	return record(nil)
}

func (n *Node) remember(p push) {
	n.mu.Lock()
	n.lastSeq[p.From] = p.Seq
	state := make(map[string]uint64, len(n.lastSeq))
	for k, v := range n.lastSeq {
		state[k] = v
	}
	n.mu.Unlock()
	if n.o.StateFile == "" {
		return
	}
	b, _ := json.Marshal(state)
	tmp := n.o.StateFile + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err == nil {
		_ = os.Rename(tmp, n.o.StateFile)
	}
}

func (n *Node) loadState() {
	if n.o.StateFile == "" {
		return
	}
	b, err := os.ReadFile(n.o.StateFile)
	if err != nil {
		return
	}
	_ = json.Unmarshal(b, &n.lastSeq)
}
