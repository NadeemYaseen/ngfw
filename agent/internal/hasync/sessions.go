package hasync

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// Session sync (AGT-11, ADR-0141): the active node sends its running connections to the
// standby over the sync link, sealed like the configuration sync. The standby's gfw v2 keeps
// them unowned until a failover brings their traffic, and judges them then.

const (
	dirSessions    = "sessions"
	dirSessionsAck = "sessions-ack"
	// sessionBatch bounds the connections in one message.
	sessionBatch = 20000
)

// Session is a connection as its opener sent it, with the opener's zone by name (zone
// indexes are local to each node).
type Session struct {
	Zone  string     `json:"z"`
	Proto uint8      `json:"p"`
	Src   netip.Addr `json:"s"`
	Dst   netip.Addr `json:"d"`
	SPort uint16     `json:"sp"`
	DPort uint16     `json:"dp"`
}

// NATSession is a NAT session (nat44-ed, TCP or UDP) of a connection: the inside endpoint, the
// outside endpoint the active node chose, the external host as the inside host sent to it, and
// the inside VRF (ADR-0146). The standby rebuilds it from its own NAT configuration, so that
// replies to the outside endpoint reach the inside host after a failover.
type NATSession struct {
	Proto       uint8          `json:"p"`
	Inside      netip.AddrPort `json:"i"`
	Outside     netip.AddrPort `json:"o"`
	Remote      netip.AddrPort `json:"r"`
	VRF         uint32         `json:"v,omitempty"`
	Established bool           `json:"e,omitempty"`
}

// NATTable is the data plane's NAT session table (nil: NAT sessions are not synced).
type NATTable interface {
	ExportNAT(ctx context.Context) ([]NATSession, error)
	ImportNAT(ctx context.Context, s []NATSession) (ImportResult, error)
}

// ImportResult counts what the standby did with a batch.
type ImportResult struct {
	Imported  int `json:"imported"`
	Refreshed int `json:"refreshed"`
	Refused   int `json:"refused"`
}

// SessionTable is gfw v2's session table: Export lists the running connections it allowed
// (established TCP and UDP), Import creates them on the standby.
type SessionTable interface {
	Export(ctx context.Context) ([]Session, error)
	Import(ctx context.Context, s []Session) (ImportResult, error)
}

type sessionPush struct {
	From string `json:"from"`
	Full bool   `json:"full"`
	// End marks the last message of a full step: the standby then has all the connections.
	End      bool         `json:"end,omitempty"`
	Sessions []Session    `json:"sessions"`
	NAT      []NATSession `json:"nat,omitempty"`
}

type sessionAck struct {
	ImportResult
	Error    string       `json:"error,omitempty"`
	NAT      ImportResult `json:"nat"`
	NATError string       `json:"nat_error,omitempty"`
}

// NATSyncStatus is the NAT part of the session sync, counted like the connections.
type NATSyncStatus struct {
	Known     int    `json:"known"`
	Sent      int    `json:"sent"`
	Received  int    `json:"received"`
	Imported  int    `json:"imported"`
	Refreshed int    `json:"refreshed"`
	Refused   int    `json:"refused"`
	Error     string `json:"error,omitempty"`
}

// SessionStatus is the session sync's state.
type SessionStatus struct {
	// Active node: connections known, and sent at the last step; when the last full send was
	// (standby: when the last full sync was received).
	Known    int        `json:"known"`
	Sent     int        `json:"sent"`
	LastFull *time.Time `json:"last_full,omitempty"`
	// PreemptHold: this node has just started and does not take its groups back from the
	// active peer until it has a full session sync (ADR-0147).
	PreemptHold bool `json:"preempt_hold,omitempty"`
	// Standby: totals imported since the agent started.
	Received     int        `json:"received"`
	Imported     int        `json:"imported"`
	Refreshed    int        `json:"refreshed"`
	Refused      int        `json:"refused"`
	LastReceived *time.Time `json:"last_received,omitempty"`
	Error        string     `json:"error,omitempty"`
	// NAT sessions (nil when this node does not sync them).
	NAT *NATSyncStatus `json:"nat,omitempty"`
}

// SessionStatus is the node's session sync state.
func (n *Node) SessionStatus() SessionStatus {
	hold := n.HoldPreempt()
	n.mu.Lock()
	defer n.mu.Unlock()
	out := n.ss
	out.PreemptHold = hold
	if out.NAT != nil {
		c := *out.NAT
		out.NAT = &c
	}
	return out
}

func (n *Node) runSessions(ctx context.Context) {
	t := time.NewTicker(n.o.SessionInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			n.StepSessions(ctx)
		}
	}
}

// StepSessions sends, on the active node, the connections and NAT sessions not sent before,
// and every SessionFull all of them (the standby moves their end; those it no longer gets end
// there).
func (n *Node) StepSessions(ctx context.Context) {
	cfg, _ := n.o.Running()
	if cfg == nil || cfg.HA.Mode != "active-passive" || n.o.HAState() != "active" {
		n.mu.Lock()
		n.sent, n.natSent, n.fullAt = nil, nil, time.Time{}
		n.mu.Unlock()
		return
	}
	n.mu.Lock()
	s := n.seal
	n.mu.Unlock()
	if s == nil {
		return
	}
	var all []Session
	if n.o.Sessions != nil {
		var err error
		if all, err = n.o.Sessions.Export(ctx); err != nil {
			n.sessionFail(err)
			return
		}
	}
	// A data plane that cannot export NAT sessions still syncs its connections.
	var nat []NATSession
	var natErr error
	if n.o.NAT != nil {
		nat, natErr = n.o.NAT.ExportNAT(ctx)
	}
	now := n.o.Now()
	n.mu.Lock()
	full := n.sent == nil || now.Sub(n.fullAt) >= n.o.SessionFull
	known := make(map[Session]bool, len(all))
	var send []Session
	for _, x := range all {
		known[x] = true
		if full || !n.sent[x] {
			send = append(send, x)
		}
	}
	natKnown := make(map[NATSession]bool, len(nat))
	var natSend []NATSession
	for _, x := range nat {
		natKnown[x] = true
		if full || !n.natSent[x] {
			natSend = append(natSend, x)
		}
	}
	n.mu.Unlock()
	peerNAT := ""
	for _, p := range sessionMessages(n.o.DeviceID, full, send, natSend) {
		pe, err := n.sendSessions(ctx, cfg, s, p)
		if err != nil {
			n.sessionFail(err)
			return
		}
		if pe != "" {
			peerNAT = "peer: " + pe
		}
	}
	n.mu.Lock()
	n.sent, n.natSent = known, natKnown
	if full {
		n.fullAt = now
		n.ss.LastFull = &now
	}
	n.ss.Known, n.ss.Sent, n.ss.Error = len(all), len(send), ""
	if n.o.NAT != nil {
		if n.ss.NAT == nil {
			n.ss.NAT = &NATSyncStatus{}
		}
		n.ss.NAT.Known, n.ss.NAT.Sent, n.ss.NAT.Error = len(nat), len(natSend), peerNAT
		if natErr != nil {
			n.ss.NAT.Error = natErr.Error()
		}
	}
	n.mu.Unlock()
}

// sessionMessages splits a step's connections and NAT sessions into messages of at most
// sessionBatch entries; a full step sends at least one message, so that the standby hears
// from the active node even when it has nothing to send.
func sessionMessages(from string, full bool, send []Session, nat []NATSession) []sessionPush {
	var out []sessionPush
	for len(send) > 0 || len(nat) > 0 || (full && len(out) == 0) {
		p := sessionPush{From: from, Full: full}
		k := min(len(send), sessionBatch)
		p.Sessions, send = send[:k], send[k:]
		m := min(len(nat), sessionBatch-k)
		if m > 0 {
			p.NAT, nat = nat[:m], nat[m:]
		}
		out = append(out, p)
	}
	if full {
		out[len(out)-1].End = true
	}
	return out
}

// HoldPreempt reports the preempt hold (ADR-0147): a node that has just started runs its VRs
// without preempt, so that it does not take its groups back from the active peer before it
// has the peer's connections (as pfsync holds CARP back until its bulk update is in). It ends
// with the first full session sync imported, or after PreemptHold. A node without a master
// still becomes master: preempt only decides whether a backup takes over a running master.
func (n *Node) HoldPreempt() bool {
	n.mu.Lock()
	over, until := n.holdOver, n.holdUntil
	n.mu.Unlock()
	if over || !n.o.Now().Before(until) {
		return false
	}
	cfg, _ := n.o.Running()
	return cfg != nil && cfg.HA.Mode == "active-passive"
}

// endHold ends the preempt hold, once.
func (n *Node) endHold(why string) {
	n.mu.Lock()
	n.holdOver = true
	n.mu.Unlock()
	n.holdEnd.Do(func() {
		if why != "" {
			n.o.Logger.Info("HA preempt hold ended", "reason", why)
		}
		if n.o.OnHoldEnd != nil {
			n.o.OnHoldEnd()
		}
	})
}

// sessionFail records a failed step. The next step is a full one: a peer that was away (a
// restart, a power cut) has lost what it was sent, and holds preempt until it has it all.
func (n *Node) sessionFail(err error) {
	n.mu.Lock()
	n.ss.Error = err.Error()
	n.sent, n.natSent = nil, nil
	n.mu.Unlock()
}

// sendSessions sends one message; it returns the peer's NAT import error, if any.
func (n *Node) sendSessions(ctx context.Context, cfg *appconfig.Config, s *sealer, p sessionPush) (string, error) {
	body, err := s.seal(dirSessions, p)
	if err != nil {
		return "", err
	}
	peer, err := netip.ParseAddr(cfg.HA.PeerAddr)
	if err != nil {
		return "", err
	}
	url := "http://" + netip.AddrPortFrom(peer, appconfig.HASyncPort).String() + "/v1/sessions"
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Transport: &http.Transport{DialContext: n.o.Dial, DisableKeepAlives: true}}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("session sync to %s: %w", cfg.HA.PeerAddr, err)
	}
	defer resp.Body.Close()
	rb, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("session sync to %s: %s: %s", cfg.HA.PeerAddr, resp.Status, bytes.TrimSpace(rb))
	}
	var a sessionAck
	if err := s.open(dirSessionsAck, rb, &a); err != nil {
		return "", fmt.Errorf("session sync to %s: %w", cfg.HA.PeerAddr, err)
	}
	if a.Error != "" {
		return "", fmt.Errorf("session sync to %s: %s", cfg.HA.PeerAddr, a.Error)
	}
	return a.NATError, nil
}

// importSessions is the standby's side of POST /v1/sessions.
func (n *Node) importSessions(ctx context.Context, p sessionPush) sessionAck {
	if n.o.Sessions == nil && n.o.NAT == nil {
		return sessionAck{Error: "this node has no session table"}
	}
	if st := n.o.HAState(); st == "active" {
		// Both active (a split): neither takes the other's connections.
		return sessionAck{Error: "this node is active"}
	}
	var ack sessionAck
	var err error
	if n.o.Sessions != nil && len(p.Sessions) > 0 {
		ack.ImportResult, err = n.o.Sessions.Import(ctx, p.Sessions)
	}
	var natErr error
	if len(p.NAT) > 0 {
		if n.o.NAT == nil {
			natErr = errors.New("this node does not sync NAT sessions")
			ack.NAT.Refused = len(p.NAT)
		} else {
			ack.NAT, natErr = n.o.NAT.ImportNAT(ctx, p.NAT)
		}
	}
	now := n.o.Now()
	n.mu.Lock()
	defer n.mu.Unlock()
	n.ss.Received += len(p.Sessions)
	n.ss.Imported += ack.Imported
	n.ss.Refreshed += ack.Refreshed
	n.ss.Refused += ack.Refused
	n.ss.LastReceived = &now
	if n.o.NAT != nil || len(p.NAT) > 0 {
		if n.ss.NAT == nil {
			n.ss.NAT = &NATSyncStatus{}
		}
		ns := n.ss.NAT
		ns.Received += len(p.NAT)
		ns.Imported += ack.NAT.Imported
		ns.Refreshed += ack.NAT.Refreshed
		ns.Refused += ack.NAT.Refused
		ns.Error = ""
		if natErr != nil {
			ns.Error = natErr.Error()
			ack.NATError = natErr.Error()
		}
	}
	if err != nil {
		n.ss.Error = err.Error()
		ack.Error = err.Error()
		return ack
	}
	n.ss.Error = ""
	if p.Full && p.End {
		n.ss.LastFull = &now
		defer func() { go n.endHold("full session sync received") }()
	}
	return ack
}

func (n *Node) sessionsHandler(w http.ResponseWriter, r *http.Request) {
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
	var p sessionPush
	if err := s.open(dirSessions, b, &p); err != nil {
		n.o.Logger.Warn("rejected an HA session sync message", "from", r.RemoteAddr, "err", err)
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	out, err := s.seal(dirSessionsAck, n.importSessions(r.Context(), p))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(out)
}
