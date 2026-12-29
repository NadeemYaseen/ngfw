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
//
// At scale (ADR-0180) each step sends the connections judged since the last one (the data
// plane filters them), and one slice of a refresh pass that walks the whole table once every
// SessionFull. NAT sessions are synced the same way (VPP patch 0021: new sessions by creation
// time, a paced refresh pass). A data plane without that patch exports them whole, paced to a
// share of its main thread.

const (
	dirSessions    = "sessions"
	dirSessionsAck = "sessions-ack"
	// sessionBatch bounds the connections in one message.
	sessionBatch = 20000
	// sessionLookback widens each step's query for new connections: a TCP connection is judged
	// at its SYN and exported once established, within the embryonic timeout (5 s).
	sessionLookback = 10 * time.Second
	// exportPage is the most connections one export call returns.
	exportPage = 1000
	// natBudget is the share of the data plane's main thread the whole NAT export may take (a
	// data plane without paging, ErrNoNATPaging).
	natBudget = 0.05
)

// Session is a connection as its opener sent it, with the opener's zone by name (zone
// indexes are local to each node).
type Session struct {
	// ID is the active node's SFDP session id and Judged when gfw judged the connection (not
	// sent): new connections are told apart by them.
	ID     uint64     `json:"-"`
	Judged time.Time  `json:"-"`
	Zone   string     `json:"z"`
	Proto  uint8      `json:"p"`
	Src    netip.Addr `json:"s"`
	Dst    netip.Addr `json:"d"`
	SPort  uint16     `json:"sp"`
	DPort  uint16     `json:"dp"`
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
	// Created is when the active node's data plane created it (not sent).
	Created time.Time `json:"-"`
}

// ErrNoNATPaging: the data plane exports its NAT sessions only whole (no VPP patch 0021).
var ErrNoNATPaging = errors.New("the data plane cannot page its NAT sessions")

// NATTable is the data plane's NAT session table (nil: NAT sessions are not synced).
// ExportNATPage lists at most max sessions from position start on, of those created at or
// after since (zero: any); next is where the next call goes on, 0 at the table's end. It
// returns ErrNoNATPaging when the data plane cannot, and ExportNAT lists them all then.
type NATTable interface {
	ExportNATPage(ctx context.Context, start uint64, max int, since time.Time) (s []NATSession, next uint64, err error)
	ExportNAT(ctx context.Context) ([]NATSession, error)
	ImportNAT(ctx context.Context, s []NATSession) (ImportResult, error)
}

// ImportResult counts what the standby did with a batch.
type ImportResult struct {
	Imported  int `json:"imported"`
	Refreshed int `json:"refreshed"`
	Refused   int `json:"refused"`
}

// SessionTable is gfw v2's session table. Export lists the running connections it allowed
// (established TCP and UDP) from SFDP session index start on: at most max of those judged at or
// after since (zero: any). next is the index the next call goes on from, 0 once the table's end
// is reached. Import creates connections on the standby.
type SessionTable interface {
	Export(ctx context.Context, start uint32, max int, since time.Time) (s []Session, next uint32, err error)
	Import(ctx context.Context, s []Session) (ImportResult, error)
}

// sessionSync is the active node's side of the session sync, under Node.mu. The zero value
// starts over: the next step sends every connection at once.
type sessionSync struct {
	started bool
	// deltaAt is when the last step's query for new connections began; recent holds the
	// connections sent as new since, by ID, with when.
	deltaAt time.Time
	recent  map[uint64]time.Time
	pass    pacedPass
	// NAT sessions, paged: as the connections, with recent by natKey and the state sent (a
	// TCP session that becomes established is sent again).
	natRecent map[uint64]natSent
	natPass   pacedPass
	// natWhole: the data plane cannot page (ErrNoNATPaging). The last whole export's sessions
	// (by hash), when it ran and how long it took, and when all were last sent.
	natWhole  bool
	natPrev   map[uint64]struct{}
	natAt     time.Time
	natTook   time.Duration
	natFullAt time.Time
	natKnown  int
	// peerPacked: the peer's last ack said it reads packed messages.
	peerPacked bool
}

// natSent is a NAT session sent as new: when, and whether it was established.
type natSent struct {
	at          time.Time
	established bool
}

// pacedPass is a refresh pass that walks a table once every SessionFull, a slice a step
// (ADR-0180): when it began, whether it is done, where it goes on and what it has sent; the
// last whole pass's size, and the entries new since it ended (the table holds at most both).
type pacedPass struct {
	start  time.Time
	done   bool
	cursor uint64
	sent   int
	last   int
	fresh  int
}

// whole records a pass sent at once.
func (p *pacedPass) whole(now time.Time, n int) {
	*p = pacedPass{start: now, done: true, last: n}
}

// slice starts a pass SessionFull after the last one began, and sizes this step's slice so the
// pass ends in time even if every new entry is still there. ok is false between passes.
func (p *pacedPass) slice(now time.Time, full, interval time.Duration) (chunk int, ok bool) {
	if p.done && now.Sub(p.start) >= full {
		*p = pacedPass{start: now, last: p.last, fresh: p.fresh}
	}
	if p.done {
		return 0, false
	}
	steps := max(1, int(full/interval))
	left := max(1, steps-int(now.Sub(p.start)/interval))
	return max(1, (p.last+p.fresh-p.sent+left-1)/left), true
}

// advance records a slice of n entries; next 0 ends the pass.
func (p *pacedPass) advance(n int, next uint64) (end bool) {
	p.cursor, p.sent = next, p.sent+n
	if next == 0 {
		p.done, p.last, p.fresh = true, p.sent, 0
		return true
	}
	return false
}

// known is how many entries the table holds at most.
func (p *pacedPass) known() int { return p.last + p.fresh }

type sessionPush struct {
	From string `json:"from"`
	// Full marks a refresh pass's messages; End the last one, after which the standby has all
	// the connections.
	Full     bool         `json:"full"`
	End      bool         `json:"end,omitempty"`
	Sessions []Session    `json:"sessions"`
	NAT      []NATSession `json:"nat,omitempty"`
	// Packed holds the connections and NAT sessions instead (ADR-0180), once the peer reads it.
	Packed []byte `json:"k,omitempty"`
}

type sessionAck struct {
	ImportResult
	Error    string       `json:"error,omitempty"`
	NAT      ImportResult `json:"nat"`
	NATError string       `json:"nat_error,omitempty"`
	// Packed: this node reads packed messages.
	Packed bool `json:"packed,omitempty"`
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
	// Active node: connections known (the last refresh pass's, plus those new since: the table
	// holds at most that), and sent at the last step; when the last refresh pass ended (standby:
	// when the last one was received whole). ADR-0180.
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

// StepSessions runs one step of the session sync on the active node (ADR-0180). It sends:
//   - the connections judged since the last step (the first step after a start or a failure
//     sends them all, at once, so a standby that was away has them before its preempt hold
//     ends);
//   - one slice of the refresh pass, which walks the whole table once every SessionFull: the
//     standby moves the connections' ends, and those it no longer gets end there;
//   - the same for NAT sessions: those created since the last step, and a slice of their own
//     refresh pass (a data plane that cannot page: when the whole export is due, the sessions
//     not sent before, or all every SessionFull).
func (n *Node) StepSessions(ctx context.Context) {
	cfg, _ := n.o.Running()
	if cfg == nil || cfg.HA.Mode != "active-passive" || n.o.HAState() != "active" {
		n.mu.Lock()
		n.sync = sessionSync{}
		n.mu.Unlock()
		return
	}
	n.mu.Lock()
	s := n.seal
	st := n.sync
	n.mu.Unlock()
	if s == nil {
		return
	}
	now := n.o.Now()
	var msgs []sessionPush
	sent, known, passEnd := 0, 0, false
	if n.o.Sessions != nil {
		if !st.started {
			// Everything at once: a pass with no pacing.
			all, err := n.exportAll(ctx, time.Time{})
			if err != nil {
				n.sessionFail(err)
				return
			}
			msgs = append(msgs, sessionMessages(n.o.DeviceID, true, true, all, nil)...)
			passEnd = true
			st.recent = map[uint64]time.Time{}
			for _, x := range all {
				if now.Sub(x.Judged) <= sessionLookback {
					st.recent[x.ID] = now
				}
			}
			st.pass.whole(now, len(all))
			sent = len(all)
		} else {
			// New connections, by the data plane's filter, less those sent as new already.
			fresh, err := n.exportAll(ctx, st.deltaAt.Add(-sessionLookback))
			if err != nil {
				n.sessionFail(err)
				return
			}
			var delta []Session
			for _, x := range fresh {
				if _, ok := st.recent[x.ID]; !ok {
					st.recent[x.ID] = now
					delta = append(delta, x)
				}
			}
			st.pass.fresh += len(delta)
			msgs = append(msgs, sessionMessages(n.o.DeviceID, false, false, delta, nil)...)
			sent = len(delta)
			if chunk, ok := st.pass.slice(now, n.o.SessionFull, n.o.SessionInterval); ok {
				slice, next, err := n.exportSlice(ctx, uint32(st.pass.cursor), chunk)
				if err != nil {
					n.sessionFail(err)
					return
				}
				passEnd = st.pass.advance(len(slice), uint64(next))
				if len(slice) > 0 || passEnd {
					msgs = append(msgs, sessionMessages(n.o.DeviceID, true, passEnd, slice, nil)...)
				}
				sent += len(slice)
			}
		}
		known = st.pass.known()
		expireRecent(st.recent, now, n.o.SessionInterval)
		st.deltaAt = now
	}
	var natSend []NATSession
	var natErr error
	natDue := n.o.NAT != nil
	if natDue && !st.natWhole {
		natSend, natErr = n.stepNATPaged(ctx, &st, now)
		if errors.Is(natErr, ErrNoNATPaging) {
			st.natWhole, natSend, natErr = true, nil, nil
		}
	}
	// NAT sessions without paging: the whole export, paced so it takes at most natBudget of the
	// time.
	if st.natWhole {
		natDue = !st.started || st.natAt.IsZero() || now.Sub(st.natAt) >= min(n.o.SessionFull, max(n.o.SessionInterval, time.Duration(float64(st.natTook)/natBudget)))
	}
	if st.natWhole && natDue {
		t0 := time.Now()
		nat, err := n.o.NAT.ExportNAT(ctx)
		took := time.Since(t0)
		natErr = err
		if err == nil {
			full := st.natPrev == nil || now.Sub(st.natFullAt) >= n.o.SessionFull
			prev := st.natPrev
			st.natPrev = make(map[uint64]struct{}, len(nat))
			for _, x := range nat {
				h := natHash(x)
				st.natPrev[h] = struct{}{}
				if _, ok := prev[h]; full || !ok {
					natSend = append(natSend, x)
				}
			}
			if full {
				st.natFullAt = now
			}
			st.natKnown = len(nat)
		}
		st.natAt, st.natTook = now, took
	}
	// NAT first: a standby's preempt hold ends with the pass's last message.
	msgs = append(sessionMessages(n.o.DeviceID, false, false, nil, natSend), msgs...)
	if !st.started && n.o.Sessions == nil {
		msgs = append(msgs, sessionMessages(n.o.DeviceID, true, true, nil, nil)...)
		passEnd = true
	}
	peerNAT := ""
	for _, p := range msgs {
		pe, packed, err := n.sendSessions(ctx, cfg, s, p, st.peerPacked)
		if err != nil {
			n.sessionFail(err)
			return
		}
		st.peerPacked = packed
		if pe != "" {
			peerNAT = "peer: " + pe
		}
	}
	st.started = true
	n.mu.Lock()
	n.sync = st
	if passEnd {
		n.ss.LastFull = &now
	}
	n.ss.Known, n.ss.Sent, n.ss.Error = known, sent, ""
	if n.o.NAT != nil {
		if n.ss.NAT == nil {
			n.ss.NAT = &NATSyncStatus{}
		}
		if natDue {
			n.ss.NAT.Known, n.ss.NAT.Sent, n.ss.NAT.Error = st.natKnown, len(natSend), peerNAT
			if natErr != nil {
				n.ss.NAT.Error = natErr.Error()
			}
		} else {
			n.ss.NAT.Sent = 0
		}
	}
	n.mu.Unlock()
}

// stepNATPaged picks the NAT sessions to send this step from a data plane that pages them:
// all of them at the first step, else those created since the last step (less those sent as
// new already) and a slice of the refresh pass. A failed export starts over at the next step.
func (n *Node) stepNATPaged(ctx context.Context, st *sessionSync, now time.Time) ([]NATSession, error) {
	if !st.started || st.natRecent == nil {
		all, _, err := n.exportNAT(ctx, 0, 0, time.Time{})
		if err != nil {
			st.natRecent = nil
			return nil, err
		}
		st.natRecent = map[uint64]natSent{}
		for _, x := range all {
			if now.Sub(x.Created) <= sessionLookback {
				st.natRecent[natKey(x)] = natSent{now, x.Established}
			}
		}
		st.natPass.whole(now, len(all))
		st.natKnown, st.natAt = len(all), now
		return all, nil
	}
	fresh, _, err := n.exportNAT(ctx, 0, 0, st.natAt.Add(-sessionLookback))
	if err != nil {
		st.natRecent = nil
		return nil, err
	}
	var send []NATSession
	for _, x := range fresh {
		k := natKey(x)
		was, ok := st.natRecent[k]
		if ok && was.established == x.Established {
			continue
		}
		if !ok {
			st.natPass.fresh++
			was.at = now
		}
		st.natRecent[k] = natSent{was.at, x.Established}
		send = append(send, x)
	}
	if chunk, ok := st.natPass.slice(now, n.o.SessionFull, n.o.SessionInterval); ok {
		slice, next, err := n.exportNAT(ctx, st.natPass.cursor, chunk, time.Time{})
		if err != nil {
			st.natRecent = nil
			return nil, err
		}
		st.natPass.advance(len(slice), next)
		send = append(send, slice...)
	}
	for k, x := range st.natRecent {
		if now.Sub(x.at) > 2*sessionLookback+n.o.SessionInterval {
			delete(st.natRecent, k)
		}
	}
	st.natKnown, st.natAt = st.natPass.known(), now
	return send, nil
}

// exportNAT lists NAT sessions created at or after since (zero: any) from position start on,
// page by page: chunk of them (0: to the table's end). next is 0 at the table's end.
func (n *Node) exportNAT(ctx context.Context, start uint64, chunk int, since time.Time) ([]NATSession, uint64, error) {
	var out []NATSession
	for chunk == 0 || len(out) < chunk {
		want := exportPage
		if chunk > 0 {
			want = min(exportPage, chunk-len(out))
		}
		page, next, err := n.o.NAT.ExportNATPage(ctx, start, want, since)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, page...)
		if next == 0 {
			return out, 0, nil
		}
		start = next
	}
	return out, start, nil
}

// expireRecent forgets connections sent as new longer ago than any later query for new ones
// looks back.
func expireRecent(m map[uint64]time.Time, now time.Time, interval time.Duration) {
	for k, at := range m {
		if now.Sub(at) > 2*sessionLookback+interval {
			delete(m, k)
		}
	}
}

// exportAll lists the connections judged at or after since (zero: all), page by page.
func (n *Node) exportAll(ctx context.Context, since time.Time) ([]Session, error) {
	var out []Session
	for start := uint32(0); ; {
		page, next, err := n.o.Sessions.Export(ctx, start, exportPage, since)
		if err != nil {
			return nil, err
		}
		out = append(out, page...)
		if next == 0 {
			return out, nil
		}
		start = next
	}
}

// exportSlice lists chunk connections from start on; next is 0 at the table's end.
func (n *Node) exportSlice(ctx context.Context, start uint32, chunk int) ([]Session, uint32, error) {
	var out []Session
	for len(out) < chunk {
		page, next, err := n.o.Sessions.Export(ctx, start, min(exportPage, chunk-len(out)), time.Time{})
		if err != nil {
			return nil, 0, err
		}
		out = append(out, page...)
		if next == 0 {
			return out, 0, nil
		}
		start = next
	}
	return out, start, nil
}

// natKey identifies a NAT session, whatever its state.
func natKey(x NATSession) uint64 {
	x.Established = false
	return natHash(x)
}

// natHash identifies a NAT session, state included (a TCP session that changes state is sent
// again).
func natHash(x NATSession) uint64 {
	h := uint64(14695981039346656037)
	mix := func(v uint64) {
		for range 8 {
			h ^= v & 0xff
			h *= 1099511628211
			v >>= 8
		}
	}
	for _, ap := range []netip.AddrPort{x.Inside, x.Outside, x.Remote} {
		a := ap.Addr().As16()
		mix(uint64(a[8])<<56 | uint64(a[9])<<48 | uint64(a[10])<<40 | uint64(a[11])<<32 | uint64(a[12])<<24 | uint64(a[13])<<16 | uint64(a[14])<<8 | uint64(a[15]))
		mix(uint64(ap.Port()))
	}
	est := uint64(0)
	if x.Established {
		est = 1
	}
	mix(uint64(x.Proto) | uint64(x.VRF)<<8 | est<<40)
	return h
}

// sessionMessages splits connections and NAT sessions into messages of at most sessionBatch
// entries. full marks a refresh pass's messages, end its last one: a pass's end is always
// sent, even with nothing in it, so that the standby hears it.
func sessionMessages(from string, full, end bool, send []Session, nat []NATSession) []sessionPush {
	var out []sessionPush
	for len(send) > 0 || len(nat) > 0 || (end && len(out) == 0) {
		p := sessionPush{From: from, Full: full}
		k := min(len(send), sessionBatch)
		p.Sessions, send = send[:k], send[k:]
		m := min(len(nat), sessionBatch-k)
		if m > 0 {
			p.NAT, nat = nat[:m], nat[m:]
		}
		out = append(out, p)
	}
	if end {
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
	n.sync = sessionSync{}
	n.mu.Unlock()
}

// sendSessions sends one message, packed when the peer reads that; it returns the peer's NAT
// import error, if any, and whether the peer reads packed messages.
func (n *Node) sendSessions(ctx context.Context, cfg *appconfig.Config, s *sealer, p sessionPush, packed bool) (string, bool, error) {
	if packed && (len(p.Sessions) > 0 || len(p.NAT) > 0) {
		// A connection that cannot be packed (it should not happen) goes in JSON.
		if b, err := pack(p.Sessions, p.NAT); err == nil {
			p.Packed, p.Sessions, p.NAT = b, nil, nil
		}
	}
	body, err := s.seal(dirSessions, p)
	if err != nil {
		return "", false, err
	}
	peer, err := netip.ParseAddr(cfg.HA.PeerAddr)
	if err != nil {
		return "", false, err
	}
	url := "http://" + netip.AddrPortFrom(peer, appconfig.HASyncPort).String() + "/v1/sessions"
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Transport: &http.Transport{DialContext: n.o.Dial, DisableKeepAlives: true}}
	resp, err := client.Do(req)
	if err != nil {
		return "", false, fmt.Errorf("session sync to %s: %w", cfg.HA.PeerAddr, err)
	}
	defer resp.Body.Close()
	rb, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return "", false, err
	}
	if resp.StatusCode != http.StatusOK {
		return "", false, fmt.Errorf("session sync to %s: %s: %s", cfg.HA.PeerAddr, resp.Status, bytes.TrimSpace(rb))
	}
	var a sessionAck
	if err := s.open(dirSessionsAck, rb, &a); err != nil {
		return "", false, fmt.Errorf("session sync to %s: %w", cfg.HA.PeerAddr, err)
	}
	if a.Error != "" {
		return "", a.Packed, fmt.Errorf("session sync to %s: %s", cfg.HA.PeerAddr, a.Error)
	}
	return a.NATError, a.Packed, nil
}

// importSessions is the standby's side of POST /v1/sessions.
func (n *Node) importSessions(ctx context.Context, p sessionPush) sessionAck {
	if n.o.Sessions == nil && n.o.NAT == nil {
		return sessionAck{Error: "this node has no session table", Packed: true}
	}
	if len(p.Packed) > 0 {
		ss, nat, err := unpack(p.Packed)
		if err != nil {
			return sessionAck{Error: err.Error(), Packed: true}
		}
		p.Sessions, p.NAT = append(p.Sessions, ss...), append(p.NAT, nat...)
	}
	if st := n.o.HAState(); st == "active" {
		// Both active (a split): neither takes the other's connections.
		return sessionAck{Error: "this node is active", Packed: true}
	}
	ack := sessionAck{Packed: true}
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
