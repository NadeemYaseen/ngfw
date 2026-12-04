// Package pppoe follows the sessions of the PPPoE WAN client (DP-13, ADR-0051).
//
// pppd runs in the data-plane namespace on the control tap and, once IPCP completes, its ip-up
// hook (installed as /usr/lib/gencore/pppoe-up) writes the session to <Dir>/<name>.session; the
// ip-down hook removes it. The Watcher reads those files and reports a session only while it is
// live: pppd still runs, the control tap is the device the session was made on (a VPP restart
// re-creates it), and the kernel still lists the session in /proc/net/pppoe, where its ID is
// read. The renderer registers a live session in VPP, which carries its traffic.
package pppoe

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// DefaultDir is where the pppd hooks write sessions.
const DefaultDir = "/run/gencore/pppoe"

// SessionState is a PPPoE session pppd holds.
type SessionState struct {
	Name string `json:"name" jsonschema:"description=PPPoE interface"`
	// ID is the PPPoE session ID; PeerMAC the access concentrator's MAC address.
	ID      uint16 `json:"session_id"`
	PeerMAC string `json:"peer_mac"`
	ACName  string `json:"ac_name,omitempty"`
	// Local is the address the ISP assigned; Peer the ISP's end of the link.
	Local netip.Addr   `json:"local"`
	Peer  netip.Addr   `json:"peer"`
	DNS   []netip.Addr `json:"dns,omitempty" jsonschema:"description=DNS servers the ISP offered"`
	Since time.Time    `json:"since"`

	device  string // the control tap pppd runs on
	ifindex int    // its interface index when the session was made
	pid     int    // pppd
}

// Parse reads a session file written by the ip-up hook (KEY=value lines).
func Parse(name string, b []byte) (SessionState, error) {
	s := SessionState{Name: name}
	kv := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		if k, v, ok := strings.Cut(sc.Text(), "="); ok {
			kv[k] = v
		}
	}
	var err error
	if s.Local, err = netip.ParseAddr(kv["LOCAL"]); err != nil || !s.Local.Is4() {
		return s, fmt.Errorf("pppoe %s: local address %q", name, kv["LOCAL"])
	}
	if s.Peer, err = netip.ParseAddr(kv["REMOTE"]); err != nil || !s.Peer.Is4() {
		return s, fmt.Errorf("pppoe %s: peer address %q", name, kv["REMOTE"])
	}
	s.PeerMAC = strings.ToLower(kv["MACREMOTE"])
	if len(s.PeerMAC) != 17 {
		return s, fmt.Errorf("pppoe %s: access concentrator MAC %q", name, kv["MACREMOTE"])
	}
	s.device, s.ACName = kv["DEVICE"], kv["ACNAME"]
	if s.device == "" {
		return s, fmt.Errorf("pppoe %s: no device", name)
	}
	if s.ifindex, err = strconv.Atoi(kv["IFINDEX"]); err != nil || s.ifindex <= 0 {
		return s, fmt.Errorf("pppoe %s: interface index %q", name, kv["IFINDEX"])
	}
	if s.pid, err = strconv.Atoi(kv["PID"]); err != nil || s.pid <= 0 {
		return s, fmt.Errorf("pppoe %s: pppd pid %q", name, kv["PID"])
	}
	for _, k := range []string{"DNS1", "DNS2"} {
		if a, err := netip.ParseAddr(kv[k]); err == nil && !slices.Contains(s.DNS, a) {
			s.DNS = append(s.DNS, a)
		}
	}
	if t, err := strconv.ParseInt(kv["SINCE"], 10, 64); err == nil {
		s.Since = time.Unix(t, 0).UTC()
	}
	return s, nil
}

// SessionID finds the session of device with the access concentrator mac in the kernel's
// /proc/net/pppoe, which prints the ID as the bytes of its network-order field read as a host
// integer.
func SessionID(procNetPPPoE []byte, device, mac string) (uint16, bool) {
	sc := bufio.NewScanner(bytes.NewReader(procNetPPPoE))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) != 3 || f[2] != device || !strings.EqualFold(f[1], mac) {
			continue
		}
		raw, err := strconv.ParseUint(f[0], 16, 32)
		if err != nil {
			continue
		}
		var b [2]byte
		binary.NativeEndian.PutUint16(b[:], uint16(raw))
		if id := binary.BigEndian.Uint16(b[:]); id != 0 {
			return id, true
		}
	}
	return 0, false
}

// Probe looks at the data-plane namespace: the index of a network interface (0 if absent) and
// the content of /proc/net/pppoe there.
type Probe interface {
	IfIndex(name string) int
	ProcNetPPPoE() ([]byte, error)
}

// Watcher keeps the live sessions.
type Watcher struct {
	Dir   string
	Probe Probe
	// Alive reports whether a process runs (default: signal 0).
	Alive func(pid int) bool

	mu       sync.Mutex
	sessions map[string]SessionState
	version  uint64
	errs     map[string]string
}

// NewWatcher watches dir (DefaultDir if empty).
func NewWatcher(dir string, probe Probe) *Watcher {
	if dir == "" {
		dir = DefaultDir
	}
	return &Watcher{Dir: dir, Probe: probe, sessions: map[string]SessionState{}}
}

func alive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

// Refresh re-reads the session files and reports whether the live sessions changed.
func (w *Watcher) Refresh() bool {
	isAlive := w.Alive
	if isAlive == nil {
		isAlive = alive
	}
	next, errs := map[string]SessionState{}, map[string]string{}
	files, _ := filepath.Glob(filepath.Join(w.Dir, "*.session"))
	var proc []byte
	for _, f := range files {
		name := strings.TrimSuffix(filepath.Base(f), ".session")
		b, err := os.ReadFile(f)
		if err != nil {
			continue // removed by ip-down meanwhile
		}
		s, err := Parse(name, b)
		if err != nil {
			errs[name] = err.Error()
			continue
		}
		if !isAlive(s.pid) || w.Probe == nil || w.Probe.IfIndex(s.device) != s.ifindex {
			continue // pppd ended, or the control tap was re-created: pppd redials
		}
		if proc == nil {
			if proc, err = w.Probe.ProcNetPPPoE(); err != nil {
				errs[name] = err.Error()
				proc = []byte{}
				continue
			}
		}
		id, ok := SessionID(proc, s.device, s.PeerMAC)
		if !ok {
			continue // the kernel dropped the session
		}
		s.ID = id
		next[name] = s
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.errs = errs
	changed := !maps.EqualFunc(w.sessions, next, func(a, b SessionState) bool {
		return a.ID == b.ID && a.PeerMAC == b.PeerMAC && a.Local == b.Local && a.Peer == b.Peer && slices.Equal(a.DNS, b.DNS)
	})
	if changed {
		w.sessions = next
		w.version++
	}
	return changed
}

// Session returns the live session of a PPPoE interface.
func (w *Watcher) Session(name string) (SessionState, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	s, ok := w.sessions[name]
	return s, ok
}

// Sessions returns the live sessions by interface.
func (w *Watcher) Sessions() map[string]SessionState {
	w.mu.Lock()
	defer w.mu.Unlock()
	return maps.Clone(w.sessions)
}

// Version changes whenever the live sessions do.
func (w *Watcher) Version() uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.version
}

// Errors are the session files that could not be read, by interface.
func (w *Watcher) Errors() map[string]string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return maps.Clone(w.errs)
}
