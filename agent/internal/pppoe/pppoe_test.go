package pppoe

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

type fakeProbe struct {
	ifindex map[string]int
	proc    string
}

func (f *fakeProbe) IfIndex(name string) int       { return f.ifindex[name] }
func (f *fakeProbe) ProcNetPPPoE() ([]byte, error) { return []byte(f.proc), nil }

// hookFile is what the ip-up hook writes (lab run on the dev VPP, 2026-12-03).
const hookFile = `LOCAL=10.9.9.100
REMOTE=10.9.9.1
DNS1=10.9.9.1
DNS2=10.9.9.1
MACREMOTE=6A:BA:11:39:C4:EA
ACNAME=lab-bras
DEVICE=gc-pppoe
IFINDEX=7
PID=4242
SINCE=1796313600
`

// procLE is /proc/net/pppoe on a little-endian host for session 1.
const procLE = "Id       Address              Device\n00000100 6a:ba:11:39:c4:ea gc-pppoe\n"

func TestSessionID(t *testing.T) {
	if id, ok := SessionID([]byte(procLE), "gc-pppoe", "6A:BA:11:39:C4:EA"); !ok || id != 1 {
		t.Fatalf("session id %d %t, want 1", id, ok)
	}
	if _, ok := SessionID([]byte(procLE), "other", "6a:ba:11:39:c4:ea"); ok {
		t.Fatal("matched another device")
	}
	if _, ok := SessionID([]byte(procLE), "gc-pppoe", "02:00:00:00:00:01"); ok {
		t.Fatal("matched another access concentrator")
	}
}

func TestWatcher(t *testing.T) {
	dir := t.TempDir()
	probe := &fakeProbe{ifindex: map[string]int{"gc-pppoe": 7}, proc: procLE}
	running := true
	w := NewWatcher(dir, probe)
	w.Alive = func(pid int) bool { return running && pid == 4242 }

	if w.Refresh() {
		t.Fatal("no files, yet changed")
	}
	if err := os.WriteFile(filepath.Join(dir, "pppoe0.session"), []byte(hookFile), 0o600); err != nil {
		t.Fatal(err)
	}
	v := w.Version()
	if !w.Refresh() || w.Version() == v {
		t.Fatal("a new session must change the version")
	}
	s, ok := w.Session("pppoe0")
	if !ok || s.ID != 1 || s.PeerMAC != "6a:ba:11:39:c4:ea" || s.Local != netip.MustParseAddr("10.9.9.100") || s.Peer != netip.MustParseAddr("10.9.9.1") ||
		len(s.DNS) != 1 || s.ACName != "lab-bras" || s.Since.IsZero() {
		t.Fatalf("session %+v %t", s, ok)
	}
	if w.Refresh() {
		t.Fatal("unchanged session reported as a change")
	}

	// The control tap was re-created (VPP restarted): the session is stale until pppd redials.
	probe.ifindex["gc-pppoe"] = 9
	if !w.Refresh() {
		t.Fatal("stale session still reported")
	}
	if _, ok := w.Session("pppoe0"); ok {
		t.Fatal("session on a re-created tap")
	}
	probe.ifindex["gc-pppoe"] = 7

	// The kernel no longer lists it.
	w.Refresh()
	probe.proc = "Id       Address              Device\n"
	if !w.Refresh() {
		t.Fatal("session gone from the kernel still reported")
	}
	probe.proc = procLE

	// pppd ended without its ip-down hook.
	w.Refresh()
	running = false
	if !w.Refresh() {
		t.Fatal("session of an ended pppd still reported")
	}

	// A broken file is reported, not trusted.
	running = true
	if err := os.WriteFile(filepath.Join(dir, "pppoe0.session"), []byte("LOCAL=x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	w.Refresh()
	if _, ok := w.Session("pppoe0"); ok || w.Errors()["pppoe0"] == "" {
		t.Fatalf("broken file: errors %v", w.Errors())
	}
}
