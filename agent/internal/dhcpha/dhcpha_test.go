package dhcpha

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeKea answers on a unix socket like a Kea server with the HA hook: the transitions are
// the ones two Kea 2.6.3 servers showed (dhcpha.go).
type fakeKea struct {
	mu       sync.Mutex
	state    string
	serving  bool
	noHA     bool
	partner  string
	commands []string
}

func (f *fakeKea) serve(t *testing.T, sock string) {
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			var req struct{ Command string }
			_ = json.NewDecoder(c).Decode(&req)
			f.mu.Lock()
			f.commands = append(f.commands, req.Command)
			var reply any
			switch {
			case f.noHA:
				reply = map[string]any{"result": 2, "text": "'" + req.Command + "' command not supported."}
			case req.Command == "status-get":
				scopes := []string{}
				if f.serving {
					scopes = []string{"primary"}
				}
				reply = map[string]any{"result": 0, "arguments": map[string]any{"high-availability": []any{map[string]any{"ha-servers": map[string]any{
					"local":  map[string]any{"state": f.state, "scopes": scopes},
					"remote": map[string]any{"last-state": f.partner, "communication-interrupted": f.partner == "unavailable"},
				}}}}}
			case req.Command == "ha-maintenance-start":
				f.state, f.serving = "partner-in-maintenance", true
				reply = map[string]any{"result": 0}
			case req.Command == "ha-maintenance-cancel" && f.state == "partner-in-maintenance":
				f.state, f.serving = "hot-standby", false
				reply = map[string]any{"result": 0}
			case req.Command == "ha-reset":
				f.state = "hot-standby"
				reply = map[string]any{"result": 0}
			default:
				reply = map[string]any{"result": 1, "text": "refused"}
			}
			f.mu.Unlock()
			_ = json.NewEncoder(c).Encode(reply)
			c.Close()
		}
	}()
}

func (f *fakeKea) sent() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.commands {
		if c != "status-get" {
			out = append(out, c)
		}
	}
	f.commands = nil
	return strings.Join(out, ",")
}

func TestSteer(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "kea4")
	kea := &fakeKea{state: "hot-standby"}
	kea.serve(t, sock)
	want := Hold
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	s := New(Options{Sockets: []string{sock, filepath.Join(dir, "kea6-not-running")}, Want: func() Role { return want }, Now: func() time.Time { return now }})
	ctx := context.Background()
	step := func(w Role, sent string) {
		t.Helper()
		want = w
		s.Reconcile(ctx)
		if got := kea.sent(); got != sent {
			t.Fatalf("role %d, kea %s: sent %q, want %q", w, kea.state, got, sent)
		}
	}
	// The secondary (not serving) becomes active: it takes the service.
	step(Hold, "")
	step(Stand, "")
	step(Serve, "ha-maintenance-start")
	step(Serve, "")
	if st := s.States()[sock]; st.State != "partner-in-maintenance" || len(st.Scopes) != 1 || st.Action != "" {
		t.Fatalf("state %+v", st)
	}
	// Standby again: the partner takes it back.
	step(Stand, "ha-maintenance-cancel")
	step(Stand, "")
	// In maintenance while the partner holds it (or seems to: its state lags a heartbeat):
	// wait for the partner's agent to cancel.
	kea.state, kea.partner = "in-maintenance", "partner-in-maintenance"
	step(Serve, "")
	kea.partner = "hot-standby"
	step(Serve, "")
	// ... but not for ever.
	now = now.Add(3 * time.Minute)
	step(Serve, "ha-reset")
	kea.state = "in-maintenance"
	step(Stand, "")
	// Back from a failure in maintenance, the partner in partner-down or gone: reset at once,
	// then take the service.
	kea.partner = "partner-down"
	step(Serve, "ha-reset")
	kea.state, kea.partner = "in-maintenance", "unavailable"
	step(Serve, "ha-reset")
	step(Serve, "ha-maintenance-start")
	// Serving by Kea's own failover (partner-down) and standby: Kea's business.
	kea.state, kea.serving = "partner-down", true
	step(Stand, "")
	// Transitional states are left alone.
	kea.state, kea.serving = "syncing", false
	step(Serve, "")
	// A server without the HA hook (standalone) is not touched.
	kea.noHA = true
	step(Serve, "")
	if st := s.States()[sock]; st.State != "" || st.Error != "" {
		t.Fatalf("standalone %+v", st)
	}
	if _, ok := s.States()[filepath.Join(dir, "kea6-not-running")]; ok {
		t.Fatal("a missing socket was checked")
	}
}

// TestLiveKeaPair steers two real Kea servers (GENCORE_KEA_HA_SOCKETS=primary,secondary: their
// control sockets, for example two containers of the image in the STATUS log with /run/kea
// mounted from the host).
func TestLiveKeaPair(t *testing.T) {
	env := os.Getenv("GENCORE_KEA_HA_SOCKETS")
	if env == "" {
		t.Skip("GENCORE_KEA_HA_SOCKETS not set")
	}
	socks := strings.Split(env, ",")
	roles := []Role{Serve, Stand}
	steers := []*Steer{}
	for i, sock := range socks {
		steers = append(steers, New(Options{Sockets: []string{sock}, Want: func() Role { return roles[i] }}))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	serving := func(i int) bool {
		var hb struct{ Scopes []string }
		_, err := steers[i].command(ctx, socks[i], "ha-heartbeat", &hb) // ha-heartbeat: local scopes at the top
		return err == nil && len(hb.Scopes) > 0
	}
	settle := func(what string, p, s bool) {
		t.Helper()
		for range 40 {
			for _, st := range steers {
				st.Reconcile(ctx)
			}
			if serving(0) == p && serving(1) == s {
				return
			}
			time.Sleep(500 * time.Millisecond)
		}
		t.Fatalf("%s: primary serving %v, secondary %v; %+v %+v", what, serving(0), serving(1), steers[0].States(), steers[1].States())
	}
	settle("normal", true, false)
	roles[0], roles[1] = Stand, Serve // VRRP moved to the secondary (tracked link)
	settle("secondary active", false, true)
	roles[0], roles[1] = Serve, Stand // preempted back
	settle("primary back", true, false)

	// GENCORE_KEA_HA_PAUSE names the primary's container: the whole node fails, the secondary
	// takes over (partner-down after Kea's timeout), and the primary comes back holding a
	// stale maintenance state from the takeover.
	ctr := os.Getenv("GENCORE_KEA_HA_PAUSE")
	if ctr == "" {
		return
	}
	if err := exec.CommandContext(ctx, "docker", "pause", ctr).Run(); err != nil {
		t.Fatal(err)
	}
	roles[1] = Serve
	steers[1].Reconcile(ctx)
	if !serving(1) {
		t.Fatalf("secondary not serving with the primary gone: %+v", steers[1].States())
	}
	if err := exec.CommandContext(ctx, "docker", "unpause", ctr).Run(); err != nil {
		t.Fatal(err)
	}
	roles[0], roles[1] = Serve, Stand
	settle("primary back after a failure", true, false)
}
