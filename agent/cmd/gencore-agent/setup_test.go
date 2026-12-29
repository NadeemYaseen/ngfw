package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// The installer's first configuration passes the appliance's validation in each shape the
// answers give it (SEC-07: these replace the installer's Python).
func TestSetupInitialDocValid(t *testing.T) {
	for name, s := range map[string]setupInitial{
		"dhcp wan, dmz, ips, et open": {Hostname: "fw1", Timezone: "Asia/Karachi", NTP: "0.pool.ntp.org 1.pool.ntp.org", DNS: "1.1.1.1 9.9.9.9",
			Port: 443, LAN: "10.1.0.2/24", WAN: "dhcp", DMZ: true, DMZAddress: "10.3.0.1/24", IDS: true, IPSMode: "ips", ETOpen: true, FlowRetentionDays: 30},
		"static wan, no ids": {Hostname: "gw", Timezone: "UTC", Port: 8443, LAN: "192.168.1.1/24", WAN: "203.0.113.5/29",
			Gateway: "203.0.113.1", IPSMode: "off", FlowRetentionDays: 7},
		"ids mode": {Hostname: "fw2", Timezone: "UTC", Port: 443, LAN: "10.1.0.1/24", WAN: "dhcp", IDS: true, IPSMode: "ids", FlowRetentionDays: 30},
	} {
		t.Run(name, func(t *testing.T) {
			doc, err := s.doc()
			if err != nil {
				t.Fatal(err)
			}
			b, _ := json.Marshal(doc)
			var c appconfig.Config
			if err := json.Unmarshal(b, &c); err != nil {
				t.Fatal(err)
			}
			if p := appconfig.Validate(&c); len(p) > 0 {
				t.Fatalf("problems: %v", p)
			}
		})
	}
}

func TestSetupAgentConfig(t *testing.T) {
	s := setupAgentConfig{DataDir: "/var/lib/gencore", MgmtListen: "0.0.0.0:443", MgmtFilter: "on", SSHPorts: []int{22},
		Ports: []string{"lan=ens3", "wan=ens4"}, XDP: true, FlowActive: "30s", FlowIdle: "60s", ClickHouseURL: "http://127.0.0.1:8123", EVESocket: "/var/lib/gencore/eve.sock"}
	cfg, err := s.build()
	if err != nil {
		t.Fatal(err)
	}
	ports := cfg["dataplane"].(map[string]any)["ports"].(map[string]any)
	if lan := ports["lan"].(map[string]any); lan["host"] != "ens3" || lan["driver"] != "af_xdp" {
		t.Fatalf("lan %v", lan)
	}
	s.XDP = false
	cfg, _ = s.build()
	if wan := cfg["dataplane"].(map[string]any)["ports"].(map[string]any)["wan"].(map[string]any); wan["device"] != "wan" {
		t.Fatalf("wan %v", wan)
	}
	// What the agent would refuse at its start is refused now.
	s.FlowActive, s.FlowIdle = "60s", "15s"
	if _, err := s.build(); err == nil {
		t.Fatal("flows active > passive accepted")
	}
}

// fakeAgentAPI answers the four calls applyInitial makes, as the agent does.
type fakeAgentAPI struct {
	mu     sync.Mutex
	kind   string
	calls  []string
	putDoc []byte
}

func (f *fakeAgentAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, r.Method+" "+r.URL.Path)
	if r.URL.Path != "/api/v1/auth/login" && r.Header.Get("Authorization") != "Bearer tok" {
		http.Error(w, `{"error":"no session"}`, http.StatusUnauthorized)
		return
	}
	switch r.Method + " " + r.URL.Path {
	case "POST /api/v1/auth/login":
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in["username"] != "admin" || in["password"] != "pa ss\"word" {
			http.Error(w, `{"error":"bad credentials"}`, http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, `{"token":"tok"}`)
	case "GET /api/v1/config/status":
		_, _ = io.WriteString(w, `{"running":{"kind":"`+f.kind+`","n":7}}`)
	case "PUT /api/v1/config/candidate":
		f.putDoc, _ = io.ReadAll(r.Body)
		_, _ = io.WriteString(w, `{}`)
	case "POST /api/v1/config/commit", "POST /api/v1/auth/logout":
		_, _ = io.WriteString(w, `{}`)
	default:
		http.NotFound(w, r)
	}
}

func TestSetupApplyInitial(t *testing.T) {
	f := &fakeAgentAPI{kind: "seed"}
	srv := httptest.NewTLSServer(f)
	defer srv.Close()
	doc := map[string]any{"schema_version": 1}
	msg, err := applyInitial(context.Background(), srv.URL, "pa ss\"word", doc, "m")
	if err != nil || msg != "committed" {
		t.Fatalf("%q %v", msg, err)
	}
	want := "POST /api/v1/auth/login,GET /api/v1/config/status,PUT /api/v1/config/candidate,POST /api/v1/config/commit,POST /api/v1/auth/logout"
	if got := strings.Join(f.calls, ","); got != want || !bytes.Contains(f.putDoc, []byte(`"schema_version":1`)) {
		t.Fatalf("calls %s doc %s", got, f.putDoc)
	}
	// An appliance with a configuration keeps it.
	f.kind, f.calls = "commit", nil
	if msg, err := applyInitial(context.Background(), srv.URL, "pa ss\"word", doc, "m"); err != nil || !strings.Contains(msg, "version 7): not overwritten") {
		t.Fatalf("%q %v", msg, err)
	}
	if strings.Contains(strings.Join(f.calls, ","), "candidate") {
		t.Fatalf("configured appliance overwritten: %v", f.calls)
	}
	if _, err := applyInitial(context.Background(), srv.URL, "wrong", doc, "m"); err == nil || !strings.Contains(err.Error(), "cannot log in") {
		t.Fatalf("wrong password: %v", err)
	}
	// Only the agent's own API: the certificate is not checked.
	for _, u := range []string{"https://192.0.2.1:443", "http://127.0.0.1:443", "https://localhost:443"} {
		if _, err := applyInitial(context.Background(), u, "x", doc, "m"); err == nil {
			t.Fatalf("%s accepted", u)
		}
	}
}

func TestSetupClickHouseSchema(t *testing.T) {
	var mu sync.Mutex
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, string(b))
		mu.Unlock()
		switch {
		case strings.Contains(string(b), "old_table"):
			http.Error(w, "Code: 57. DB::Exception: Table gencore.old_table already exists.", http.StatusInternalServerError)
		case strings.Contains(string(b), "broken"):
			http.Error(w, "Code: 62. DB::Exception: Syntax error", http.StatusBadRequest)
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	ok := filepath.Join(dir, "001.sql")
	_ = os.WriteFile(ok, []byte("-- a comment; not a statement end\nCREATE TABLE a (x UInt8)\nENGINE = Memory;\nCREATE TABLE old_table (x UInt8) ENGINE = Memory;\n"), 0o600)
	if rc := runSetupClickHouse([]string{"-url", srv.URL, ok}, os.Stderr); rc != 0 {
		t.Fatalf("rc %d", rc)
	}
	if len(got) != 2 || !strings.HasPrefix(got[0], "CREATE TABLE a") || strings.Contains(got[0], "comment") {
		t.Fatalf("statements %q", got)
	}
	bad := filepath.Join(dir, "002.sql")
	_ = os.WriteFile(bad, []byte("CREATE broken;\n"), 0o600)
	if rc := runSetupClickHouse([]string{"-url", srv.URL, bad}, os.Stderr); rc == 0 {
		t.Fatal("a failed statement passed")
	}
}

// TestSetupWaitsForTheAPI: the agent answers its health check before its API listens (0.0.3's
// first lab run lost that race): applyInitial retries while the API cannot be reached, and
// not after an answer.
func TestSetupWaitsForTheAPI(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close() // nothing listens yet: connection refused
	f := &fakeAgentAPI{kind: "seed"}
	srv := httptest.NewUnstartedServer(f)
	go func() {
		time.Sleep(1500 * time.Millisecond)
		l, err := net.Listen("tcp", addr)
		if err != nil {
			t.Error(err)
			return
		}
		srv.Listener = l
		srv.StartTLS()
	}()
	defer func() {
		if srv.Listener != nil {
			srv.Close()
		}
	}()
	msg, err := applyInitial(context.Background(), "https://"+addr, "pa ss\"word", map[string]any{"schema_version": 1}, "m")
	if err != nil || msg != "committed" {
		t.Fatalf("%q %v", msg, err)
	}
	// Unreachable for longer than the wait: an error, in time.
	was := apiWait
	apiWait = time.Second
	defer func() { apiWait = was }()
	start := time.Now()
	if _, err := applyInitial(context.Background(), "https://127.0.0.1:1", "x", nil, "m"); err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("unreachable API: %v after %s", err, time.Since(start))
	}
}
