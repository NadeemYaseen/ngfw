package integration

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	osexec "os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/gencore/ngfw/agent/internal/central"
	"github.com/gencore/ngfw/pkg/enroll"
)

func freeAddr(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// freshDatabase creates a throwaway database on GENCORE_PG_URL's server.
func freshDatabase(t *testing.T) string {
	base := os.Getenv("GENCORE_PG_URL")
	if base == "" {
		t.Skip("GENCORE_PG_URL not set")
	}
	ctx := context.Background()
	c, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	name := "gc_e2e_" + hex.EncodeToString(b)
	if _, err := c.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	_ = c.Close(ctx)
	t.Cleanup(func() {
		if c, err := pgx.Connect(context.Background(), base); err == nil {
			_, _ = c.Exec(context.Background(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
			_ = c.Close(context.Background())
		}
	})
	u, _ := url.Parse(base)
	u.Path = "/" + name
	return u.String()
}

type centralProc struct {
	bin, env []string
	api      string
	admin    string
}

func (c *centralProc) run(t *testing.T, args ...string) string {
	t.Helper()
	cmd := osexec.Command(c.bin[0], args...)
	cmd.Env = append(os.Environ(), c.env...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("gencore-central %v: %v\n%s", args, err, errb.String())
	}
	return strings.TrimSpace(out.String())
}

func (c *centralProc) call(t *testing.T, method, path, body string, out any) int {
	t.Helper()
	req, _ := http.NewRequest(method, c.api+path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+c.admin)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if out != nil {
		_ = json.Unmarshal(b, out)
	}
	return resp.StatusCode
}

// startCentral builds gencore-central, creates its CA and an admin token, and serves it.
func startCentral(t *testing.T, extraEnv ...string) (c *centralProc, devAddr, caFP string) {
	t.Helper()
	dbURL := freshDatabase(t)
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "gencore-central")
	// `go test` puts its own toolchain first on PATH for test binaries.
	goBin, err := osexec.LookPath("go")
	if err != nil {
		t.Fatalf("go toolchain not on PATH: %v", err)
	}
	build := osexec.Command(goBin, "build", "-o", bin, "github.com/gencore/ngfw/central/cmd/gencore-central")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build central: %v\n%s", err, out)
	}
	apiAddr := freeAddr(t)
	devAddr = freeAddr(t)
	c = &centralProc{bin: []string{bin}, api: "http://" + apiAddr, env: []string{
		"GENCORE_CENTRAL_DB_URL=" + dbURL, "GENCORE_CENTRAL_CA_DIR=" + filepath.Join(tmp, "ca"),
		"GENCORE_CENTRAL_LISTEN=" + apiAddr, "GENCORE_CENTRAL_DEVICE_LISTEN=" + devAddr,
		"GENCORE_CENTRAL_DEVICE_HOSTNAMES=127.0.0.1", "GENCORE_CENTRAL_LOG_LEVEL=warn",
	}}
	c.env = append(c.env, extraEnv...)
	caFP = c.run(t, "init-ca")
	c.admin = c.run(t, "create-token", "--name", "e2e-admin", "--role", "admin")
	srv := osexec.Command(bin, "serve")
	srv.Env = append(os.Environ(), c.env...)
	var srvLog bytes.Buffer
	srv.Stderr = &srvLog
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() { _ = srv.Wait(); close(exited) }()
	t.Cleanup(func() {
		_ = srv.Process.Signal(os.Interrupt)
		<-exited
		if t.Failed() {
			t.Logf("central log:\n%s", srvLog.String())
		}
	})
	// Central is ready once its migrations are applied: on a fresh 2x2 ClickHouse cluster that
	// takes about 16 s (measured 2026-12-25), each DDL statement waiting for every replica.
	deadline := time.Now().Add(60 * time.Second)
	for {
		if resp, err := http.Get(c.api + "/readyz"); err == nil && resp.StatusCode == 200 {
			resp.Body.Close()
			break
		}
		select {
		case <-exited:
			t.Fatal("central exited before it became ready")
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("central did not become ready in 60 s")
		}
		time.Sleep(100 * time.Millisecond)
	}
	return c, devAddr, caFP
}

func TestEnrollmentEndToEnd(t *testing.T) {
	c, devAddr, caFP := startCentral(t)

	var tok struct {
		Secret        string `json:"secret"`
		CAFingerprint string `json:"ca_fingerprint"`
	}
	if code := c.call(t, "POST", "/api/v1/enrollment-tokens", `{"name":"branch","ttl_hours":1}`, &tok); code != 201 || tok.CAFingerprint != caFP {
		t.Fatalf("create enrolment token: %d %+v (fp %s)", code, tok, caFP)
	}

	dataDir := t.TempDir()
	deviceID := "6f1c2a3e-1b2c-4d5e-8f90-123456789abc"
	opts := central.EnrollOptions{DataDir: dataDir, URL: "https://" + devAddr, Token: tok.Secret, CAFingerprint: caFP,
		DeviceID: deviceID, Name: "bo-fw-1", Serial: "SN-1", Version: "e2e", Logger: slog.New(slog.DiscardHandler)}
	ctx := context.Background()

	bad := opts
	bad.CAFingerprint = "sha256:" + strings.Repeat("ab", 32)
	if err := central.Enroll(ctx, bad); err == nil || !strings.Contains(err.Error(), "fingerprint") {
		t.Fatalf("wrong fingerprint: %v", err)
	}
	if err := central.Enroll(ctx, opts); !errors.Is(err, central.ErrPending) {
		t.Fatalf("first enrol: %v", err)
	}
	var dev map[string]any
	c.call(t, "GET", "/api/v1/devices/"+deviceID, "", &dev)
	if dev["awaiting_approval"] != true || dev["serial"] != "SN-1" {
		t.Fatalf("pending device: %v", dev)
	}
	if code := c.call(t, "POST", "/api/v1/devices/"+deviceID+"/approve", "", &dev); code != 200 || dev["status"] != "active" {
		t.Fatalf("approve: %d %v", code, dev)
	}
	opts.Wait, opts.Poll = 5*time.Second, 100*time.Millisecond
	if err := central.Enroll(ctx, opts); err != nil {
		t.Fatalf("enrol after approval: %v", err)
	}
	if info, _ := os.Stat(filepath.Join(central.Dir(dataDir), "device.key")); info.Mode().Perm() != 0o600 {
		t.Fatalf("device key mode %v", info.Mode())
	}

	cl, err := central.Open(dataDir, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	reply, err := cl.Heartbeat(ctx, enroll.Heartbeat{AgentVersion: "e2e", RunningVersion: 42, Hostname: "bo-fw-1", Healthy: true})
	if err != nil || reply.Interval != 60 || reply.RenewAfter == "" {
		t.Fatalf("heartbeat: %+v %v", reply, err)
	}
	c.call(t, "GET", "/api/v1/devices/"+deviceID, "", &dev)
	if dev["running_version"] != float64(42) || dev["last_seen"] == nil {
		t.Fatalf("device after heartbeat: %v", dev)
	}
	before := fmt.Sprint(dev["cert_serial"])
	if err := cl.Renew(ctx); err != nil {
		t.Fatalf("renew: %v", err)
	}
	if _, err := cl.Heartbeat(ctx, enroll.Heartbeat{AgentVersion: "e2e", Healthy: true}); err != nil {
		t.Fatalf("heartbeat with renewed cert: %v", err)
	}
	c.call(t, "GET", "/api/v1/devices/"+deviceID, "", &dev)
	if fmt.Sprint(dev["cert_serial"]) == before {
		t.Fatal("serial unchanged after renewal")
	}
	// A second Open after renewal loads the new pair from disk.
	if cl2, err := central.Open(dataDir, nil); err != nil || cl2.NotAfter().Before(time.Now().Add(80*24*time.Hour)) {
		t.Fatalf("reopen after renewal: %v", err)
	}

	if code := c.call(t, "PATCH", "/api/v1/devices/"+deviceID, `{"status":"disabled"}`, nil); code != 200 {
		t.Fatalf("disable: %d", code)
	}
	if _, err := cl.Heartbeat(ctx, enroll.Heartbeat{}); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("heartbeat of disabled device: %v", err)
	}
	var audit struct {
		Entries []struct{ Action, Result, Method string } `json:"entries"`
	}
	c.call(t, "GET", "/api/v1/audit?limit=1000", "", &audit)
	seen := map[string]bool{}
	for _, e := range audit.Entries {
		seen[e.Action+"/"+e.Result+"/"+e.Method] = true
	}
	for _, want := range []string{"device.enroll/success/device", "devices.approve/success/token", "device.renew/success/device"} {
		if !seen[want] {
			t.Errorf("audit lacks %s: %v", want, seen)
		}
	}
}
