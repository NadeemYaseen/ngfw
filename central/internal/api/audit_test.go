package api

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/central/internal/pgtest"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/internal/tenancy"
	"github.com/gencore/ngfw/pkg/syslogfwd"
)

func TestAuditExportComplianceAndForwarding(t *testing.T) {
	st := store.New(pgtest.Migrated(t))
	ctx := tenancy.Default(context.Background())
	fwd := syslogfwd.New(syslogfwd.Options{Hostname: "central-1", AppName: "gencore-central", Product: "Central", Logger: slog.New(slog.DiscardHandler)})
	defer fwd.Close()
	srv := New(Options{Backend: st, Forwarder: fwd, Logger: slog.New(slog.DiscardHandler), Version: "test"})
	ts := httptest.NewServer(srv)
	defer ts.Close()
	_, admin, _ := st.CreateToken(provCtx, "admin", "admin", "test", 0)
	_, aud, _ := st.CreateToken(provCtx, "aud", "auditor", "test", 0)
	_, _ = st.AppendAudit(ctx, store.AuditEntry{Actor: "=cmd|' /C calc'!A0", Method: "user", Action: "devices.update", Target: "d1", Result: "success", Status: 200})
	_, _ = st.AppendAudit(ctx, store.AuditEntry{Actor: "mallory", Method: "token", Action: "tokens.list", Result: "denied", Status: 403})

	get := func(token, path string) (int, string, http.Header) {
		req, _ := http.NewRequest("GET", ts.URL+path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b), resp.Header
	}

	if code, body, _ := get(aud, "/api/v1/audit?result=denied"); code != 200 || !strings.Contains(body, "mallory") || strings.Contains(body, "devices.update") {
		t.Fatalf("filtered list: %d %s", code, body)
	}
	if code, body, _ := get(aud, "/api/v1/audit?action=devices."); code != 200 || strings.Contains(body, "tokens.list") || !strings.Contains(body, "devices.update") {
		t.Fatalf("action prefix: %d %s", code, body)
	}
	if code, _, _ := get(aud, "/api/v1/audit?from=yesterday"); code != 400 {
		t.Fatalf("bad from: %d", code)
	}

	code, body, hdr := get(aud, "/api/v1/audit/export")
	if code != 200 || !strings.HasPrefix(hdr.Get("Content-Type"), "text/csv") || !strings.Contains(hdr.Get("Content-Disposition"), "attachment") {
		t.Fatalf("csv export: %d %v", code, hdr)
	}
	recs, err := csv.NewReader(strings.NewReader(body)).ReadAll()
	if err != nil || len(recs) < 3 || recs[0][0] != "seq" || recs[1][2] != `'=cmd|' /C calc'!A0` || len(recs[1][11]) != 64 {
		t.Fatalf("csv rows: %v %v", recs, err)
	}
	code, body, _ = get(aud, "/api/v1/audit/export?format=ndjson&actor=mallory")
	lines := strings.Split(strings.TrimSpace(body), "\n")
	var e store.AuditEntry
	if code != 200 || len(lines) != 1 || json.Unmarshal([]byte(lines[0]), &e) != nil || e.Actor != "mallory" || e.Hash == "" {
		t.Fatalf("ndjson export: %d %q", code, body)
	}

	var c store.Compliance
	code, body, _ = get(aud, "/api/v1/compliance")
	if code != 200 || json.Unmarshal([]byte(body), &c) != nil || c.Denied30d != 1 || c.TokensNoExpiry != 2 || c.AuditEntries < 2 {
		t.Fatalf("compliance: %d %s", code, body)
	}

	// SIEM forwarding: invalid targets are refused; a valid UDP target receives later entries.
	put := func(body string) int {
		req, _ := http.NewRequest("PUT", ts.URL+"/api/v1/settings/audit-forwarding", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+admin)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := put(`{"targets":[{"address":"nohost","protocol":"udp"}]}`); code != 422 {
		t.Fatalf("bad target: %d", code)
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	if code := put(`{"targets":[{"address":"` + pc.LocalAddr().String() + `","protocol":"udp","format":"json"}]}`); code != 200 {
		t.Fatalf("set targets: %d", code)
	}
	// The PUT itself is audited after it took effect, so its own entry is forwarded.
	buf := make([]byte, 4096)
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("no forwarded entry: %v", err)
	}
	var msg map[string]any
	if err := json.Unmarshal(buf[:n], &msg); err != nil || msg["app"] != "gencore-central" || msg["id"] != "settings.audit_forwarding_put" || msg["kind"] != "audit" {
		t.Fatalf("forwarded: %s %v", buf[:n], err)
	}
	if code, body, _ := get(admin, "/api/v1/settings/audit-forwarding"); code != 200 || !strings.Contains(body, pc.LocalAddr().String()) {
		t.Fatalf("get targets: %d %s", code, body)
	}
	if err := srv.LoadAuditForwarding(ctx, "central-1"); err != nil {
		t.Fatal(err)
	}
}
