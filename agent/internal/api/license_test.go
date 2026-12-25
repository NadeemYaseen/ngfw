package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/licensing"
	"github.com/gencore/ngfw/pkg/license"
)

func TestLicenseAPI(t *testing.T) {
	env := newEnv(t, true)
	admin := env.login("admin", adminPW)
	op := env.login("op", opPW)
	aud := env.login("aud", audPW)

	// Without a manager: 503.
	aud.expect(http.MethodGet, "/api/v1/system/license", nil, 503)

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	m, err := licensing.Open(licensing.Options{Dir: t.TempDir(), Keys: license.Keyring{{ID: license.KeyID(pub), Public: pub}},
		DeviceID: "6f1c2a3e-1b2c-4d5e-8f90-123456789abc", Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	env.srv.opts.License = m

	st := decode[licensing.Status](t, aud.expect(http.MethodGet, "/api/v1/system/license", nil, 200))
	if st.State != license.StateUnlicensed || st.Enforced || len(st.Entitlements) == 0 {
		t.Fatalf("unlicensed: %+v", st)
	}

	now := time.Now().UTC()
	file, err := license.Sign(priv, license.Payload{ID: "GC-API-1", Customer: "Example", Kind: license.KindAppliance, Tier: license.TierVirtual,
		Appliances: 1, Features: license.Features, IssuedAt: now, NotBefore: now.Add(-time.Hour), ExpiresAt: now.AddDate(0, 0, 20), GraceDays: 30})
	if err != nil {
		t.Fatal(err)
	}
	// Only admins install; operators and auditors read.
	op.expect(http.MethodPut, "/api/v1/system/license", LicenseInstallRequest{License: string(file)}, 403)
	if body := admin.expect(http.MethodPut, "/api/v1/system/license", LicenseInstallRequest{License: "{}"}, 422); errCode(t, body) != "license.format" {
		t.Fatalf("garbage: %s", body)
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	foreign, _ := license.Sign(other, license.Payload{ID: "GC-X", Customer: "X", Kind: license.KindAppliance, Tier: license.TierEdge,
		Appliances: 1, IssuedAt: now, NotBefore: now, ExpiresAt: now.AddDate(1, 0, 0)})
	if body := admin.expect(http.MethodPut, "/api/v1/system/license", LicenseInstallRequest{License: string(foreign)}, 422); errCode(t, body) != "license.signature" {
		t.Fatalf("foreign key: %s", body)
	}
	st = decode[licensing.Status](t, admin.expect(http.MethodPut, "/api/v1/system/license", LicenseInstallRequest{License: string(file)}, 200))
	if st.State != license.StateExpiring || st.Source != licensing.SourceLocal || st.License == nil || st.License.ID != "GC-API-1" || *st.DaysLeft != 19 || len(st.Warnings) == 0 {
		t.Fatalf("installed: %+v", st)
	}
	if st := decode[licensing.Status](t, aud.expect(http.MethodGet, "/api/v1/system/license", nil, 200)); !st.Enforced {
		t.Fatalf("read back: %+v", st)
	}

	// Audited with the licence id.
	entries, err := env.audit.Tail(20, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range entries {
		if e.Action == "system.license_install" && e.Result == "success" && string(e.Detail) != "" {
			found = true
		}
	}
	if !found {
		t.Fatalf("install not audited: %+v", entries)
	}

	op.expect(http.MethodDelete, "/api/v1/system/license", nil, 403)
	admin.expect(http.MethodDelete, "/api/v1/system/license", nil, 200)
	if body := admin.expect(http.MethodDelete, "/api/v1/system/license", nil, 404); errCode(t, body) != "license.none" {
		t.Fatalf("second remove: %s", body)
	}
}
