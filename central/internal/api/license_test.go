package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/central/internal/ca"
	"github.com/gencore/ngfw/central/internal/pgtest"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/internal/tenancy"
	"github.com/gencore/ngfw/pkg/enroll"
	"github.com/gencore/ngfw/pkg/license"
)

func testCSR(t *testing.T) string {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func issueLicense(t *testing.T, priv ed25519.PrivateKey, mod func(*license.Payload)) string {
	t.Helper()
	now := time.Now().UTC()
	p := license.Payload{ID: "GC-T-1", Customer: "Example", Kind: license.KindAppliance, Tier: license.TierVirtual, Appliances: 1,
		Features: license.Features, IssuedAt: now, NotBefore: now.Add(-time.Hour), ExpiresAt: now.AddDate(1, 0, 0), GraceDays: 30}
	if mod != nil {
		mod(&p)
	}
	b, err := license.Sign(priv, p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func upload(lic string) string {
	b, _ := json.Marshal(LicenseUpload{License: lic})
	return string(b)
}

// Licences are verified on upload, assigned within their seats and bindings, served to the
// device they are assigned to, and Central's fleet licence caps how many appliances it brings
// under management (DOC-04, ADR-0132).
func TestLicensingIntegration(t *testing.T) {
	ctx := tenancy.Default(context.Background())
	pool := pgtest.Migrated(t)
	st := store.New(pool)
	_, admin, _ := st.CreateToken(provCtx, "admin", "admin", "test", 0)
	_, operator, _ := st.CreateToken(provCtx, "op", "operator", "test", 0)
	_, auditor, _ := st.CreateToken(provCtx, "aud", "auditor", "test", 0)
	authority, err := ca.Init(t.TempDir(), "test")
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	keys := license.Keyring{{ID: license.KeyID(pub), Public: pub}}
	srv := New(Options{Backend: st, CA: authority, Logger: slog.New(slog.DiscardHandler), Version: "test", LicenseKeys: keys})
	ts := httptest.NewServer(srv)
	defer ts.Close()
	c := client{t, ts.URL}

	// No fleet licence: not enforced.
	code, ls, _ := c.do(auditor, "GET", "/api/v1/licensing", "")
	if code != 200 || ls["enforced"] != false || ls["state"] != "unlicensed" || ls["capacity"] != nil {
		t.Fatalf("unlicensed: %d %v", code, ls)
	}

	// Upload: admins only; signature, format and payload checked.
	appl := issueLicense(t, priv, nil)
	if code, _, _ := c.do(operator, "POST", "/api/v1/licenses", upload(appl)); code != 403 {
		t.Fatalf("operator upload: %d", code)
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	if code, body, _ := c.do(admin, "POST", "/api/v1/licenses", upload(issueLicense(t, other, nil))); code != 422 || body["code"] != "license.signature" {
		t.Fatalf("foreign key: %d %v", code, body)
	}
	tampered := strings.Replace(appl, `"signature": "`, `"signature": "AA`, 1)
	if code, body, _ := c.do(admin, "POST", "/api/v1/licenses", upload(tampered)); code != 422 {
		t.Fatalf("tampered: %d %v", code, body)
	}
	code, v, _ := c.do(admin, "POST", "/api/v1/licenses", upload(appl))
	if code != 201 || v["id"] != "GC-T-1" || v["status"].(map[string]any)["state"] != "valid" || v["raw"] != nil {
		t.Fatalf("upload: %d %v", code, v)
	}
	// The same file again is fine; another file with the same id is not.
	if code, _, _ := c.do(admin, "POST", "/api/v1/licenses", upload(appl)); code != 201 {
		t.Fatalf("same file again: %d", code)
	}
	if code, _, _ := c.do(admin, "POST", "/api/v1/licenses", upload(issueLicense(t, priv, func(p *license.Payload) { p.Customer = "Other" }))); code != 409 {
		t.Fatalf("same id, other file: %d", code)
	}

	// Two devices; the appliance licence goes to one of them only.
	devA, devB := "6f1c2a3e-1b2c-4d5e-8f90-0000000000a1", "6f1c2a3e-1b2c-4d5e-8f90-0000000000b2"
	for _, d := range []string{devA, devB} {
		if code, body, _ := c.do(operator, "POST", "/api/v1/devices", `{"id":"`+d+`","name":"fw-`+d[len(d)-2:]+`"}`); code != 201 {
			t.Fatalf("create device: %d %v", code, body)
		}
	}
	if code, _, _ := c.do(operator, "PUT", "/api/v1/devices/"+devA+"/license", `{"license_id":"GC-T-1"}`); code != 403 {
		t.Fatalf("operator assign: %d", code)
	}
	if code, body, _ := c.do(admin, "PUT", "/api/v1/devices/"+devA+"/license", `{"license_id":"GC-T-1"}`); code != 200 || body["device_name"] != "fw-a1" {
		t.Fatalf("assign: %d %v", code, body)
	}
	if code, body, _ := c.do(admin, "PUT", "/api/v1/devices/"+devB+"/license", `{"license_id":"GC-T-1"}`); code != 409 || !strings.Contains(body["detail"].(string), "all assigned") {
		t.Fatalf("second device: %d %v", code, body)
	}
	if code, _, _ := c.do(admin, "PUT", "/api/v1/devices/"+devA+"/license", `{"license_id":"GC-NONE"}`); code != 404 {
		t.Fatalf("unknown licence: %d", code)
	}
	// Bound and expired licences.
	c.do(admin, "POST", "/api/v1/licenses", upload(issueLicense(t, priv, func(p *license.Payload) { p.ID, p.DeviceIDs = "GC-BOUND", []string{devA} })))
	if code, _, _ := c.do(admin, "PUT", "/api/v1/devices/"+devB+"/license", `{"license_id":"GC-BOUND"}`); code != 409 {
		t.Fatalf("bound to another: %d", code)
	}
	c.do(admin, "POST", "/api/v1/licenses", upload(issueLicense(t, priv, func(p *license.Payload) {
		p.ID, p.NotBefore, p.ExpiresAt, p.GraceDays = "GC-OLD", p.NotBefore.AddDate(-2, 0, 0), p.NotBefore.AddDate(-1, 0, 0), 10
	})))
	if code, body, _ := c.do(admin, "PUT", "/api/v1/devices/"+devB+"/license", `{"license_id":"GC-OLD"}`); code != 409 || !strings.Contains(body["detail"].(string), "grace period") {
		t.Fatalf("expired: %d %v", code, body)
	}
	_, _, list := c.do(auditor, "GET", "/api/v1/licenses", "")
	states := map[string]string{}
	for _, x := range list {
		m := x.(map[string]any)
		states[m["id"].(string)] = m["status"].(map[string]any)["state"].(string)
	}
	if states["GC-T-1"] != "valid" || states["GC-OLD"] != "expired" || len(states) != 3 {
		t.Fatalf("list: %v", states)
	}
	if _, _, as := c.do(auditor, "GET", "/api/v1/license-assignments", ""); len(as) != 1 {
		t.Fatalf("assignments: %v", as)
	}
	// Assigned: cannot be deleted.
	if code, _, _ := c.do(admin, "DELETE", "/api/v1/licenses/GC-T-1", ""); code != 409 {
		t.Fatalf("delete assigned: %d", code)
	}

	// Device channel: what device A receives is the stored file, and its hash.
	raw, sha, err := st.DeviceLicenseFile(ctx, devA)
	if err != nil || raw != appl || len(sha) != 64 {
		t.Fatalf("device licence: %v %s", err, sha)
	}
	if h, err := srv.licenseHash(ctx, devB); err != nil || h != "" {
		t.Fatalf("unassigned hash: %q %v", h, err)
	}

	// Fleet licence for one appliance: device A enrols with an auto-approving token, device B is
	// then refused (capacity), and re-delivery to A is not.
	c.do(admin, "POST", "/api/v1/licenses", upload(issueLicense(t, priv, func(p *license.Payload) {
		p.ID, p.Kind, p.Appliances = "GC-FLEET", license.KindFleet, 1
	})))
	code, ls, _ = c.do(auditor, "GET", "/api/v1/licensing", "")
	if code != 200 || ls["enforced"] != true || ls["capacity"] != float64(1) || ls["managed"] != float64(0) || ls["state"] != "valid" {
		t.Fatalf("fleet: %v", ls)
	}
	_, tok, err := st.CreateEnrollToken(ctx, "auto", nil, 10, time.Hour, true, "test")
	if err != nil {
		t.Fatal(err)
	}
	enrol := func(dev string) (int, string) {
		b, _ := json.Marshal(enroll.Request{Token: tok, DeviceID: dev, CSR: testCSR(t)})
		rec := httptest.NewRecorder()
		srv.DeviceHandler().ServeHTTP(rec, httptest.NewRequest("POST", enroll.PathEnroll, strings.NewReader(string(b))))
		return rec.Code, rec.Body.String()
	}
	if code, body := enrol(devA); code != 201 {
		t.Fatalf("enrol A: %d %s", code, body)
	}
	if code, body := enrol(devB); code != 403 || !strings.Contains(body, "license.capacity") {
		t.Fatalf("enrol B over capacity: %d %s", code, body)
	}
	if d, _ := st.GetDevice(ctx, devB); d.Status == "active" {
		t.Fatal("refused device became active")
	}
	_, ls, _ = c.do(auditor, "GET", "/api/v1/licensing", "")
	if ls["managed"] != float64(1) || ls["unlicensed"] != float64(0) {
		t.Fatalf("after enrol: %v", ls)
	}
	dl := ls["device_licenses"].(map[string]any)
	if dl["valid"] != float64(1) {
		t.Fatalf("device licence states: %v", dl)
	}

	// Unassign, delete.
	if code, _, _ := c.do(admin, "DELETE", "/api/v1/devices/"+devA+"/license", ""); code != 204 {
		t.Fatalf("unassign: %d", code)
	}
	if code, _, _ := c.do(admin, "DELETE", "/api/v1/devices/"+devA+"/license", ""); code != 404 {
		t.Fatalf("unassign again: %d", code)
	}
	if code, _, _ := c.do(admin, "DELETE", "/api/v1/licenses/GC-T-1", ""); code != 204 {
		t.Fatalf("delete: %d", code)
	}
	if code, _, _ := c.do(admin, "DELETE", "/api/v1/licenses/bad%20id", ""); code != 400 {
		t.Fatalf("bad id: %d", code)
	}

	// Audited.
	_, page, _ := c.do(auditor, "GET", "/api/v1/audit?limit=1000", "")
	seen := map[string]bool{}
	for _, e := range page["entries"].([]any) {
		m := e.(map[string]any)
		seen[m["action"].(string)+"/"+m["result"].(string)] = true
	}
	for _, want := range []string{"licenses.add/success", "licenses.add/failure", "devices.license_assign/success", "devices.license_assign/denied", "licenses.delete/success"} {
		if !seen[want] {
			t.Errorf("audit lacks %s", want)
		}
	}
}
