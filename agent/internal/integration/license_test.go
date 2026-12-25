package integration

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/central"
	"github.com/gencore/ngfw/agent/internal/licensing"
	"github.com/gencore/ngfw/pkg/enroll"
	"github.com/gencore/ngfw/pkg/license"
)

// A fleet licence uploaded to the real Central binary (trusting a development key) is assigned
// to an enrolled appliance, reaches it with the next heartbeat, is verified there with the
// appliance's own keys and entitles its updates; unassigning it removes it (DOC-04, ADR-0132).
func TestLicenseDistributionEndToEnd(t *testing.T) {
	tmp := t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	keysFile := filepath.Join(tmp, "dev.pub")
	if err := os.WriteFile(keysFile, []byte(license.EncodePublicKey(pub)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c, devAddr, caFP := startCentral(t, "GENCORE_CENTRAL_LICENSE_DEV_KEYS_FILE="+keysFile)
	ctx := context.Background()
	quiet := slog.New(slog.DiscardHandler)

	now := time.Now().UTC()
	file, err := license.Sign(priv, license.Payload{ID: "GC-E2E-FLEET", Customer: "Example", Kind: license.KindFleet, Tier: license.TierVirtual,
		Appliances: 2, Features: license.Features, IssuedAt: now, NotBefore: now.Add(-time.Hour), ExpiresAt: now.AddDate(1, 0, 0), GraceDays: 30, Dev: true})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]string{"license": string(file)})
	var view map[string]any
	if code := c.call(t, "POST", "/api/v1/licenses", string(body), &view); code != 201 || view["dev_key"] != true {
		t.Fatalf("upload: %d %v", code, view)
	}

	var tok struct{ Secret string }
	c.call(t, "POST", "/api/v1/enrollment-tokens", `{"name":"auto","ttl_hours":1,"auto_approve":true}`, &tok)
	dataDir := t.TempDir()
	deviceID := "6f1c2a3e-1b2c-4d5e-8f90-0000000000cc"
	if err := central.Enroll(ctx, central.EnrollOptions{DataDir: dataDir, URL: "https://" + devAddr, Token: tok.Secret, CAFingerprint: caFP, DeviceID: deviceID, Name: "edge-lic", Logger: quiet}); err != nil {
		t.Fatal(err)
	}
	cl, err := central.Open(dataDir, quiet)
	if err != nil {
		t.Fatal(err)
	}
	ring, err := license.TrustedKeys(keysFile, true)
	if err != nil {
		t.Fatal(err)
	}
	m, err := licensing.Open(licensing.Options{Dir: t.TempDir(), Keys: ring, DeviceID: deviceID, Log: quiet})
	if err != nil {
		t.Fatal(err)
	}
	cl.SetLicense(m)
	beat := func() {
		t.Helper()
		reply, err := cl.Heartbeat(ctx, enroll.Heartbeat{AgentVersion: "e2e", Healthy: true})
		if err != nil {
			t.Fatal(err)
		}
		if err := cl.SyncLicense(ctx, reply.LicenseHash); err != nil {
			t.Fatalf("sync licence: %v", err)
		}
	}

	beat()
	if m.Effective() != nil {
		t.Fatal("licence before assignment")
	}
	if code := c.call(t, "PUT", "/api/v1/devices/"+deviceID+"/license", `{"license_id":"GC-E2E-FLEET"}`, nil); code != 200 {
		t.Fatalf("assign: %d", code)
	}
	beat()
	st := m.Status()
	if st.Source != licensing.SourceCentral || st.License == nil || st.License.ID != "GC-E2E-FLEET" || !st.License.DevKey || st.State != license.StateValid {
		t.Fatalf("on the appliance: %+v", st)
	}
	if err := m.GateClass("rulesets"); err != nil {
		t.Fatalf("entitled: %v", err)
	}
	var ls map[string]any
	c.call(t, "GET", "/api/v1/licensing", "", &ls)
	if ls["capacity"] != float64(2) || ls["managed"] != float64(1) || ls["unlicensed"] != float64(0) {
		t.Fatalf("central position: %v", ls)
	}

	if code := c.call(t, "DELETE", "/api/v1/devices/"+deviceID+"/license", "", nil); code != 204 {
		t.Fatalf("unassign: %d", code)
	}
	beat()
	if m.Effective() != nil || m.CentralHash() != "" {
		t.Fatalf("still licensed after unassign: %+v", m.Status())
	}
}
