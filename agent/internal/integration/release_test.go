package integration

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"

	"github.com/gencore/ngfw/agent/internal/central"
	"github.com/gencore/ngfw/agent/internal/updater"
	"github.com/gencore/ngfw/pkg/enroll"
	"github.com/gencore/ngfw/pkg/tufrepo"
)

// TestReleaseRolloutEndToEnd: the release team signs a GeoIP target offline, Central verifies and
// serves it, a rollout offers it, and a real enrolled agent verifies it against its own TUF root
// over the device channel and installs it (CEN-05, AGT-08).
func TestReleaseRolloutEndToEnd(t *testing.T) {
	tmp := t.TempDir()
	keyFile := filepath.Join(tmp, "secrets.key")
	if err := os.WriteFile(keyFile, []byte(strings.Repeat("ab", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	c, devAddr, caFP := startCentral(t, "GENCORE_CENTRAL_SECRETS_KEY_FILE="+keyFile, "GENCORE_CENTRAL_RELEASE_DIR="+filepath.Join(tmp, "release"), "GENCORE_CENTRAL_ROLLOUT_INTERVAL=1s")
	ctx := context.Background()
	quiet := slog.New(slog.DiscardHandler)

	// Central's online key → the release team's root.
	var online metadata.Key
	if err := json.Unmarshal([]byte(c.run(t, "init-release")), &online); err != nil {
		t.Fatal(err)
	}
	repo, err := tufrepo.Init(filepath.Join(tmp, "repo"), tufrepo.InitOptions{Online: &online})
	if err != nil {
		t.Fatal(err)
	}
	root1, _ := repo.Root().ToBytes(false)
	if code := c.call(t, "POST", "/api/v1/releases/root", `{"root":"`+base64.StdEncoding.EncodeToString(root1)+`"}`, nil); code != 204 {
		t.Fatalf("install root: %d", code)
	}

	// Sign a GeoIP file, upload metadata and the artefact.
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write([]byte("1.0.0.0,1.0.0.255,AU\n8.8.8.0,8.8.8.255,US\n"))
	_ = zw.Close()
	target := "geoip/dbip-country-lite.csv.gz"
	if _, err := repo.AddTarget(target, gz.Bytes(), tufrepo.Custom{Class: "geoip", Version: "2026.11", Channel: "stable"}); err != nil {
		t.Fatal(err)
	}
	files, _ := repo.Files()
	body, _ := json.Marshal(map[string]any{"files": files})
	var acc struct{ Accepted []struct{ Role string } }
	if code := c.call(t, "POST", "/api/v1/releases/metadata", string(body), &acc); code != 200 || len(acc.Accepted) != 5 {
		t.Fatalf("upload metadata: %d %+v", code, acc)
	}
	// Signed metadata altered in transit (a bigger length for the GeoIP file) is refused by
	// Central's own verification, even when uploaded by an admin.
	tampered := append([]tufrepo.File(nil), files...)
	last := tampered[len(tampered)-1]
	if last.Role != "geoip" {
		t.Fatalf("last file is %s", last.Role)
	}
	last.Data = bytes.Replace(last.Data, []byte(fmt.Sprintf(`"length":%d`, gz.Len())), []byte(fmt.Sprintf(`"length":%d`, gz.Len()+1)), 1)
	last.Data = bytes.Replace(last.Data, []byte(fmt.Sprintf(`"version":%d`, last.Version)), []byte(fmt.Sprintf(`"version":%d`, last.Version+1)), 1)
	last.Version++
	tampered[len(tampered)-1] = last
	tb, _ := json.Marshal(map[string]any{"files": tampered})
	var problem struct{ Code, Detail string }
	if code := c.call(t, "POST", "/api/v1/releases/metadata", string(tb), &problem); code != 422 || problem.Code != "release.rejected" || !strings.Contains(problem.Detail, "not signed") {
		t.Fatalf("tampered metadata: %d %+v", code, problem)
	}
	sum := sha256.Sum256(gz.Bytes())
	if code := c.call(t, "PUT", "/api/v1/releases/blobs/"+hex.EncodeToString(sum[:]), gz.String(), nil); code != 200 {
		t.Fatalf("upload blob: %d", code)
	}
	var targets []struct {
		Path      string
		Available bool
	}
	c.call(t, "GET", "/api/v1/releases/targets", "", &targets)
	if len(targets) != 1 || !targets[0].Available {
		t.Fatalf("targets = %+v", targets)
	}

	// Enrol a device and give it the image's seed root.
	var tok struct{ Secret string }
	c.call(t, "POST", "/api/v1/enrollment-tokens", `{"name":"auto","ttl_hours":1,"auto_approve":true}`, &tok)
	dataDir := t.TempDir()
	deviceID := "6f1c2a3e-1b2c-4d5e-8f90-0000000000bb"
	if err := central.Enroll(ctx, central.EnrollOptions{DataDir: dataDir, URL: "https://" + devAddr, Token: tok.Secret, CAFingerprint: caFP, DeviceID: deviceID, Name: "edge-2", Logger: quiet}); err != nil {
		t.Fatal(err)
	}
	cl, err := central.Open(dataDir, quiet)
	if err != nil {
		t.Fatal(err)
	}
	seed := filepath.Join(tmp, "seed-root.json")
	_ = os.WriteFile(seed, root1, 0o644)
	live := filepath.Join(tmp, "geoip", "dbip-country-lite.csv.gz")
	metaURL, targetsURL := cl.TUFURLs()
	u, err := updater.New(updater.Options{Dir: filepath.Join(dataDir, "updater"), SeedRoot: seed, MetadataURL: metaURL, TargetsURL: targetsURL,
		HTTP: cl.TransferClient(), AgentVersion: "e2e", Report: cl.ReportUpdate, Log: quiet,
		Installers: map[string]updater.Installer{"geoip": updater.GeoIP{Country: live}}})
	if err != nil {
		t.Fatal(err)
	}

	// No rollout → no offer.
	hb := func() enroll.HeartbeatReply {
		r, err := cl.Heartbeat(ctx, enroll.Heartbeat{AgentVersion: "e2e", Healthy: true, Installed: u.Installed()})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := hb(); len(r.Updates) != 0 {
		t.Fatalf("offer without a rollout: %+v", r.Updates)
	}
	var ro struct{ ID string }
	if code := c.call(t, "POST", "/api/v1/rollouts", `{"name":"geoip nov","target":"`+target+`","stages":[{"percent":100}]}`, &ro); code != 201 {
		t.Fatalf("create rollout: %d", code)
	}
	r := hb()
	if len(r.Updates) != 1 || r.Updates[0].Target != target || r.Updates[0].RolloutID != ro.ID {
		t.Fatalf("offers = %+v", r.Updates)
	}
	if st := u.Apply(ctx, r.Updates[0]); st.State != enroll.UpdateInstalled {
		t.Fatalf("apply = %+v", st)
	}
	if b, _ := os.ReadFile(live); !bytes.Equal(b, gz.Bytes()) {
		t.Fatal("GeoIP file not installed")
	}

	// Central sees the result and stops offering; the heartbeat carries the installed version.
	if r := hb(); len(r.Updates) != 0 {
		t.Fatalf("still offered after install: %+v", r.Updates)
	}
	var detail struct {
		Summary struct{ Installed, InStage int }
		Devices []struct{ State, Version string }
	}
	c.call(t, "GET", "/api/v1/rollouts/"+ro.ID, "", &detail)
	if detail.Summary.Installed != 1 || len(detail.Devices) != 1 || detail.Devices[0].Version != "2026.11" {
		t.Fatalf("rollout detail = %+v", detail)
	}
	var dev struct{ Installed map[string]string }
	c.call(t, "GET", "/api/v1/devices/"+deviceID, "", &dev)
	if dev.Installed["geoip"] != "2026.11" {
		t.Fatalf("device installed = %v", dev.Installed)
	}

	// The rollout completes on the leader's next evaluation.
	deadline := time.Now().Add(30 * time.Second)
	for {
		var st struct{ Status string }
		c.call(t, "GET", "/api/v1/rollouts/"+ro.ID, "", &st)
		if st.Status == "completed" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("rollout status %q", st.Status)
		}
		time.Sleep(500 * time.Millisecond)
	}
}
