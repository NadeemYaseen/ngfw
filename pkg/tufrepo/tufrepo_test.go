package tufrepo

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/config"
	"github.com/theupdateframework/go-tuf/v2/metadata/updater"
)

var t0 = time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)

// mirror is a minimal Central stand-in: it holds what Trusted accepted, signs snapshot and
// timestamp with the online key and serves consistent-snapshot paths.
type mirror struct {
	mu      sync.Mutex
	trusted *Trusted
	online  *Key
	files   map[string][]byte // served path → bytes
	blobs   map[string][]byte // target path → content
	snapV   int64
	tsV     int64
}

func newMirror(t *testing.T, r *Repo, online *Key) *mirror {
	t.Helper()
	root, err := r.Roots[0].ToBytes(false)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := NewTrusted(root, t0)
	if err != nil {
		t.Fatal(err)
	}
	m := &mirror{trusted: tr, online: online, files: map[string][]byte{}, blobs: map[string][]byte{}}
	m.files["1.root.json"] = root
	return m
}

func (m *mirror) publish(t *testing.T, r *Repo, now time.Time) {
	t.Helper()
	files, err := r.Files()
	if err != nil {
		t.Fatal(err)
	}
	if err := m.apply(files, now); err != nil {
		t.Fatal(err)
	}
}

func (m *mirror) apply(files []File, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	next, changed, err := m.trusted.Apply(files, now)
	if err != nil {
		return err
	}
	m.trusted = next
	for _, a := range changed {
		name := a.Role + ".json"
		m.files[itoa(a.Version)+"."+name] = a.Data
	}
	roles := map[string]int64{RoleTargets: next.Version(RoleTargets)}
	for _, c := range Classes {
		roles[c] = next.Version(c)
	}
	m.snapV++
	snap, err := SignSnapshot(m.snapV, now.Add(Expiry[RoleSnapshot]), roles, m.online)
	if err != nil {
		return err
	}
	m.files[itoa(m.snapV)+".snapshot.json"] = snap
	m.tsV++
	ts, err := SignTimestamp(m.tsV, now.Add(Expiry[RoleTimestamp]), snap, m.online)
	if err != nil {
		return err
	}
	m.files["timestamp.json"] = ts
	return nil
}

func itoa(v int64) string { b, _ := json.Marshal(v); return string(b) }

func (m *mirror) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := strings.TrimPrefix(r.URL.Path, "/")
	if tp, ok := strings.CutPrefix(p, "targets/"); ok {
		// <dir>/<sha256>.<name>
		dir, base := filepath.Split(tp)
		_, name, _ := strings.Cut(base, ".")
		if b, ok := m.blobs[dir+name]; ok {
			_, _ = w.Write(b)
			return
		}
		http.NotFound(w, r)
		return
	}
	if b, ok := m.files[strings.TrimPrefix(p, "metadata/")]; ok {
		_, _ = w.Write(b)
		return
	}
	http.NotFound(w, r)
}

func newRepo(t *testing.T) (*Repo, *Key) {
	t.Helper()
	online, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	r, err := Init(filepath.Join(t.TempDir(), "repo"), InitOptions{Online: online.Public(), Now: func() time.Time { return t0 }})
	if err != nil {
		t.Fatal(err)
	}
	return r, online
}

func client(t *testing.T, srv *httptest.Server, root []byte, now time.Time) *updater.Updater {
	t.Helper()
	cfg, err := config.New(srv.URL+"/metadata", root)
	if err != nil {
		t.Fatal(err)
	}
	cfg.RemoteTargetsURL = srv.URL + "/targets"
	cfg.LocalMetadataDir = filepath.Join(t.TempDir(), "meta")
	cfg.LocalTargetsDir = filepath.Join(t.TempDir(), "targets")
	cfg.PrefixTargetsWithHash = true
	if err := cfg.EnsurePathsExist(); err != nil {
		t.Fatal(err)
	}
	u, err := updater.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	u.UnsafeSetRefTime(now)
	return u
}

var geo = Custom{Class: ClassGeoIP, Version: "2026.11", Channel: ChannelStable}

func TestEndToEndWithTUFClient(t *testing.T) {
	r, online := newRepo(t)
	m := newMirror(t, r, online)
	data := []byte("1.0.0.0,1.0.0.255,AU\n")
	if _, err := r.AddTarget("geoip/dbip-country-lite.csv", data, geo); err != nil {
		t.Fatal(err)
	}
	osC := Custom{Class: ClassOS, Version: "2026.12.0", Compatible: []string{"gencore-edge"}, Channel: ChannelStable, Reboot: true}
	osData := []byte("raucb")
	if _, err := r.AddTarget("os/edge/gencoreos-2026.12.0.raucb", osData, osC); err != nil {
		t.Fatal(err)
	}
	m.publish(t, r, t0)
	m.blobs["geoip/dbip-country-lite.csv"] = data
	m.blobs["os/edge/gencoreos-2026.12.0.raucb"] = osData
	srv := httptest.NewServer(m)
	defer srv.Close()

	u := client(t, srv, m.files["1.root.json"], t0.Add(time.Hour))
	if err := u.Refresh(); err != nil {
		t.Fatal(err)
	}
	tf, err := u.GetTargetInfo("os/edge/gencoreos-2026.12.0.raucb")
	if err != nil {
		t.Fatal(err)
	}
	c, err := CustomOf(tf)
	if err != nil || c.Version != "2026.12.0" || !c.Reboot || c.Compatible[0] != "gencore-edge" {
		t.Fatalf("custom = %+v %v", c, err)
	}
	_, got, err := u.DownloadTarget(tf, "", "")
	if err != nil || string(got) != "raucb" {
		t.Fatalf("download = %q %v", got, err)
	}

	// Tampered artefact on the mirror: TUF refuses it.
	m.blobs["os/edge/gencoreos-2026.12.0.raucb"] = []byte("evil!")
	if _, _, err := client(t, srv, m.files["1.root.json"], t0.Add(time.Hour)).DownloadTarget(tf, "", ""); err == nil {
		t.Fatal("tampered target accepted")
	}

	// Expired timestamp (Central offline for more than a day): refresh fails.
	if err := client(t, srv, m.files["1.root.json"], t0.Add(25*time.Hour)).Refresh(); err == nil {
		t.Fatal("expired timestamp accepted")
	}
}

func TestOnlineKeyRotationReachesClients(t *testing.T) {
	r, online := newRepo(t)
	m := newMirror(t, r, online)
	m.publish(t, r, t0)
	srv := httptest.NewServer(m)
	defer srv.Close()
	first := m.files["1.root.json"]

	newOnline, _ := GenerateKey()
	if err := r.RotateOnline(newOnline.Public()); err != nil {
		t.Fatal(err)
	}
	m.online = newOnline
	m.publish(t, r, t0.Add(time.Minute))
	if m.trusted.Root.Signed.Version != 2 {
		t.Fatalf("root version %d", m.trusted.Root.Signed.Version)
	}
	u := client(t, srv, first, t0.Add(time.Hour))
	if err := u.Refresh(); err != nil {
		t.Fatalf("client could not follow the root chain: %v", err)
	}
	if v := u.GetTrustedMetadataSet().Root.Signed.Version; v != 2 {
		t.Fatalf("client root version %d", v)
	}
}

func TestTrustedRejects(t *testing.T) {
	r, online := newRepo(t)
	m := newMirror(t, r, online)
	m.publish(t, r, t0)

	// A feeds file signed with the rulesets key.
	rk, err := FileKeys{Dir: filepath.Join(r.Dir, "keys")}.Signer(ClassRulesets)
	if err != nil {
		t.Fatal(err)
	}
	feeds := r.Delegated[ClassFeeds]
	tf, _ := metadata.TargetFile().FromBytes("feeds/tor-exits.txt", []byte("x"), "sha256")
	tf.Custom = Custom{Class: ClassFeeds, Version: "1", Channel: ChannelStable}.RawCustom()
	feeds.Signed.Targets["feeds/tor-exits.txt"] = tf
	feeds.Signed.Version++
	feeds.ClearSignatures()
	if _, err := feeds.Sign(rk); err != nil {
		t.Fatal(err)
	}
	b, _ := feeds.ToBytes(false)
	if err := m.apply([]File{{ClassFeeds, feeds.Signed.Version, b}}, t0); !errors.Is(err, ErrRejected) {
		t.Fatalf("feeds signed by the rulesets key: %v", err)
	}

	// An os target placed in the geoip delegation.
	r2, online2 := newRepo(t)
	m2 := newMirror(t, r2, online2)
	gd := r2.Delegated[ClassGeoIP]
	tf2, _ := metadata.TargetFile().FromBytes("os/edge/x.raucb", []byte("x"), "sha256")
	tf2.Custom = Custom{Class: ClassOS, Version: "1", Compatible: []string{"gencore-edge"}, Channel: ChannelStable}.RawCustom()
	gd.Signed.Targets["os/edge/x.raucb"] = tf2
	if err := r2.Resign(ClassGeoIP); err != nil {
		t.Fatal(err)
	}
	files, _ := r2.Files()
	if err := m2.apply(files, t0); !errors.Is(err, ErrRejected) {
		t.Fatalf("cross-class target: %v", err)
	}

	// Rollback: an older geoip version after a newer one.
	r3, online3 := newRepo(t)
	m3 := newMirror(t, r3, online3)
	old, _ := r3.Files()
	if _, err := r3.AddTarget("geoip/a.csv", []byte("a"), geo); err != nil {
		t.Fatal(err)
	}
	m3.publish(t, r3, t0)
	if err := m3.apply(old[len(old)-1:], t0); !errors.Is(err, ErrRejected) {
		t.Fatalf("rollback: %v", err)
	}

	// Expired delegation.
	r4, online4 := newRepo(t)
	m4 := newMirror(t, r4, online4)
	r4.Now = func() time.Time { return t0.Add(-60 * 24 * time.Hour) }
	if err := r4.Resign(ClassOS); err != nil {
		t.Fatal(err)
	}
	f4, _ := r4.Files()
	if err := m4.apply(f4, t0); !errors.Is(err, ErrRejected) {
		t.Fatalf("expired delegation: %v", err)
	}

	// Re-uploading the same repository is a no-op, not a rollback.
	onDisk, err := Open(r.Dir)
	if err != nil {
		t.Fatal(err)
	}
	files1, _ := onDisk.Files()
	if err := m.apply(files1, t0); err != nil {
		t.Fatalf("idempotent re-upload: %v", err)
	}

	// A root signed by only one of three keys (threshold 2).
	r5, online5 := newRepo(t)
	m5 := newMirror(t, r5, online5)
	if err := r5.RotateOnline(online5.Public()); err != nil {
		t.Fatal(err)
	}
	root2 := r5.Root()
	root2.Signatures = root2.Signatures[:1]
	b5, _ := root2.ToBytes(false)
	if err := m5.apply([]File{{RoleRoot, 2, b5}}, t0); !errors.Is(err, ErrRejected) {
		t.Fatalf("under-signed root: %v", err)
	}
}

func TestCustomAndVersions(t *testing.T) {
	for _, tc := range []struct {
		path string
		c    Custom
		ok   bool
	}{
		{"os/edge/a.raucb", Custom{Class: "os", Version: "1.2.3", Compatible: []string{"gencore-edge"}, Channel: "stable"}, true},
		{"os/edge/a.raucb", Custom{Class: "os", Version: "1.2.3", Channel: "stable"}, false}, // no compatible
		{"os/edge/a.raucb", Custom{Class: "geoip", Version: "1", Channel: "stable"}, false},
		{"geoip/a", Custom{Class: "geoip", Version: "1.x", Channel: "stable"}, false},
		{"geoip/a", Custom{Class: "geoip", Version: "1", Channel: "nightly"}, false},
		{"geoip/../os/a", Custom{Class: "geoip", Version: "1", Channel: "stable"}, false},
		{"geoip/a/b/c", Custom{Class: "geoip", Version: "1", Channel: "stable"}, false}, // too deep for the delegation patterns
		{"other/a", Custom{Class: "other", Version: "1", Channel: "stable"}, false},
	} {
		if err := tc.c.Validate(tc.path); (err == nil) != tc.ok {
			t.Errorf("%s %+v: %v", tc.path, tc.c, err)
		}
	}
	for _, tc := range []struct {
		a, b string
		want int
	}{{"1.2", "1.2.0", 0}, {"1.10", "1.9", 1}, {"2026.11", "2026.12.0", -1}, {"3", "2.99.99", 1}} {
		if got, err := CompareVersions(tc.a, tc.b); err != nil || got != tc.want {
			t.Errorf("compare %s %s = %d %v", tc.a, tc.b, got, err)
		}
	}
	if _, err := CompareVersions("1.2-rc1", "1"); err == nil {
		t.Error("non-numeric version compared")
	}
	for in, want := range map[string]string{"v1.4.2-3-gabc": "1.4.2", "0.3.0": "0.3.0", "dev": "", "ccea843": ""} {
		if got := AgentVersion(in); got != want {
			t.Errorf("AgentVersion(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestKeyRoundTrip(t *testing.T) {
	k, _ := GenerateKey()
	b, err := k.PEM()
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "k")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	k2, err := LoadKey(p)
	if err != nil || k2.ID() != k.ID() {
		t.Fatalf("reload: %v", err)
	}
	k3, err := KeyFromSeed(k.Seed())
	if err != nil || k3.ID() != k.ID() {
		t.Fatalf("seed: %v", err)
	}
}
