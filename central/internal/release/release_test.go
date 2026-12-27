package release

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata/config"
	"github.com/theupdateframework/go-tuf/v2/metadata/updater"

	"github.com/gencore/ngfw/central/internal/pgtest"
	"github.com/gencore/ngfw/central/internal/seal"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/internal/tenancy"
	"github.com/gencore/ngfw/pkg/tufrepo"
)

// Fixture is a Central release service with an initialised dev repository.
type Fixture struct {
	Svc  *Service
	Repo *tufrepo.Repo
	Now  time.Time
}

func newFixture(t *testing.T) *Fixture {
	t.Helper()
	ctx := tenancy.Default(context.Background())
	box, _ := seal.New([]byte(strings.Repeat("k", 32)))
	f := &Fixture{Now: time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)}
	f.Svc = &Service{St: store.New(pgtest.Migrated(t)), Box: box, Dir: t.TempDir(), Now: func() time.Time { return f.Now }}
	pub, err := f.Svc.Init(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Svc.Init(ctx); err == nil {
		t.Fatal("second init accepted")
	}
	f.Repo, err = tufrepo.Init(filepath.Join(t.TempDir(), "repo"), tufrepo.InitOptions{Online: pub, Now: func() time.Time { return f.Now }})
	if err != nil {
		t.Fatal(err)
	}
	root, _ := f.Repo.Root().ToBytes(false)
	if err := f.Svc.InstallRoot(ctx, root, "test"); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *Fixture) publish(t *testing.T) []tufrepo.Accepted {
	t.Helper()
	files, err := f.Repo.Files()
	if err != nil {
		t.Fatal(err)
	}
	acc, err := f.Svc.Import(context.Background(), files, "test")
	if err != nil {
		t.Fatal(err)
	}
	return acc
}

func (f *Fixture) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p, ok := strings.CutPrefix(r.URL.Path, "/targets/"); ok {
			fh, n, err := f.Svc.OpenTarget(r.Context(), p)
			if err != nil {
				http.NotFound(w, r)
				return
			}
			defer fh.Close()
			_, _ = io.CopyN(w, fh, n)
			return
		}
		b, err := f.Svc.Metadata(r.Context(), strings.TrimPrefix(r.URL.Path, "/metadata/"))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	})
}

func tufClient(t *testing.T, url string, root []byte, now time.Time) *updater.Updater {
	t.Helper()
	cfg, _ := config.New(url+"/metadata", root)
	cfg.RemoteTargetsURL = url + "/targets"
	cfg.LocalMetadataDir = t.TempDir()
	cfg.LocalTargetsDir = t.TempDir()
	cfg.PrefixTargetsWithHash = true
	u, err := updater.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	u.UnsafeSetRefTime(now)
	return u
}

func TestReleaseServiceServesVerifiableRepository(t *testing.T) {
	f := newFixture(t)
	ctx := tenancy.Default(context.Background())
	art := []byte("gencoreos bundle bytes")
	sum := sha256.Sum256(art)
	path := "os/edge/gencoreos-2026.12.0.raucb"
	if _, err := f.Repo.AddTarget(path, art, tufrepo.Custom{Class: "os", Version: "2026.12.0", Compatible: []string{"gencore-edge"}, Channel: "stable", Reboot: true}); err != nil {
		t.Fatal(err)
	}
	acc := f.publish(t)
	if len(acc) != 5 { // targets + 4 classes (root 1 already installed)
		t.Fatalf("accepted %d documents: %+v", len(acc), acc)
	}
	if again := f.publish(t); len(again) != 0 {
		t.Fatalf("re-upload changed %d documents", len(again))
	}

	tg, err := f.Svc.Target(ctx, path)
	if err != nil || tg.Available || tg.Custom.Version != "2026.12.0" {
		t.Fatalf("target before upload = %+v %v", tg, err)
	}
	if _, err := f.Svc.PutBlob(context.Background(), hex.EncodeToString(sum[:]), bytes.NewReader([]byte("other"))); !errors.Is(err, ErrBlob) {
		t.Fatalf("mismatched blob: %v", err)
	}
	f.Svc.MaxBlob = 4
	if _, err := f.Svc.PutBlob(context.Background(), hex.EncodeToString(sum[:]), bytes.NewReader(art)); !errors.Is(err, ErrBlob) {
		t.Fatalf("oversized blob: %v", err)
	}
	f.Svc.MaxBlob = 0
	if n, err := f.Svc.PutBlob(context.Background(), hex.EncodeToString(sum[:]), bytes.NewReader(art)); err != nil || n != int64(len(art)) {
		t.Fatalf("blob: %d %v", n, err)
	}
	if tg, _ := f.Svc.Target(ctx, path); !tg.Available {
		t.Fatal("target not available after upload")
	}

	srv := httptest.NewServer(f.handler())
	defer srv.Close()
	root, _ := f.Repo.Root().ToBytes(false)
	u := tufClient(t, srv.URL, root, f.Now.Add(time.Minute))
	if err := u.Refresh(); err != nil {
		t.Fatal(err)
	}
	tf, err := u.GetTargetInfo(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, got, err := u.DownloadTarget(tf, "", ""); err != nil || !bytes.Equal(got, art) {
		t.Fatalf("download: %v", err)
	}
	// Unknown hash prefix or unpublished paths are not served.
	if _, _, err := f.Svc.OpenTarget(ctx, "os/edge/"+strings.Repeat("0", 64)+".gencoreos-2026.12.0.raucb"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("wrong hash served: %v", err)
	}

	// Timestamp refresh: not before 6 hours, then a new version; the client still verifies.
	ts1, _ := f.Svc.Metadata(ctx, "timestamp.json")
	f.Now = f.Now.Add(time.Hour)
	if err := f.Svc.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if ts, _ := f.Svc.Metadata(ctx, "timestamp.json"); !bytes.Equal(ts, ts1) {
		t.Fatal("timestamp re-signed too early")
	}
	f.Now = f.Now.Add(6 * time.Hour)
	if err := f.Svc.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if ts, _ := f.Svc.Metadata(ctx, "timestamp.json"); bytes.Equal(ts, ts1) {
		t.Fatal("timestamp not refreshed")
	}
	// A day later than the original timestamp the client still refreshes thanks to the re-sign.
	if err := tufClient(t, srv.URL, root, f.Now.Add(20*time.Hour)).Refresh(); err != nil {
		t.Fatalf("refreshed timestamp: %v", err)
	}

	st, err := f.Svc.Status(ctx)
	if err != nil || !st.Configured || len(st.Roles) != 8 {
		t.Fatalf("status = %+v %v", st, err)
	}
}

func TestReleaseServiceRejects(t *testing.T) {
	f := newFixture(t)
	ctx := tenancy.Default(context.Background())
	f.publish(t)
	root, _ := f.Repo.Root().ToBytes(false)
	if err := f.Svc.InstallRoot(ctx, root, "test"); !errors.Is(err, tufrepo.ErrRejected) {
		t.Fatalf("second root install: %v", err)
	}

	// A root rotation that drops Central's online key is refused: Central could no longer sign.
	other, _ := tufrepo.GenerateKey()
	if err := f.Repo.RotateOnline(other.Public()); err != nil {
		t.Fatal(err)
	}
	files, _ := f.Repo.Files()
	if _, err := f.Svc.Import(ctx, files, "test"); !errors.Is(err, tufrepo.ErrRejected) {
		t.Fatalf("root without the online key: %v", err)
	}
	if v, _ := f.Svc.Metadata(ctx, "2.root.json"); v != nil {
		t.Fatal("rejected root stored")
	}

	// A root that does not name this Central's key cannot be installed on a fresh Central.
	g := newFixture(t)
	foreign, _ := tufrepo.Init(filepath.Join(t.TempDir(), "r"), tufrepo.InitOptions{Online: other.Public()})
	fr, _ := foreign.Root().ToBytes(false)
	g2 := &Service{St: store.New(pgtest.Migrated(t)), Box: g.Svc.Box, Dir: t.TempDir()}
	if _, err := g2.Init(ctx); err != nil {
		t.Fatal(err)
	}
	if err := g2.InstallRoot(ctx, fr, "test"); !errors.Is(err, tufrepo.ErrRejected) {
		t.Fatalf("foreign root: %v", err)
	}
	for _, name := range []string{"snapshot.json", "1.timestamp.json", "../x", "0.root.json", "1.root.json.bak"} {
		if _, err := f.Svc.Metadata(ctx, name); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
