package release

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gencore/ngfw/central/internal/tenancy"
	"github.com/gencore/ngfw/pkg/tufrepo"
)

// ADR-0085: the export is a static mirror a plain file server serves and a TUF client verifies.
func TestExportMirror(t *testing.T) {
	f := newFixture(t)
	ctx := tenancy.Default(context.Background())
	dir := t.TempDir()
	art := []byte("geoip data")
	sum := sha256.Sum256(art)
	p := "geoip/country-2026.12.1.mmdb"
	if _, err := f.Repo.AddTarget(p, art, tufrepo.Custom{Class: "geoip", Version: "2026.12.1", Channel: "stable"}); err != nil {
		t.Fatal(err)
	}
	unuploaded := "geoip/asn-2026.12.1.mmdb"
	if _, err := f.Repo.AddTarget(unuploaded, []byte("asn"), tufrepo.Custom{Class: "geoip", Version: "2026.12.1", Channel: "stable"}); err != nil {
		t.Fatal(err)
	}
	f.publish(t)
	if _, err := f.Svc.PutBlob(hex.EncodeToString(sum[:]), bytes.NewReader(art)); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(dir, "targets", "geoip", "0000.old.mmdb")
	_ = os.MkdirAll(filepath.Dir(stale), 0o755)
	_ = os.WriteFile(stale, []byte("old"), 0o644)

	rep, err := f.Svc.ExportMirror(ctx, dir, true)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Targets != 1 || rep.Removed != 1 || rep.Metadata != 8 { // root, 4 classes, targets, snapshot, timestamp
		t.Fatalf("report %+v", rep)
	}
	if fi, err := os.Stat(filepath.Join(dir, "targets", "geoip", hex.EncodeToString(sum[:])+".country-2026.12.1.mmdb")); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("copied target: %v %v", fi, err)
	}
	// Unchanged: nothing rewritten.
	if rep, _ := f.Svc.ExportMirror(ctx, dir, true); rep.Metadata != 0 || rep.Targets != 1 {
		t.Fatalf("second export %+v", rep)
	}

	srv := httptest.NewServer(http.FileServer(http.Dir(dir)))
	defer srv.Close()
	root, _ := f.Repo.Root().ToBytes(false)
	u := tufClient(t, srv.URL, root, f.Now.Add(time.Minute))
	if err := u.Refresh(); err != nil {
		t.Fatal(err)
	}
	tf, err := u.GetTargetInfo(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, got, err := u.DownloadTarget(tf, "", ""); err != nil || !bytes.Equal(got, art) {
		t.Fatalf("download: %v", err)
	}
	tf, err = u.GetTargetInfo(unuploaded)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := u.DownloadTarget(tf, "", ""); err == nil {
		t.Fatal("a target without its artefact was exported")
	}
}
