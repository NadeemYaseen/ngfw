package release

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/central/internal/tenancy"
	"github.com/gencore/ngfw/pkg/tufrepo"
)

// ADR-0085: the export is a static mirror a plain file server serves and a TUF client verifies.
func TestExportMirror(t *testing.T) {
	t.Run("directory", func(t *testing.T) { testExportMirror(t, nil) })
	// ADR-0163: the same with artefacts in an S3-compatible store.
	t.Run("s3", func(t *testing.T) {
		srv := httptest.NewServer(&fakeS3{objs: map[string][]byte{}})
		t.Cleanup(srv.Close)
		st, err := NewS3Store(S3Config{Endpoint: srv.URL, Bucket: "artefacts", Region: "us-east-1", AccessKey: "k", SecretKey: "s", SpoolDir: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		testExportMirror(t, st)
	})
	t.Run("s3-live", func(t *testing.T) {
		ep := os.Getenv("GENCORE_S3_TEST_ENDPOINT")
		if ep == "" {
			t.Skip("GENCORE_S3_TEST_ENDPOINT not set")
		}
		st, err := NewS3Store(S3Config{Endpoint: ep, Bucket: os.Getenv("GENCORE_S3_TEST_BUCKET"), Prefix: "mirror-" + strconv.Itoa(os.Getpid()),
			Region: "us-east-1", AccessKey: os.Getenv("GENCORE_S3_TEST_ACCESS_KEY"), SecretKey: os.Getenv("GENCORE_S3_TEST_SECRET_KEY")})
		if err != nil {
			t.Fatal(err)
		}
		testExportMirror(t, st)
	})
}

func testExportMirror(t *testing.T, blobs BlobStore) {
	f := newFixture(t)
	f.Svc.Blobs = blobs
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
	if _, err := f.Svc.PutBlob(context.Background(), hex.EncodeToString(sum[:]), bytes.NewReader(art)); err != nil {
		t.Fatal(err)
	}
	// Served to devices by its consistent-snapshot path.
	rc, n, err := f.Svc.OpenTarget(ctx, "geoip/"+hex.EncodeToString(sum[:])+".country-2026.12.1.mmdb")
	if err != nil || n != int64(len(art)) {
		t.Fatalf("open target: %d %v", n, err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, art) {
		t.Fatalf("target bytes %q", got)
	}
	if _, _, err := f.Svc.OpenTarget(ctx, "geoip/"+strings.Repeat("0", 64)+".country-2026.12.1.mmdb"); err == nil {
		t.Fatal("a wrong hash was served")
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
