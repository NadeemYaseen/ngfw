package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"

	"github.com/gencore/ngfw/pkg/tufrepo"
)

func ut1(t *testing.T, cat string, domains ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	body := []byte(strings.Join(domains, "\n") + "\n")
	_ = tw.WriteHeader(&tar.Header{Name: cat + "/domains", Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
	_, _ = tw.Write(body)
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

func TestRefreshURLCategories(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	online, err := metadata.KeyFromPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	repo := t.TempDir() + "/repo"
	if _, err := tufrepo.Init(repo, tufrepo.InitOptions{Online: online}); err != nil {
		t.Fatal(err)
	}
	var gambling atomic.Value
	gambling.Store(ut1(t, "gambling", "bet.example"))
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/gambling.tar.gz":
			_, _ = w.Write(gambling.Load().([]byte))
		case "/empty.tar.gz":
			_, _ = w.Write(ut1(t, "empty"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	now := time.Date(2026, 12, 24, 3, 0, 0, 0, time.UTC)
	var out bytes.Buffer
	if err := refreshURLCategories(ctx, repo, srv.URL+"/", []string{"gambling"}, srv.Client(), now, 72*time.Hour, &out); err != nil {
		t.Fatal(err, out.String())
	}
	r, _ := tufrepo.Open(repo)
	tf, ok := r.Delegated[tufrepo.ClassFeeds].Signed.Targets["feeds/urlcat/gambling.tar.gz"]
	if !ok || !strings.Contains(out.String(), "gambling: signed version 2026.12.24.0300 (1 domains)") {
		t.Fatalf("not signed: %s", out.String())
	}
	if c, err := tufrepo.CustomOf(tf); err != nil || c.Class != tufrepo.ClassFeeds || c.Version != "2026.12.24.0300" {
		t.Fatalf("custom %+v %v", c, err)
	}
	// Unchanged: nothing signed. A broken or missing list keeps the last signed one and fails.
	out.Reset()
	err = refreshURLCategories(ctx, repo, srv.URL+"/", []string{"gambling", "empty", "missing"}, srv.Client(), now.Add(24*time.Hour), 72*time.Hour, &out)
	if err == nil || !strings.Contains(out.String(), "gambling: unchanged") || !strings.Contains(err.Error(), "2 categor") {
		t.Fatalf("second run: %v\n%s", err, out.String())
	}
	gambling.Store(ut1(t, "gambling", "bet.example", "casino.example"))
	out.Reset()
	if err := refreshURLCategories(ctx, repo, srv.URL+"/", []string{"gambling"}, srv.Client(), now.Add(48*time.Hour), 72*time.Hour, &out); err != nil || !strings.Contains(out.String(), "signed version 2026.12.26.0300 (2 domains)") {
		t.Fatalf("changed list: %v\n%s", err, out.String())
	}
	var c catFlag
	if c.Set("Gambling") == nil || c.Set("a/b") == nil || c.Set("adult,gambling") != nil || len(c) != 2 {
		t.Fatalf("category flag %v", c)
	}
}
