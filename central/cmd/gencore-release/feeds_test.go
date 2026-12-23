package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"

	"github.com/gencore/ngfw/pkg/tufrepo"
)

func TestRefreshFeeds(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	online, err := metadata.KeyFromPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	repo := filepath.Join(t.TempDir(), "repo")
	if _, err := tufrepo.Init(repo, tufrepo.InitOptions{Online: online}); err != nil {
		t.Fatal(err)
	}
	var body atomic.Value
	body.Store("# c2\n198.51.100.7\n198.51.100.6\n")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/down" {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte(body.Load().(string)))
	}))
	defer srv.Close()
	ctx := context.Background()
	now := time.Date(2026, 12, 23, 15, 4, 0, 0, time.UTC)
	feeds := []feedSource{{"c2", srv.URL + "/c2.txt"}}
	var out bytes.Buffer
	if err := refreshFeeds(ctx, repo, feeds, srv.Client(), now, 72*time.Hour, &out); err != nil {
		t.Fatal(err, out.String())
	}
	// Signed as the appliances store it: normalised and merged.
	b, _ := os.ReadFile(filepath.Join(repo, "targets", "feeds", "c2.txt"))
	if string(b) != "198.51.100.6/31\n" || !strings.Contains(out.String(), "c2: signed version 2026.12.23.1504") {
		t.Fatalf("first refresh: %q\n%s", b, out.String())
	}
	r, _ := tufrepo.Open(repo)
	v := r.Delegated[tufrepo.ClassFeeds].Signed.Version
	if _, ok := r.Delegated[tufrepo.ClassFeeds].Signed.Targets["feeds/c2.txt"]; !ok {
		t.Fatal("target not signed")
	}
	// Unchanged: nothing signed.
	out.Reset()
	if err := refreshFeeds(ctx, repo, feeds, srv.Client(), now.Add(time.Hour), 72*time.Hour, &out); err != nil || !strings.Contains(out.String(), "unchanged") {
		t.Fatalf("second refresh: %v %s", err, out.String())
	}
	r, _ = tufrepo.Open(repo)
	if r.Delegated[tufrepo.ClassFeeds].Signed.Version != v {
		t.Fatal("an unchanged feed re-signed the delegation")
	}
	// A broken source keeps the signed list and fails the run; the other feed still updates.
	body.Store("198.51.100.9\n")
	out.Reset()
	err = refreshFeeds(ctx, repo, append(feeds, feedSource{"down", srv.URL + "/down"}), srv.Client(), now.Add(2*time.Hour), 72*time.Hour, &out)
	if err == nil || !strings.Contains(err.Error(), "down") || !strings.Contains(out.String(), "c2: signed version") {
		t.Fatalf("partial failure: %v %s", err, out.String())
	}
	// Near expiry, an unchanged run re-signs the delegation.
	out.Reset()
	r, _ = tufrepo.Open(repo)
	exp := r.Delegated[tufrepo.ClassFeeds].Signed.Expires
	if err := refreshFeeds(ctx, repo, feeds, srv.Client(), exp.Add(-time.Hour), 72*time.Hour, &out); err != nil || !strings.Contains(out.String(), "re-signed") {
		t.Fatalf("near expiry: %v %s", err, out.String())
	}
	var ff feedFlag
	if ff.Set("c2=http://plain") == nil || ff.Set("bad name=https://x") == nil || ff.Set("c2=https://x") != nil {
		t.Fatal("--feed validation")
	}
}
