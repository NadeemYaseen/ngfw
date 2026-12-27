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

func TestRefreshRulesets(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	online, err := metadata.KeyFromPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	repo := t.TempDir() + "/repo"
	if _, err := tufrepo.Init(repo, tufrepo.InitOptions{Online: online}); err != nil {
		t.Fatal(err)
	}
	var body atomic.Value
	body.Store([]byte("alert tcp any any -> any any (msg:\"a\"; sid:1000001; rev:1;)\n"))
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/local.rules":
			_, _ = w.Write(body.Load().([]byte))
		case "/html":
			_, _ = w.Write([]byte("<html>maintenance</html>"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	now := time.Date(2026, 12, 24, 4, 0, 0, 0, time.UTC)
	feeds := []feedSource{{name: "local", url: srv.URL + "/local.rules"}}
	var out bytes.Buffer
	if err := refreshRulesets(ctx, repo, feeds, srv.Client(), now, 72*time.Hour, &out); err != nil {
		t.Fatal(err, out.String())
	}
	r, _ := tufrepo.Open(repo)
	if _, ok := r.Delegated[tufrepo.ClassRulesets].Signed.Targets["rulesets/local.rules"]; !ok || !strings.Contains(out.String(), "local: signed version 2026.12.24.0400 (1 rules)") {
		t.Fatalf("not signed: %s", out.String())
	}
	// Unchanged; a page that is not rules keeps the last signed copy and fails.
	out.Reset()
	err = refreshRulesets(ctx, repo, append(feeds, feedSource{name: "et", url: srv.URL + "/html"}), srv.Client(), now.Add(time.Hour), 72*time.Hour, &out)
	if err == nil || !strings.Contains(out.String(), "local: unchanged") || !strings.Contains(out.String(), "et: kept the last signed ruleset") {
		t.Fatalf("second run: %v\n%s", err, out.String())
	}
	// Now an archive: the .rules target goes, the .tar.gz one comes.
	body.Store(tarGzFile(t, "rules/emerging-malware.rules", "alert tcp any any -> any any (msg:\"b\"; sid:2000001; rev:1;)\n"))
	out.Reset()
	if err := refreshRulesets(ctx, repo, feeds, srv.Client(), now.Add(2*time.Hour), 72*time.Hour, &out); err != nil {
		t.Fatal(err, out.String())
	}
	r, _ = tufrepo.Open(repo)
	targets := r.Delegated[tufrepo.ClassRulesets].Signed.Targets
	if _, ok := targets["rulesets/local.tar.gz"]; !ok || len(targets) != 1 {
		t.Fatalf("targets after the switch: %v", targets)
	}
}

func tarGzFile(t *testing.T, name, body string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte(body))
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}
