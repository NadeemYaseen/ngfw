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
	feeds := []feedSource{{name: "c2", url: srv.URL + "/c2.txt"}}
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
	err = refreshFeeds(ctx, repo, append(feeds, feedSource{name: "down", url: srv.URL + "/down"}), srv.Client(), now.Add(2*time.Hour), 72*time.Hour, &out)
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

// TestRefreshDomainFeeds (ADR-0148): a domain feed is signed as feeds/domains/<name>.txt, one
// domain per line, sorted and without duplicates, as the appliances' parser reads it.
func TestRefreshDomainFeeds(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	online, err := metadata.KeyFromPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	repo := filepath.Join(t.TempDir(), "repo")
	if _, err := tufrepo.Init(repo, tufrepo.InitOptions{Online: online}); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/empty" {
			_, _ = w.Write([]byte("# nothing\n192.0.2.1\n"))
			return
		}
		_, _ = w.Write([]byte("0.0.0.0 zz.example\n||c2.example^\nc2.example\n"))
	}))
	defer srv.Close()
	var feeds feedFlag
	df := domainFeedFlag{&feeds}
	if df.Set("Bad=https://x") == nil || df.Set("malware=http://x") == nil {
		t.Fatal("--domain-feed validation")
	}
	if err := df.Set("malware=" + srv.URL + "/m.txt"); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	if err := refreshFeeds(context.Background(), repo, feeds, srv.Client(), now, 72*time.Hour, &out); err != nil {
		t.Fatal(err, out.String())
	}
	b, _ := os.ReadFile(filepath.Join(repo, "targets", "feeds", "domains", "malware.txt"))
	if string(b) != "c2.example\nzz.example\n" || !strings.Contains(out.String(), "(2 domains)") {
		t.Fatalf("signed %q\n%s", b, out.String())
	}
	r, _ := tufrepo.Open(repo)
	if _, ok := r.Delegated[tufrepo.ClassFeeds].Signed.Targets["feeds/domains/malware.txt"]; !ok {
		t.Fatal("target not signed")
	}
	// A list without domains is a broken source: refused, not signed empty.
	out.Reset()
	if err := refreshFeeds(context.Background(), repo, []feedSource{{name: "empty", url: srv.URL + "/empty", domain: true}}, srv.Client(), now, 72*time.Hour, &out); err == nil {
		t.Fatalf("empty list signed: %s", out.String())
	}
}

// ENG-05: --tor-exits signs the exit addresses of the newest TorDNSEL list in CollecTor's
// directory, and refuses a stale one.
func TestRefreshTorExits(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	online, err := metadata.KeyFromPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	repo := filepath.Join(t.TempDir(), "repo")
	if _, err := tufrepo.Init(repo, tufrepo.InitOptions{Online: online}); err != nil {
		t.Fatal(err)
	}
	list := func(addr string) string {
		return "@type tordnsel 1.0\nDownloaded 2026-12-29 01:10:00\nExitNode 64D74AAA74F30DC2CFB36343CE5D4451B9A4DBA8\n" +
			"Published 2026-12-28 16:04:42\nLastStatus 2026-12-29 00:00:00\nExitAddress " + addr + " 2026-12-29 00:16:16\n"
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/exit-lists/":
			_, _ = w.Write([]byte(`<a href="?C=N;O=D">Name</a><a href="2026-12-29-00-10-00">2026-12-29-00-10-00</a>
<a href="2026-12-29-01-10-00">2026-12-29-01-10-00</a><a href="2026-12-28-23-10-00">2026-12-28-23-10-00</a>`))
		case "/exit-lists/2026-12-29-01-10-00":
			_, _ = w.Write([]byte(list("171.25.193.25")))
		default:
			_, _ = w.Write([]byte(list("192.0.2.1")))
		}
	}))
	defer srv.Close()
	feeds := []feedSource{{name: "tor-exits", url: srv.URL + "/exit-lists/", tor: true}}
	var out bytes.Buffer
	now := time.Date(2026, 12, 29, 2, 0, 0, 0, time.UTC)
	if err := refreshFeeds(context.Background(), repo, feeds, srv.Client(), now, 72*time.Hour, &out); err != nil {
		t.Fatal(err, out.String())
	}
	if b, _ := os.ReadFile(filepath.Join(repo, "targets", "feeds", "tor-exits.txt")); string(b) != "171.25.193.25/32\n" {
		t.Fatalf("signed %q", b)
	}
	out.Reset()
	err = refreshFeeds(context.Background(), repo, feeds, srv.Client(), now.Add(7*time.Hour), 72*time.Hour, &out)
	if err == nil || !strings.Contains(err.Error(), "older than") {
		t.Fatalf("stale list: %v %s", err, out.String())
	}
	var ff feedFlag
	if (torExitsFlag{&ff}).Set("bad name") == nil || (torExitsFlag{&ff}).Set("tor-exits") != nil || ff[0].url != collectorExitLists || !ff[0].tor {
		t.Fatalf("--tor-exits %+v", ff)
	}
}
