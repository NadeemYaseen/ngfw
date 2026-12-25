package main

import (
	"bytes"
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/central/internal/api"
	"github.com/gencore/ngfw/central/internal/pgtest"
	"github.com/gencore/ngfw/central/internal/release"
	"github.com/gencore/ngfw/central/internal/seal"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/internal/tenancy"
)

func cli(t *testing.T, args ...string) string {
	t.Helper()
	var out, errb bytes.Buffer
	if code := run(args, &out, &errb); code != 0 {
		t.Fatalf("gencore-release %v: exit %d: %s", args, code, errb.String())
	}
	return out.String()
}

// TestPublishToCentral drives the CLI against a real Central API on PostgreSQL.
func TestPublishToCentral(t *testing.T) {
	ctx := context.Background()
	st := store.New(pgtest.Migrated(t))
	box, _ := seal.New([]byte(strings.Repeat("k", 32)))
	rel := &release.Service{St: st, Box: box, Dir: t.TempDir()}
	pub, err := rel.Init(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, token, err := st.CreateToken(tenancy.AllTenants(ctx), "release", "admin", "test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(api.New(api.Options{Backend: st, Seal: box, Release: rel}))
	defer srv.Close()

	dir := t.TempDir()
	keyFile := filepath.Join(dir, "online.json")
	kb, _ := release.KeyJSON(pub)
	_ = os.WriteFile(keyFile, kb, 0o644)
	repo := filepath.Join(dir, "repo")
	cli(t, "init", "--repo", repo, "--online-key", keyFile)
	bundle := filepath.Join(dir, "b.raucb")
	_ = os.WriteFile(bundle, []byte("bundle bytes"), 0o644)
	out := cli(t, "add", "--repo", repo, "--path", "os/edge/gencoreos-2026.12.0.raucb", "--file", bundle, "--version", "2026.12.0", "--compatible", "gencore-edge", "--reboot")
	if !strings.Contains(out, "os version 2") {
		t.Fatalf("add: %s", out)
	}
	t.Setenv("GENCORE_RELEASE_TOKEN", token)
	out = cli(t, "publish", "--repo", repo, "--central", srv.URL)
	for _, want := range []string{"root version 1 installed", "accepted os version 2", "uploaded os/edge/gencoreos-2026.12.0.raucb"} {
		if !strings.Contains(out, want) {
			t.Fatalf("publish output lacks %q:\n%s", want, out)
		}
	}
	tg, err := rel.Target(ctx, "os/edge/gencoreos-2026.12.0.raucb")
	if err != nil || !tg.Available || !tg.Custom.Reboot {
		t.Fatalf("target in Central: %+v %v", tg, err)
	}
	// Publishing again is a no-op.
	if out := cli(t, "publish", "--repo", repo, "--central", srv.URL); strings.TrimSpace(out) != "" {
		t.Fatalf("second publish: %q", out)
	}
	if out := cli(t, "list", "--repo", repo); !strings.Contains(out, "os/edge/gencoreos-2026.12.0.raucb  2026.12.0  stable") {
		t.Fatalf("list: %s", out)
	}

	// Errors surface with Central's problem code.
	var errb bytes.Buffer
	if code := run([]string{"add", "--repo", repo, "--path", "os/edge/x.raucb", "--file", bundle, "--version", "1"}, &bytes.Buffer{}, &errb); code != 1 || !strings.Contains(errb.String(), "compatible") {
		t.Fatalf("os target without compatible: %d %s", code, errb.String())
	}
	t.Setenv("GENCORE_RELEASE_TOKEN", "gct_wrong")
	errb.Reset()
	if code := run([]string{"publish", "--repo", repo, "--central", srv.URL}, &bytes.Buffer{}, &errb); code != 1 || !strings.Contains(errb.String(), "401") {
		t.Fatalf("bad token: %d %s", code, errb.String())
	}
}
