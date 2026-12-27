//go:build cgo

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/central/internal/release"
	"github.com/gencore/ngfw/pkg/tufrepo"
)

// TestPKCS11Repository drives the CLI with the keys on SoftHSM2 tokens (ADR-0168): init makes
// the keys on the tokens (root-2 on an officer's token), add and resign sign there, no key file
// exists, and the metadata passes Central's verification.
func TestPKCS11Repository(t *testing.T) {
	module := "/usr/lib/softhsm/libsofthsm2.so"
	if m := os.Getenv("GENCORE_PKCS11_MODULE"); m != "" {
		module = m
	}
	_, lerr := exec.LookPath("softhsm2-util")
	if _, serr := os.Stat(module); lerr != nil || serr != nil {
		if os.Getenv("GENCORE_REQUIRE_PKCS11") != "" {
			t.Fatal("SoftHSM2 required (GENCORE_REQUIRE_PKCS11) but not installed")
		}
		t.Skip("SoftHSM2 not installed (or set GENCORE_PKCS11_MODULE)")
	}
	dir := t.TempDir()
	conf := filepath.Join(dir, "softhsm2.conf")
	_ = os.WriteFile(conf, []byte("directories.tokendir = "+dir+"\nobjectstore.backend = file\n"), 0o600)
	t.Setenv("SOFTHSM2_CONF", conf)
	for _, l := range []string{"release", "officer-2"} {
		if out, err := exec.Command("softhsm2-util", "--init-token", "--free", "--label", l, "--pin", "1234", "--so-pin", "5678").CombinedOutput(); err != nil {
			t.Fatalf("token %s: %v %s", l, err, out)
		}
	}
	t.Setenv("GENCORE_PKCS11_PIN", "1234")
	t.Setenv("GENCORE_PKCS11_PIN_OFFICER_2", "1234")

	online, _ := tufrepo.GenerateKey()
	kb, _ := release.KeyJSON(online.Public())
	keyFile := filepath.Join(dir, "online.json")
	_ = os.WriteFile(keyFile, kb, 0o644)
	repo := filepath.Join(dir, "repo")
	cli(t, "init", "--repo", repo, "--online-key", keyFile, "--pkcs11-module", module, "--pkcs11-token", "release",
		"--pkcs11-key-token", "root-2=officer-2")
	bundle := filepath.Join(dir, "b.raucb")
	_ = os.WriteFile(bundle, []byte("bundle bytes"), 0o644)
	if out := cli(t, "add", "--repo", repo, "--path", "os/edge/gencoreos-2026.12.0.raucb", "--file", bundle, "--version", "2026.12.0", "--compatible", "gencore-edge"); !strings.Contains(out, "os version 2") {
		t.Fatalf("add: %s", out)
	}
	cli(t, "resign", "--repo", repo, "--role", "targets")
	if out := cli(t, "list", "--repo", repo); !strings.Contains(out, "targets v2") {
		t.Fatalf("list: %s", out)
	}
	if ents, _ := os.ReadDir(filepath.Join(repo, "keys")); len(ents) != 1 || ents[0].Name() != tufrepo.StoreFile {
		t.Fatalf("keys/: %v", ents)
	}

	r, err := tufrepo.Open(repo)
	if err != nil {
		t.Fatal(err)
	}
	root1, _ := r.Roots[0].ToBytes(false) // as uploaded (Files)
	trusted, err := tufrepo.NewTrusted(root1, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	files, _ := r.Files()
	if trusted, _, err = trusted.Apply(files, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, ok := trusted.TargetsByPath()["os/edge/gencoreos-2026.12.0.raucb"]; !ok {
		t.Fatal("target not accepted")
	}
}
