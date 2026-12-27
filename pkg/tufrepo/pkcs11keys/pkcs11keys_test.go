//go:build cgo

package pkcs11keys

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/pkcs11"

	"github.com/gencore/ngfw/pkg/tufrepo"
)

// softHSM makes a throwaway SoftHSM2 token (ADR-0019 §5: development and CI test with
// SoftHSM2). It needs softhsm2-util and the module; GENCORE_PKCS11_MODULE names the module.
func softHSM(t *testing.T, labels ...string) string {
	t.Helper()
	module := os.Getenv("GENCORE_PKCS11_MODULE")
	if module == "" {
		for _, m := range []string{"/usr/lib/softhsm/libsofthsm2.so", "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so"} {
			if _, err := os.Stat(m); err == nil {
				module = m
			}
		}
	}
	if _, err := exec.LookPath("softhsm2-util"); err != nil || module == "" {
		if os.Getenv("GENCORE_REQUIRE_PKCS11") != "" {
			t.Fatal("SoftHSM2 required (GENCORE_REQUIRE_PKCS11) but not installed")
		}
		t.Skip("SoftHSM2 not installed (softhsm2-util and libsofthsm2.so; or set GENCORE_PKCS11_MODULE)")
	}
	dir := t.TempDir()
	conf := filepath.Join(dir, "softhsm2.conf")
	if err := os.WriteFile(conf, []byte("directories.tokendir = "+dir+"\nobjectstore.backend = file\nlog.level = ERROR\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SOFTHSM2_CONF", conf)
	for _, l := range labels {
		if out, err := exec.Command("softhsm2-util", "--init-token", "--free", "--label", l, "--pin", "1234", "--so-pin", "5678").CombinedOutput(); err != nil {
			t.Fatalf("init token %s: %v %s", l, err, out)
		}
	}
	return module
}

func storeConfig(t *testing.T, c Config) *tufrepo.StoreConfig {
	t.Helper()
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return &tufrepo.StoreConfig{Kind: Kind, Config: b}
}

// TestRepositoryOnToken: a repository whose keys are on a token is created, extended, re-signed
// and given a new root, and every step passes the verification Central and devices use. No key
// file is written; the private keys cannot be read off the token.
func TestRepositoryOnToken(t *testing.T) {
	for _, keyType := range []string{KeyEd25519, KeyECDSAP256} {
		t.Run(keyType, func(t *testing.T) {
			module := softHSM(t, "release", "officer-3")
			t.Setenv("GENCORE_PKCS11_PIN", "1234")
			t.Setenv("GENCORE_PKCS11_PIN_OFFICER_3", "1234")
			now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
			online, err := tufrepo.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(t.TempDir(), "repo")
			cfg := Config{Module: module, Token: "release", KeyType: keyType, KeyTokens: map[string]string{"root-3": "officer-3"}}
			r, err := tufrepo.Init(dir, tufrepo.InitOptions{Online: online.Public(), Now: func() time.Time { return now }, Store: storeConfig(t, cfg)})
			if err != nil {
				t.Fatal(err)
			}
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			if ents, _ := os.ReadDir(filepath.Join(dir, "keys")); len(ents) != 1 || ents[0].Name() != tufrepo.StoreFile {
				t.Fatalf("keys/: %v", ents)
			}
			wantType := "ed25519"
			if keyType == KeyECDSAP256 {
				wantType = "ecdsa"
			}
			for id, k := range r.Root().Signed.Keys {
				if k.Type != wantType && id != online.ID() {
					t.Errorf("key %s: type %s", id, k.Type)
				}
			}

			root1, _ := r.Root().ToBytes(false)
			trusted, err := tufrepo.NewTrusted(root1, now)
			if err != nil {
				t.Fatal(err)
			}
			apply := func(r *tufrepo.Repo, what string) {
				t.Helper()
				files, err := r.Files()
				if err != nil {
					t.Fatal(err)
				}
				if trusted, _, err = trusted.Apply(files, now); err != nil {
					t.Fatalf("%s: %v", what, err)
				}
			}
			apply(r, "init")

			// The repository opens its own store (keys/store.json): a target, then a re-signing.
			r, err = tufrepo.Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			r.Now = func() time.Time { return now }
			if _, err := r.AddTarget("feeds/tor-exits.txt", []byte("10.0.0.1\n"), tufrepo.Custom{Class: tufrepo.ClassFeeds, Version: "1", Channel: tufrepo.ChannelStable}); err != nil {
				t.Fatal(err)
			}
			if err := r.Resign(tufrepo.RoleTargets); err != nil {
				t.Fatal(err)
			}
			apply(r, "target and targets re-signed")
			if _, ok := trusted.TargetsByPath()["feeds/tor-exits.txt"]; !ok {
				t.Fatal("target not accepted")
			}

			// A new root while officer 3's token is away: 2 of 3 root signatures suffice.
			_ = r.Close()
			cfg.KeyTokens = map[string]string{"root-3": "not-inserted"}
			r.Keys, err = Open(cfg, nil)
			if err != nil {
				t.Fatal(err)
			}
			online2, _ := tufrepo.GenerateKey()
			if err := r.RotateOnline(online2.Public()); err != nil {
				t.Fatal(err)
			}
			if n := len(r.Root().Signatures); n != 2 {
				t.Fatalf("new root has %d signatures", n)
			}
			apply(r, "new root")
			// Two officers away: below the threshold, refused before anything is written.
			_ = r.Close()
			cfg.KeyTokens = map[string]string{"root-2": "not-inserted", "root-3": "not-inserted"}
			r.Keys, _ = Open(cfg, nil)
			if err := r.RotateOnline(online.Public()); err == nil || !strings.Contains(err.Error(), "1 of the 2 root signatures") {
				t.Fatalf("under the threshold: %v", err)
			}
			_ = r.Close()

			// The private keys are not extractable.
			s, _ := Open(Config{Module: module, Token: "release"}, func(string) (string, error) { return "1234", nil })
			defer s.Close()
			h, err := s.session("release")
			if err != nil {
				t.Fatal(err)
			}
			privs, _ := s.find(h, pkcs11.CKO_PRIVATE_KEY, "gencore-tuf-targets")
			if len(privs) != 1 {
				t.Fatalf("targets key: %d objects", len(privs))
			}
			a, err := s.ctx.GetAttributeValue(h, privs[0], []*pkcs11.Attribute{
				pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, nil), pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, nil)})
			if err != nil || len(a) != 2 || a[0].Value[0] != 0 || a[1].Value[0] != 1 {
				t.Fatalf("extractable/sensitive: %v %v", a, err)
			}
			if _, err := s.ctx.GetAttributeValue(h, privs[0], []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_VALUE, nil)}); err == nil {
				t.Fatal("the private key's value could be read")
			}
		})
	}
}

// TestMissingKeyAndToken: a key that is not on the token, and a token that is not present, are
// fs.ErrNotExist (a missing root officer); a wrong PIN is not.
func TestMissingKeyAndToken(t *testing.T) {
	module := softHSM(t, "release")
	// First, while nothing is logged in (PKCS#11 login state is per process).
	bad, _ := Open(Config{Module: module, Token: "release"}, func(string) (string, error) { return "0000", nil })
	if _, err := bad.Signer("targets"); err == nil || errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), "login") {
		t.Errorf("wrong PIN: %v", err)
	}
	_ = bad.Close()
	s, err := Open(Config{Module: module, Token: "release", KeyTokens: map[string]string{"root-9": "gone"}}, func(string) (string, error) { return "1234", nil })
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.Signer("targets"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing key: %v", err)
	}
	if _, err := s.Signer("root-9"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing token: %v", err)
	}
	if _, err := s.Generate("root-9"); !errors.Is(err, errNoToken) {
		t.Errorf("generate on a missing token: %v", err)
	}
}
