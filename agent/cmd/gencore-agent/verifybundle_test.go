package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/gencore/ngfw/pkg/sshsig"
	"golang.org/x/crypto/ssh"
)

// TestVerifyBundle: a bundle signed by a trusted release key passes; a changed bundle, another
// key, a missing signature and a key list without keys are refused (ADR-0071).
func TestVerifyBundle(t *testing.T) {
	dir := t.TempDir()
	signer := func() ssh.Signer {
		_, priv, _ := ed25519.GenerateKey(rand.Reader)
		s, _ := ssh.NewSignerFromKey(priv)
		return s
	}
	release, other := signer(), signer()
	signers := filepath.Join(dir, "release-signers")
	line := "release@gencore namespaces=\"gencore-bundle\" " + string(ssh.MarshalAuthorizedKey(release.PublicKey()))
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(signers, []byte("# keys\n"+line), 0o644))
	bundle := filepath.Join(dir, "gencore-ngfw-v0.0.4.tar.gz")
	must(os.WriteFile(bundle, []byte("bundle"), 0o644))
	sign := func(s ssh.Signer, content string) {
		sig, err := sshsig.Sign(s, BundleNamespace, bytes.NewReader([]byte(content)))
		must(err)
		must(os.WriteFile(bundle+".sig", sig, 0o644))
	}
	devnull, _ := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	defer devnull.Close()
	verify := func(signersFile string) int {
		return runVerifyBundle([]string{"-signers", signersFile, bundle}, devnull, devnull)
	}
	sign(release, "bundle")
	if c := verify(signers); c != exitOK {
		t.Fatalf("good bundle: exit %d", c)
	}
	must(os.WriteFile(bundle, []byte("bundlE"), 0o644))
	if c := verify(signers); c != exitRunFailed {
		t.Errorf("changed bundle: exit %d", c)
	}
	must(os.WriteFile(bundle, []byte("bundle"), 0o644))
	sign(other, "bundle")
	if c := verify(signers); c != exitRunFailed {
		t.Errorf("other key: exit %d", c)
	}
	must(os.Remove(bundle + ".sig"))
	if c := verify(signers); c != exitRunFailed {
		t.Errorf("unsigned: exit %d", c)
	}
	empty := filepath.Join(dir, "empty")
	must(os.WriteFile(empty, []byte("# no keys yet\n"), 0o644))
	sign(release, "bundle")
	if c := verify(empty); c != exitConfig {
		t.Errorf("no keys: exit %d", c)
	}
}
