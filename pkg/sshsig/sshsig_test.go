package sshsig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func newSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSignVerify(t *testing.T) {
	s, other := newSigner(t), newSigner(t)
	msg := []byte("gencore-ngfw-v0.0.3.tar.gz contents")
	sig, err := Sign(s, "gencore-bundle", bytes.NewReader(msg))
	if err != nil {
		t.Fatal(err)
	}
	if k, err := Verify(bytes.NewReader(msg), sig, "gencore-bundle", []ssh.PublicKey{other.PublicKey(), s.PublicKey()}); err != nil || !bytes.Equal(k.Marshal(), s.PublicKey().Marshal()) {
		t.Fatalf("verify: %v", err)
	}
	for name, c := range map[string]struct {
		msg  []byte
		sig  []byte
		ns   string
		keys []ssh.PublicKey
		want error
	}{
		"changed file":    {[]byte("gencore-ngfw-v0.0.3.tar.gz contentz"), sig, "gencore-bundle", []ssh.PublicKey{s.PublicKey()}, ErrSignature},
		"other namespace": {msg, sig, "file", []ssh.PublicKey{s.PublicKey()}, ErrNamespace},
		"untrusted key":   {msg, sig, "gencore-bundle", []ssh.PublicKey{other.PublicKey()}, ErrUntrusted},
		"no keys":         {msg, sig, "gencore-bundle", nil, ErrUntrusted},
		"garbage":         {msg, []byte("-----BEGIN SSH SIGNATURE-----\n!!\n-----END SSH SIGNATURE-----"), "gencore-bundle", []ssh.PublicKey{s.PublicKey()}, ErrFormat},
		"not armored":     {msg, []byte("hello"), "gencore-bundle", []ssh.PublicKey{s.PublicKey()}, ErrFormat},
	} {
		if _, err := Verify(bytes.NewReader(c.msg), c.sig, c.ns, c.keys); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
}

func TestParseSigners(t *testing.T) {
	a, b := newSigner(t), newSigner(t)
	line := func(p string, s ssh.Signer) string {
		return p + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey()))) + " release key\n"
	}
	file := "# Gencore release keys\n\n" + line("release@gencore ", a) + line(`old@gencore namespaces="file" `, b)
	keys, err := ParseSigners([]byte(file), "gencore-bundle")
	if err != nil || len(keys) != 1 || !bytes.Equal(keys[0].Marshal(), a.PublicKey().Marshal()) {
		t.Fatalf("keys %v, err %v", keys, err)
	}
	if _, err := ParseSigners([]byte("x ssh-ed25519 !!!\n"), "gencore-bundle"); err == nil {
		t.Fatal("bad key accepted")
	}
}

// TestOpenSSHInterop: ssh-keygen verifies what Sign writes, and Verify accepts what ssh-keygen
// signs (the customer checks the first bundle with ssh-keygen, the agent every later one).
func TestOpenSSHInterop(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}
	dir := t.TempDir()
	key := filepath.Join(dir, "release")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "test", "-f", key).CombinedOutput(); err != nil {
		t.Fatalf("keygen: %v %s", err, out)
	}
	msg := filepath.Join(dir, "bundle.tar.gz")
	if err := os.WriteFile(msg, []byte("bundle bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("ssh-keygen", "-Y", "sign", "-f", key, "-n", "gencore-bundle", msg).CombinedOutput(); err != nil {
		t.Fatalf("sign: %v %s", err, out)
	}
	pubLine, _ := os.ReadFile(key + ".pub")
	signers := []byte("release@gencore " + string(pubLine))
	keys, err := ParseSigners(signers, "gencore-bundle")
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := os.ReadFile(msg + ".sig")
	f, _ := os.Open(msg)
	defer f.Close()
	if _, err := Verify(f, sig, "gencore-bundle", keys); err != nil {
		t.Fatalf("verify ssh-keygen's signature: %v", err)
	}

	// The other way: ssh-keygen -Y verify accepts our signature.
	raw, _ := os.ReadFile(key)
	signer, err := ssh.ParsePrivateKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	ours, err := Sign(signer, "gencore-bundle", bytes.NewReader([]byte("bundle bytes")))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(msg+".sig", ours, 0o600); err != nil {
		t.Fatal(err)
	}
	allowed := filepath.Join(dir, "allowed_signers")
	if err := os.WriteFile(allowed, signers, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("ssh-keygen", "-Y", "verify", "-f", allowed, "-I", "release@gencore", "-n", "gencore-bundle", "-s", msg+".sig")
	cmd.Stdin = bytes.NewReader([]byte("bundle bytes"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen -Y verify: %v %s", err, out)
	}
}

// FuzzVerify: the signature file comes with the bundle, so an attacker chooses it (SEC-08).
func FuzzVerify(f *testing.F) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := ssh.NewSignerFromKey(priv)
	good, _ := Sign(s, "gencore-bundle", bytes.NewReader([]byte("m")))
	f.Add(good)
	f.Add([]byte("-----BEGIN SSH SIGNATURE-----\nU1NIU0lH\n-----END SSH SIGNATURE-----"))
	keys := []ssh.PublicKey{s.PublicKey()}
	f.Fuzz(func(t *testing.T, sig []byte) {
		k, err := Verify(bytes.NewReader([]byte("m")), sig, "gencore-bundle", keys)
		if err == nil && !bytes.Equal(k.Marshal(), s.PublicKey().Marshal()) {
			t.Fatal("accepted with another key")
		}
		if err == nil && !bytes.Equal(sig, good) && !strings.Contains(string(sig), "SSH SIGNATURE") {
			t.Fatal("accepted a non-signature")
		}
	})
}
