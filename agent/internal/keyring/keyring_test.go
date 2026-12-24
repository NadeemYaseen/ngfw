package keyring

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// fakeTPM "seals" by XOR with a per-TPM pad, so blobs from another TPM do not unseal.
type fakeTPM struct {
	present  bool
	pad      byte
	failSeal bool
	seals    int
}

func (f *fakeTPM) Available() (bool, string) {
	if !f.present {
		return false, "no TPM 2.0 (fake)"
	}
	return true, ""
}

func (f *fakeTPM) Seal(s []byte, pub, priv string) error {
	if f.failSeal {
		return errors.New("fake seal failure")
	}
	f.seals++
	b := slices.Clone(s)
	for i := range b {
		b[i] ^= f.pad
	}
	if err := os.WriteFile(pub, []byte{f.pad}, 0o644); err != nil {
		return err
	}
	return os.WriteFile(priv, b, 0o644)
}

func (f *fakeTPM) Unseal(pub, priv string) ([]byte, error) {
	if p, _ := os.ReadFile(pub); !f.present || len(p) != 1 || p[0] != f.pad {
		return nil, errors.New("fake tpm2_load: the object belongs to another TPM")
	}
	b, err := os.ReadFile(priv)
	for i := range b {
		b[i] ^= f.pad
	}
	return b, err
}

func open(t *testing.T, dir string, s Sealer, m Mode) *Keyring {
	t.Helper()
	k, err := Open(Options{Dir: dir, Sealer: s, Mode: m})
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestFileKeyWithoutTPM(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	k := open(t, dir, &fakeTPM{}, ModeAuto)
	if st := k.Status(); st.Protection != ProtectionFile || st.TPMPresent || !strings.Contains(st.Detail, "no TPM") {
		t.Fatalf("status = %+v", st)
	}
	fi, err := os.Stat(filepath.Join(dir, FileKey))
	if err != nil || fi.Mode().Perm() != 0o600 || fi.Size() != keySize {
		t.Fatalf("key file: %v %v", fi, err)
	}
	if di, _ := os.Stat(dir); di.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %o", di.Mode().Perm())
	}
	a, _ := k.Key("secrets/v1")
	k2 := open(t, dir, &fakeTPM{}, ModeAuto)
	b, _ := k2.Key("secrets/v1")
	c, _ := k2.Key("capture/v1")
	if !bytes.Equal(a, b) || bytes.Equal(b, c) || len(a) != 32 {
		t.Fatal("derived keys: same KEK must give the same key per purpose and different keys across purposes")
	}
}

func TestKeyFileTooOpen(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, FileKey), make([]byte, 32), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(Options{Dir: dir, Sealer: &fakeTPM{}}); !errors.Is(err, ErrBadKey) {
		t.Fatalf("err = %v", err)
	}
}

func TestSealedWithTPM(t *testing.T) {
	dir := t.TempDir()
	tpm := &fakeTPM{present: true, pad: 0x5a}
	k := open(t, dir, tpm, ModeAuto)
	if k.Status().Protection != ProtectionTPM {
		t.Fatalf("status = %+v", k.Status())
	}
	if _, err := os.Stat(filepath.Join(dir, FileKey)); !os.IsNotExist(err) {
		t.Fatal("a sealed KEK must leave no key file")
	}
	for _, f := range []string{FileTPMPub, FileTPMPriv} {
		if fi, err := os.Stat(filepath.Join(dir, f)); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", f, fi, err)
		}
	}
	a, _ := k.Key("x")
	b, _ := open(t, dir, tpm, ModeAuto).Key("x")
	if !bytes.Equal(a, b) {
		t.Fatal("unsealed KEK differs")
	}
	// The disk in another box: its TPM is absent, or another TPM gives another key.
	if _, err := Open(Options{Dir: dir, Sealer: &fakeTPM{}}); !errors.Is(err, ErrNoTPM) {
		t.Fatalf("no TPM: err = %v", err)
	}
	if _, err := Open(Options{Dir: dir, Sealer: &fakeTPM{present: true, pad: 0x11}}); err == nil {
		t.Fatal("another TPM unsealed the key")
	}
	// A sealed key is used even in file mode (making a new one would orphan the data).
	if st := open(t, dir, tpm, ModeFile).Status(); st.Protection != ProtectionTPM {
		t.Fatalf("file mode with a sealed key: %+v", st)
	}
}

func TestFileKeyMovesIntoTPM(t *testing.T) {
	dir := t.TempDir()
	k := open(t, dir, &fakeTPM{}, ModeAuto)
	a, _ := k.Key("x")
	tpm := &fakeTPM{present: true, pad: 0x33}
	k2 := open(t, dir, tpm, ModeAuto)
	b, _ := k2.Key("x")
	if k2.Status().Protection != ProtectionTPM || !bytes.Equal(a, b) {
		t.Fatalf("status %+v, same key %v", k2.Status(), bytes.Equal(a, b))
	}
	if _, err := os.Stat(filepath.Join(dir, FileKey)); !os.IsNotExist(err) {
		t.Fatal("key file kept after sealing")
	}
}

func TestSealFailureKeepsFileKey(t *testing.T) {
	dir := t.TempDir()
	a, _ := open(t, dir, &fakeTPM{}, ModeAuto).Key("x")
	k := open(t, dir, &fakeTPM{present: true, failSeal: true}, ModeAuto)
	b, _ := k.Key("x")
	if st := k.Status(); st.Protection != ProtectionFile || !st.TPMPresent || !strings.Contains(st.Detail, "sealing") {
		t.Fatalf("status = %+v", st)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("key changed")
	}
	for _, f := range []string{FileTPMPub, FileTPMPriv, FileTPMPub + ".new", FileTPMPriv + ".new"} {
		if _, err := os.Stat(filepath.Join(dir, f)); !os.IsNotExist(err) {
			t.Fatalf("%s left behind", f)
		}
	}
	// No file key and sealing fails: an error, not an unprotected new key.
	if _, err := Open(Options{Dir: t.TempDir(), Sealer: &fakeTPM{present: true, failSeal: true}}); err == nil {
		t.Fatal("expected an error")
	}
}

func TestModes(t *testing.T) {
	if _, err := Open(Options{Dir: t.TempDir(), Sealer: &fakeTPM{}, Mode: ModeTPM}); !errors.Is(err, ErrNoTPM) {
		t.Fatalf("tpm mode without a TPM: %v", err)
	}
	tpm := &fakeTPM{present: true}
	k := open(t, t.TempDir(), tpm, ModeFile)
	if st := k.Status(); st.Protection != ProtectionFile || !st.TPMPresent || tpm.seals != 0 {
		t.Fatalf("file mode: %+v seals %d", st, tpm.seals)
	}
}

func TestAEAD(t *testing.T) {
	k := open(t, t.TempDir(), &fakeTPM{}, ModeAuto)
	a, err := k.AEAD("secrets/v1")
	if err != nil {
		t.Fatal(err)
	}
	n := make([]byte, a.NonceSize())
	ct := a.Seal(nil, n, []byte("hello"), nil)
	b, _ := k.AEAD("capture/v1")
	if _, err := b.Open(nil, n, ct, nil); err == nil {
		t.Fatal("a key for another purpose opened the ciphertext")
	}
}

func TestTPM2ToolsCommands(t *testing.T) {
	dev := filepath.Join(t.TempDir(), "tpmrm0")
	var calls []string
	var sealed []byte
	tt := &TPM2Tools{
		Device:   dev,
		LookPath: func(s string) (string, error) { return "/usr/bin/" + s, nil },
		Run: func(_ context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
			calls = append(calls, name+" "+strings.Join(args, " "))
			switch name {
			case "tpm2_create":
				sealed = slices.Clone(stdin)
			case "tpm2_unseal":
				return sealed, nil
			}
			return nil, nil
		},
	}
	if ok, why := tt.Available(); ok || !strings.Contains(why, "absent") {
		t.Fatalf("no device: %v %q", ok, why)
	}
	if err := os.WriteFile(dev, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, why := tt.Available(); !ok {
		t.Fatal(why)
	}
	if err := tt.Seal([]byte("k"), "/x/pub", "/x/priv"); err != nil {
		t.Fatal(err)
	}
	got, err := tt.Unseal("/x/pub", "/x/priv")
	if err != nil || string(got) != "k" {
		t.Fatalf("unseal %q %v", got, err)
	}
	want := []string{"tpm2_createprimary", "tpm2_create", "tpm2_createprimary", "tpm2_load", "tpm2_unseal"}
	if len(calls) != len(want) {
		t.Fatalf("calls %q", calls)
	}
	for i, w := range want {
		if !strings.HasPrefix(calls[i], w+" ") {
			t.Fatalf("call %d = %q, want %s", i, calls[i], w)
		}
	}
	if !strings.Contains(calls[1], "-i - -u /x/pub -r /x/priv") || strings.Contains(calls[1], "k ") {
		t.Fatalf("tpm2_create: the secret must come on stdin: %q", calls[1])
	}
	tt.LookPath = func(string) (string, error) { return "", errors.New("missing") }
	if ok, why := tt.Available(); ok || !strings.Contains(why, "tpm2-tools") {
		t.Fatalf("no tools: %v %q", ok, why)
	}
}
