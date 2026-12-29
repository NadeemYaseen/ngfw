package bootsec

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, root, p string, b []byte) {
	t.Helper()
	f := filepath.Join(root, p)
	if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func efi(v ...byte) []byte { return append([]byte{7, 0, 0, 0}, v...) }

func TestStatusEncryptedSecureBoot(t *testing.T) {
	root := t.TempDir()
	cert := []byte("0\x82DERCERT-gencore")
	write(t, root, "/sys/firmware/efi/efivars/SecureBoot-"+efiGlobal, efi(1))
	write(t, root, "/sys/firmware/efi/efivars/SetupMode-"+efiGlobal, efi(0))
	write(t, root, "/sys/firmware/efi/efivars/MokListRT-"+shimGUID, efi(append([]byte("siglist-header"), cert...)...))
	write(t, root, CertFile, cert)
	write(t, root, "/sys/kernel/security/lockdown", []byte("none [integrity] confidentiality\n"))
	write(t, root, "/sys/class/tpm/tpm0/tpm_version_major", []byte("2\n"))
	write(t, root, DataEnv, []byte("STATE=encrypted\nUNLOCK=tpm2\nCREATED=yes\nPOLICY=auto\nTPM=yes\nRESEALED=no\nRECOVERY_KEY=new\nDETAIL=opened by the TPM\n"))
	write(t, root, RecoveryKeyFile, []byte("cbdefghi-jklnrtuv\n"))
	write(t, root, ESPLoader, []byte("MZ...sbat,1,SBAT Version\nshim,4,UEFI shim,shim,1\n"))
	write(t, root, CPUIsolationFile, []byte("MODE=runtime\nISOLATED=2-5\nHOUSEKEEPING=0-1\nIRQS_MOVED=20\nIRQS_REFUSED=4\nNOT_APPLIED=nohz_full,rcu_nocbs\nERRORS=0\n"))
	r := Reader{Root: root}
	st := r.Status()
	if c := st.CPUIsolation; c == nil || c.Mode != "runtime" || c.Isolated != "2-5" || len(c.NotApplied) != 2 {
		t.Fatalf("cpu isolation: %+v", c)
	}
	if !strings.Contains(strings.Join(st.Notes, " "), "isolated at run time") {
		t.Fatalf("no isolation note: %v", st.Notes)
	}
	if !st.UEFI || st.SecureBoot != "on" || st.Lockdown != "integrity" || !st.TPM.Present || st.TPM.Version != 2 {
		t.Fatalf("platform: %+v", st)
	}
	if st.MOKEnrolled == nil || !*st.MOKEnrolled || st.ShimOnESP == nil || !*st.ShimOnESP {
		t.Fatalf("mok/shim: %+v", st)
	}
	d := st.Data
	if !d.Managed || d.State != "encrypted" || d.Unlock != "tpm2" || !d.CreatedThisBoot || d.Resealed != "" || d.RecoveryKey != "new" || !d.RecoveryKeyPending {
		t.Fatalf("data: %+v", d)
	}
	if len(st.Notes) == 0 {
		t.Fatal("want a note about the recovery key")
	}
	if !r.Encrypted() {
		t.Fatal("Encrypted() = false")
	}
	k, err := r.RecoveryKey()
	if err != nil || k != "cbdefghi-jklnrtuv" {
		t.Fatalf("key %q %v", k, err)
	}
	if err := r.ConfirmRecoveryKey(); err != nil {
		t.Fatal(err)
	}
	if _, err := r.RecoveryKey(); !errors.Is(err, ErrNoRecoveryKey) {
		t.Fatalf("after confirm: %v", err)
	}
	if err := r.ConfirmRecoveryKey(); !errors.Is(err, ErrNoRecoveryKey) {
		t.Fatalf("confirm twice: %v", err)
	}
}

func TestStatusRecoveredAndPlain(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/sys/firmware/efi/efivars/SecureBoot-"+efiGlobal, efi(0))
	write(t, root, DataEnv, []byte("STATE=encrypted\nUNLOCK=recovery-key\nRESEALED=yes\n"))
	st := Reader{Root: root}.Status()
	if st.SecureBoot != "off" || st.Data.Unlock != "recovery-key" || st.Data.Resealed != "yes" || st.Data.RecoveryKeyPending {
		t.Fatalf("%+v", st)
	}
	write(t, root, DataEnv, []byte("STATE=plain\nUNLOCK=none\nRESEALED=no\n"))
	write(t, root, "/dev/tpmrm0", nil)
	st = Reader{Root: root}.Status()
	if st.Data.State != "plain" || st.Data.Resealed != "" || !st.TPM.Present || st.TPM.Version != 2 {
		t.Fatalf("%+v", st)
	}
	found := false
	for _, n := range st.Notes {
		found = found || len(n) > 0 && n[:4] == "The "
	}
	if !found {
		t.Fatalf("want the not-encrypted note: %q", st.Notes)
	}
}

func TestSoftwareEdition(t *testing.T) {
	st := Reader{Root: t.TempDir()}.Status()
	if st.UEFI || st.SecureBoot != "off" || st.Data.Managed || st.TPM.Present || st.MOKEnrolled != nil {
		t.Fatalf("%+v", st)
	}
	if _, err := (Reader{Root: t.TempDir()}).UpdateESP(context.Background()); !errors.Is(err, ErrNotImage) {
		t.Fatalf("UpdateESP: %v", err)
	}
}

func TestSetupModeAndOldESP(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/sys/firmware/efi/efivars/SecureBoot-"+efiGlobal, efi(0))
	write(t, root, "/sys/firmware/efi/efivars/SetupMode-"+efiGlobal, efi(1))
	write(t, root, DataEnv, []byte("STATE=plain\n"))
	write(t, root, ESPLoader, []byte("MZ grub"))
	write(t, root, ESPUpdate, []byte("#!/bin/sh\n"))
	var ran string
	r := Reader{Root: root, Run: func(_ context.Context, name string, _ ...string) ([]byte, error) {
		ran = name
		return []byte("done\n"), nil
	}}
	st := r.Status()
	if st.SecureBoot != "setup" || st.ShimOnESP == nil || *st.ShimOnESP {
		t.Fatalf("%+v", st)
	}
	out, err := r.UpdateESP(context.Background())
	if err != nil || out != "done" || ran != filepath.Join(root, ESPUpdate) {
		t.Fatalf("%q %v %q", out, err, ran)
	}
}
