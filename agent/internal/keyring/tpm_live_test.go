package keyring

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// TestTPM2ToolsLive seals and unseals with a real TPM through tpm2-tools. It runs only when
// GENCORE_TEST_TPM_TCTI names one, for example a software TPM:
//
//	swtpm socket --tpm2 --tpmstate dir=/tmp/st --server type=tcp,port=2321 \
//	  --ctrl type=tcp,port=2322 --flags not-need-init,startup-clear &
//	GENCORE_TEST_TPM_TCTI=swtpm:port=2321 go test ./agent/internal/keyring -run Live
func TestTPM2ToolsLive(t *testing.T) {
	tcti := os.Getenv("GENCORE_TEST_TPM_TCTI")
	if tcti == "" {
		t.Skip("GENCORE_TEST_TPM_TCTI not set")
	}
	tt := &TPM2Tools{TCTI: tcti}
	if ok, why := tt.Available(); !ok {
		t.Fatal(why)
	}
	dir := t.TempDir()
	// A file KEK from a release without a TPM moves into it and still derives the same keys.
	k0, err := Open(Options{Dir: dir, Sealer: &fakeTPM{}})
	if err != nil {
		t.Fatal(err)
	}
	want, _ := k0.Key("secrets/v1")
	k, err := Open(Options{Dir: dir, Sealer: tt})
	if err != nil {
		t.Fatal(err)
	}
	if k.Status().Protection != ProtectionTPM {
		t.Fatalf("status %+v", k.Status())
	}
	if _, err := os.Stat(filepath.Join(dir, FileKey)); !os.IsNotExist(err) {
		t.Fatal("key file kept")
	}
	again, err := Open(Options{Dir: dir, Sealer: tt})
	if err != nil {
		t.Fatal(err)
	}
	got, _ := again.Key("secrets/v1")
	if !bytes.Equal(got, want) {
		t.Fatal("the KEK changed when it moved into the TPM")
	}
	priv, _ := os.ReadFile(filepath.Join(dir, FileTPMPriv))
	if len(priv) == 0 {
		t.Fatal("no sealed blob")
	}
}
