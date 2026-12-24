package main

import (
	"errors"
	"testing"

	"github.com/gencore/ngfw/agent/internal/agentcfg"
)

// noTPM keeps the tests off any TPM the host has.
type noTPM struct{}

func (noTPM) Available() (bool, string)         { return false, "no TPM 2.0 (test)" }
func (noTPM) Seal([]byte, string, string) error { return errors.New("no tpm") }
func (noTPM) Unseal(string, string) ([]byte, error) {
	return nil, errors.New("no tpm")
}

func init() { sealer = noTPM{} }

func TestOpenKeyringOncePerDir(t *testing.T) {
	cfg := agentcfg.Config{DataDir: t.TempDir()}
	a, err := openKeyring(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := openKeyring(cfg, nil)
	if a != b {
		t.Fatal("keyring opened twice")
	}
	if st := a.Status(); st.Protection != "file" || st.TPMPresent {
		t.Fatalf("status %+v", st)
	}
	if _, err := openKeyring(agentcfg.Config{DataDir: t.TempDir(), KeyProtection: "tpm"}, nil); err == nil {
		t.Fatal("key_protection tpm without a TPM must fail")
	}
}
