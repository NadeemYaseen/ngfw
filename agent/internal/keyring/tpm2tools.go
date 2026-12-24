package keyring

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// TPM2Tools seals with the tpm2-tools CLI (BSD-3-Clause, a separate process; ADR-0124 §2) through
// the kernel's resource manager. The sealed object is a keyed-hash object under a primary key
// re-created each time from the owner hierarchy's seed with a fixed template (ECC P-256,
// SHA-256), so only the primary's template, not a persistent handle, is needed; the object's
// blobs are kept in files. The owner hierarchy is assumed to have no authorization value (the
// default) and the object has no PCR policy (an OS update must not make it unreadable).
type TPM2Tools struct {
	Device string // default /dev/tpmrm0
	// TCTI overrides the device (for example "swtpm:port=2321" for a software TPM in tests).
	// Such a connection has no resource manager: transient objects are flushed after each tool.
	TCTI    string
	Timeout time.Duration
	// Run executes a tool; nil runs it with exec (tests replace it).
	Run func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error)
	// LookPath finds a tool; nil uses exec.LookPath.
	LookPath func(string) (string, error)
}

// NewTPM2Tools returns the default TPM sealer.
func NewTPM2Tools() *TPM2Tools { return &TPM2Tools{} }

func (t *TPM2Tools) device() string {
	if t.Device == "" {
		return "/dev/tpmrm0"
	}
	return t.Device
}

// Available reports whether the resource manager device and the tools are present.
func (t *TPM2Tools) Available() (bool, string) {
	if _, err := os.Stat(t.device()); err != nil && t.TCTI == "" {
		return false, "no TPM 2.0 (" + t.device() + " is absent)"
	}
	look := t.LookPath
	if look == nil {
		look = exec.LookPath
	}
	for _, tool := range []string{"tpm2_createprimary", "tpm2_create", "tpm2_load", "tpm2_unseal"} {
		if _, err := look(tool); err != nil {
			return false, "a TPM is present but tpm2-tools is not installed (" + tool + ")"
		}
	}
	return true, ""
}

func (t *TPM2Tools) run(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	if t.Run != nil {
		return t.Run(ctx, stdin, name, args...)
	}
	cmd := exec.CommandContext(ctx, name, args...)
	tcti := t.TCTI
	if tcti == "" {
		tcti = "device:" + t.device()
	}
	cmd.Env = append(os.Environ(), "TPM2TOOLS_TCTI="+tcti)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if t.TCTI != "" {
		flush := exec.CommandContext(ctx, "tpm2_flushcontext", "-t")
		flush.Env = cmd.Env
		_ = flush.Run()
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(errb.String()))
	}
	return out.Bytes(), nil
}

func (t *TPM2Tools) ctx() (context.Context, context.CancelFunc) {
	d := t.Timeout
	if d == 0 {
		d = 30 * time.Second
	}
	return context.WithTimeout(context.Background(), d)
}

// primary creates the primary key's context file in a fresh private directory.
func (t *TPM2Tools) primary(ctx context.Context) (dir, primary string, err error) {
	dir, err = os.MkdirTemp("", "gencore-tpm-")
	if err != nil {
		return "", "", err
	}
	primary = filepath.Join(dir, "primary.ctx")
	if _, err := t.run(ctx, nil, "tpm2_createprimary", "-Q", "-C", "o", "-g", "sha256", "-G", "ecc256", "-c", primary); err != nil {
		os.RemoveAll(dir)
		return "", "", err
	}
	return dir, primary, nil
}

// Seal seals secret (given on standard input, never in a file) into pubPath and privPath.
func (t *TPM2Tools) Seal(secret []byte, pubPath, privPath string) error {
	ctx, cancel := t.ctx()
	defer cancel()
	dir, primary, err := t.primary(ctx)
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	_, err = t.run(ctx, secret, "tpm2_create", "-Q", "-C", primary, "-g", "sha256",
		"-a", "fixedtpm|fixedparent|userwithauth|noda", "-i", "-", "-u", pubPath, "-r", privPath)
	return err
}

// Unseal loads the object and returns the secret (read from the tool's standard output).
func (t *TPM2Tools) Unseal(pubPath, privPath string) ([]byte, error) {
	ctx, cancel := t.ctx()
	defer cancel()
	dir, primary, err := t.primary(ctx)
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	obj := filepath.Join(dir, "kek.ctx")
	if _, err := t.run(ctx, nil, "tpm2_load", "-Q", "-C", primary, "-u", pubPath, "-r", privPath, "-c", obj); err != nil {
		return nil, err
	}
	return t.run(ctx, nil, "tpm2_unseal", "-c", obj)
}
