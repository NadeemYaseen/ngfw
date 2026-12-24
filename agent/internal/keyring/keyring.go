// Package keyring holds the appliance's key-encryption key (KEK, SEC-05, ADR-0124).
//
// The KEK is 32 random bytes. Where a TPM 2.0 is present it is sealed to the TPM's owner
// hierarchy (kek.tpm.pub + kek.tpm.priv; only that TPM can unseal it); otherwise it is a file
// (kek.key, mode 0600 in a 0700 directory). Keys for each use are derived from it with HKDF
// (Key), so the KEK itself never encrypts data.
//
// The key directory sits beside the data it protects (<data_dir>/keys); a file KEK therefore
// protects secrets that leave the appliance without it (support bundles, copies of the secrets
// directory, a process that may read one but not the other), not a stolen disk. A sealed KEK
// also protects against the disk leaving the appliance.
package keyring

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
)

// Protection says how the KEK is kept.
type Protection string

// Protections.
const (
	ProtectionTPM  Protection = "tpm"  // sealed to this appliance's TPM 2.0
	ProtectionFile Protection = "file" // a root-only file on the data partition
)

// Mode chooses the protection.
type Mode string

// Modes.
const (
	ModeAuto Mode = ""     // TPM when present, else a file; a file KEK moves into a TPM that appears
	ModeTPM  Mode = "tpm"  // refuse to run without a TPM
	ModeFile Mode = "file" // never use the TPM (a KEK already sealed stays sealed)
)

// File names in the key directory.
const (
	FileKey     = "kek.key"
	FileTPMPub  = "kek.tpm.pub"
	FileTPMPriv = "kek.tpm.priv"
	keySize     = 32
)

var (
	// ErrNoTPM is returned when the KEK is sealed (or ModeTPM is asked for) and no TPM can be used.
	ErrNoTPM = errors.New("keyring: no usable TPM 2.0")
	// ErrBadKey is returned for a key file that is not 32 bytes or is readable by others.
	ErrBadKey = errors.New("keyring: invalid key file")
)

// Sealer seals and unseals a small secret with a TPM. The blobs it writes are in dir.
type Sealer interface {
	// Available reports whether a TPM and the tools to use it are present, and why not.
	Available() (bool, string)
	Seal(secret []byte, pubPath, privPath string) error
	Unseal(pubPath, privPath string) ([]byte, error)
}

// Options open a keyring.
type Options struct {
	Dir    string // <data_dir>/keys
	Mode   Mode
	Sealer Sealer // nil: NewTPM2Tools()
	Logger *slog.Logger
}

// Status is what the API reports about the KEK.
type Status struct {
	Protection Protection `json:"protection"`
	// TPMPresent: a TPM 2.0 and tpm2-tools are present (whether or not the KEK uses it).
	TPMPresent bool `json:"tpm_present"`
	// Detail explains a file KEK (no TPM device, no tpm2-tools, the file mode asked for).
	Detail string `json:"detail,omitempty"`
}

// Keyring holds the unsealed KEK in memory.
type Keyring struct {
	kek    []byte
	status Status
}

// Open loads the KEK, creating it on first use, and moves a file KEK into a TPM that is now
// present (ModeAuto). A sealed KEK that cannot be unsealed is an error: making a new one would
// orphan everything encrypted under the old.
func Open(o Options) (*Keyring, error) {
	if o.Dir == "" {
		return nil, errors.New("keyring: directory is required")
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Sealer == nil {
		o.Sealer = NewTPM2Tools()
	}
	if err := os.MkdirAll(o.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("keyring: create %s: %w", o.Dir, err)
	}
	if err := os.Chmod(o.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("keyring: chmod %s: %w", o.Dir, err)
	}
	pub, priv, file := filepath.Join(o.Dir, FileTPMPub), filepath.Join(o.Dir, FileTPMPriv), filepath.Join(o.Dir, FileKey)
	present, why := o.Sealer.Available()
	st := Status{TPMPresent: present}

	if exists(pub) && exists(priv) {
		if !present {
			return nil, fmt.Errorf("%w: the key is sealed to a TPM (%s); %s", ErrNoTPM, o.Dir, why)
		}
		k, err := o.Sealer.Unseal(pub, priv)
		if err != nil {
			return nil, fmt.Errorf("keyring: unseal: %w", err)
		}
		if len(k) != keySize {
			return nil, fmt.Errorf("%w: the unsealed key is %d bytes", ErrBadKey, len(k))
		}
		st.Protection = ProtectionTPM
		return &Keyring{kek: k, status: st}, nil
	}
	if o.Mode == ModeTPM && !present {
		return nil, fmt.Errorf("%w: %s (key mode tpm)", ErrNoTPM, why)
	}
	tpmOK := present && o.Mode != ModeFile
	if present && o.Mode == ModeFile {
		why = "the file mode is configured"
	}

	var k []byte
	if exists(file) {
		var err error
		if k, err = readKeyFile(file); err != nil {
			return nil, err
		}
	} else {
		k = make([]byte, keySize)
		if _, err := rand.Read(k); err != nil {
			return nil, err
		}
		if !tpmOK {
			if err := writeFile(file, k); err != nil {
				return nil, err
			}
			o.Logger.Info("key-encryption key created in a file", "dir", o.Dir, "reason", why)
			st.Protection, st.Detail = ProtectionFile, why
			return &Keyring{kek: k, status: st}, nil
		}
	}
	if !tpmOK {
		st.Protection, st.Detail = ProtectionFile, why
		return &Keyring{kek: k, status: st}, nil
	}
	// Seal (a new key, or a file key moving into the TPM), check that it unseals, then drop the file.
	if err := seal(o.Sealer, k, pub, priv); err != nil {
		if exists(file) {
			o.Logger.Warn("key-encryption key stays in a file: sealing to the TPM failed", "err", err)
			st.Protection, st.Detail = ProtectionFile, "sealing to the TPM failed: "+err.Error()
			return &Keyring{kek: k, status: st}, nil
		}
		return nil, fmt.Errorf("keyring: seal: %w", err)
	}
	if exists(file) {
		if err := os.Remove(file); err != nil {
			return nil, fmt.Errorf("keyring: remove %s after sealing: %w", file, err)
		}
		o.Logger.Info("key-encryption key moved into the TPM", "dir", o.Dir)
	} else {
		o.Logger.Info("key-encryption key created and sealed to the TPM", "dir", o.Dir)
	}
	st.Protection = ProtectionTPM
	return &Keyring{kek: k, status: st}, nil
}

// seal writes the blobs and proves they unseal to k before anyone relies on them.
func seal(s Sealer, k []byte, pub, priv string) error {
	tp, tv := pub+".new", priv+".new"
	defer os.Remove(tp)
	defer os.Remove(tv)
	if err := s.Seal(k, tp, tv); err != nil {
		return err
	}
	got, err := s.Unseal(tp, tv)
	if err != nil {
		return fmt.Errorf("unseal check: %w", err)
	}
	if string(got) != string(k) {
		return errors.New("unseal check: the TPM returned a different key")
	}
	for _, p := range []string{tp, tv} {
		if err := os.Chmod(p, 0o600); err != nil {
			return err
		}
	}
	if err := os.Rename(tv, priv); err != nil {
		return err
	}
	return os.Rename(tp, pub)
}

// Status reports how the KEK is kept.
func (k *Keyring) Status() Status { return k.status }

// Key derives a 32-byte key for purpose (for example "secrets/v1") from the KEK.
func (k *Keyring) Key(purpose string) ([]byte, error) {
	return hkdf.Key(sha256.New, k.kek, nil, "gencore-ngfw "+purpose, keySize)
}

// AEAD returns AES-256-GCM under Key(purpose).
func (k *Keyring) AEAD(purpose string) (cipher.AEAD, error) {
	key, err := k.Key(purpose)
	if err != nil {
		return nil, err
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func readKeyFile(p string) ([]byte, error) {
	fi, err := os.Stat(p)
	if err != nil {
		return nil, fmt.Errorf("keyring: %w", err)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%w: %s is mode %o (must be 0600)", ErrBadKey, p, fi.Mode().Perm())
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, fmt.Errorf("keyring: %w", err)
	}
	if len(b) != keySize {
		return nil, fmt.Errorf("%w: %s is %d bytes", ErrBadKey, p, len(b))
	}
	return b, nil
}

func writeFile(p string, b []byte) error {
	tmp := p + ".new"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("keyring: %w", err)
	}
	_, err = f.Write(b)
	err = errors.Join(err, f.Sync(), f.Close())
	if err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("keyring: write %s: %w", p, err)
	}
	return os.Rename(tmp, p)
}
