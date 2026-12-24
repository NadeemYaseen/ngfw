// Package secrets resolves "secret://<id>" references used by the appliance configuration.
//
// One file per secret under <data_dir>/secrets (mode 0600, directory 0700). A store opened with
// OpenSealed encrypts every value with AES-256-GCM under a key derived from the appliance's
// key-encryption key (SEC-05, ADR-0124; internal/keyring): the file is sealedMagic, a 12-byte
// nonce and the ciphertext, authenticated with the secret's id so files cannot be swapped.
// Plaintext files from earlier releases are still read, and Migrate encrypts them in place.
package secrets

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Scheme is the reference prefix used inside configuration documents.
const Scheme = "secret://"

var (
	// ErrNotFound is returned when a referenced secret has no value yet.
	ErrNotFound = errors.New("secrets: not found")
	// ErrSealed is returned when a value is encrypted and the store has no key.
	ErrSealed = errors.New("secrets: value is encrypted and no key is loaded")
	// ErrInvalidID is returned for identifiers outside [A-Za-z0-9][A-Za-z0-9._-]{0,63}.
	ErrInvalidID = errors.New("secrets: invalid identifier")

	reID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
)

// IsRef reports whether s is a secret:// reference.
func IsRef(s string) bool { return strings.HasPrefix(s, Scheme) }

// ParseRef extracts the identifier from a secret:// reference.
func ParseRef(s string) (id string, ok bool) {
	if !IsRef(s) {
		return "", false
	}
	id = strings.TrimPrefix(s, Scheme)
	return id, reID.MatchString(id)
}

// Ref builds a reference for id.
func Ref(id string) string { return Scheme + id }

// sealedMagic starts an encrypted value; a plaintext value never starts with a NUL byte.
const sealedMagic = "\x00gcsec1\n"

// Store is a directory of secret files.
type Store struct {
	dir  string
	aead cipher.AEAD // nil: plaintext (tests, tools without the keyring)
}

// OpenSealed opens a store that encrypts values with aead (AES-256-GCM from the keyring).
func OpenSealed(dir string, aead cipher.AEAD) (*Store, error) {
	if aead == nil {
		return nil, errors.New("secrets: a key is required")
	}
	s, err := Open(dir)
	if err != nil {
		return nil, err
	}
	s.aead = aead
	return s, nil
}

// Sealed reports whether the store encrypts what it writes.
func (s *Store) Sealed() bool { return s.aead != nil }

// Open opens a store without a key: it writes plaintext and cannot read encrypted values. The
// agent uses OpenSealed; this is for tests and for tools that never meet encrypted values.
func Open(dir string) (*Store, error) {
	if dir == "" {
		return nil, errors.New("secrets: directory is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("secrets: create %s: %w", dir, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, fmt.Errorf("secrets: chmod %s: %w", dir, err)
	}
	return &Store{dir: dir}, nil
}

// Dir returns the backing directory.
func (s *Store) Dir() string { return s.dir }

func (s *Store) path(id string) (string, error) {
	if !reID.MatchString(id) {
		return "", fmt.Errorf("%w: %q", ErrInvalidID, id)
	}
	return filepath.Join(s.dir, id), nil
}

// Get returns the value of secret id (trailing newline trimmed).
func (s *Store) Get(id string) (string, error) {
	p, err := s.path(id)
	if err != nil {
		return "", err
	}
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("%w: %s", ErrNotFound, id)
	}
	if err != nil {
		return "", fmt.Errorf("secrets: read %s: %w", id, err)
	}
	v, _, err := s.decode(id, b)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(v, "\r\n"), nil
}

func aad(id string) []byte { return []byte("gencore-secret:" + id) }

// decode returns a file's value and whether it was encrypted.
func (s *Store) decode(id string, b []byte) (string, bool, error) {
	ct, ok := bytes.CutPrefix(b, []byte(sealedMagic))
	if !ok {
		return string(b), false, nil
	}
	if s.aead == nil {
		return "", true, fmt.Errorf("%w: %s", ErrSealed, id)
	}
	ns := s.aead.NonceSize()
	if len(ct) < ns+s.aead.Overhead() {
		return "", true, fmt.Errorf("secrets: %s: truncated", id)
	}
	pt, err := s.aead.Open(nil, ct[:ns], ct[ns:], aad(id))
	if err != nil {
		return "", true, fmt.Errorf("secrets: %s: cannot decrypt (another appliance's key, or the file was altered): %w", id, err)
	}
	return string(pt), true, nil
}

func (s *Store) encode(id, value string) ([]byte, error) {
	if s.aead == nil {
		return []byte(value), nil
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := append([]byte(sealedMagic), nonce...)
	return s.aead.Seal(out, nonce, []byte(value), aad(id)), nil
}

// Exists reports whether secret id has a value.
func (s *Store) Exists(id string) bool {
	p, err := s.path(id)
	if err != nil {
		return false
	}
	_, err = os.Stat(p)
	return err == nil
}

// Set writes value atomically with mode 0600.
func (s *Store) Set(id, value string) error {
	p, err := s.path(id)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.dir, "."+id+".*")
	if err != nil {
		return fmt.Errorf("secrets: temp file: %w", err)
	}
	name := tmp.Name()
	cleanup := func() { _ = tmp.Close(); _ = os.Remove(name) }
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return err
	}
	data, err := s.encode(id, value)
	if err != nil {
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Rename(name, p); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("secrets: rename: %w", err)
	}
	return nil
}

// Delete removes secret id; deleting a missing secret is not an error.
func (s *Store) Delete(id string) error {
	p, err := s.path(id)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("secrets: delete %s: %w", id, err)
	}
	return nil
}

// List returns the identifiers of all stored secrets, sorted.
func (s *Store) List() ([]string, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, fmt.Errorf("secrets: list: %w", err)
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() || !reID.MatchString(e.Name()) {
			continue
		}
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out, nil
}

// DeleteAll removes every secret (factory reset). It returns the number removed.
func (s *Store) DeleteAll() (int, error) {
	ids, err := s.List()
	if err != nil {
		return 0, err
	}
	for _, id := range ids {
		if err := s.Delete(id); err != nil {
			return 0, err
		}
	}
	return len(ids), nil
}

// Resolve returns the stored value when v is a secret:// reference, otherwise v itself.
func (s *Store) Resolve(v string) (string, error) {
	id, ok := ParseRef(v)
	if !IsRef(v) {
		return v, nil
	}
	if !ok {
		return "", fmt.Errorf("%w: %q", ErrInvalidID, v)
	}
	return s.Get(id)
}

// Protection counts the stored values by form.
type Protection struct {
	Encrypted int `json:"encrypted"`
	Plaintext int `json:"plaintext"` // left from a release before SEC-05 until Migrate runs
}

// Stats reads every value's form (not the values).
func (s *Store) Stats() (Protection, error) {
	var p Protection
	ids, err := s.List()
	if err != nil {
		return p, err
	}
	for _, id := range ids {
		b, err := os.ReadFile(filepath.Join(s.dir, id))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return p, err
		}
		if bytes.HasPrefix(b, []byte(sealedMagic)) {
			p.Encrypted++
		} else {
			p.Plaintext++
		}
	}
	return p, nil
}

// Migrate encrypts the plaintext values a release before SEC-05 left (each rewritten
// atomically, so a crash leaves either form, both readable). It returns how many it encrypted.
func (s *Store) Migrate() (int, error) {
	if s.aead == nil {
		return 0, ErrSealed
	}
	ids, err := s.List()
	if err != nil {
		return 0, err
	}
	n := 0
	for _, id := range ids {
		b, err := os.ReadFile(filepath.Join(s.dir, id))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return n, err
		}
		v, sealed, err := s.decode(id, b)
		if err != nil {
			return n, err
		}
		if sealed {
			continue
		}
		if err := s.Set(id, v); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}
