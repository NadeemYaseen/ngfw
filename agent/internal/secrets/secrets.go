// Package secrets resolves "secret://<id>" references used by the appliance configuration.
//
// This is the file-backed baseline (one file per secret under <data_dir>/secrets, mode 0600,
// directory 0700). SEC-05 adds TPM sealing / LUKS on top; the reference format and this API stay.
package secrets

import (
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

// Store is a directory of secret files.
type Store struct{ dir string }

// Open creates the directory if needed and tightens its mode.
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
	return strings.TrimRight(string(b), "\r\n"), nil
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
	if _, err := tmp.WriteString(value); err != nil {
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
