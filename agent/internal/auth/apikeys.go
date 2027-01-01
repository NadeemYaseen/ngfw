package auth

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// KeyPrefix marks API key bearer tokens: gak_<id>_<secret>.
const KeyPrefix = "gak_"

// MaxAPIKeys bounds the number of keys per appliance.
const MaxAPIKeys = 200

var (
	// ErrKeyExists is returned when a key name is already in use.
	ErrKeyExists = errors.New("auth: api key name already exists")
	// ErrKeyNotFound is returned by Delete for unknown ids.
	ErrKeyNotFound = errors.New("auth: api key not found")
	// ErrTooManyKeys is returned when MaxAPIKeys is reached.
	ErrTooManyKeys = errors.New("auth: too many api keys")

	reKeyName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$`)
)

// APIKey is the stored form of a key: the secret itself is never persisted.
type APIKey struct {
	ID          string         `json:"id"`
	Name        string         `json:"name"`
	Role        appconfig.Role `json:"role"`
	Description string         `json:"description,omitempty"`
	Fingerprint string         `json:"fingerprint"` // sha256 of the full bearer token
	CreatedBy   string         `json:"created_by"`
	CreatedAt   time.Time      `json:"created_at"`
	ExpiresAt   time.Time      `json:"expires_at,omitzero"` // zero = never
	LastUsed    time.Time      `json:"last_used,omitzero"`  // in memory only; persisted on the next write
}

// Public is the key without its fingerprint, for listings.
func (k APIKey) Public() APIKey { k.Fingerprint = ""; return k }

// APIKeys is the persistent key store (<data_dir>/apikeys.json, mode 0600).
type APIKeys struct {
	mu   sync.Mutex
	path string
	keys []APIKey
	now  func() time.Time
}

// OpenAPIKeys loads (or creates) the store at path.
func OpenAPIKeys(path string) (*APIKeys, error) {
	k := &APIKeys{path: path, now: time.Now}
	b, err := os.ReadFile(path)
	switch {
	case err == nil:
		if err := json.Unmarshal(b, &k.keys); err != nil {
			return nil, fmt.Errorf("auth: parse %s: %w", path, err)
		}
	case errors.Is(err, os.ErrNotExist):
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("auth: read %s: %w", path, err)
	}
	return k, nil
}

// SetNow overrides the clock (tests).
func (k *APIKeys) SetNow(now func() time.Time) { k.mu.Lock(); k.now = now; k.mu.Unlock() }

// Create issues a key. ttl <= 0 means the key never expires. The returned token is shown once.
func (k *APIKeys) Create(name, description string, role appconfig.Role, createdBy string, ttl time.Duration) (token string, key APIKey, err error) {
	name = strings.TrimSpace(name)
	if !reKeyName.MatchString(name) {
		return "", APIKey{}, errors.New("auth: api key name must be 1-64 characters: letters, digits, space, '.', '_', '-'")
	}
	if !RoleKnown(role) {
		return "", APIKey{}, fmt.Errorf("auth: unknown role %q", role)
	}
	if len(description) > 256 {
		return "", APIKey{}, errors.New("auth: description too long (max 256)")
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if len(k.keys) >= MaxAPIKeys {
		return "", APIKey{}, ErrTooManyKeys
	}
	for _, e := range k.keys {
		if strings.EqualFold(e.Name, name) {
			return "", APIKey{}, ErrKeyExists
		}
	}
	id := randomID(4) // 8 hex chars; must not contain the '_' separator of the token
	for k.indexLocked(id) >= 0 {
		id = randomID(4)
	}
	token = KeyPrefix + id + "_" + randomToken(32)
	now := k.now().UTC()
	key = APIKey{ID: id, Name: name, Role: role, Description: description, Fingerprint: fingerprint(token), CreatedBy: createdBy, CreatedAt: now}
	if ttl > 0 {
		key.ExpiresAt = now.Add(ttl)
	}
	k.keys = append(k.keys, key)
	if err := k.saveLocked(); err != nil {
		k.keys = k.keys[:len(k.keys)-1]
		return "", APIKey{}, err
	}
	return token, key.Public(), nil
}

// IsAPIKey reports whether a bearer token looks like an API key.
func IsAPIKey(token string) bool { return strings.HasPrefix(token, KeyPrefix) }

// Lookup resolves a bearer token. ok is false for unknown, malformed or expired keys.
func (k *APIKeys) Lookup(token string) (APIKey, bool) {
	if !IsAPIKey(token) {
		return APIKey{}, false
	}
	rest := strings.TrimPrefix(token, KeyPrefix)
	id, _, ok := strings.Cut(rest, "_")
	if !ok {
		return APIKey{}, false
	}
	fp := fingerprint(token)
	k.mu.Lock()
	defer k.mu.Unlock()
	i := k.indexLocked(id)
	if i < 0 {
		return APIKey{}, false
	}
	key := &k.keys[i]
	if subtle.ConstantTimeCompare([]byte(key.Fingerprint), []byte(fp)) != 1 {
		return APIKey{}, false
	}
	now := k.now()
	if !key.ExpiresAt.IsZero() && !now.Before(key.ExpiresAt) {
		return APIKey{}, false
	}
	key.LastUsed = now.UTC()
	return key.Public(), true
}

// List returns all keys (without fingerprints), oldest first.
func (k *APIKeys) List() []APIKey {
	k.mu.Lock()
	defer k.mu.Unlock()
	out := make([]APIKey, len(k.keys))
	for i, e := range k.keys {
		out[i] = e.Public()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

// Get returns one key by id.
func (k *APIKeys) Get(id string) (APIKey, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	i := k.indexLocked(id)
	if i < 0 {
		return APIKey{}, false
	}
	return k.keys[i].Public(), true
}

// Delete revokes key id.
func (k *APIKeys) Delete(id string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	i := k.indexLocked(id)
	if i < 0 {
		return ErrKeyNotFound
	}
	k.keys = append(k.keys[:i], k.keys[i+1:]...)
	return k.saveLocked()
}

// Export returns all keys including fingerprints (for encrypted backups only).
func (k *APIKeys) Export() []APIKey {
	k.mu.Lock()
	defer k.mu.Unlock()
	out := make([]APIKey, len(k.keys))
	copy(out, k.keys)
	return out
}

// Import merges keys from a backup: a key with a known id replaces the stored one, others are
// added (subject to MaxAPIKeys). Keys with missing fields are skipped. It returns the number
// imported.
func (k *APIKeys) Import(keys []APIKey) (int, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	n := 0
	for _, key := range keys {
		if key.ID == "" || key.Fingerprint == "" || !reKeyName.MatchString(key.Name) || !RoleKnown(key.Role) {
			continue
		}
		key.LastUsed = time.Time{}
		if i := k.indexLocked(key.ID); i >= 0 {
			k.keys[i] = key
			n++
			continue
		}
		if len(k.keys) >= MaxAPIKeys {
			continue
		}
		dup := false
		for _, e := range k.keys {
			if strings.EqualFold(e.Name, key.Name) {
				dup = true
			}
		}
		if dup {
			continue
		}
		k.keys = append(k.keys, key)
		n++
	}
	if n == 0 {
		return 0, nil
	}
	return n, k.saveLocked()
}

// DeleteAll revokes every key (factory reset). It returns the number removed.
func (k *APIKeys) DeleteAll() (int, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	n := len(k.keys)
	k.keys = nil
	return n, k.saveLocked()
}

// RoleKnown reports whether r is one of the management roles.
func RoleKnown(r appconfig.Role) bool {
	return r == appconfig.RoleAdmin || r == appconfig.RoleOperator || r == appconfig.RoleAuditor || r == appconfig.RoleIPDR
}

func (k *APIKeys) indexLocked(id string) int {
	for i, e := range k.keys {
		if e.ID == id {
			return i
		}
	}
	return -1
}

func (k *APIKeys) saveLocked() error {
	b, err := json.MarshalIndent(k.keys, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(k.path), ".apikeys.*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	fail := func(err error) error { _ = tmp.Close(); _ = os.Remove(name); return err }
	if err := tmp.Chmod(0o600); err != nil {
		return fail(err)
	}
	if _, err := tmp.Write(b); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	return os.Rename(name, k.path)
}
