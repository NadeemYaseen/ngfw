package tufrepo

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"

	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

// KeyStore holds the release-side signing keys of a repository (ADR-0168): the root keys
// "root-1" … "root-N", "targets" and one per artefact class. File keys (keys/<name>.key) are for
// development and CI; production repositories keep them on a PKCS#11 token.
type KeyStore interface {
	// Signer returns the signer of a key. A key the store does not hold is an error wrapping
	// fs.ErrNotExist.
	Signer(name string) (signature.Signer, error)
	// Generate creates a key (Init). Stores whose keys are made elsewhere (in a key ceremony)
	// return the existing key's signer, or fs.ErrNotExist.
	Generate(name string) (signature.Signer, error)
	Close() error
}

// StoreFile is keys/store.json: the key store of a repository whose keys are not files. A
// repository with it never falls back to file keys.
const StoreFile = "store.json"

// StoreConfig is the content of keys/store.json.
type StoreConfig struct {
	Kind string `json:"kind"`
	// Config is the kind's own settings (no secrets: a PIN comes from the environment).
	Config json.RawMessage `json:"config,omitempty"`
}

var (
	storesMu sync.Mutex
	stores   = map[string]func(json.RawMessage) (KeyStore, error){}
)

// RegisterKeyStore makes a key store kind available to Open and Init (the PKCS#11 store
// registers "pkcs11"; it needs cgo, so only the release tool links it).
func RegisterKeyStore(kind string, open func(config json.RawMessage) (KeyStore, error)) {
	storesMu.Lock()
	defer storesMu.Unlock()
	stores[kind] = open
}

// OpenKeyStore opens a registered key store.
func OpenKeyStore(c StoreConfig) (KeyStore, error) {
	storesMu.Lock()
	open := stores[c.Kind]
	storesMu.Unlock()
	if open == nil {
		return nil, fmt.Errorf("tufrepo: key store %q is not available in this build", c.Kind)
	}
	return open(c.Config)
}

// FileKeys are PKCS#8 PEM Ed25519 files under a directory (development and CI).
type FileKeys struct{ Dir string }

func (f FileKeys) path(name string) string { return filepath.Join(f.Dir, name+".key") }

// Signer loads keys/<name>.key.
func (f FileKeys) Signer(name string) (signature.Signer, error) {
	k, err := LoadKey(f.path(name))
	if err != nil {
		return nil, err
	}
	return k.Signer(), nil
}

// Generate writes a fresh key file.
func (f FileKeys) Generate(name string) (signature.Signer, error) {
	k, err := GenerateKey()
	if err != nil {
		return nil, err
	}
	b, err := k.PEM()
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(f.path(name), b, 0o600); err != nil {
		return nil, err
	}
	return k.Signer(), nil
}

// Close does nothing.
func (FileKeys) Close() error { return nil }

// openStore returns the repository's key store: keys/store.json's, else its key files.
func openStore(dir string) (KeyStore, error) {
	b, err := os.ReadFile(filepath.Join(dir, "keys", StoreFile))
	if errors.Is(err, fs.ErrNotExist) {
		return FileKeys{Dir: filepath.Join(dir, "keys")}, nil
	}
	if err != nil {
		return nil, err
	}
	var c StoreConfig
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("tufrepo: keys/%s: %w", StoreFile, err)
	}
	return OpenKeyStore(c)
}

// PublicKey returns the TUF public key of a signer (Ed25519 or ECDSA P-256).
func PublicKey(s signature.Signer) (*metadata.Key, error) {
	pub, err := s.PublicKey()
	if err != nil {
		return nil, err
	}
	return metadata.KeyFromPublicKey(pub)
}
