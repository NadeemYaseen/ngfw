// Package backup creates and restores appliance backup bundles (AGT-09).
//
// A bundle is a single JSON file. Its manifest is always readable in clear (what, when, which
// host, whether secrets are inside); the payload (running document, optional version history,
// snapshots, secrets and API keys) is encrypted with AES-256-GCM under a key derived from a
// passphrase with Argon2id whenever the caller supplies a passphrase, and always when secrets
// are included. The manifest is bound to the ciphertext as additional authenticated data, so a
// swapped manifest is detected at decryption.
package backup

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"golang.org/x/crypto/argon2"

	"github.com/gencore/ngfw/agent/internal/auth"
	"github.com/gencore/ngfw/agent/internal/configstore"
	"github.com/gencore/ngfw/agent/internal/secrets"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// Format identifies the bundle layout; bump on incompatible changes.
const Format = "gencore-backup/1"

// MinPassphraseLen is the minimum passphrase length for encrypted bundles.
const MinPassphraseLen = 12

var (
	// ErrBadFormat is returned for files that are not bundles of a supported format.
	ErrBadFormat = errors.New("backup: not a gencore backup bundle")
	// ErrPassphraseRequired is returned when an encrypted bundle is decoded without a passphrase.
	ErrPassphraseRequired = errors.New("backup: passphrase required")
	// ErrBadPassphrase is returned when decryption fails (wrong passphrase or tampered bundle).
	ErrBadPassphrase = errors.New("backup: wrong passphrase or corrupted bundle")
	// ErrWeakPassphrase is returned for passphrases shorter than MinPassphraseLen.
	ErrWeakPassphrase = errors.New("backup: passphrase too short")
	// ErrSecretsNeedPassphrase is returned when secrets are requested without encryption.
	ErrSecretsNeedPassphrase = errors.New("backup: including secrets requires a passphrase")
	// ErrChecksum is returned when an unencrypted payload does not match its manifest checksum.
	ErrChecksum = errors.New("backup: payload checksum mismatch")
)

// Manifest describes a bundle without revealing its content.
type Manifest struct {
	Format       string              `json:"format"`
	CreatedAt    time.Time           `json:"created_at"`
	Hostname     string              `json:"hostname"`
	AgentVersion string              `json:"agent_version,omitempty"`
	Author       string              `json:"author,omitempty"`
	Running      configstore.Version `json:"running"`
	HasSecrets   bool                `json:"has_secrets"`
	HasHistory   bool                `json:"has_history"`
	HasAPIKeys   bool                `json:"has_api_keys"`
	Versions     int                 `json:"versions"`
	Snapshots    int                 `json:"snapshots"`
	Encrypted    bool                `json:"encrypted"`
	Checksum     string              `json:"checksum"` // sha256 of the payload JSON
}

// HistoryEntry is one stored version inside a bundle.
type HistoryEntry struct {
	Version configstore.Version `json:"version"`
	Config  *appconfig.Config   `json:"config"`
}

// Payload is the protected content.
type Payload struct {
	Running   *appconfig.Config      `json:"running"`
	Snapshots []configstore.Snapshot `json:"snapshots,omitempty"`
	History   []HistoryEntry         `json:"history,omitempty"`
	Secrets   map[string]string      `json:"secrets,omitempty"`
	APIKeys   []auth.APIKey          `json:"api_keys,omitempty"`
}

type kdfParams struct {
	Algorithm string `json:"alg"` // argon2id
	Memory    uint32 `json:"m"`   // KiB
	Time      uint32 `json:"t"`
	Threads   uint8  `json:"p"`
	Salt      string `json:"salt"` // base64
}

type envelope struct {
	Format     string     `json:"format"`
	Manifest   Manifest   `json:"manifest"`
	KDF        *kdfParams `json:"kdf,omitempty"`
	Nonce      string     `json:"nonce,omitempty"`
	Ciphertext string     `json:"ciphertext,omitempty"`
	Payload    *Payload   `json:"payload,omitempty"`
}

// Source is what Create reads; *configstore.Store implements it.
type Source interface {
	Running() (*appconfig.Config, configstore.Version)
	Versions() []configstore.Version
	Get(n uint64) (*appconfig.Config, configstore.Version, error)
	Snapshots() []configstore.Snapshot
}

// CreateOptions controls what goes into a bundle.
type CreateOptions struct {
	IncludeSecrets bool
	IncludeHistory bool
	Passphrase     string // required with IncludeSecrets; optional otherwise
	Author         string
	AgentVersion   string
	Now            func() time.Time
	// KDF cost (defaults to auth.DefaultArgon2; tests lower it).
	KDF *auth.Argon2Params
}

// Create builds a bundle from the store (and optionally the secrets and API keys stores).
func Create(src Source, sec *secrets.Store, keys *auth.APIKeys, opts CreateOptions) ([]byte, Manifest, error) {
	if opts.IncludeSecrets && opts.Passphrase == "" {
		return nil, Manifest{}, ErrSecretsNeedPassphrase
	}
	if opts.Passphrase != "" && len(opts.Passphrase) < MinPassphraseLen {
		return nil, Manifest{}, fmt.Errorf("%w: at least %d characters", ErrWeakPassphrase, MinPassphraseLen)
	}
	now := time.Now
	if opts.Now != nil {
		now = opts.Now
	}
	running, meta := src.Running()
	payload := Payload{Running: running, Snapshots: src.Snapshots()}
	if opts.IncludeHistory {
		for _, v := range src.Versions() {
			if v.N == meta.N {
				payload.History = append(payload.History, HistoryEntry{Version: v, Config: running})
				continue
			}
			doc, _, err := src.Get(v.N)
			if err != nil {
				return nil, Manifest{}, fmt.Errorf("backup: read version %d: %w", v.N, err)
			}
			payload.History = append(payload.History, HistoryEntry{Version: v, Config: doc})
		}
	}
	if opts.IncludeSecrets {
		if sec != nil {
			ids, err := sec.List()
			if err != nil {
				return nil, Manifest{}, err
			}
			payload.Secrets = map[string]string{}
			for _, id := range ids {
				v, err := sec.Get(id)
				if err != nil {
					return nil, Manifest{}, err
				}
				payload.Secrets[id] = v
			}
		}
		if keys != nil {
			payload.APIKeys = keys.Export()
		}
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, Manifest{}, err
	}
	sum := sha256.Sum256(raw)
	m := Manifest{
		Format: Format, CreatedAt: now().UTC().Truncate(time.Second), Hostname: running.System.Hostname, AgentVersion: opts.AgentVersion,
		Author: opts.Author, Running: meta, HasSecrets: len(payload.Secrets) > 0, HasHistory: opts.IncludeHistory, HasAPIKeys: len(payload.APIKeys) > 0,
		Versions: len(src.Versions()), Snapshots: len(payload.Snapshots), Encrypted: opts.Passphrase != "", Checksum: hex.EncodeToString(sum[:]),
	}
	env := envelope{Format: Format, Manifest: m}
	if opts.Passphrase == "" {
		env.Payload = &payload
	} else {
		p := auth.DefaultArgon2
		if opts.KDF != nil {
			p = *opts.KDF
		}
		if p.Memory == 0 || p.Time == 0 || p.Threads == 0 || p.Memory > maxKDFMemory || p.Time > maxKDFTime || p.Threads > maxKDFThreads {
			return nil, Manifest{}, fmt.Errorf("backup: key derivation parameters %+v outside what restore accepts", p)
		}
		salt := make([]byte, 16)
		if _, err := rand.Read(salt); err != nil {
			return nil, Manifest{}, err
		}
		key := argon2.IDKey([]byte(opts.Passphrase), salt, p.Time, p.Memory, p.Threads, 32)
		gcm, err := newGCM(key)
		if err != nil {
			return nil, Manifest{}, err
		}
		nonce := make([]byte, gcm.NonceSize())
		if _, err := rand.Read(nonce); err != nil {
			return nil, Manifest{}, err
		}
		aad, _ := json.Marshal(m)
		ct := gcm.Seal(nil, nonce, raw, aad)
		env.KDF = &kdfParams{Algorithm: "argon2id", Memory: p.Memory, Time: p.Time, Threads: p.Threads, Salt: base64.StdEncoding.EncodeToString(salt)}
		env.Nonce = base64.StdEncoding.EncodeToString(nonce)
		env.Ciphertext = base64.StdEncoding.EncodeToString(ct)
	}
	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return nil, Manifest{}, err
	}
	return append(out, '\n'), m, nil
}

// Upper bounds on the key-derivation cost a bundle may ask for. Bundles are uploaded by operators
// and the parameters are read before anything is authenticated, so a crafted bundle must not be
// able to make the agent allocate gigabytes or spin for minutes. 8x the default memory and about
// 5x the default passes leaves room for stronger settings in future releases.
const (
	maxKDFMemory  = 512 * 1024 // KiB
	maxKDFTime    = 16
	maxKDFThreads = 16
)

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func parse(data []byte) (*envelope, error) {
	var env envelope
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadFormat, err)
	}
	if env.Format != Format || env.Manifest.Format != Format {
		return nil, fmt.Errorf("%w: format %q", ErrBadFormat, env.Format)
	}
	return &env, nil
}

// Inspect returns the clear-text manifest of a bundle.
func Inspect(data []byte) (Manifest, error) {
	env, err := parse(data)
	if err != nil {
		return Manifest{}, err
	}
	return env.Manifest, nil
}

// Decode opens a bundle; passphrase may be empty for unencrypted bundles.
func Decode(data []byte, passphrase string) (*Payload, Manifest, error) {
	env, err := parse(data)
	if err != nil {
		return nil, Manifest{}, err
	}
	m := env.Manifest
	var raw []byte
	if env.Ciphertext == "" {
		if env.Payload == nil {
			return nil, m, fmt.Errorf("%w: no payload", ErrBadFormat)
		}
		raw, err = json.Marshal(env.Payload)
		if err != nil {
			return nil, m, err
		}
	} else {
		if passphrase == "" {
			return nil, m, ErrPassphraseRequired
		}
		if env.KDF == nil || env.KDF.Algorithm != "argon2id" || env.KDF.Memory == 0 || env.KDF.Time == 0 || env.KDF.Threads == 0 || env.KDF.Memory > maxKDFMemory || env.KDF.Time > maxKDFTime || env.KDF.Threads > maxKDFThreads {
			return nil, m, fmt.Errorf("%w: unsupported key derivation", ErrBadFormat)
		}
		salt, err := base64.StdEncoding.DecodeString(env.KDF.Salt)
		if err != nil || len(salt) < 8 {
			return nil, m, fmt.Errorf("%w: bad salt", ErrBadFormat)
		}
		nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
		if err != nil {
			return nil, m, fmt.Errorf("%w: bad nonce", ErrBadFormat)
		}
		ct, err := base64.StdEncoding.DecodeString(env.Ciphertext)
		if err != nil {
			return nil, m, fmt.Errorf("%w: bad ciphertext", ErrBadFormat)
		}
		key := argon2.IDKey([]byte(passphrase), salt, env.KDF.Time, env.KDF.Memory, env.KDF.Threads, 32)
		gcm, err := newGCM(key)
		if err != nil {
			return nil, m, err
		}
		if len(nonce) != gcm.NonceSize() {
			return nil, m, fmt.Errorf("%w: bad nonce size", ErrBadFormat)
		}
		aad, _ := json.Marshal(m)
		raw, err = gcm.Open(nil, nonce, ct, aad)
		if err != nil {
			return nil, m, ErrBadPassphrase
		}
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != m.Checksum {
		return nil, m, ErrChecksum
	}
	var p Payload
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, m, fmt.Errorf("%w: payload: %v", ErrBadFormat, err)
	}
	if p.Running == nil {
		return nil, m, fmt.Errorf("%w: payload has no running document", ErrBadFormat)
	}
	return &p, m, nil
}

// RestoreMode says what to do with the restored document.
type RestoreMode string

const (
	// ModeCandidate stores the document as the candidate for review.
	ModeCandidate RestoreMode = "candidate"
	// ModeCommit stores and commits it (validation + apply).
	ModeCommit RestoreMode = "commit"
)

// RestoreOptions controls Restore.
type RestoreOptions struct {
	Mode           RestoreMode
	RestoreSecrets bool // write payload secrets into the secrets store
	RestoreAPIKeys bool // import payload API keys
	Author, Source string
	Message        string
}

// Result reports what Restore did.
type Result struct {
	Version           *configstore.Version `json:"version,omitempty"` // set in commit mode
	Candidate         bool                 `json:"candidate"`
	Problems          appconfig.Problems   `json:"problems"`
	SecretsRestored   int                  `json:"secrets_restored"`
	APIKeysRestored   int                  `json:"api_keys_restored"`
	SnapshotsRestored int                  `json:"snapshots_restored"`
}

// Restore applies a decoded payload to the stores. Secrets are written before the document so
// that a committed document can resolve them. In candidate mode nothing is applied.
func Restore(ctx context.Context, store *configstore.Store, sec *secrets.Store, keys *auth.APIKeys, p *Payload, opts RestoreOptions) (Result, error) {
	var res Result
	if opts.Mode == "" {
		opts.Mode = ModeCandidate
	}
	if opts.Mode != ModeCandidate && opts.Mode != ModeCommit {
		return res, fmt.Errorf("backup: unknown restore mode %q", opts.Mode)
	}
	if opts.RestoreSecrets && sec != nil {
		for id, v := range p.Secrets {
			if err := sec.Set(id, v); err != nil {
				return res, err
			}
			res.SecretsRestored++
		}
	}
	if opts.RestoreAPIKeys && keys != nil && len(p.APIKeys) > 0 {
		n, err := keys.Import(p.APIKeys)
		if err != nil {
			return res, err
		}
		res.APIKeysRestored = n
	}
	raw, err := json.Marshal(p.Running)
	if err != nil {
		return res, err
	}
	cfg, err := store.SetCandidateJSON(raw)
	if err != nil {
		return res, err
	}
	res.Candidate = true
	res.Problems = appconfig.Validate(cfg)
	if res.Problems == nil {
		res.Problems = appconfig.Problems{}
	}
	if opts.Mode == ModeCommit {
		msg := opts.Message
		if msg == "" {
			msg = "restored from backup"
		}
		v, err := store.Commit(ctx, configstore.CommitOptions{Author: opts.Author, Source: opts.Source, Message: msg})
		if err != nil {
			return res, err
		}
		res.Version = &v
		res.Candidate = false
	}
	if len(p.Snapshots) > 0 {
		n, err := store.ImportSnapshots(p.Snapshots)
		if err != nil {
			return res, err
		}
		res.SnapshotsRestored = n
	}
	return res, nil
}
