package main

import (
	"crypto/ecdh"
	"fmt"
	"log/slog"
	"path/filepath"
	"sync"

	"github.com/gencore/ngfw/agent/internal/agentcfg"
	"github.com/gencore/ngfw/agent/internal/capture"
	"github.com/gencore/ngfw/agent/internal/keyring"
	"github.com/gencore/ngfw/agent/internal/secrets"
)

// Purposes of the keys derived from the KEK (ADR-0124).
const (
	purposeSecrets = "secrets/v1"
)

// The keyring is opened once per process: unsealing runs tpm2-tools (several TPM commands).
var (
	keysMu   sync.Mutex
	keysOpen = map[string]*keyring.Keyring{}
	// sealer replaces the tpm2-tools sealer in tests (they never touch a host's TPM).
	sealer keyring.Sealer
)

func keysDir(cfg agentcfg.Config) string    { return filepath.Join(cfg.DataDir, "keys") }
func secretsDir(cfg agentcfg.Config) string { return filepath.Join(cfg.DataDir, "secrets") }

// openKeyring loads (or creates) the appliance's key-encryption key.
func openKeyring(cfg agentcfg.Config, log *slog.Logger) (*keyring.Keyring, error) {
	keysMu.Lock()
	defer keysMu.Unlock()
	dir := keysDir(cfg)
	if k := keysOpen[dir]; k != nil {
		return k, nil
	}
	mode := keyring.Mode(cfg.KeyProtection)
	if mode == "auto" {
		mode = keyring.ModeAuto
	}
	if log == nil {
		log = slog.Default()
	}
	k, err := keyring.Open(keyring.Options{Dir: dir, Mode: mode, Logger: log, Sealer: sealer})
	if err != nil {
		return nil, err
	}
	keysOpen[dir] = k
	return k, nil
}

// openSecrets opens the secret store encrypted under the KEK (SEC-05). Values a release before
// SEC-05 left in plaintext are still read; migrateSecrets encrypts them.
func openSecrets(cfg agentcfg.Config) (*secrets.Store, error) {
	k, err := openKeyring(cfg, nil)
	if err != nil {
		return nil, fmt.Errorf("secrets: %w", err)
	}
	a, err := k.AEAD(purposeSecrets)
	if err != nil {
		return nil, err
	}
	return secrets.OpenSealed(secretsDir(cfg), a)
}

// migrateSecrets encrypts plaintext values at the agent's start. The upgrade snapshot taken
// before it (install.sh, ADR-0052) keeps the plaintext store for a rollback to the release before.
func migrateSecrets(cfg agentcfg.Config, log *slog.Logger) {
	sec, err := openSecrets(cfg)
	if err != nil {
		log.Error("secret store not opened", "err", err)
		return
	}
	n, err := sec.Migrate()
	if err != nil {
		log.Error("encrypting plaintext secrets failed", "err", err, "encrypted", n)
		return
	}
	if n > 0 {
		log.Info("plaintext secrets encrypted", "count", n)
	}
}

// captureKey is the X25519 key capture segments are encrypted to (ADR-0124 §4): derived from the
// KEK, so it is never stored and cannot be deleted apart from it. capd gets only its public half.
func captureKey(cfg agentcfg.Config) (*ecdh.PrivateKey, error) {
	k, err := openKeyring(cfg, nil)
	if err != nil {
		return nil, err
	}
	seed, err := k.Key(capture.CaptureKeyPurpose)
	if err != nil {
		return nil, err
	}
	return capture.KeyFromSeed(seed)
}
