package license

import (
	"fmt"
	"os"
)

// productionKeys are Gencore's licence-signing public keys, one base64 Ed25519 key per line.
// Public keys are not secret. The private key is created by a Gencore key holder with
// `gencore-license keygen` on an offline machine (ADR-0132 §8, at the same sitting as the
// release key ceremony, docs/security/release-key-ceremony.md) and never enters the repository;
// its public line is added here. Until then this is empty and products also accept the
// development keys they are configured with (ADR-0132 §7).
const productionKeys = ``

// ProductionKeys returns the compiled-in Gencore keys.
func ProductionKeys() Keyring {
	k, err := ParsePublicKeys([]byte(productionKeys), false)
	if err != nil {
		panic(err) // a broken constant is a build error
	}
	return k
}

// TrustedKeys is the keyring a product verifies with: the production keys, plus the
// development keys in devKeysFile when development keys are allowed (no production key is
// compiled in, or this is a development build). devKeysFile "" adds none.
func TrustedKeys(devKeysFile string, developmentBuild bool) (Keyring, error) {
	keys := ProductionKeys()
	if devKeysFile == "" {
		return keys, nil
	}
	if len(keys) > 0 && !developmentBuild {
		return keys, fmt.Errorf("license: development keys (%s) are ignored: this build trusts only Gencore's production keys", devKeysFile)
	}
	b, err := os.ReadFile(devKeysFile)
	if err != nil {
		return keys, fmt.Errorf("license: development keys: %w", err)
	}
	dev, err := ParsePublicKeys(b, true)
	if err != nil {
		return keys, err
	}
	return append(keys, dev...), nil
}
