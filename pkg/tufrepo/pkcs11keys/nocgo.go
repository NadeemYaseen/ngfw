//go:build !cgo

// Package pkcs11keys keeps a TUF repository's release keys on PKCS#11 tokens (ADR-0168). It
// needs cgo; this build has none, so a repository whose keys are on a token cannot be used.
package pkcs11keys

import (
	"encoding/json"
	"errors"

	"github.com/gencore/ngfw/pkg/tufrepo"
)

func init() {
	tufrepo.RegisterKeyStore(Kind, func(json.RawMessage) (tufrepo.KeyStore, error) {
		return nil, errors.New("pkcs11keys: this build has no cgo, so no PKCS#11 support (build gencore-release with CGO_ENABLED=1)")
	})
}
