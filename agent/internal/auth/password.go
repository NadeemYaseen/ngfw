// Package auth implements local authentication primitives for the agent API: sessions, API keys,
// brute-force lockout and the TOTP replay guard. Password hashing and TOTP math are shared with
// Central in pkg/authn and re-exported here. Policy decisions (who may do what) live in the api
// package; this package only answers "is this credential valid".
package auth

import "github.com/gencore/ngfw/pkg/authn"

// Argon2Params are the Argon2id cost parameters.
type Argon2Params = authn.Argon2Params

// Re-exported from pkg/authn.
var (
	DefaultArgon2      = authn.DefaultArgon2
	ErrUnsupportedHash = authn.ErrUnsupportedHash
	ErrMalformedHash   = authn.ErrMalformedHash
	ErrWeakPassword    = authn.ErrWeakPassword
)

// Password length limits.
const (
	MinPasswordLen = authn.MinPasswordLen
	MaxPasswordLen = authn.MaxPasswordLen
)

// CheckPasswordPolicy enforces length limits and rejects passwords equal to the user name.
func CheckPasswordPolicy(password, username string) error {
	return authn.CheckPasswordPolicy(password, username)
}

// HashPassword hashes with Argon2id and DefaultArgon2.
func HashPassword(password string) (string, error) { return authn.HashPassword(password) }

// HashPasswordWith hashes with explicit parameters.
func HashPasswordWith(password string, p Argon2Params) (string, error) {
	return authn.HashPasswordWith(password, p)
}

// VerifyPassword checks password against an Argon2id or bcrypt hash.
func VerifyPassword(hash, password string) (bool, error) { return authn.VerifyPassword(hash, password) }

// BurnVerification spends the same CPU time as a real Argon2id verification.
func BurnVerification(password string) { authn.BurnVerification(password) }
