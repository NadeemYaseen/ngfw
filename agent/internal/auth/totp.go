package auth

import (
	"sync"
	"time"

	"github.com/gencore/ngfw/pkg/authn"
)

// NewTOTPSecret returns a random 160-bit secret, base32-encoded without padding.
func NewTOTPSecret() string { return authn.NewTOTPSecret() }

// TOTPURI builds the otpauth:// URI authenticator apps import.
func TOTPURI(issuer, account, secret string) string { return authn.TOTPURI(issuer, account, secret) }

// TOTPCode returns the code for secret at t.
func TOTPCode(secret string, t time.Time) (string, error) { return authn.TOTPCode(secret, t) }

// TOTPGuard verifies codes and rejects replays: each user's accepted time step must increase.
// The agent is a single process, so the replay state is kept in memory.
type TOTPGuard struct {
	mu   sync.Mutex
	last map[string]uint64
	now  func() time.Time
}

// NewTOTPGuard creates a guard.
func NewTOTPGuard() *TOTPGuard { return &TOTPGuard{last: map[string]uint64{}, now: time.Now} }

// SetNow overrides the clock (tests).
func (g *TOTPGuard) SetNow(now func() time.Time) { g.mu.Lock(); g.now = now; g.mu.Unlock() }

// Verify checks code against secret for user; a code is accepted once.
func (g *TOTPGuard) Verify(user, secret, code string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	step, ok := authn.MatchTOTP(secret, code, g.now(), g.last[user])
	if ok {
		g.last[user] = step
	}
	return ok
}

// Forget drops replay state for user (after disabling MFA).
func (g *TOTPGuard) Forget(user string) { g.mu.Lock(); delete(g.last, user); g.mu.Unlock() }

// TOTPSecretID is the secret-store id holding a user's TOTP secret.
func TOTPSecretID(user string) string { return "totp-" + user }
