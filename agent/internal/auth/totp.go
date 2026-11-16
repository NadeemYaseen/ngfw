package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6238 TOTP uses HMAC-SHA1 for authenticator-app compatibility
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"
)

// TOTP parameters (RFC 6238 defaults understood by every authenticator app).
const (
	totpPeriod = 30 * time.Second
	totpDigits = 6
	totpSkew   = 1 // accept codes one step before/after to absorb clock drift
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewTOTPSecret returns a random 160-bit secret, base32-encoded without padding.
func NewTOTPSecret() string {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b32.EncodeToString(b)
}

// TOTPURI builds the otpauth:// URI authenticator apps import (usually via QR code).
func TOTPURI(issuer, account, secret string) string {
	label := url.PathEscape(issuer + ":" + account)
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprint(totpDigits))
	q.Set("period", fmt.Sprint(int(totpPeriod/time.Second)))
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// hotp computes RFC 4226 HOTP for a counter.
func hotp(key []byte, counter uint64, digits int) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	mod := uint32(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, code%mod)
}

// TOTPCode returns the code for secret at t (tests and enrolment previews).
func TOTPCode(secret string, t time.Time) (string, error) {
	key, err := b32.DecodeString(strings.ToUpper(strings.TrimSpace(secret)))
	if err != nil {
		return "", fmt.Errorf("auth: invalid TOTP secret: %w", err)
	}
	return hotp(key, uint64(t.Unix())/uint64(totpPeriod/time.Second), totpDigits), nil
}

// TOTPGuard verifies codes and rejects replays: each user's accepted time step must increase.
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
	code = strings.TrimSpace(code)
	if len(code) != totpDigits {
		return false
	}
	key, err := b32.DecodeString(strings.ToUpper(strings.TrimSpace(secret)))
	if err != nil || len(key) == 0 {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	step := uint64(g.now().Unix()) / uint64(totpPeriod/time.Second)
	for d := -totpSkew; d <= totpSkew; d++ {
		s := step + uint64(int64(d))
		if subtle.ConstantTimeCompare([]byte(hotp(key, s, totpDigits)), []byte(code)) == 1 {
			if s <= g.last[user] {
				return false // replay of an already used (or older) code
			}
			g.last[user] = s
			return true
		}
	}
	return false
}

// Forget drops replay state for user (after disabling MFA).
func (g *TOTPGuard) Forget(user string) { g.mu.Lock(); delete(g.last, user); g.mu.Unlock() }

// TOTPSecretID is the secret-store id holding a user's TOTP secret.
func TOTPSecretID(user string) string { return "totp-" + user }
