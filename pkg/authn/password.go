// Package authn holds credential primitives shared by gencore-agent and Gencore Central:
// Argon2id/bcrypt password hashing with a length-based policy (NIST SP 800-63B) and RFC 6238
// TOTP. It answers "is this credential valid"; sessions, lockout and policy live with each service.
package authn

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
)

// Argon2Params are the Argon2id cost parameters.
type Argon2Params struct {
	Memory  uint32 // KiB
	Time    uint32
	Threads uint8
	SaltLen uint32
	KeyLen  uint32
}

// DefaultArgon2 follows the OWASP 2024 recommendation with headroom (64 MiB, t=3, p=4): ~80 ms on
// an EDGE-8 class CPU, which is acceptable for interactive logins and expensive for offline attack.
var DefaultArgon2 = Argon2Params{Memory: 64 * 1024, Time: 3, Threads: 4, SaltLen: 16, KeyLen: 32}

var (
	// ErrUnsupportedHash is returned for hash formats the agent cannot verify.
	ErrUnsupportedHash = errors.New("auth: unsupported password hash format")
	// ErrMalformedHash is returned for a recognised format with a corrupt encoding.
	ErrMalformedHash = errors.New("auth: malformed password hash")
	// ErrWeakPassword is returned by CheckPasswordPolicy.
	ErrWeakPassword = errors.New("auth: password does not meet the policy")
)

const (
	// MinPasswordLen is the minimum accepted password length (NIST SP 800-63B: length over complexity).
	MinPasswordLen = 12
	// MaxPasswordLen bounds hashing cost and request size.
	MaxPasswordLen = 256
)

// CheckPasswordPolicy enforces length limits and rejects passwords equal to the user name.
func CheckPasswordPolicy(password, username string) error {
	n := utf8.RuneCountInString(password)
	switch {
	case n < MinPasswordLen:
		return fmt.Errorf("%w: at least %d characters required", ErrWeakPassword, MinPasswordLen)
	case n > MaxPasswordLen:
		return fmt.Errorf("%w: at most %d characters allowed", ErrWeakPassword, MaxPasswordLen)
	case username != "" && strings.EqualFold(strings.TrimSpace(password), username):
		return fmt.Errorf("%w: must differ from the user name", ErrWeakPassword)
	case strings.TrimSpace(password) != password:
		return fmt.Errorf("%w: leading or trailing whitespace is not allowed", ErrWeakPassword)
	}
	return nil
}

// HashPassword hashes with Argon2id and DefaultArgon2, producing a PHC string
// ($argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>).
func HashPassword(password string) (string, error) {
	return HashPasswordWith(password, DefaultArgon2)
}

// HashPasswordWith hashes with explicit parameters.
func HashPasswordWith(password string, p Argon2Params) (string, error) {
	if p.Memory == 0 || p.Time == 0 || p.Threads == 0 || p.SaltLen < 8 || p.KeyLen < 16 {
		return "", errors.New("auth: invalid argon2 parameters")
	}
	salt := make([]byte, p.SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, p.Time, p.Memory, p.Threads, p.KeyLen)
	b64 := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, p.Memory, p.Time, p.Threads,
		b64.EncodeToString(salt), b64.EncodeToString(key)), nil
}

// VerifyPassword checks password against an Argon2id (PHC) or bcrypt ($2a$/$2b$) hash. It returns
// (false, nil) for a wrong password and a non-nil error only for hashes it cannot interpret.
func VerifyPassword(hash, password string) (bool, error) {
	switch {
	case strings.HasPrefix(hash, "$argon2id$"):
		return verifyArgon2id(hash, password)
	case strings.HasPrefix(hash, "$2a$"), strings.HasPrefix(hash, "$2b$"), strings.HasPrefix(hash, "$2y$"):
		err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
		switch {
		case err == nil:
			return true, nil
		case errors.Is(err, bcrypt.ErrMismatchedHashAndPassword):
			return false, nil
		default:
			return false, fmt.Errorf("%w: %v", ErrMalformedHash, err)
		}
	default:
		return false, ErrUnsupportedHash
	}
}

func verifyArgon2id(hash, password string) (bool, error) {
	// $argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>
	parts := strings.Split(hash, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, ErrMalformedHash
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false, fmt.Errorf("%w: unsupported argon2 version %q", ErrMalformedHash, parts[2])
	}
	var p Argon2Params
	for _, kv := range strings.Split(parts[3], ",") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return false, ErrMalformedHash
		}
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return false, ErrMalformedHash
		}
		switch k {
		case "m":
			p.Memory = uint32(n)
		case "t":
			p.Time = uint32(n)
		case "p":
			if n == 0 || n > 255 {
				return false, ErrMalformedHash
			}
			p.Threads = uint8(n)
		default:
			return false, ErrMalformedHash
		}
	}
	if p.Memory == 0 || p.Time == 0 || p.Threads == 0 || p.Memory > 4*1024*1024 || p.Time > 64 {
		return false, fmt.Errorf("%w: argon2 parameters out of range", ErrMalformedHash)
	}
	b64 := base64.RawStdEncoding
	salt, err := b64.DecodeString(parts[4])
	if err != nil || len(salt) < 8 {
		return false, ErrMalformedHash
	}
	want, err := b64.DecodeString(parts[5])
	if err != nil || len(want) < 16 {
		return false, ErrMalformedHash
	}
	got := argon2.IDKey([]byte(password), salt, p.Time, p.Memory, p.Threads, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}

// dummyHash is verified when a login names an unknown user so that response time does not reveal
// which user names exist. Parameters match DefaultArgon2. It is made on first use: hashing at
// package init cost every process of the binary (privd, capd, setup) 64 MB and 70 ms at start.
var dummyHash = sync.OnceValue(func() string {
	h, err := HashPassword("gencore-timing-equalizer")
	if err != nil {
		panic(err)
	}
	return h
})

// BurnVerification spends the same CPU time as a real Argon2id verification.
func BurnVerification(password string) { _, _ = VerifyPassword(dummyHash(), password) }
