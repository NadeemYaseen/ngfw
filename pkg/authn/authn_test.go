package authn

import (
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

)

var fast = Argon2Params{Memory: 8 * 1024, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}

func TestArgon2RoundTrip(t *testing.T) {
	h, err := HashPasswordWith("correct horse battery", fast)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=8192,t=1,p=1$") {
		t.Fatalf("unexpected format %q", h)
	}
	if ok, err := VerifyPassword(h, "correct horse battery"); err != nil || !ok {
		t.Fatalf("verify = %v %v", ok, err)
	}
	if ok, err := VerifyPassword(h, "wrong"); err != nil || ok {
		t.Fatalf("wrong password accepted: %v %v", ok, err)
	}
	h2, _ := HashPasswordWith("correct horse battery", fast)
	if h2 == h {
		t.Fatal("salt not random")
	}
}
func TestBcryptAndUnsupported(t *testing.T) {
	bh, err := bcrypt.GenerateFromPassword([]byte("secret-pass-123"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := VerifyPassword(string(bh), "secret-pass-123"); err != nil || !ok {
		t.Fatalf("bcrypt verify = %v %v", ok, err)
	}
	if ok, _ := VerifyPassword(string(bh), "nope"); ok {
		t.Fatal("bcrypt wrong password accepted")
	}
	if _, err := VerifyPassword("$6$salt$hash", "x"); !errors.Is(err, ErrUnsupportedHash) {
		t.Fatalf("sha512-crypt should be unsupported, got %v", err)
	}
	for _, bad := range []string{"$argon2id$", "$argon2id$v=18$m=1,t=1,p=1$c2FsdHNhbHQ$aGFzaA", "$argon2id$v=19$m=1,t=1,p=1$!!$aGFzaA", "$argon2id$v=19$x=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA"} {
		if _, err := VerifyPassword(bad, "x"); !errors.Is(err, ErrMalformedHash) {
			t.Errorf("%q: want ErrMalformedHash, got %v", bad, err)
		}
	}
}
func TestPasswordPolicy(t *testing.T) {
	if err := CheckPasswordPolicy("short", "admin"); !errors.Is(err, ErrWeakPassword) {
		t.Fatal("short accepted")
	}
	if err := CheckPasswordPolicy(" padded-password ", "admin"); !errors.Is(err, ErrWeakPassword) {
		t.Fatal("whitespace accepted")
	}
	if err := CheckPasswordPolicy("Administrator", "administrator"); !errors.Is(err, ErrWeakPassword) {
		t.Fatal("username accepted")
	}
	if err := CheckPasswordPolicy("a-perfectly-fine-passphrase", "admin"); err != nil {
		t.Fatal(err)
	}
}
func TestTOTPRFC6238Vectors(t *testing.T) {
	// RFC 6238 Appendix B, SHA1 seed "12345678901234567890"; we use 6 digits (last 6 of the 8).
	key := []byte("12345678901234567890")
	for _, v := range []struct {
		unix int64
		code string
	}{{59, "94287082"}, {1111111109, "07081804"}, {1111111111, "14050471"}, {1234567890, "89005924"}, {2000000000, "69279037"}} {
		if got := hotp(key, uint64(v.unix)/30, 8); got != v.code {
			t.Errorf("T=%d: got %s, want %s", v.unix, got, v.code)
		}
	}
	secret := b32.EncodeToString(key)
	code, err := TOTPCode(secret, time.Unix(59, 0))
	if err != nil || code != "287082" {
		t.Fatalf("6-digit code = %s %v", code, err)
	}
}

func TestMatchTOTPReplayAcrossCallers(t *testing.T) {
	secret := NewTOTPSecret()
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	code, _ := TOTPCode(secret, now)
	step, ok := MatchTOTP(secret, code, now, 0)
	if !ok {
		t.Fatal("valid code rejected")
	}
	if _, ok := MatchTOTP(secret, code, now, step); ok {
		t.Fatal("replayed step accepted")
	}
	if _, ok := MatchTOTP(secret, "12345", now, 0); ok {
		t.Fatal("short code accepted")
	}
}
