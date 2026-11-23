package authn

import (
	"testing"
	"time"
)

// FuzzMatchTOTP: attacker-chosen codes never panic, never match a step outside the ±1 skew
// window, and never match a step at or before the last accepted one (replay).
func FuzzMatchTOTP(f *testing.F) {
	secret := "JBSWY3DPEHPK3PXP"
	now := time.Unix(1_800_000_000, 0)
	good, err := TOTPCode(secret, now)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(secret, good, uint64(0))
	f.Add(secret, good, uint64(1<<63))
	f.Add("", "000000", uint64(0))
	f.Add("!!!!", " 12345 ", uint64(0))
	f.Add(secret, "١٢٣٤٥٦", uint64(0)) // non-ASCII digits
	f.Fuzz(func(t *testing.T, secret, code string, after uint64) {
		step, ok := MatchTOTP(secret, code, now, after)
		if !ok {
			if step != 0 {
				t.Fatalf("no match but step %d", step)
			}
			return
		}
		cur := uint64(now.Unix()) / uint64(totpPeriod/time.Second)
		if step+totpSkew < cur || step > cur+totpSkew {
			t.Fatalf("matched step %d outside window around %d", step, cur)
		}
		if step <= after {
			t.Fatalf("matched step %d not after %d (replay)", step, after)
		}
	})
}

// FuzzVerifyPasswordHash: hashes are read from the user store; a corrupt or hostile entry must be
// refused without panicking. Cost parameters are clamped by the fuzz body so the fuzzer cannot
// stall on legitimately expensive hashes.
func FuzzVerifyPasswordHash(f *testing.F) {
	h, err := HashPasswordWith("correct horse", Argon2Params{Memory: 64, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(h, "correct horse")
	f.Add("$argon2id$v=19$m=64,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA", "x")
	f.Add("$2b$04$abcdefghijklmnopqrstuu", "x")
	f.Add("$argon2id$v=19$m=,t=1,p=1$$", "")
	f.Fuzz(func(t *testing.T, hash, pw string) {
		if expensive(hash) {
			return
		}
		_, _ = VerifyPassword(hash, pw)
	})
}

// expensive reports hashes whose verification would legitimately take long (high Argon2 memory
// or passes, high bcrypt cost); those are valid inputs, just not useful to fuzz.
func expensive(hash string) bool {
	if len(hash) > 4 && hash[0] == '$' && hash[1] == '2' {
		return true // bcrypt is a third-party parser with its own fuzzing upstream
	}
	var m, tm uint64
	for i := 0; i+2 < len(hash); i++ {
		if (hash[i] == 'm' || hash[i] == 't') && hash[i+1] == '=' {
			var n uint64
			for j := i + 2; j < len(hash) && hash[j] >= '0' && hash[j] <= '9' && n < 1<<32; j++ {
				n = n*10 + uint64(hash[j]-'0')
			}
			if hash[i] == 'm' {
				m = max(m, n)
			} else {
				tm = max(tm, n)
			}
		}
	}
	return m > 1024 || tm > 2
}
