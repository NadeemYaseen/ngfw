package backup

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

// FuzzDecode: an uploaded bundle never panics the agent, and a bundle that decodes without a
// passphrase always carries a running document whose checksum matched.
func FuzzDecode(f *testing.F) {
	src := newEnv(f)
	src.populate(f)
	plain, _, err := Create(src.store, src.sec, src.keys, CreateOptions{IncludeHistory: true})
	if err != nil {
		f.Fatal(err)
	}
	enc, _, err := Create(src.store, src.sec, src.keys, CreateOptions{IncludeSecrets: true, Passphrase: "pass-phrase-123", KDF: &fastKDF})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(plain)
	f.Add(enc)
	f.Add([]byte(`{"format":"` + Format + `","manifest":{"format":"` + Format + `"}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if _, err := Inspect(data); err != nil && !errors.Is(err, ErrBadFormat) {
			t.Fatalf("inspect: unexpected error class %v", err)
		}
		// No passphrase: the KDF is never run, so the fuzzer cannot stall on Argon2 cost.
		p, _, err := Decode(data, "")
		if err == nil && (p == nil || p.Running == nil) {
			t.Fatal("decoded bundle without a running document")
		}
	})
}

// TestDecodeRefusesExpensiveKDF: a crafted bundle cannot make restore allocate gigabytes.
func TestDecodeRefusesExpensiveKDF(t *testing.T) {
	for _, kdf := range []string{
		`"m":4194304,"t":1,"p":1`, // 4 GiB
		`"m":65536,"t":64,"p":1`,
		`"m":65536,"t":3,"p":255`,
		`"m":0,"t":3,"p":4`,
	} {
		bundle := fmt.Sprintf(`{"format":%q,"manifest":{"format":%q},"kdf":{"alg":"argon2id",%s,"salt":"c2FsdHNhbHRzYWx0"},"nonce":"AAAAAAAAAAAAAAAA","ciphertext":"AAAA"}`, Format, Format, kdf)
		start := time.Now()
		if _, _, err := Decode([]byte(bundle), "pass"); !errors.Is(err, ErrBadFormat) {
			t.Errorf("kdf %s: err = %v, want ErrBadFormat", kdf, err)
		}
		if d := time.Since(start); d > time.Second {
			t.Errorf("kdf %s: refusal took %v", kdf, d)
		}
	}
	src := newEnv(t)
	if _, _, err := Create(src.store, src.sec, src.keys, CreateOptions{Passphrase: "pass-phrase-123", KDF: &auth4GiB}); err == nil {
		t.Error("Create accepted parameters restore would refuse")
	}
}
