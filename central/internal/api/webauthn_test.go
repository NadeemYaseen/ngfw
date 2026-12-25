package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gencore/ngfw/central/internal/pgtest"
	"github.com/gencore/ngfw/central/internal/seal"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/internal/tenancy"
	"github.com/gencore/ngfw/pkg/authn"
)

const testOrigin = "https://central.example.com"

var b64 = base64.RawURLEncoding

// softKey is a minimal FIDO2 authenticator: ES256, "none" attestation, a counter.
type softKey struct {
	t       *testing.T
	key     *ecdsa.PrivateKey
	id      []byte
	counter uint32
	rpID    string
	noUV    bool // an authenticator that did not verify the user (no PIN or biometric)
	// aaguid is the model id (zero when nil); attKey and attCert make create() answer with
	// packed attestation instead of none (ADR-0115).
	aaguid  []byte
	attKey  *ecdsa.PrivateKey
	attCert []byte
}

func newSoftKey(t *testing.T) *softKey {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	id := make([]byte, 32)
	_, _ = rand.Read(id)
	return &softKey{t: t, key: k, id: id, rpID: "central.example.com"}
}

// cbor helpers for the few shapes WebAuthn needs.
func cborHead(major byte, n int) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 256:
		return []byte{major<<5 | 24, byte(n)}
	default:
		return []byte{major<<5 | 25, byte(n >> 8), byte(n)}
	}
}
func cborBytes(b []byte) []byte { return append(cborHead(2, len(b)), b...) }
func cborText(s string) []byte  { return append(cborHead(3, len(s)), s...) }

func (k *softKey) coseKey() []byte {
	x, y := make([]byte, 32), make([]byte, 32)
	k.key.X.FillBytes(x)
	k.key.Y.FillBytes(y)
	// {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y}
	out := []byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21}
	out = append(out, cborBytes(x)...)
	out = append(out, 0x22)
	return append(out, cborBytes(y)...)
}

func (k *softKey) authData(flags byte, attested bool) []byte {
	if k.noUV {
		flags &^= 0x04
	}
	h := sha256.Sum256([]byte(k.rpID))
	out := append(h[:], flags)
	out = binary.BigEndian.AppendUint32(out, k.counter)
	if attested {
		if len(k.aaguid) == 16 {
			out = append(out, k.aaguid...)
		} else {
			out = append(out, make([]byte, 16)...) // AAGUID
		}
		out = binary.BigEndian.AppendUint16(out, uint16(len(k.id)))
		out = append(out, k.id...)
		out = append(out, k.coseKey()...)
	}
	return out
}

func clientData(typ, challenge, origin string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": origin, "crossOrigin": false})
	return b
}

// create answers navigator.credentials.create for the given challenge.
func (k *softKey) create(challenge string) json.RawMessage {
	cd := clientData("webauthn.create", challenge, testOrigin)
	ad := k.authData(0x45, true) // UP | UV | AT
	att := []byte{0xa3}
	att = append(att, cborText("fmt")...)
	if k.attKey == nil {
		att = append(att, cborText("none")...)
		att = append(att, cborText("attStmt")...)
		att = append(att, 0xa0)
	} else {
		h := sha256.Sum256(cd)
		digest := sha256.Sum256(append(append([]byte{}, ad...), h[:]...))
		sig, err := ecdsa.SignASN1(rand.Reader, k.attKey, digest[:])
		if err != nil {
			k.t.Fatal(err)
		}
		att = append(att, cborText("packed")...)
		att = append(att, cborText("attStmt")...)
		att = append(att, 0xa3)
		att = append(att, cborText("alg")...)
		att = append(att, 0x26) // -7, ES256
		att = append(att, cborText("sig")...)
		att = append(att, cborBytes(sig)...)
		att = append(att, cborText("x5c")...)
		att = append(att, cborHead(4, 1)...)
		att = append(att, cborBytes(k.attCert)...)
	}
	att = append(att, cborText("authData")...)
	att = append(att, cborBytes(ad)...)
	b, _ := json.Marshal(map[string]any{"id": b64.EncodeToString(k.id), "rawId": b64.EncodeToString(k.id), "type": "public-key",
		"response":               map[string]any{"clientDataJSON": b64.EncodeToString(cd), "attestationObject": b64.EncodeToString(att), "transports": []string{"usb"}},
		"clientExtensionResults": map[string]any{}})
	return b
}

// get answers navigator.credentials.get; origin lets a test play a phishing site.
func (k *softKey) get(challenge, origin string, userHandle []byte) json.RawMessage {
	k.counter++
	cd := clientData("webauthn.get", challenge, origin)
	ad := k.authData(0x05, false) // UP | UV
	h := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), h[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, k.key, digest[:])
	if err != nil {
		k.t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]any{"id": b64.EncodeToString(k.id), "rawId": b64.EncodeToString(k.id), "type": "public-key",
		"response": map[string]any{"clientDataJSON": b64.EncodeToString(cd), "authenticatorData": b64.EncodeToString(ad),
			"signature": b64.EncodeToString(sig), "userHandle": b64.EncodeToString(userHandle)},
		"clientExtensionResults": map[string]any{}})
	return b
}

func challengeOf(t *testing.T, out map[string]any) (id, challenge string) {
	t.Helper()
	opts, ok := out["options"].(map[string]any)["publicKey"].(map[string]any)
	if !ok {
		t.Fatalf("no publicKey options: %v", out)
	}
	return out["challenge_id"].(string), opts["challenge"].(string)
}

func TestWebAuthnSecondFactor(t *testing.T) {
	st := store.New(pgtest.Migrated(t))
	ctx := tenancy.Default(context.Background())
	box, _ := seal.New([]byte(strings.Repeat("k", 32)))
	srv := New(Options{Backend: st, Seal: box, Logger: slog.New(slog.DiscardHandler), Version: "test", PublicURL: testOrigin})
	srv.limiter.burst = 1000
	ts := httptest.NewTLSServer(srv)
	defer ts.Close()
	orig := http.DefaultTransport
	http.DefaultTransport = ts.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = orig })

	const pw = "correct horse battery staple"
	h, _ := authn.HashPassword(pw)
	root, _ := st.CreateUser(provCtx, "root", "", "", h, "test", []store.Binding{{Role: "admin"}})
	userHandle := []byte(nil)
	if wu := (waUser{u: root}); len(wu.WebAuthnID()) == 16 {
		userHandle = wu.WebAuthnID()
	} else {
		t.Fatalf("user handle %x", wu.WebAuthnID())
	}

	// Register a key in a password-only session.
	b := newBrowser(t, ts.URL)
	if code, out := b.login("root", pw, ""); code != 200 {
		t.Fatalf("login: %d %v", code, out)
	}
	key := newSoftKey(t)
	code, out, _ := b.csrfDo("POST", "/api/v1/auth/mfa/webauthn/register/begin", "")
	if code != 200 {
		t.Fatalf("register begin: %d %v", code, out)
	}
	cid, chal := challengeOf(t, out)
	finish := func(cid string, cred json.RawMessage, name string) (int, map[string]any) {
		body, _ := json.Marshal(WebAuthnRegister{ChallengeID: cid, Name: name, Credential: cred})
		c, o, _ := b.csrfDo("POST", "/api/v1/auth/mfa/webauthn/register/finish", string(body))
		return c, o
	}
	if code, out := finish(cid, key.create(chal), "YubiKey 5"); code != 201 || out["name"] != "YubiKey 5" {
		t.Fatalf("register finish: %d %v", code, out)
	}
	// A challenge is single-use.
	if code, out := finish(cid, key.create(chal), "again"); code != 400 || out["code"] != "webauthn.challenge_invalid" {
		t.Fatalf("replayed registration: %d %v", code, out)
	}
	// The same key cannot be registered twice (excluded, and unique in the database).
	_, out, _ = b.csrfDo("POST", "/api/v1/auth/mfa/webauthn/register/begin", "")
	cid2, chal2 := challengeOf(t, out)
	if code, out := finish(cid2, key.create(chal2), "dup"); code != 409 || out["code"] != "webauthn.duplicate" {
		t.Fatalf("duplicate key: %d %v", code, out)
	}
	if code, _, list := b.do("GET", "/api/v1/auth/mfa/webauthn", "", nil); code != 200 || len(list) != 1 {
		t.Fatalf("key list: %d %v", code, list)
	}
	if _, me, _ := b.do("GET", "/api/v1/auth/me", "", nil); me["mfa_enabled"] != true {
		t.Fatalf("me after registration: %v", me)
	}

	// Password alone is no longer enough; the client learns which factor to offer.
	b2 := newBrowser(t, ts.URL)
	code, out = b2.login("root", pw, "")
	if code != 401 || out["code"] != "auth.mfa_required" {
		t.Fatalf("password only: %d %v", code, out)
	}
	if m, _ := out["mfa_methods"].([]any); len(m) != 1 || m[0] != "webauthn" {
		t.Fatalf("mfa_methods: %v", out["mfa_methods"])
	}
	if code, out := b2.login("root", pw, "123456"); code != 401 || out["code"] != "auth.invalid_otp" {
		t.Fatalf("code for a key-only account: %d %v", code, out)
	}

	begin := func(password string) (int, map[string]any) {
		body, _ := json.Marshal(WebAuthnLoginBegin{Username: "root", Password: password})
		c, o, _ := b2.do("POST", "/api/v1/auth/login/webauthn/begin", string(body), nil)
		return c, o
	}
	assert := func(cid string, cred json.RawMessage) (int, map[string]any) {
		body, _ := json.Marshal(WebAuthnLoginFinish{ChallengeID: cid, Credential: cred})
		c, o, _ := b2.do("POST", "/api/v1/auth/login/webauthn/finish", string(body), nil)
		return c, o
	}
	if code, out := begin("wrong password entirely"); code != 401 || out["code"] != "auth.invalid_credentials" {
		t.Fatalf("begin with a wrong password: %d %v", code, out)
	}

	// A phishing origin is refused, and that challenge is spent.
	_, out = begin(pw)
	cid, chal = challengeOf(t, out)
	if code, out := assert(cid, key.get(chal, "https://central.example.com.evil.test", userHandle)); code != 401 || out["code"] != "auth.webauthn_failed" {
		t.Fatalf("wrong origin: %d %v", code, out)
	}
	if code, out := assert(cid, key.get(chal, testOrigin, userHandle)); code != 400 || out["code"] != "webauthn.challenge_invalid" {
		t.Fatalf("reused login challenge: %d %v", code, out)
	}

	// A signature by another key is refused.
	_, out = begin(pw)
	cid, chal = challengeOf(t, out)
	impostor := newSoftKey(t)
	impostor.id = key.id
	if code, out := assert(cid, impostor.get(chal, testOrigin, userHandle)); code != 401 || out["code"] != "auth.webauthn_failed" {
		t.Fatalf("wrong key: %d %v", code, out)
	}

	// The genuine key signs in; the session counts as second-factor verified.
	_, out = begin(pw)
	cid, chal = challengeOf(t, out)
	code, out = assert(cid, key.get(chal, testOrigin, userHandle))
	if code != 200 || out["token"] == nil {
		t.Fatalf("key login: %d %v", code, out)
	}
	b2.csrf = out["csrf_token"].(string)
	creds, _ := st.WebAuthnCredentials(ctx, root.ID)
	if len(creds) != 1 || creds[0].LastUsedAt == nil {
		t.Fatalf("last use not recorded: %+v", creds)
	}

	// A counter that does not advance means a cloned key: refused.
	_, out = begin(pw)
	cid, chal = challengeOf(t, out)
	key.counter-- // the next get() reuses the last counter value
	if code, out := assert(cid, key.get(chal, testOrigin, userHandle)); code != 401 || !strings.Contains(out["detail"].(string), "cloned") {
		t.Fatalf("clone warning: %d %v", code, out)
	}

	// Removing the key: password required; an admin's last factor is kept under the policy.
	keyID := creds[0].ID
	del := func(password string) (int, map[string]any) {
		body, _ := json.Marshal(PasswordConfirm{Password: password})
		c, o, _ := b2.csrfDo("DELETE", "/api/v1/auth/mfa/webauthn/"+keyID, string(body))
		return c, o
	}
	if code, _ := del("not the password at all"); code != 403 {
		t.Fatalf("delete with a wrong password: %d", code)
	}
	_ = st.SetSetting(ctx, "require_admin_mfa", true)
	if code, out := del(pw); code != 409 || out["code"] != "auth.mfa_required_by_policy" {
		t.Fatalf("last factor under policy: %d %v", code, out)
	}
	_ = st.SetSetting(ctx, "require_admin_mfa", false)
	if code, _ := del(pw); code != 204 {
		t.Fatalf("delete: %d", code)
	}
	if code, out := b.login("root", pw, ""); code != 200 {
		t.Fatalf("password login after removing the key: %d %v", code, out)
	}

	// The admin reset clears keys too.
	_, out, _ = b.csrfDo("POST", "/api/v1/auth/mfa/webauthn/register/begin", "")
	cid, chal = challengeOf(t, out)
	k2 := newSoftKey(t)
	if code, _ := finish(cid, k2.create(chal), "spare"); code != 201 {
		t.Fatalf("second registration: %d", code)
	}
	if code, _, _ := b.csrfDo("DELETE", "/api/v1/provider/users/"+root.ID+"/mfa", ""); code != 204 {
		t.Fatalf("admin MFA reset: %d", code)
	}
	if left, _ := st.WebAuthnCredentials(ctx, root.ID); len(left) != 0 {
		t.Fatalf("keys left after reset: %d", len(left))
	}

	// Without a public URL there is no relying party.
	srv.publicURL = ""
	if code, out, _ := b.csrfDo("POST", "/api/v1/auth/mfa/webauthn/register/begin", ""); code != 503 || out["code"] != "webauthn.unavailable" {
		t.Fatalf("no public URL: %d %v", code, out)
	}
}

// Passwordless passkey sign-in (ADR-0108).
func TestPasskeySignIn(t *testing.T) {
	st := store.New(pgtest.Migrated(t))
	ctx := tenancy.Default(context.Background())
	box, _ := seal.New([]byte(strings.Repeat("k", 32)))
	srv := New(Options{Backend: st, Seal: box, Logger: slog.New(slog.DiscardHandler), Version: "test", PublicURL: testOrigin})
	srv.limiter.burst = 1000
	ts := httptest.NewTLSServer(srv)
	defer ts.Close()
	orig := http.DefaultTransport
	http.DefaultTransport = ts.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = orig })

	const pw = "correct horse battery staple"
	h, _ := authn.HashPassword(pw)
	root, _ := st.CreateUser(provCtx, "root", "", "", h, "test", []store.Binding{{Role: "admin"}})
	handle := waUser{u: root}.WebAuthnID()

	b := newBrowser(t, ts.URL)
	if code, out := b.login("root", pw, ""); code != 200 {
		t.Fatalf("login: %d %v", code, out)
	}
	register := func(k *softKey, passkey bool) (int, map[string]any) {
		path := "/api/v1/auth/mfa/webauthn/register/begin"
		if passkey {
			path += "?passkey=true"
		}
		code, out, _ := b.csrfDo("POST", path, "")
		if code != 200 {
			t.Fatalf("register begin: %d %v", code, out)
		}
		cid, chal := challengeOf(t, out)
		sel, _ := out["options"].(map[string]any)["publicKey"].(map[string]any)["authenticatorSelection"].(map[string]any)
		if passkey && (sel["residentKey"] != "required" || sel["userVerification"] != "required") {
			t.Fatalf("passkey options: %v", sel)
		}
		body, _ := json.Marshal(WebAuthnRegister{ChallengeID: cid, Name: "k", Credential: k.create(chal), Passkey: passkey})
		c, o, _ := b.csrfDo("POST", "/api/v1/auth/mfa/webauthn/register/finish", string(body))
		return c, o
	}
	second := newSoftKey(t)
	if code, out := register(second, false); code != 201 || out["passkey"] != false {
		t.Fatalf("security key: %d %v", code, out)
	}
	pass := newSoftKey(t)
	if code, out := register(pass, true); code != 201 || out["passkey"] != true {
		t.Fatalf("passkey: %d %v", code, out)
	}
	// Claiming a passkey for a security-key ceremony finds no challenge.
	_, out, _ := b.csrfDo("POST", "/api/v1/auth/mfa/webauthn/register/begin", "")
	cid, chal := challengeOf(t, out)
	body, _ := json.Marshal(WebAuthnRegister{ChallengeID: cid, Name: "x", Credential: newSoftKey(t).create(chal), Passkey: true})
	if code, out, _ := b.csrfDo("POST", "/api/v1/auth/mfa/webauthn/register/finish", string(body)); code != 400 || out["code"] != "webauthn.challenge_invalid" {
		t.Fatalf("passkey claimed for a security-key ceremony: %d %v", code, out)
	}

	anon := newBrowser(t, ts.URL)
	if _, out, _ := anon.do("GET", "/api/v1/auth/login-options", "", nil); out["passkeys"] != true {
		t.Fatalf("login options: %v", out)
	}
	attempt := func(k *softKey, userHandle []byte) (int, map[string]any) {
		code, out, _ := anon.do("POST", "/api/v1/auth/login/passkey/begin", "", nil)
		if code != 200 {
			t.Fatalf("passkey begin: %d %v", code, out)
		}
		opts := out["options"].(map[string]any)["publicKey"].(map[string]any)
		if opts["allowCredentials"] != nil || opts["userVerification"] != "required" {
			t.Fatalf("discoverable options: %v", opts)
		}
		cid, chal := challengeOf(t, out)
		body, _ := json.Marshal(WebAuthnLoginFinish{ChallengeID: cid, Credential: k.get(chal, testOrigin, userHandle)})
		c, o, _ := anon.do("POST", "/api/v1/auth/login/passkey/finish", string(body), nil)
		return c, o
	}
	// A second-factor security key cannot sign in alone.
	if code, out := attempt(second, handle); code != 401 || out["code"] != "auth.passkey_failed" {
		t.Fatalf("security key as a passkey: %d %v", code, out)
	}
	// The passkey without user verification is refused.
	pass.noUV = true
	if code, out := attempt(pass, handle); code != 401 || out["code"] != "auth.passkey_failed" {
		t.Fatalf("no user verification: %d %v", code, out)
	}
	pass.noUV = false
	// Another user's handle does not match the credential.
	other := append([]byte{}, handle...)
	other[0] ^= 0xff
	if code, out := attempt(pass, other); code != 401 || out["code"] != "auth.passkey_failed" {
		t.Fatalf("wrong user handle: %d %v", code, out)
	}
	// The passkey signs in without user name or password; the session counts as MFA.
	code, out := attempt(pass, handle)
	if code != 200 || out["token"] == nil || out["restricted"] == true {
		t.Fatalf("passkey sign-in: %d %v", code, out)
	}
	if _, me, _ := anon.do("GET", "/api/v1/auth/me", "", nil); me["name"] != "root" || me["mfa_enabled"] != true {
		t.Fatalf("me: %v", me)
	}
	// A disabled account cannot sign in with its passkey.
	yes := true
	if _, err := st.UpdateUser(ctx, root.ID, store.UserPatch{Disabled: &yes}); err != nil {
		t.Fatal(err)
	}
	anon = newBrowser(t, ts.URL)
	if code, out := attempt(pass, handle); code != 401 {
		t.Fatalf("disabled user: %d %v", code, out)
	}
}
