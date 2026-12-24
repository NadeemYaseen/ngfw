package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gencore/ngfw/central/internal/pgtest"
	"github.com/gencore/ngfw/central/internal/seal"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/pkg/authn"
)

type testCA struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
}

var testSerial int64 = 100

func newTestCert(t *testing.T, subject pkix.Name, parent *testCA, isCA bool) *testCA {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	testSerial++
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(testSerial), Subject: subject, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour),
		BasicConstraintsValid: true, IsCA: isCA, KeyUsage: x509.KeyUsageDigitalSignature}
	if isCA {
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	}
	signer, signerCert := key, tmpl
	if parent != nil {
		signer, signerCert = parent.key, parent.cert
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &testCA{key: key, cert: cert}
}

// testMDS signs MDS3 blobs with a test trust anchor.
type testMDS struct {
	t      *testing.T
	root   *testCA
	signer *testCA
	// attRoot issues the test authenticators' attestation certificates.
	attRoot *testCA
}

func newTestMDS(t *testing.T) *testMDS {
	root := newTestCert(t, pkix.Name{CommonName: "Test MDS Root"}, nil, true)
	return &testMDS{t: t, root: root, signer: newTestCert(t, pkix.Name{CommonName: "Test MDS Signer"}, root, false),
		attRoot: newTestCert(t, pkix.Name{CommonName: "Test Attestation Root"}, nil, true)}
}

func (m *testMDS) rootB64() string { return base64.StdEncoding.EncodeToString(m.root.cert.Raw) }

// entry is one model: its AAGUID, description and status reports (status, effective date).
func (m *testMDS) entry(aaguid, description string, statuses ...[2]string) map[string]any {
	reports := []map[string]any{}
	for _, s := range statuses {
		reports = append(reports, map[string]any{"status": s[0], "effectiveDate": s[1]})
	}
	return map[string]any{
		"aaguid": aaguid,
		"metadataStatement": map[string]any{
			"legalHeader": "test", "aaguid": aaguid, "description": description, "authenticatorVersion": 1, "protocolFamily": "fido2", "schema": 3,
			"upv": []map[string]any{{"major": 1, "minor": 1}}, "authenticationAlgorithms": []string{"secp256r1_ecdsa_sha256_raw"},
			"publicKeyAlgAndEncodings": []string{"cose"}, "attestationTypes": []string{"basic_full"},
			"userVerificationDetails": [][]map[string]any{{{"userVerificationMethod": "presence_internal"}}},
			"keyProtection":           []string{"hardware", "secure_element"}, "matcherProtection": []string{"on_chip"},
			"attachmentHint": []string{"external"}, "tcDisplay": []string{},
			"attestationRootCertificates": []string{base64.StdEncoding.EncodeToString(m.attRoot.cert.Raw)},
			"authenticatorGetInfo":        map[string]any{"versions": []string{"FIDO_2_0"}, "aaguid": strings.ReplaceAll(aaguid, "-", "")},
		},
		"statusReports":          reports,
		"timeOfLastStatusChange": "2024-01-01",
	}
}

// blob signs a payload (ES256 JWS with the signer and root in x5c).
func (m *testMDS) blob(no int, nextUpdate time.Time, signer *testCA, entries ...map[string]any) string {
	m.t.Helper()
	hdr, _ := json.Marshal(map[string]any{"alg": "ES256", "typ": "JWT", "x5c": []string{
		base64.StdEncoding.EncodeToString(signer.cert.Raw), base64.StdEncoding.EncodeToString(m.root.cert.Raw)}})
	payload, _ := json.Marshal(map[string]any{"legalHeader": "test", "no": no, "nextUpdate": nextUpdate.Format(time.DateOnly), "entries": entries})
	input := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, signer.key, digest[:])
	if err != nil {
		m.t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// attestedKey is a software authenticator of the given model with a packed attestation
// certificate from the test attestation root.
func (m *testMDS) attestedKey(t *testing.T, aaguid string) *softKey {
	k := newSoftKey(t)
	id, _ := hex.DecodeString(strings.ReplaceAll(aaguid, "-", ""))
	k.aaguid = id
	c := newTestCert(t, pkix.Name{Country: []string{"US"}, Organization: []string{"Test Vendor"}, OrganizationalUnit: []string{"Authenticator Attestation"}, CommonName: "Test Key"}, m.attRoot, false)
	k.attKey, k.attCert = c.key, c.cert.Raw
	return k
}

// TestAttestationPolicy covers ADR-0115: the policy, the FIDO metadata blob, registration
// under the policy and sign-in with a key whose model is later reported compromised.
func TestAttestationPolicy(t *testing.T) {
	st := store.New(pgtest.Migrated(t))
	ctx := context.Background()
	box, _ := seal.New([]byte(strings.Repeat("k", 32)))
	mds := newTestMDS(t)
	const good, revoked, unknown = "11111111-2222-3333-4444-555555555555", "66666666-7777-8888-9999-aaaaaaaaaaaa", "bbbbbbbb-cccc-dddd-eeee-ffffffffffff"
	future := time.Now().AddDate(0, 1, 0)

	var served struct {
		sync.Mutex
		blob string
	}
	mdsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		served.Lock()
		defer served.Unlock()
		_, _ = w.Write([]byte(served.blob))
	}))
	defer mdsSrv.Close()

	srv := New(Options{Backend: st, Seal: box, Logger: slog.New(slog.DiscardHandler), Version: "test", PublicURL: testOrigin,
		FIDOMetadataURL: mdsSrv.URL, FIDOMetadataRoot: mds.rootB64()})
	srv.limiter.burst = 1000
	ts := httptest.NewTLSServer(srv)
	defer ts.Close()
	orig := http.DefaultTransport
	http.DefaultTransport = ts.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = orig })

	const pw = "correct horse battery staple"
	h, _ := authn.HashPassword(pw)
	root, _ := st.CreateUser(ctx, "root", "", "", h, "test", []store.Binding{{Role: "admin"}})
	userHandle := waUser{u: root}.WebAuthnID()
	b := newBrowser(t, ts.URL)
	if code, out := b.login("root", pw, ""); code != 200 {
		t.Fatalf("login: %d %v", code, out)
	}
	put := func(path string, body any) (int, map[string]any) {
		raw, _ := json.Marshal(body)
		c, o, _ := b.csrfDo("PUT", path, string(raw))
		return c, o
	}
	register := func(k *softKey, name string) (int, map[string]any) {
		code, out, _ := b.csrfDo("POST", "/api/v1/auth/mfa/webauthn/register/begin", "")
		if code != 200 {
			return code, out
		}
		opts := out["options"].(map[string]any)["publicKey"].(map[string]any)
		cid, chal := challengeOf(t, out)
		// Central asks for direct attestation exactly when the policy requires it.
		want, _ := opts["attestation"].(string)
		if requireAtt := k.attKey != nil || name == "none-under-policy"; requireAtt != (want == "direct") {
			t.Fatalf("%s: attestation conveyance %q", name, want)
		}

		body, _ := json.Marshal(WebAuthnRegister{ChallengeID: cid, Name: name, Credential: k.create(chal)})
		c, o, _ := b.csrfDo("POST", "/api/v1/auth/mfa/webauthn/register/finish", string(body))
		return c, o
	}

	// Default: no attestation asked or required; the existing behaviour.
	if code, pol, _ := b.do("GET", "/api/v1/settings/webauthn-attestation", "", nil); code != 200 || pol["require_attestation"] != false || pol["download_metadata"] != true {
		t.Fatalf("default policy: %d %v", code, pol)
	}
	if code, out := register(newSoftKey(t), "plain"); code != 201 || out["attestation"] != "none" || out["aaguid"] != nil {
		t.Fatalf("register without policy: %d %v", code, out)
	}

	// Requiring attestation needs current metadata; the download serves nothing usable yet.
	if code, out := put("/api/v1/settings/webauthn-attestation", map[string]any{"require_attestation": true, "download_metadata": true}); code != 409 || out["code"] != "webauthn.metadata_stale" {
		t.Fatalf("require without metadata: %d %v", code, out)
	}
	if code, out := put("/api/v1/settings/webauthn-attestation", map[string]any{"allowed_aaguids": []string{good}}); code != 422 {
		t.Fatalf("allow-list without attestation: %d %v", code, out)
	}

	// Blobs: a forged one (another root) is refused; a real one is stored; an older one is not.
	other := newTestMDS(t)
	if code, out := put("/api/v1/settings/fido-metadata", FIDOMetadataUpload{Blob: other.blob(9, future, other.signer)}); code != 422 || out["code"] != "fido_metadata.invalid" {
		t.Fatalf("forged blob: %d %v", code, out)
	}
	blob5 := mds.blob(5, future, mds.signer, mds.entry(good, "Test Key Good", [2]string{"FIDO_CERTIFIED_L1", "2024-01-01"}),
		mds.entry(revoked, "Test Key Revoked", [2]string{"FIDO_CERTIFIED", "2023-01-01"}, [2]string{"REVOKED", "2024-06-01"}))
	if code, out := put("/api/v1/settings/fido-metadata", FIDOMetadataUpload{Blob: blob5}); code != 200 || out["number"] != float64(5) || out["entries"] != float64(2) || out["current"] != true || out["source"] != "upload" {
		t.Fatalf("upload: %d %v", code, out)
	}
	if code, out := put("/api/v1/settings/fido-metadata", FIDOMetadataUpload{Blob: mds.blob(4, future, mds.signer)}); code != 409 || out["code"] != "fido_metadata.not_newer" {
		t.Fatalf("rollback: %d %v", code, out)
	}
	if code, out := put("/api/v1/settings/webauthn-attestation", map[string]any{"require_attestation": true, "download_metadata": false}); code != 200 {
		t.Fatalf("require attestation: %d %v", code, out)
	}

	// Registration under the policy.
	if code, out := register(newSoftKey(t), "none-under-policy"); code != 422 || out["code"] != "webauthn.attestation_refused" {
		t.Fatalf("unattested key under the policy: %d %v", code, out)
	}
	if code, out := register(mds.attestedKey(t, revoked), "revoked"); code != 422 {
		t.Fatalf("revoked model: %d %v", code, out)
	}
	if code, out := register(mds.attestedKey(t, unknown), "unknown"); code != 422 {
		t.Fatalf("model not in the metadata: %d %v", code, out)
	}
	stranger := newTestMDS(t) // a vendor the metadata does not vouch for, claiming the good model
	if code, out := register(stranger.attestedKey(t, good), "forged chain"); code != 422 {
		t.Fatalf("attestation from an unknown root: %d %v", code, out)
	}
	key := mds.attestedKey(t, good)
	code, out := register(key, "Good key")
	if code != 201 || out["attestation"] != "basic_full" || out["aaguid"] != good || out["authenticator"] != "Test Key Good" {
		t.Fatalf("attested key: %d %v", code, out)
	}
	if code, out := put("/api/v1/settings/webauthn-attestation", map[string]any{"require_attestation": true, "allowed_aaguids": []string{strings.ToUpper(unknown)}}); code != 200 {
		t.Fatalf("allow-list: %d %v", code, out)
	}
	if code, out := register(mds.attestedKey(t, good), "not allowed"); code != 422 || out["code"] != "webauthn.attestation_refused" {
		t.Fatalf("model outside the allow-list: %d %v", code, out)
	}

	// Sign-in works until the model is reported compromised.
	login := func() (int, map[string]any) {
		b2 := newBrowser(t, ts.URL)
		body, _ := json.Marshal(WebAuthnLoginBegin{Username: "root", Password: pw})
		_, o, _ := b2.do("POST", "/api/v1/auth/login/webauthn/begin", string(body), nil)
		cid, chal := challengeOf(t, o)
		body, _ = json.Marshal(WebAuthnLoginFinish{ChallengeID: cid, Credential: key.get(chal, testOrigin, userHandle)})
		c, o, _ := b2.do("POST", "/api/v1/auth/login/webauthn/finish", string(body), nil)
		return c, o
	}
	if code, out := login(); code != 200 {
		t.Fatalf("sign-in with the attested key: %d %v", code, out)
	}
	served.Lock()
	served.blob = mds.blob(6, future, mds.signer, mds.entry(good, "Test Key Good", [2]string{"FIDO_CERTIFIED_L1", "2024-01-01"}, [2]string{"ATTESTATION_KEY_COMPROMISE", "2025-01-01"}))
	served.Unlock()
	if code, _, _ := b.csrfDo("POST", "/api/v1/settings/fido-metadata/refresh", ""); code != 200 {
		t.Fatalf("refresh: %d", code)
	}
	if code, out := login(); code != 401 || out["code"] != "webauthn.authenticator_revoked" {
		t.Fatalf("sign-in with a compromised model: %d %v", code, out)
	}
	if code, comp, _ := b.do("GET", "/api/v1/compliance", "", nil); code != 200 || comp["security_keys_compromised"] != float64(1) ||
		comp["security_keys_unattested"] != float64(1) || comp["require_attestation"] != true || comp["fido_metadata_stale"] != false {
		t.Fatalf("compliance: %d %v", code, comp)
	}

	// A blob long past its next update no longer supports registration.
	served.Lock()
	served.blob = mds.blob(7, time.Now().AddDate(0, -2, 0), mds.signer, mds.entry(unknown, "Test Key Other", [2]string{"FIDO_CERTIFIED", "2024-01-01"}))
	served.Unlock()
	if code, _, _ := b.csrfDo("POST", "/api/v1/settings/fido-metadata/refresh", ""); code != 200 {
		t.Fatalf("refresh: %d", code)
	}
	if code, out := register(mds.attestedKey(t, unknown), "stale"); code != 503 || out["code"] != "webauthn.metadata_stale" {
		t.Fatalf("registration with stale metadata: %d %v", code, out)
	}
	if code, comp, _ := b.do("GET", "/api/v1/compliance", "", nil); code != 200 || comp["fido_metadata_stale"] != true {
		t.Fatalf("compliance with stale metadata: %v", comp)
	}
}
