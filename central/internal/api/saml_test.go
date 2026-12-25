package api

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"html"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crewjam/saml"

	"github.com/gencore/ngfw/central/internal/pgtest"
	"github.com/gencore/ngfw/central/internal/seal"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/internal/tenancy"
)

func testIdPKey(t *testing.T) (*rsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test idp"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return key, cert
}

// spFromCentral serves Central's own SP metadata to the test IdP.
type spFromCentral struct {
	metadataURL string
	client      *http.Client
}

func (p spFromCentral) GetServiceProvider(r *http.Request, id string) (*saml.EntityDescriptor, error) {
	if id != p.metadataURL {
		return nil, os.ErrNotExist
	}
	resp, err := p.client.Get(p.metadataURL)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var ed saml.EntityDescriptor
	return &ed, xml.NewDecoder(resp.Body).Decode(&ed)
}

type fixedSession struct {
	mu sync.Mutex
	s  saml.Session
}

func (f *fixedSession) set(s saml.Session) {
	f.mu.Lock()
	f.s = s
	f.mu.Unlock()
}

func (f *fixedSession) GetSession(w http.ResponseWriter, r *http.Request, req *saml.IdpAuthnRequest) *saml.Session {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.s
	s.ID, s.CreateTime, s.ExpireTime = "sess-"+s.NameID, time.Now(), time.Now().Add(time.Hour)
	if s.Index == "" {
		s.Index = "idx"
	}
	return &s
}

var formField = regexp.MustCompile(`name="(SAMLResponse|RelayState)" value="([^"]*)"`)

func TestSAMLIntegration(t *testing.T) {
	st := store.New(pgtest.Migrated(t))
	ctx := tenancy.Default(context.Background())
	box, _ := seal.New([]byte(strings.Repeat("k", 32)))

	var h http.Handler
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r) }))
	ts.StartTLS()
	defer ts.Close()
	h = New(Options{Backend: st, Seal: box, Logger: slog.New(slog.DiscardHandler), Version: "test", PublicURL: ts.URL})

	sess := &fixedSession{}
	var idp, rogue *saml.IdentityProvider
	useRogue := false
	idpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if useRogue {
			rogue.ServeSSO(w, r)
			return
		}
		idp.ServeSSO(w, r)
	}))
	defer idpSrv.Close()
	mdURL, _ := url.Parse(idpSrv.URL + "/metadata")
	ssoURL, _ := url.Parse(idpSrv.URL + "/sso")
	spp := spFromCentral{metadataURL: ts.URL + SAMLMetadataPath, client: ts.Client()}
	k1, c1 := testIdPKey(t)
	k2, c2 := testIdPKey(t)
	idp = &saml.IdentityProvider{Key: k1, Certificate: c1, MetadataURL: *mdURL, SSOURL: *ssoURL, ServiceProviderProvider: spp, SessionProvider: sess}
	rogue = &saml.IdentityProvider{Key: k2, Certificate: c2, MetadataURL: *mdURL, SSOURL: *ssoURL, ServiceProviderProvider: spp, SessionProvider: sess}
	idpXML, _ := xml.Marshal(idp.Metadata())

	emea, _ := st.CreateGroup(ctx, "emea", "")
	_, _ = st.CreateUser(provCtx, "bob", "", "", "$argon2id$x", "test", nil)
	_, adminTok, _ := st.CreateToken(provCtx, "admin", "admin", "test", 0)
	api := func(method, path string, body any, out any) int {
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(string(b)))
		req.Header.Set("Authorization", "Bearer "+adminTok)
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if out != nil {
			_ = json.Unmarshal(raw, out)
		}
		return resp.StatusCode
	}

	// Central's SP metadata names the ACS and carries the generated certificate.
	resp, err := ts.Client().Get(ts.URL + SAMLMetadataPath)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(raw), ts.URL+SAMLACSPath) || !strings.Contains(string(raw), "X509Certificate") {
		t.Fatalf("SP metadata: %d %s", resp.StatusCode, raw)
	}

	if code := api("POST", "/api/v1/saml-providers", map[string]any{"name": "bad", "metadata_xml": "<nope/>"}, nil); code != 422 {
		t.Fatalf("invalid metadata accepted: %d", code)
	}
	var prov map[string]any
	in := map[string]any{"name": "Test SAML", "metadata_xml": string(idpXML), "username_attribute": "uid", "groups_attribute": "eduPersonAffiliation",
		"email_attribute": "mail", "display_name_attribute": "cn", "trust_idp_mfa": true,
		"mappings": []map[string]any{{"claim": "net-admins", "role": "operator", "group_id": emea.ID}, {"claim": "ngfw-admins", "role": "admin", "group_id": nil}}}
	if code := api("POST", "/api/v1/saml-providers", in, &prov); code != 201 || prov["entity_id"] != mdURL.String() || prov["sso_url"] != ssoURL.String() ||
		len(prov["certificates"].([]any)) != 1 || prov["acs_url"] != ts.URL+SAMLACSPath {
		t.Fatalf("create provider: %d %v", code, prov)
	}
	pid := prov["id"].(string)
	var ssoList []map[string]any
	resp, _ = ts.Client().Get(ts.URL + "/api/v1/auth/sso-providers")
	_ = json.NewDecoder(resp.Body).Decode(&ssoList)
	resp.Body.Close()
	if len(ssoList) != 1 || ssoList[0]["protocol"] != "saml" || ssoList[0]["start_path"] != "/api/v1/auth/saml/"+pid+"/start" {
		t.Fatalf("sso providers: %v", ssoList)
	}

	newClient := func() *http.Client {
		jar, _ := cookiejar.New(nil)
		return &http.Client{Jar: jar, Transport: ts.Client().Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	// idpForm starts a sign-in and returns the IdP's auto-post form fields.
	idpForm := func(c *http.Client, returnTo string) url.Values {
		t.Helper()
		r1, err := c.Get(ts.URL + "/api/v1/auth/saml/" + pid + "/start?return_to=" + url.QueryEscape(returnTo))
		if err != nil || r1.StatusCode != 302 {
			t.Fatalf("start: %v %v", err, r1)
		}
		r1.Body.Close()
		r2, err := c.Get(r1.Header.Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		page, _ := io.ReadAll(r2.Body)
		r2.Body.Close()
		v := url.Values{}
		for _, m := range formField.FindAllStringSubmatch(string(page), -1) {
			v.Set(m[1], html.UnescapeString(m[2]))
		}
		if v.Get("SAMLResponse") == "" {
			t.Fatalf("IdP did not answer with a response form: %d %s", r2.StatusCode, page)
		}
		return v
	}
	post := func(c *http.Client, v url.Values) (*http.Response, map[string]any) {
		r, err := c.PostForm(ts.URL+SAMLACSPath, v)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(r.Body).Decode(&out)
		return r, out
	}
	me := func(c *http.Client) map[string]any {
		r, err := c.Get(ts.URL + "/api/v1/auth/me")
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(r.Body).Decode(&out)
		return out
	}
	persistent := "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"

	// First sign-in provisions alice with bindings from her groups and lands on return_to.
	sess.set(saml.Session{NameID: "id-alice", NameIDFormat: persistent, UserName: "Alice", UserEmail: "alice@example.com", UserCommonName: "Alice A", Groups: []string{"net-admins"}})
	alice := newClient()
	form := idpForm(alice, "/devices")
	if r, out := post(alice, form); r.StatusCode != 303 || r.Header.Get("Location") != "/devices" {
		t.Fatalf("acs: %d %v", r.StatusCode, out)
	}
	m := me(alice)
	if m["name"] != "alice" || len(m["bindings"].([]any)) != 1 {
		t.Fatalf("me after SAML sign-in: %v", m)
	}
	users, _ := st.ListUsers(provCtx)
	for _, u := range users {
		if u.Username == "alice" && (u.Source != "saml" || u.Email != "alice@example.com" || u.DisplayName != "Alice A") {
			t.Fatalf("provisioned user: %+v", u)
		}
	}

	// The same response cannot be used twice.
	if r, out := post(alice, form); r.StatusCode != 400 || out["code"] != "saml.bad_state" {
		t.Fatalf("replay: %d %v", r.StatusCode, out)
	}
	// A response planted in another browser is refused (no binding cookie).
	form = idpForm(newClient(), "/")
	if r, out := post(newClient(), form); r.StatusCode != 400 || out["code"] != "saml.bad_state" {
		t.Fatalf("login CSRF: %d %v", r.StatusCode, out)
	}
	// A response for an earlier request does not satisfy a later one (InResponseTo).
	c := newClient()
	early := idpForm(c, "/")
	late := idpForm(c, "/")
	early.Set("RelayState", late.Get("RelayState"))
	if r, out := post(c, early); r.StatusCode != 401 || out["code"] != "saml.invalid_response" {
		t.Fatalf("mismatched InResponseTo: %d %v", r.StatusCode, out)
	}
	// An unsolicited (IdP-initiated) response has no request to match.
	unsolicited := url.Values{"SAMLResponse": {late.Get("SAMLResponse")}}
	if r, _ := post(newClient(), unsolicited); r.StatusCode != 400 {
		t.Fatalf("IdP-initiated: %d", r.StatusCode)
	}
	// A response signed by another key is refused.
	useRogue = true
	c = newClient()
	if r, out := post(c, idpForm(c, "/")); r.StatusCode != 401 || out["code"] != "saml.invalid_response" {
		t.Fatalf("rogue signer: %d %v", r.StatusCode, out)
	}
	useRogue = false
	// A transient NameID would create a new account each time.
	sess.set(saml.Session{NameID: "tmp-123", NameIDFormat: string(saml.TransientNameIDFormat), UserName: "eve"})
	c = newClient()
	if r, out := post(c, idpForm(c, "/")); r.StatusCode != 401 || out["code"] != "saml.transient_nameid" {
		t.Fatalf("transient: %d %v", r.StatusCode, out)
	}
	// A user name owned by a local user is refused.
	sess.set(saml.Session{NameID: "id-bob", NameIDFormat: persistent, UserName: "bob"})
	c = newClient()
	if r, out := post(c, idpForm(c, "/")); r.StatusCode != 409 || out["code"] != "saml.identity_conflict" {
		t.Fatalf("conflict: %d %v", r.StatusCode, out)
	}

	// IdP MFA counts only with an MFA authentication context.
	_ = st.SetSetting(ctx, "require_admin_mfa", true)
	sess.set(saml.Session{NameID: "id-carol", NameIDFormat: persistent, UserName: "carol", Groups: []string{"ngfw-admins"}, AuthnContextClassRef: "https://refeds.org/profile/mfa"})
	c = newClient()
	if r, out := post(c, idpForm(c, "/")); r.StatusCode != 303 {
		t.Fatalf("carol: %d %v", r.StatusCode, out)
	}
	if m := me(c); m["restricted"] != false || m["role"] != "admin" {
		t.Fatalf("admin with IdP MFA: %v", m)
	}
	sess.set(saml.Session{NameID: "id-dave", NameIDFormat: persistent, UserName: "dave", Groups: []string{"ngfw-admins"}})
	c = newClient()
	post(c, idpForm(c, "/"))
	if m := me(c); m["restricted"] != true {
		t.Fatalf("admin without IdP MFA: %v", m)
	}

	// A disabled provider cannot be started and disappears from the login page.
	in["enabled"] = false
	if code := api("PUT", "/api/v1/saml-providers/"+pid, in, nil); code != 200 {
		t.Fatalf("disable: %d", code)
	}
	if r, _ := newClient().Get(ts.URL + "/api/v1/auth/saml/" + pid + "/start"); r.StatusCode != 404 {
		t.Fatalf("disabled start: %d", r.StatusCode)
	}
	if code := api("DELETE", "/api/v1/saml-providers/"+pid, nil, nil); code != 204 {
		t.Fatalf("delete: %d", code)
	}

	// Without a public URL SAML is off.
	off := httptest.NewServer(New(Options{Backend: st, Seal: box, Logger: slog.New(slog.DiscardHandler), Version: "test"}))
	defer off.Close()
	if r, _ := http.Get(off.URL + SAMLMetadataPath); r.StatusCode != 503 {
		t.Fatalf("metadata without public URL: %d", r.StatusCode)
	}
}

// syncBuffer is a log sink safe for the server's goroutines.
type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// SAML single logout in both directions (ADR-0109).
func TestSAMLSingleLogout(t *testing.T) {
	st := store.New(pgtest.Migrated(t))
	ctx := tenancy.Default(context.Background())
	box, _ := seal.New([]byte(strings.Repeat("k", 32)))
	var logs syncBuffer
	var h http.Handler
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r) }))
	ts.StartTLS()
	defer ts.Close()
	h = New(Options{Backend: st, Seal: box, Logger: slog.New(slog.NewTextHandler(&logs, nil)), Version: "test", PublicURL: ts.URL})

	sess := &fixedSession{}
	var idp *saml.IdentityProvider
	idpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { idp.ServeSSO(w, r) }))
	defer idpSrv.Close()
	mdURL, _ := url.Parse(idpSrv.URL + "/metadata")
	ssoURL, _ := url.Parse(idpSrv.URL + "/sso")
	sloURL, _ := url.Parse(idpSrv.URL + "/slo")
	spp := spFromCentral{metadataURL: ts.URL + SAMLMetadataPath, client: ts.Client()}
	key, cert := testIdPKey(t)
	idp = &saml.IdentityProvider{Key: key, Certificate: cert, MetadataURL: *mdURL, SSOURL: *ssoURL, LogoutURL: *sloURL, ServiceProviderProvider: spp, SessionProvider: sess}
	idpXML, _ := xml.Marshal(idp.Metadata())
	_, adminTok, _ := st.CreateToken(provCtx, "admin", "admin", "test", 0)
	body, _ := json.Marshal(map[string]any{"name": "IdP", "metadata_xml": string(idpXML)})
	req, _ := http.NewRequest("POST", ts.URL+"/api/v1/saml-providers", strings.NewReader(string(body)))
	req.Header.Set("Authorization", "Bearer "+adminTok)
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var prov map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&prov)
	resp.Body.Close()
	pid, _ := prov["id"].(string)
	if pid == "" {
		t.Fatalf("provider: %v", prov)
	}

	// Central's metadata advertises the single logout service.
	resp, _ = ts.Client().Get(ts.URL + SAMLMetadataPath)
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var spMD saml.EntityDescriptor
	if err := xml.Unmarshal(raw, &spMD); err != nil || !strings.Contains(string(raw), ts.URL+SAMLSLOPath) {
		t.Fatalf("SP metadata without SLO: %v %s", err, raw)
	}
	// The IdP's signer: messages issued as the IdP's entity ID with its key, sent to Central.
	// (the library sends to the peer's IDPSSODescriptor endpoints, so Central's SLO service is
	// presented as one).
	peer := &saml.EntityDescriptor{EntityID: spMD.EntityID, IDPSSODescriptors: []saml.IDPSSODescriptor{{
		SSODescriptor: saml.SSODescriptor{SingleLogoutServices: spMD.SPSSODescriptors[0].SingleLogoutServices}}}}
	idpSigner := &saml.ServiceProvider{EntityID: mdURL.String(), Key: key, Certificate: cert, IDPMetadata: peer,
		SignatureMethod: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", AuthnNameIDFormat: saml.PersistentNameIDFormat}

	newClient := func() *http.Client {
		jar, _ := cookiejar.New(nil)
		return &http.Client{Jar: jar, Transport: ts.Client().Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	signIn := func(index string) *http.Client {
		t.Helper()
		sess.set(saml.Session{NameID: "id-carol", NameIDFormat: string(saml.PersistentNameIDFormat), Index: index, UserName: "carol"})
		c := newClient()
		r1, err := c.Get(ts.URL + "/api/v1/auth/saml/" + pid + "/start?return_to=/devices")
		if err != nil {
			t.Fatal(err)
		}
		r1.Body.Close()
		r2, err := c.Get(r1.Header.Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		page, _ := io.ReadAll(r2.Body)
		r2.Body.Close()
		v := url.Values{}
		for _, m := range formField.FindAllStringSubmatch(string(page), -1) {
			v.Set(m[1], html.UnescapeString(m[2]))
		}
		r3, err := c.PostForm(ts.URL+SAMLACSPath, v)
		if err != nil || r3.StatusCode != 303 {
			t.Fatalf("acs: %v %v", err, r3)
		}
		r3.Body.Close()
		return c
	}
	signedIn := func(c *http.Client) bool {
		r, err := c.Get(ts.URL + "/api/v1/auth/me")
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		return r.StatusCode == 200
	}

	// IdP-initiated: a signed LogoutRequest for one SessionIndex ends that session only.
	laptop, phone := signIn("idx-laptop"), signIn("idx-phone")
	u, err := idpSigner.MakeRedirectLogoutRequest("id-carol", "", saml.WithSessionIndex("idx-laptop"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := newClient().Get(u.String())
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != 302 || !strings.HasPrefix(r.Header.Get("Location"), sloURL.String()+"?SAMLResponse=") {
		t.Fatalf("logout request: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if signedIn(laptop) || !signedIn(phone) {
		t.Fatalf("after IdP logout: laptop %v phone %v\n%s", signedIn(laptop), signedIn(phone), logs.String())
	}
	// A LogoutRequest signed by another key is refused and ends nothing.
	k2, c2 := testIdPKey(t)
	forger := *idpSigner
	forger.Key, forger.Certificate = k2, c2
	u, _ = forger.MakeRedirectLogoutRequest("id-carol", "")
	r, _ = newClient().Get(u.String())
	r.Body.Close()
	if r.StatusCode != 400 || !signedIn(phone) {
		t.Fatalf("forged logout request: %d, phone signed in %v", r.StatusCode, signedIn(phone))
	}

	// SP-initiated: signing out returns the IdP's SLO URL with a signed request.
	tokenFor := func(c *http.Client) string {
		su, _ := url.Parse(ts.URL)
		for _, ck := range c.Jar.Cookies(su) {
			if ck.Name == CSRFCookie {
				return ck.Value
			}
		}
		return ""
	}
	lreq, _ := http.NewRequest("POST", ts.URL+"/api/v1/auth/logout", nil)
	lreq.Header.Set(CSRFHeader, tokenFor(phone))
	r, err = phone.Do(lreq)
	if err != nil {
		t.Fatal(err)
	}
	var out LogoutResult
	_ = json.NewDecoder(r.Body).Decode(&out)
	r.Body.Close()
	if r.StatusCode != 200 || !strings.HasPrefix(out.Redirect, sloURL.String()+"?SAMLRequest=") || !strings.Contains(out.Redirect, "Signature=") || signedIn(phone) {
		t.Fatalf("logout: %d %+v", r.StatusCode, out)
	}
	// The IdP validates it (as the IdP would) and answers; Central accepts the answer.
	lr, err := http.NewRequest("GET", out.Redirect, nil)
	if err != nil {
		t.Fatal(err)
	}
	q := lr.URL.Query()
	if q.Get("SigAlg") == "" {
		t.Fatalf("unsigned logout request: %s", out.Redirect)
	}
	id := logoutRequestID(t, q.Get("SAMLRequest"))
	resU, err := idpSigner.MakeRedirectLogoutResponse(id, "")
	if err != nil {
		t.Fatal(err)
	}
	r, err = phone.Get(resU.String())
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != 302 || r.Header.Get("Location") != "/login" {
		t.Fatalf("logout response: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if strings.Contains(logs.String(), "saml logout response refused") {
		t.Fatalf("Central refused the IdP's logout response:\n%s", logs.String())
	}
	if _, err := st.TakeSAMLLogoutRequest(ctx, id); err == nil {
		t.Fatal("the logout request record was not consumed")
	}
}

// logoutRequestID decodes an HTTP-Redirect SAMLRequest and returns its ID.
func logoutRequestID(t *testing.T, encoded string) string {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	x, err := io.ReadAll(flate.NewReader(bytes.NewReader(b)))
	if err != nil {
		t.Fatal(err)
	}
	var lr saml.LogoutRequest
	if err := xml.Unmarshal(x, &lr); err != nil || lr.ID == "" {
		t.Fatalf("logout request: %v %s", err, x)
	}
	if lr.NameID == nil || lr.NameID.Value != "id-carol" || lr.NameID.Format != string(saml.PersistentNameIDFormat) || lr.SessionIndex == nil || lr.SessionIndex.Value != "idx-phone" {
		t.Fatalf("logout request content: %s", x)
	}
	return lr.ID
}
