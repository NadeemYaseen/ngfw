package api

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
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
	s.ID, s.CreateTime, s.ExpireTime, s.Index = "sess-"+s.NameID, time.Now(), time.Now().Add(time.Hour), "idx"
	return &s
}

var formField = regexp.MustCompile(`name="(SAMLResponse|RelayState)" value="([^"]*)"`)

func TestSAMLIntegration(t *testing.T) {
	st := store.New(pgtest.Migrated(t))
	ctx := context.Background()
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
	_, _ = st.CreateUser(ctx, "bob", "", "", "$argon2id$x", "test", nil)
	_, adminTok, _ := st.CreateToken(ctx, "admin", "admin", "test", 0)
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
	users, _ := st.ListUsers(ctx)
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
