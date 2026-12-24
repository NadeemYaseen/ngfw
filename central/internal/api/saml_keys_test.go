package api

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"html"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/crewjam/saml"

	"github.com/gencore/ngfw/central/internal/pgtest"
	"github.com/gencore/ngfw/central/internal/seal"
	"github.com/gencore/ngfw/central/internal/store"
)

// frozenSP is an IdP's copy of Central's metadata: it changes only when the test refreshes it,
// like an IdP whose administrator uploads the metadata by hand.
type frozenSP struct {
	mu          sync.Mutex
	metadataURL string
	ed          *saml.EntityDescriptor
}

func (f *frozenSP) GetServiceProvider(r *http.Request, id string) (*saml.EntityDescriptor, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if id != f.metadataURL || f.ed == nil {
		return nil, os.ErrNotExist
	}
	return f.ed, nil
}

func (f *frozenSP) refresh(t *testing.T, c *http.Client) string {
	t.Helper()
	resp, err := c.Get(f.metadataURL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var ed saml.EntityDescriptor
	if err := xml.Unmarshal(raw, &ed); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.ed = &ed
	f.mu.Unlock()
	return string(raw)
}

// TestSAMLKeyRotation rotates the SP key in three steps (ADR-0114) while an IdP keeps the
// metadata it fetched during Prepare.
func TestSAMLKeyRotation(t *testing.T) {
	st := store.New(pgtest.Migrated(t))
	ctx := context.Background()
	box, _ := seal.New([]byte(strings.Repeat("k", 32)))

	var h http.Handler
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r) }))
	ts.StartTLS()
	defer ts.Close()
	primary := New(Options{Backend: st, Seal: box, Logger: slog.New(slog.DiscardHandler), Version: "test", PublicURL: ts.URL})
	// A second replica: it must follow the rotation the first one makes.
	replica := New(Options{Backend: st, Seal: box, Logger: slog.New(slog.DiscardHandler), Version: "test", PublicURL: ts.URL})
	useReplica := false
	h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if useReplica && !strings.HasPrefix(r.URL.Path, "/api/v1/saml/") {
			replica.ServeHTTP(w, r)
			return
		}
		primary.ServeHTTP(w, r)
	})

	sess := &fixedSession{}
	frozen := &frozenSP{metadataURL: ts.URL + SAMLMetadataPath}
	idpSrv := httptest.NewServer(nil)
	defer idpSrv.Close()
	mdURL, _ := url.Parse(idpSrv.URL + "/metadata")
	ssoURL, _ := url.Parse(idpSrv.URL + "/sso")
	k1, c1 := testIdPKey(t)
	idp := &saml.IdentityProvider{Key: k1, Certificate: c1, MetadataURL: *mdURL, SSOURL: *ssoURL, ServiceProviderProvider: frozen, SessionProvider: sess, Logger: log.New(io.Discard, "", 0)}
	idpSrv.Config.Handler = http.HandlerFunc(idp.ServeSSO)
	idpXML, _ := xml.Marshal(idp.Metadata())

	_, adminTok, _ := st.CreateToken(ctx, "admin", "admin", "test", 0)
	_, opTok, _ := st.CreateToken(ctx, "op", "operator", "test", 0)
	call := func(tok, method, path string, body any, out any) int {
		t.Helper()
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(string(b)))
		req.Header.Set("Authorization", "Bearer "+tok)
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
	api := func(method, path string, out any) int { return call(adminTok, method, path, nil, out) }

	var prov map[string]any
	if code := call(adminTok, "POST", "/api/v1/saml-providers", map[string]any{"name": "IdP", "metadata_xml": string(idpXML), "username_attribute": "uid",
		"mappings": []map[string]any{{"claim": "ops", "role": "operator", "group_id": nil}}}, &prov); code != 201 {
		t.Fatalf("create provider: %d %v", code, prov)
	}
	pid := prov["id"].(string)
	persistent := "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
	sess.set(saml.Session{NameID: "id-alice", NameIDFormat: persistent, UserName: "alice", Groups: []string{"ops"}})

	// signIn runs a whole sign-in and returns the ACS status.
	signIn := func() int {
		t.Helper()
		jar, _ := cookiejar.New(nil)
		c := &http.Client{Jar: jar, Transport: ts.Client().Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		r1, err := c.Get(ts.URL + "/api/v1/auth/saml/" + pid + "/start?return_to=/")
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
			return -r2.StatusCode // the IdP refused the request (its signature)
		}
		r3, err := c.PostForm(ts.URL+SAMLACSPath, v)
		if err != nil {
			t.Fatal(err)
		}
		r3.Body.Close()
		return r3.StatusCode
	}

	md0 := frozen.refresh(t, ts.Client())
	if code := signIn(); code != 303 {
		t.Fatalf("sign-in before rotation: %d", code)
	}
	var keys SAMLKeys
	if code := api("GET", "/api/v1/saml/sp-keys", &keys); code != 200 || keys.Next != nil || keys.Previous != nil || keys.Current.SHA256 == "" || keys.Current.Expiring {
		t.Fatalf("keys: %d %+v", code, keys)
	}
	if code := call(opTok, "GET", "/api/v1/saml/sp-keys", nil, nil); code != 403 {
		t.Fatalf("operator reads the SP keys: %d", code)
	}
	if code := api("POST", "/api/v1/saml/sp-keys/activate", nil); code != 409 {
		t.Fatalf("activate with nothing prepared: %d", code)
	}
	old := keys.Current.SHA256

	// Step 1: the metadata carries both keys; the IdP picks it up.
	if code := api("POST", "/api/v1/saml/sp-keys/prepare", &keys); code != 200 || keys.Next == nil || keys.Current.SHA256 != old {
		t.Fatalf("prepare: %d %+v", code, keys)
	}
	if code := api("POST", "/api/v1/saml/sp-keys/prepare", nil); code != 409 {
		t.Fatalf("second prepare: %d", code)
	}
	md1 := frozen.refresh(t, ts.Client())
	if n0, n1 := certCount(md0), certCount(md1); n0 == 0 || n1 != 2*n0 {
		t.Fatalf("prepared metadata has %d certificates, before %d", n1, n0)
	}
	useReplica = true // the other replica must see the new key set
	if code := signIn(); code != 303 {
		t.Fatalf("sign-in while prepared: %d", code)
	}

	// Step 2: the new key signs; the IdP still encrypts to the old one, which still decrypts.
	if code := api("POST", "/api/v1/saml/sp-keys/activate", &keys); code != 200 || keys.Current.SHA256 == old || keys.Previous == nil || keys.Previous.SHA256 != old || keys.RetireAt == nil {
		t.Fatalf("activate: %d %+v", code, keys)
	}
	if code := signIn(); code != 303 {
		t.Fatalf("sign-in after activation (IdP with the prepared metadata): %d", code)
	}

	// An IdP that never saw the new key refuses Central's requests: the reason for step 1.
	frozenEd := frozen.ed
	var stale saml.EntityDescriptor
	_ = xml.Unmarshal([]byte(md0), &stale)
	frozen.mu.Lock()
	frozen.ed = &stale
	frozen.mu.Unlock()
	if code := signIn(); code == 303 {
		t.Fatal("an IdP with the old metadata accepted a request signed with the new key")
	}
	frozen.mu.Lock()
	frozen.ed = frozenEd
	frozen.mu.Unlock()

	// Step 3: the old key is gone; the IdP's copy now encrypts to a key Central no longer has.
	if code := api("POST", "/api/v1/saml/sp-keys/retire", &keys); code != 200 || keys.Previous != nil {
		t.Fatalf("retire: %d %+v", code, keys)
	}
	if code := signIn(); code == 303 {
		t.Fatal("an assertion encrypted to the retired key was accepted")
	}
	md2 := frozen.refresh(t, ts.Client())
	if certCount(md2) != certCount(md0) || certsOf(md2) == certsOf(md0) {
		t.Fatal("metadata after retire: want the new key alone")
	}
	if code := signIn(); code != 303 {
		t.Fatalf("sign-in after the IdP refreshed: %d", code)
	}

	// Cancel drops a prepared key; the metadata returns to one key.
	if code := api("POST", "/api/v1/saml/sp-keys/prepare", nil); code != 200 {
		t.Fatalf("prepare again: %d", code)
	}
	if code := api("POST", "/api/v1/saml/sp-keys/cancel", &keys); code != 200 || keys.Next != nil {
		t.Fatalf("cancel: %d %+v", code, keys)
	}
	if md3 := frozen.refresh(t, ts.Client()); certsOf(md3) != certsOf(md2) {
		t.Fatal("metadata after cancel differs from before prepare")
	}
}

var reCert = regexp.MustCompile(`X509Certificate[^>]*>([A-Za-z0-9+/=]{64,})<`)

func certsOf(md string) string {
	var out []string
	for _, m := range reCert.FindAllStringSubmatch(md, -1) {
		out = append(out, m[1])
	}
	return strings.Join(out, ",")
}

func certCount(md string) int { return len(reCert.FindAllString(md, -1)) }
