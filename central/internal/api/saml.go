package api

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/samlsp"
	dsig "github.com/russellhaering/goxmldsig"

	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/pkg/openapi"
)

// SAML endpoints (ADR-0025 §2).
const (
	SAMLMetadataPath = "/api/v1/auth/saml/metadata"
	SAMLACSPath      = "/api/v1/auth/saml/acs"
	// SAMLSLOPath is the single logout service (ADR-0109): LogoutRequests from the IdP and
	// LogoutResponses to Central's own requests, over HTTP-Redirect or HTTP-POST.
	SAMLSLOPath = "/api/v1/auth/saml/slo"
	// samlBindingCookie ties a started sign-in to the browser that started it (ADR-0025 §5).
	samlBindingCookie = "gc_saml"
	samlKeyAAD        = "saml-sp-key"
)

// samlMFAContexts are authentication context classes that mean multi-factor (ADR-0025 §8).
var samlMFAContexts = []string{
	"https://refeds.org/profile/mfa",
	"http://schemas.microsoft.com/claims/multipleauthn",
	"urn:oasis:names:tc:SAML:2.0:ac:classes:MobileTwoFactorContract",
	"urn:oasis:names:tc:SAML:2.0:ac:classes:MobileTwoFactorUnregistered",
	"urn:oasis:names:tc:SAML:2.0:ac:classes:TimeSyncToken",
	"urn:oasis:names:tc:SAML:2.0:ac:classes:Smartcard",
	"urn:oasis:names:tc:SAML:2.0:ac:classes:SmartcardPKI",
}

// entraAuthnMethods is the Entra ID claim listing how the user authenticated.
const entraAuthnMethods = "http://schemas.microsoft.com/claims/authnmethodsreferences"

type samlKeyCache struct {
	mu   sync.Mutex
	key  *rsa.PrivateKey
	cert *x509.Certificate
}

// samlAvailable reports why SAML cannot run, or nil.
func (s *Server) samlAvailable() error {
	if s.publicURL == "" {
		return errf(http.StatusServiceUnavailable, "saml.unavailable", "GENCORE_CENTRAL_PUBLIC_URL is not configured; SAML sign-in is off")
	}
	if s.box == nil {
		return errf(http.StatusServiceUnavailable, "saml.unavailable", "the secrets key is not configured; SAML sign-in is off")
	}
	return nil
}

// spKey returns the service provider's key pair, creating it on first use (ADR-0025 §3).
func (s *Server) spKey(ctx context.Context) (*rsa.PrivateKey, *x509.Certificate, error) {
	s.samlKey.mu.Lock()
	defer s.samlKey.mu.Unlock()
	if s.samlKey.key != nil {
		return s.samlKey.key, s.samlKey.cert, nil
	}
	sealed, certPEM, err := s.b.SAMLServiceKey(ctx, func() (string, string, error) {
		key, err := rsa.GenerateKey(rand.Reader, 3072)
		if err != nil {
			return "", "", err
		}
		serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
		now := time.Now()
		tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "Gencore Central SAML service provider"},
			NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(10, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			return "", "", err
		}
		pk, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return "", "", err
		}
		sealedKey, err := s.box.Seal(string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})), samlKeyAAD)
		if err != nil {
			return "", "", err
		}
		return sealedKey, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
	})
	if err != nil {
		return nil, nil, err
	}
	keyPEM, err := s.box.Open(sealed, samlKeyAAD)
	if err != nil {
		return nil, nil, fmt.Errorf("saml: open SP key: %w", err)
	}
	kb, _ := pem.Decode([]byte(keyPEM))
	cb, _ := pem.Decode([]byte(certPEM))
	if kb == nil || cb == nil {
		return nil, nil, errors.New("saml: stored SP key pair is not PEM")
	}
	anyKey, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return nil, nil, err
	}
	key, ok := anyKey.(*rsa.PrivateKey)
	if !ok {
		return nil, nil, errors.New("saml: stored SP key is not RSA")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, nil, err
	}
	s.samlKey.key, s.samlKey.cert = key, cert
	return key, cert, nil
}

// IdPCertificate describes a signing certificate found in IdP metadata.
type IdPCertificate struct {
	Subject  string    `json:"subject"`
	NotAfter time.Time `json:"not_after"`
	SHA256   string    `json:"sha256" jsonschema:"description=Hex SHA-256 fingerprint of the DER certificate"`
}

// idpMetadata parses pasted IdP metadata and checks it can be used (ADR-0025 §4).
func idpMetadata(raw string) (*saml.EntityDescriptor, string, []IdPCertificate, error) {
	invalid := func(format string, a ...any) error {
		return errf(http.StatusUnprocessableEntity, "saml.invalid_metadata", format, a...)
	}
	if strings.TrimSpace(raw) == "" {
		return nil, "", nil, invalid("metadata_xml is required")
	}
	ed, err := samlsp.ParseMetadata([]byte(raw))
	if err != nil {
		return nil, "", nil, invalid("the IdP metadata cannot be parsed: %v", err)
	}
	if ed.EntityID == "" || len(ed.IDPSSODescriptors) == 0 {
		return nil, "", nil, invalid("the metadata has no entityID or no IDPSSODescriptor")
	}
	sso := ""
	var certs []IdPCertificate
	for _, d := range ed.IDPSSODescriptors {
		for _, e := range d.SingleSignOnServices {
			if e.Binding == saml.HTTPRedirectBinding && sso == "" {
				sso = e.Location
			}
		}
		for _, kd := range d.KeyDescriptors {
			if kd.Use != "" && kd.Use != "signing" {
				continue
			}
			for _, xc := range kd.KeyInfo.X509Data.X509Certificates {
				der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(xc.Data), ""))
				if err != nil {
					return nil, "", nil, invalid("a signing certificate is not base64: %v", err)
				}
				c, err := x509.ParseCertificate(der)
				if err != nil {
					return nil, "", nil, invalid("a signing certificate cannot be parsed: %v", err)
				}
				sum := sha256.Sum256(der)
				certs = append(certs, IdPCertificate{Subject: c.Subject.String(), NotAfter: c.NotAfter, SHA256: fmt.Sprintf("%x", sum)})
			}
		}
	}
	if sso == "" {
		return nil, "", nil, invalid("the IdP offers no SingleSignOnService with the HTTP-Redirect binding")
	}
	if u, err := url.Parse(sso); err != nil || !secureOrLocal(u) {
		return nil, "", nil, invalid("the SingleSignOnService location must be an https URL")
	}
	if len(certs) == 0 {
		return nil, "", nil, invalid("the metadata holds no signing certificate")
	}
	return ed, sso, certs, nil
}

// secureOrLocal accepts https, and plain http only on the loopback host (development, tests).
func secureOrLocal(u *url.URL) bool {
	return u.Scheme == "https" || u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1")
}

// serviceProvider builds Central's SP for one IdP (ed nil: for the SP metadata only).
func (s *Server) serviceProvider(ctx context.Context, ed *saml.EntityDescriptor) (*saml.ServiceProvider, error) {
	if err := s.samlAvailable(); err != nil {
		return nil, err
	}
	key, cert, err := s.spKey(ctx)
	if err != nil {
		return nil, err
	}
	md, _ := url.Parse(s.publicURL + SAMLMetadataPath)
	acs, _ := url.Parse(s.publicURL + SAMLACSPath)
	slo, _ := url.Parse(s.publicURL + SAMLSLOPath)
	return &saml.ServiceProvider{
		EntityID: md.String(), Key: key, Certificate: cert, MetadataURL: *md, AcsURL: *acs, IDPMetadata: ed,
		SloURL: *slo, LogoutBindings: []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding},
		SignatureMethod: dsig.RSASHA256SignatureMethod, RejectSHA1Signatures: true, LimitRelayStateLength: true,
		AuthnNameIDFormat: saml.UnspecifiedNameIDFormat, MetadataValidDuration: 7 * 24 * time.Hour,
	}, nil
}

// SAMLProviderView is a provider with what Central read from its metadata.
type SAMLProviderView struct {
	store.SAMLProvider
	SSOURL       string           `json:"sso_url"`
	Certificates []IdPCertificate `json:"certificates" jsonschema:"description=Signing certificates trusted for this IdP"`
	SPEntityID   string           `json:"sp_entity_id" jsonschema:"description=Central's entity ID to register at the IdP"`
	ACSURL       string           `json:"acs_url" jsonschema:"description=Assertion consumer service URL to register at the IdP"`
}

func (s *Server) samlView(p store.SAMLProvider) SAMLProviderView {
	v := SAMLProviderView{SAMLProvider: p, Certificates: []IdPCertificate{}}
	if _, sso, certs, err := idpMetadata(p.MetadataXML); err == nil {
		v.SSOURL, v.Certificates = sso, certs
	}
	if s.publicURL != "" {
		v.SPEntityID, v.ACSURL = s.publicURL+SAMLMetadataPath, s.publicURL+SAMLACSPath
	}
	return v
}

func (s *Server) samlStart(w http.ResponseWriter, r *http.Request) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	cfg, err := s.b.GetSAMLProvider(r.Context(), id)
	if err != nil || !cfg.Enabled {
		return nil, store.ErrNotFound
	}
	ed, sso, _, err := idpMetadata(cfg.MetadataXML)
	if err != nil {
		return nil, err
	}
	sp, err := s.serviceProvider(r.Context(), ed)
	if err != nil {
		return nil, err
	}
	req, err := sp.MakeAuthenticationRequest(sso, saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		return nil, err
	}
	relay, nonce := randomString(24), randomString(32)
	sum := sha256.Sum256([]byte(nonce))
	if err := s.b.SaveSAMLRequest(r.Context(), relay, store.SAMLRequest{RequestID: req.ID, ProviderID: cfg.ID, BindingHash: sum[:],
		ReturnTo: localPath(r.URL.Query().Get("return_to"))}); err != nil {
		return nil, err
	}
	u, err := req.Redirect(relay, sp)
	if err != nil {
		return nil, err
	}
	// SameSite=None: the IdP posts the response from its own site (ADR-0025 §5).
	http.SetCookie(w, &http.Cookie{Name: samlBindingCookie, Value: nonce, Path: SAMLACSPath, MaxAge: int(store.SAMLRequestTTL / time.Second),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteNoneMode})
	http.Redirect(w, r, u.String(), http.StatusFound)
	return nil, nil
}

// samlAttrs indexes attribute values by Name and FriendlyName.
func samlAttrs(a *saml.Assertion) map[string][]string {
	out := map[string][]string{}
	for _, st := range a.AttributeStatements {
		for _, at := range st.Attributes {
			var vals []string
			for _, v := range at.Values {
				if v.Value != "" {
					vals = append(vals, strings.TrimSpace(v.Value))
				}
			}
			for _, k := range []string{at.Name, at.FriendlyName} {
				if k != "" {
					out[k] = append(out[k], vals...)
				}
			}
		}
	}
	return out
}

func first(vs []string) string {
	if len(vs) == 0 {
		return ""
	}
	return vs[0]
}

// samlMFA reports whether the assertion says the user passed MFA at the IdP (ADR-0025 §8).
func samlMFA(a *saml.Assertion, attrs map[string][]string) bool {
	for _, st := range a.AuthnStatements {
		if ref := st.AuthnContext.AuthnContextClassRef; ref != nil && slices.Contains(samlMFAContexts, strings.TrimSpace(ref.Value)) {
			return true
		}
	}
	return slices.Contains(attrs[entraAuthnMethods], "http://schemas.microsoft.com/claims/multipleauthn")
}

func (s *Server) samlACS(w http.ResponseWriter, r *http.Request) (any, error) {
	if err := r.ParseForm(); err != nil {
		return nil, errf(http.StatusBadRequest, "request.invalid", "cannot read the form: %v", err)
	}
	rq, err := s.b.TakeSAMLRequest(r.Context(), r.PostForm.Get("RelayState"))
	if errors.Is(err, store.ErrNotFound) {
		return nil, errf(http.StatusBadRequest, "saml.bad_state", "unknown, used or expired sign-in; start again from the Central login page")
	}
	if err != nil {
		return nil, err
	}
	http.SetCookie(w, &http.Cookie{Name: samlBindingCookie, Value: "", Path: SAMLACSPath, MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteNoneMode})
	ck, err := r.Cookie(samlBindingCookie)
	if err != nil {
		return nil, errf(http.StatusBadRequest, "saml.bad_state", "this sign-in was not started in this browser; start again from the Central login page")
	}
	sum := sha256.Sum256([]byte(ck.Value))
	if subtle.ConstantTimeCompare(sum[:], rq.BindingHash) != 1 {
		return nil, errf(http.StatusBadRequest, "saml.bad_state", "this sign-in was not started in this browser; start again from the Central login page")
	}
	cfg, err := s.b.GetSAMLProvider(r.Context(), rq.ProviderID)
	if err != nil || !cfg.Enabled {
		return nil, errf(http.StatusUnauthorized, "saml.provider_disabled", "the identity provider is disabled")
	}
	ed, _, _, err := idpMetadata(cfg.MetadataXML)
	if err != nil {
		return nil, err
	}
	sp, err := s.serviceProvider(r.Context(), ed)
	if err != nil {
		return nil, err
	}
	a, err := sp.ParseResponse(r, []string{rq.RequestID})
	if err != nil {
		var ire *saml.InvalidResponseError
		detail := err
		if errors.As(err, &ire) && ire.PrivateErr != nil {
			detail = ire.PrivateErr
		}
		s.log.Warn("saml response refused", "provider", cfg.Name, "err", detail)
		return nil, errf(http.StatusUnauthorized, "saml.invalid_response", "the identity provider's response was refused; see the Central log for the reason")
	}
	if a.Subject == nil || a.Subject.NameID == nil || strings.TrimSpace(a.Subject.NameID.Value) == "" {
		return nil, errf(http.StatusUnauthorized, "saml.no_subject", "the assertion carries no NameID")
	}
	nameID := a.Subject.NameID
	if nameID.Format == string(saml.TransientNameIDFormat) {
		return nil, errf(http.StatusUnauthorized, "saml.transient_nameid", "the IdP sent a transient NameID; configure a persistent NameID (or e-mail) for Central")
	}
	attrs := samlAttrs(a)
	username := strings.TrimSpace(nameID.Value)
	if cfg.UsernameAttribute != "" {
		username = first(attrs[cfg.UsernameAttribute])
	}
	username = strings.ToLower(username)
	setActor(r, username)
	fid := store.FederatedIdentity{Source: "saml", ProviderID: cfg.ID, Issuer: "saml:" + cfg.EntityID, Subject: strings.TrimSpace(nameID.Value), Username: username,
		DisplayName: first(attrs[cfg.DisplayNameAttribute]), Email: first(attrs[cfg.EmailAttribute])}
	if len(cfg.Mappings) > 0 {
		fid.Managed = true
		fid.Bindings = bindingsFromGroups(cfg.Mappings, attrs[cfg.GroupsAttribute])
	}
	u, err := s.b.UpsertFederatedUser(r.Context(), fid)
	if errors.Is(err, store.ErrIdentityConflict) {
		return nil, errf(http.StatusConflict, "saml.identity_conflict", "user name %q already belongs to another account", username)
	}
	if err != nil {
		return nil, err
	}
	if u.Disabled {
		return nil, errf(http.StatusForbidden, "auth.user_disabled", "the account is disabled in Central")
	}
	mfa := cfg.TrustIdPMFA && samlMFA(a, attrs)
	_ = s.b.RecordLoginSuccess(r.Context(), u.ID)
	sess, token, csrf, err := s.b.CreateSession(r.Context(), u.ID, mfa || u.MFAEnabled, clientIP(r), r.UserAgent())
	if err != nil {
		return nil, err
	}
	link := store.SAMLSessionLink{ProviderID: cfg.ID, NameID: strings.TrimSpace(nameID.Value), NameIDFormat: nameID.Format}
	if len(a.AuthnStatements) > 0 {
		link.SessionIndex = a.AuthnStatements[0].SessionIndex
	}
	if err := s.b.LinkSAMLSession(r.Context(), sess.ID, link); err != nil {
		return nil, err
	}
	s.setSessionCookie(w, token, int(store.SessionLifetime/time.Second))
	s.setCSRFCookie(w, csrf)
	http.Redirect(w, r, rq.ReturnTo, http.StatusSeeOther)
	return nil, nil
}

func (s *Server) samlMetadata(w http.ResponseWriter, r *http.Request) (any, error) {
	sp, err := s.serviceProvider(r.Context(), nil)
	if err != nil {
		return nil, err
	}
	// The library advertises WantAssertionsSigned and AuthnRequestsSigned.
	out, err := xml.MarshalIndent(sp.Metadata(), "", "  ")
	if err != nil {
		return nil, err
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(append([]byte(xml.Header), out...))
	return nil, nil
}

// SSOProvider is a federated sign-in option on the login page.
type SSOProvider struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Protocol string `json:"protocol" jsonschema:"enum=oidc,enum=saml"`
	// StartPath begins the sign-in; append ?return_to=<local path>.
	StartPath string `json:"start_path"`
}

func (s *Server) samlInput(r *http.Request) (store.SAMLProviderInput, string, error) {
	var in store.SAMLProviderInput
	if err := decode(r, &in); err != nil {
		return in, "", err
	}
	ed, _, _, err := idpMetadata(in.MetadataXML)
	if err != nil {
		return in, "", err
	}
	return in, ed.EntityID, nil
}

func (s *Server) samlRoutes() []Route {
	redirect := map[string]any{"description": "Redirect to the identity provider or, after sign-in, to return_to"}
	return []Route{
		{Method: "GET", Path: "/api/v1/auth/sso-providers", ID: "auth.sso_providers", Tag: "auth", Summary: "Enabled OIDC and SAML identity providers for the login page", Response: []SSOProvider{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				out := []SSOProvider{}
				oidcs, err := s.b.ListProviders(r.Context())
				if err != nil {
					return nil, err
				}
				for _, p := range oidcs {
					if p.Enabled {
						out = append(out, SSOProvider{ID: p.ID, Name: p.Name, Protocol: "oidc", StartPath: "/api/v1/auth/oidc/" + p.ID + "/start"})
					}
				}
				if s.samlAvailable() == nil {
					samls, err := s.b.ListSAMLProviders(r.Context())
					if err != nil {
						return nil, err
					}
					for _, p := range samls {
						if p.Enabled {
							out = append(out, SSOProvider{ID: p.ID, Name: p.Name, Protocol: "saml", StartPath: "/api/v1/auth/saml/" + p.ID + "/start"})
						}
					}
				}
				slices.SortStableFunc(out, func(a, b SSOProvider) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
				return out, nil
			}},
		{Method: "GET", Path: SAMLMetadataPath, ID: "auth.saml_metadata", Tag: "auth", Summary: "Central's SAML service-provider metadata (entity ID, ACS, certificate) for the IdP",
			RawSuccess: map[string]any{"description": "SP metadata", "content": map[string]any{"application/samlmetadata+xml": map[string]any{"schema": map[string]any{"type": "string"}}}},
			Handler:    s.samlMetadata},
		{Method: "GET", Path: "/api/v1/auth/saml/{id}/start", ID: "auth.saml_start", Tag: "auth", Summary: "Start a SAML sign-in (AuthnRequest over HTTP-Redirect)",
			Params: []openapi.Param{idParam, {Name: "return_to", In: "query", Description: "Local path to open after sign-in", Schema: map[string]any{"type": "string"}}},
			Status: http.StatusFound, RawSuccess: redirect, Handler: s.samlStart},
		{Method: "GET", Path: SAMLSLOPath, ID: "auth.saml_slo_redirect", Tag: "auth", Summary: "SAML single logout service (HTTP-Redirect): the IdP's LogoutRequest or its LogoutResponse to Central", Audit: true,
			Status: http.StatusFound, RawSuccess: redirect, Handler: s.samlSLO},
		{Method: "POST", Path: SAMLSLOPath, ID: "auth.saml_slo_post", Tag: "auth", Summary: "SAML single logout service (HTTP-POST)", Audit: true,
			Status: http.StatusFound, RawSuccess: redirect, MaxBody: 1 << 20, Handler: s.samlSLO},
		{Method: "POST", Path: SAMLACSPath, ID: "auth.saml_acs", Tag: "auth", Summary: "SAML assertion consumer service (HTTP-POST): validates the response, provisions the user, starts a session", Audit: true,
			Status: http.StatusSeeOther, RawSuccess: redirect, MaxBody: 2 << 20, Handler: s.samlACS},

		{Method: "GET", Path: "/api/v1/saml-providers", ID: "saml_providers.list", Tag: "iam", Summary: "List SAML identity providers", MinRole: RoleAdmin, Response: []SAMLProviderView{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				ps, err := s.b.ListSAMLProviders(r.Context())
				out := make([]SAMLProviderView, 0, len(ps))
				for _, p := range ps {
					out = append(out, s.samlView(p))
				}
				return out, err
			}},
		{Method: "POST", Path: "/api/v1/saml-providers", ID: "saml_providers.create", Tag: "iam", Summary: "Add a SAML identity provider from its metadata", MinRole: RoleAdmin, Audit: true,
			Request: store.SAMLProviderInput{}, Response: SAMLProviderView{}, Status: http.StatusCreated, MaxBody: 1 << 20,
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				in, entityID, err := s.samlInput(r)
				if err != nil {
					return nil, err
				}
				p, err := s.b.CreateSAMLProvider(r.Context(), in, entityID)
				if err != nil {
					return nil, err
				}
				return s.samlView(p), nil
			}},
		{Method: "PUT", Path: "/api/v1/saml-providers/{id}", ID: "saml_providers.update", Tag: "iam", Summary: "Replace a SAML identity provider's settings (paste new metadata for a certificate rollover)", MinRole: RoleAdmin, Audit: true,
			Params: []openapi.Param{idParam}, Request: store.SAMLProviderInput{}, Response: SAMLProviderView{}, MaxBody: 1 << 20,
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				id, err := pathID(r)
				if err != nil {
					return nil, err
				}
				in, entityID, err := s.samlInput(r)
				if err != nil {
					return nil, err
				}
				p, err := s.b.UpdateSAMLProvider(r.Context(), id, in, entityID)
				if err != nil {
					return nil, err
				}
				return s.samlView(p), nil
			}},
		{Method: "DELETE", Path: "/api/v1/saml-providers/{id}", ID: "saml_providers.delete", Tag: "iam", Summary: "Remove a SAML identity provider (its users can no longer sign in through it)", MinRole: RoleAdmin, Audit: true,
			Params: []openapi.Param{idParam},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				id, err := pathID(r)
				if err != nil {
					return nil, err
				}
				return nil, s.b.DeleteSAMLProvider(r.Context(), id)
			}},
	}
}

// samlLogoutCookie carries the ID of the LogoutRequest Central sent, so the IdP's response is
// matched to it in the same browser.
const samlLogoutCookie = "gencore_saml_logout"

// samlLogoutURL makes a signed LogoutRequest for a SAML session, sent with HTTP-Redirect, or
// returns "" when the IdP has no redirect single logout service (ADR-0109).
func (s *Server) samlLogoutURL(w http.ResponseWriter, r *http.Request, l store.SAMLSessionLink) string {
	cfg, err := s.b.GetSAMLProvider(r.Context(), l.ProviderID)
	if err != nil || !cfg.Enabled {
		return ""
	}
	ed, _, _, err := idpMetadata(cfg.MetadataXML)
	if err != nil {
		return ""
	}
	sp, err := s.serviceProvider(r.Context(), ed)
	if err != nil {
		return ""
	}
	loc := sp.GetSLOBindingLocation(saml.HTTPRedirectBinding)
	if loc == "" {
		return ""
	}
	req, err := sp.MakeLogoutRequest(loc, l.NameID, saml.WithSessionIndex(l.SessionIndex), func(lr *saml.LogoutRequest) {
		if l.NameIDFormat != "" {
			lr.NameID.Format = l.NameIDFormat // as the IdP issued it
		}
	})
	if err != nil {
		s.log.Warn("saml logout request", "provider", cfg.Name, "err", err)
		return ""
	}
	u, err := sp.RedirectLogoutRequestURL(req, "")
	if err != nil {
		s.log.Warn("saml logout request", "provider", cfg.Name, "err", err)
		return ""
	}
	if err := s.b.SaveSAMLLogoutRequest(r.Context(), req.ID, cfg.ID); err != nil {
		return ""
	}
	http.SetCookie(w, &http.Cookie{Name: samlLogoutCookie, Value: req.ID, Path: SAMLSLOPath, MaxAge: int(store.SAMLRequestTTL / time.Second),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteNoneMode})
	return u.String()
}

// samlSLO is the single logout service: a LogoutRequest from an IdP ends the sessions it names
// and is answered; a LogoutResponse closes Central's own request. Either way the browser ends
// on the login page.
func (s *Server) samlSLO(w http.ResponseWriter, r *http.Request) (any, error) {
	if err := r.ParseForm(); err != nil {
		return nil, errf(http.StatusBadRequest, "request.invalid", "cannot read the request: %v", err)
	}
	switch {
	case r.Form.Get("SAMLResponse") != "":
		http.SetCookie(w, &http.Cookie{Name: samlLogoutCookie, Value: "", Path: SAMLSLOPath, MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteNoneMode})
		// Central's session ended before the request was sent; the response only confirms the
		// IdP's side, so a refused one is logged, not shown.
		if ck, err := r.Cookie(samlLogoutCookie); err == nil {
			if pid, err := s.b.TakeSAMLLogoutRequest(r.Context(), ck.Value); err == nil {
				if sp, name, err := s.samlSPFor(r, pid); err == nil {
					if _, err := sp.ParseLogoutResponse(r, []string{ck.Value}); err != nil {
						s.log.Warn("saml logout response refused", "provider", name, "err", samlDetail(err))
					}
				}
			}
		}
		http.Redirect(w, r, "/login", http.StatusFound)
		return nil, nil
	case r.Form.Get("SAMLRequest") != "":
		providers, err := s.b.ListSAMLProviders(r.Context())
		if err != nil {
			return nil, err
		}
		for _, p := range providers {
			if !p.Enabled {
				continue
			}
			sp, _, err := s.samlSPFor(r, p.ID)
			if err != nil {
				continue
			}
			lr, err := sp.ValidateLogoutRequest(r)
			if err != nil {
				continue // signed by another IdP, or invalid: try the next
			}
			if lr.NameID == nil || strings.TrimSpace(lr.NameID.Value) == "" {
				return nil, errf(http.StatusBadRequest, "saml.no_subject", "the logout request names no user")
			}
			var idx []string
			if lr.SessionIndex != nil {
				idx = append(idx, lr.SessionIndex.Value)
			}
			for _, x := range lr.AdditionalSessionIndexes {
				idx = append(idx, x.Value)
			}
			n, err := s.b.EndSAMLSessions(r.Context(), p.ID, strings.TrimSpace(lr.NameID.Value), idx)
			if err != nil {
				return nil, err
			}
			setActor(r, "saml:"+p.Name)
			s.log.Info("saml single logout from the IdP", "provider", p.Name, "sessions", n)
			relay := r.Form.Get("RelayState")
			if loc := sp.GetSLOBindingLocation(saml.HTTPRedirectBinding); loc != "" {
				u, err := sp.MakeRedirectLogoutResponse(lr.ID, relay)
				if err != nil {
					return nil, err
				}
				http.Redirect(w, r, u.String(), http.StatusFound)
				return nil, nil
			}
			if sp.GetSLOBindingLocation(saml.HTTPPostBinding) != "" {
				page, err := sp.MakePostLogoutResponse(lr.ID, relay)
				if err != nil {
					return nil, err
				}
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; form-action https:")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(page)
				return nil, nil
			}
			http.Redirect(w, r, "/login", http.StatusFound)
			return nil, nil
		}
		s.log.Warn("saml logout request refused: no enabled provider validates it")
		return nil, errf(http.StatusBadRequest, "saml.invalid_request", "the logout request was refused")
	}
	return nil, errf(http.StatusBadRequest, "request.invalid", "neither SAMLRequest nor SAMLResponse given")
}

// samlSPFor builds the service provider for a configured IdP.
func (s *Server) samlSPFor(r *http.Request, providerID string) (*saml.ServiceProvider, string, error) {
	cfg, err := s.b.GetSAMLProvider(r.Context(), providerID)
	if err != nil {
		return nil, "", err
	}
	ed, _, _, err := idpMetadata(cfg.MetadataXML)
	if err != nil {
		return nil, cfg.Name, err
	}
	sp, err := s.serviceProvider(r.Context(), ed)
	return sp, cfg.Name, err
}

// samlDetail is the private reason of a library error.
func samlDetail(err error) error {
	var ire *saml.InvalidResponseError
	if errors.As(err, &ire) && ire.PrivateErr != nil {
		return ire.PrivateErr
	}
	return err
}
