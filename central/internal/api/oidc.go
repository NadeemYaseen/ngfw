package api

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/pkg/openapi"
)

// CSRFCookie carries the CSRF token to browsers after a login (ADR-0017 §7).
const CSRFCookie = "gc_csrf"

// OIDCProviderView is a provider with the redirect URI to register at the IdP.
type OIDCProviderView struct {
	store.OIDCProvider
	RedirectURI string `json:"redirect_uri" jsonschema:"description=Redirect URI to register at the IdP (empty until GENCORE_CENTRAL_PUBLIC_URL is set)"`
}

func (s *Server) oidcView(p store.OIDCProvider, err error) (any, error) {
	if err != nil {
		return nil, err
	}
	v := OIDCProviderView{OIDCProvider: p}
	if s.publicURL != "" {
		v.RedirectURI = s.publicURL + OIDCCallbackPath
	}
	return v, nil
}

// OIDCCallbackPath is registered with identity providers as the redirect URI path.
const OIDCCallbackPath = "/api/v1/auth/oidc/callback"

type cachedProvider struct {
	issuer  string
	p       *oidc.Provider
	fetched time.Time
}

type oidcCache struct {
	mu sync.Mutex
	m  map[string]cachedProvider
}

func (s *Server) oidcContext(ctx context.Context) context.Context {
	if s.httpClient != nil {
		ctx = oidc.ClientContext(ctx, s.httpClient)
		ctx = context.WithValue(ctx, oauth2.HTTPClient, s.httpClient)
	}
	return ctx
}

// discover returns the provider's discovery document, cached for an hour.
func (s *Server) discover(ctx context.Context, cfg store.OIDCProvider) (*oidc.Provider, error) {
	s.oidc.mu.Lock()
	c, ok := s.oidc.m[cfg.ID]
	s.oidc.mu.Unlock()
	if ok && c.issuer == cfg.Issuer && time.Since(c.fetched) < time.Hour {
		return c.p, nil
	}
	dctx, cancel := context.WithTimeout(s.oidcContext(ctx), 10*time.Second)
	defer cancel()
	p, err := oidc.NewProvider(dctx, cfg.Issuer)
	if err != nil {
		return nil, errf(http.StatusBadGateway, "oidc.discovery_failed", "identity provider %s unreachable or misconfigured: %v", cfg.Name, err)
	}
	s.oidc.mu.Lock()
	s.oidc.m[cfg.ID] = cachedProvider{issuer: cfg.Issuer, p: p, fetched: time.Now()}
	s.oidc.mu.Unlock()
	return p, nil
}

func randomString(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func (s *Server) oauthConfig(r *http.Request, cfg store.OIDCProvider, p *oidc.Provider) (*oauth2.Config, error) {
	if s.publicURL == "" {
		return nil, errf(http.StatusServiceUnavailable, "oidc.public_url_missing", "GENCORE_CENTRAL_PUBLIC_URL is not configured")
	}
	secret := ""
	if cfg.SealedSecret() != "" {
		if s.box == nil {
			return nil, errf(http.StatusServiceUnavailable, "secrets.unavailable", "the secrets key is not configured")
		}
		var err error
		if secret, err = s.box.Open(cfg.SealedSecret(), cfg.ID); err != nil {
			return nil, err
		}
	}
	return &oauth2.Config{ClientID: cfg.ClientID, ClientSecret: secret, Endpoint: p.Endpoint(), RedirectURL: s.publicURL + OIDCCallbackPath, Scopes: cfg.Scopes}, nil
}

// localPath accepts only same-origin paths for the post-login redirect.
func localPath(p string) string {
	if p == "" || !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.HasPrefix(p, "/\\") || strings.ContainsAny(p, "\r\n") {
		return "/"
	}
	return p
}

// ProviderSummary is what the login page shows.
type ProviderSummary struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func claimStrings(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []any:
		out := make([]string, 0, len(x))
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// bindingsFromGroups applies the mappings: the highest role per scope wins.
func bindingsFromGroups(ms []store.Mapping, groups []string) []store.Binding {
	best := map[string]store.Binding{}
	for _, m := range ms {
		if !slices.Contains(groups, m.Claim) {
			continue
		}
		k := ""
		if m.GroupID != nil {
			k = *m.GroupID
		}
		if cur, ok := best[k]; !ok || roleLevel[m.Role] > roleLevel[cur.Role] {
			best[k] = store.Binding{Role: m.Role, GroupID: m.GroupID}
		}
	}
	out := []store.Binding{}
	if b, ok := best[""]; ok {
		out = append(out, b)
		delete(best, "")
	}
	keys := make([]string, 0, len(best))
	for k := range best {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		out = append(out, best[k])
	}
	return out
}

func (s *Server) oidcStart(w http.ResponseWriter, r *http.Request) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	cfg, err := s.b.GetProvider(r.Context(), id)
	if err != nil || !cfg.Enabled {
		return nil, store.ErrNotFound
	}
	p, err := s.discover(r.Context(), cfg)
	if err != nil {
		return nil, err
	}
	oc, err := s.oauthConfig(r, cfg, p)
	if err != nil {
		return nil, err
	}
	state, nonce, verifier := randomString(32), randomString(24), oauth2.GenerateVerifier()
	if err := s.b.SaveOIDCState(r.Context(), state, store.OIDCState{ProviderID: cfg.ID, Nonce: nonce, Verifier: verifier, ReturnTo: localPath(r.URL.Query().Get("return_to"))}); err != nil {
		return nil, err
	}
	opts := []oauth2.AuthCodeOption{oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)}
	if r.URL.Query().Get("reauth") == "1" {
		// Step-up (ADR-0159): the provider must authenticate the user again, whatever session it
		// holds, and report when (auth_time, required with max_age).
		opts = append(opts, oauth2.SetAuthURLParam("prompt", "login"), oauth2.SetAuthURLParam("max_age", "0"))
	}
	http.Redirect(w, r, oc.AuthCodeURL(state, opts...), http.StatusFound)
	return nil, nil
}

func (s *Server) oidcCallback(w http.ResponseWriter, r *http.Request) (any, error) {
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		return nil, errf(http.StatusUnauthorized, "oidc.idp_error", "identity provider returned %s: %s", e, q.Get("error_description"))
	}
	st, err := s.b.TakeOIDCState(r.Context(), q.Get("state"))
	if errors.Is(err, store.ErrNotFound) {
		return nil, errf(http.StatusBadRequest, "oidc.bad_state", "unknown, used or expired login state; start again")
	}
	if err != nil {
		return nil, err
	}
	cfg, err := s.b.GetProvider(r.Context(), st.ProviderID)
	if err != nil || !cfg.Enabled {
		return nil, errf(http.StatusUnauthorized, "oidc.provider_disabled", "the identity provider is disabled")
	}
	p, err := s.discover(r.Context(), cfg)
	if err != nil {
		return nil, err
	}
	oc, err := s.oauthConfig(r, cfg, p)
	if err != nil {
		return nil, err
	}
	ctx := s.oidcContext(r.Context())
	tok, err := oc.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(st.Verifier))
	if err != nil {
		return nil, errf(http.StatusUnauthorized, "oidc.exchange_failed", "code exchange failed: %v", err)
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return nil, errf(http.StatusUnauthorized, "oidc.no_id_token", "the provider returned no ID token")
	}
	idt, err := p.VerifierContext(ctx, &oidc.Config{ClientID: cfg.ClientID}).Verify(ctx, raw)
	if err != nil {
		return nil, errf(http.StatusUnauthorized, "oidc.invalid_id_token", "%v", err)
	}
	if idt.Nonce != st.Nonce {
		return nil, errf(http.StatusUnauthorized, "oidc.invalid_id_token", "nonce mismatch")
	}
	var claims map[string]any
	if err := idt.Claims(&claims); err != nil {
		return nil, err
	}
	username := ""
	if v, ok := claims[cfg.UsernameClaim].(string); ok {
		username = v
	}
	if username == "" {
		if v, ok := claims["email"].(string); ok && claims["email_verified"] != false {
			username = v
		}
	}
	username = strings.ToLower(strings.TrimSpace(username))
	setActor(r, username)
	display, _ := claims["name"].(string)
	email, _ := claims["email"].(string)
	fid := store.FederatedIdentity{ProviderID: cfg.ID, Issuer: idt.Issuer, Subject: idt.Subject, Username: username, DisplayName: display, Email: email}
	if len(cfg.Mappings) > 0 {
		fid.Managed = true
		fid.Bindings = bindingsFromGroups(cfg.Mappings, claimStrings(claims[cfg.GroupsClaim]))
	}
	u, err := s.b.UpsertFederatedUser(r.Context(), fid)
	if errors.Is(err, store.ErrIdentityConflict) {
		return nil, errf(http.StatusConflict, "oidc.identity_conflict", "user name %q already belongs to another account", username)
	}
	if err != nil {
		return nil, err
	}
	if u.Disabled {
		return nil, errf(http.StatusForbidden, "auth.user_disabled", "the account is disabled in Central")
	}
	mfa := false
	if cfg.TrustIdPMFA {
		for _, m := range claimStrings(claims["amr"]) {
			mfa = mfa || m == "mfa" || m == "otp" || m == "hwk" || m == "swk"
		}
	}
	_ = s.b.RecordLoginSuccess(r.Context(), u.ID)
	sess, token, csrf, err := s.b.CreateSession(r.Context(), u.ID, mfa || u.MFAEnabled, clientIP(r), r.UserAgent(), idpAuthTime(claims["auth_time"]))
	if err != nil {
		return nil, err
	}
	_ = sess
	s.setSessionCookie(w, token, int(store.SessionLifetime/time.Second))
	s.setCSRFCookie(w, csrf)
	http.Redirect(w, r, st.ReturnTo, http.StatusFound)
	return nil, nil
}

func (s *Server) setCSRFCookie(w http.ResponseWriter, csrf string) {
	http.SetCookie(w, &http.Cookie{Name: CSRFCookie, Value: csrf, Path: "/", MaxAge: int(store.SessionLifetime / time.Second), Secure: true, SameSite: http.SameSiteStrictMode})
}

func (s *Server) sealProviderSecret() func(id, secret string) (string, error) {
	if s.box == nil {
		return nil
	}
	return func(id, secret string) (string, error) { return s.box.Seal(secret, id) }
}

func validIssuer(issuer string) error {
	u, err := url.Parse(issuer)
	if err != nil || u.Host == "" {
		return errf(http.StatusUnprocessableEntity, "resource.invalid", "issuer must be an https URL")
	}
	localHTTP := u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1")
	if u.Scheme != "https" && !localHTTP {
		return errf(http.StatusUnprocessableEntity, "resource.invalid", "issuer must be an https URL")
	}
	return nil
}

func (s *Server) oidcRoutes() []Route {
	redirect := map[string]any{"description": "Redirect (302) to the identity provider or, after login, to return_to"}
	return []Route{
		{Method: "GET", Path: "/api/v1/auth/oidc/providers", ID: "auth.oidc_providers", Tag: "auth", Summary: "Enabled identity providers for the login page", Response: []ProviderSummary{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				all, err := s.b.ListProviders(r.Context())
				out := []ProviderSummary{}
				for _, p := range all {
					if p.Enabled {
						out = append(out, ProviderSummary{ID: p.ID, Name: p.Name})
					}
				}
				return out, err
			}},
		{Method: "GET", Path: "/api/v1/auth/oidc/{id}/start", ID: "auth.oidc_start", Tag: "auth", Summary: "Start an OIDC login (authorisation code + PKCE)",
			Params: []openapi.Param{idParam, {Name: "return_to", In: "query", Description: "Local path to open after login", Schema: map[string]any{"type": "string"}}},
			Status: http.StatusFound, RawSuccess: redirect, Handler: s.oidcStart},
		{Method: "GET", Path: OIDCCallbackPath, ID: "auth.oidc_callback", Tag: "auth", Summary: "OIDC redirect target: verifies the ID token, provisions the user, starts a session", Audit: true,
			Params: []openapi.Param{
				{Name: "code", In: "query", Schema: map[string]any{"type": "string"}},
				{Name: "state", In: "query", Required: true, Schema: map[string]any{"type": "string"}},
			},
			Status: http.StatusFound, RawSuccess: redirect, Handler: s.oidcCallback},

		{Method: "GET", Path: "/api/v1/oidc-providers", ID: "oidc_providers.list", Tag: "iam", Summary: "List identity providers", MinRole: RoleAdmin, Response: []OIDCProviderView{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				ps, err := s.b.ListProviders(r.Context())
				if err != nil {
					return nil, err
				}
				out := make([]any, 0, len(ps))
				for _, p := range ps {
					v, _ := s.oidcView(p, nil)
					out = append(out, v)
				}
				return out, nil
			}},
		{Method: "POST", Path: "/api/v1/oidc-providers", ID: "oidc_providers.create", Tag: "iam", StepUp: true, Summary: "Add an OIDC identity provider", MinRole: RoleAdmin, Audit: true,
			Request: store.ProviderInput{}, Response: OIDCProviderView{}, Status: http.StatusCreated,
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				var in store.ProviderInput
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				if err := validIssuer(in.Issuer); err != nil {
					return nil, err
				}
				return s.oidcView(s.b.CreateProvider(r.Context(), in, s.sealProviderSecret()))
			}},
		{Method: "PUT", Path: "/api/v1/oidc-providers/{id}", ID: "oidc_providers.update", Tag: "iam", StepUp: true, Summary: "Replace an identity provider's settings (omit client_secret to keep it)", MinRole: RoleAdmin, Audit: true,
			Params: []openapi.Param{idParam}, Request: store.ProviderInput{}, Response: OIDCProviderView{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				id, err := pathID(r)
				if err != nil {
					return nil, err
				}
				var in store.ProviderInput
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				if err := validIssuer(in.Issuer); err != nil {
					return nil, err
				}
				s.oidc.mu.Lock()
				delete(s.oidc.m, id)
				s.oidc.mu.Unlock()
				return s.oidcView(s.b.UpdateProvider(r.Context(), id, in, s.sealProviderSecret()))
			}},
		{Method: "DELETE", Path: "/api/v1/oidc-providers/{id}", ID: "oidc_providers.delete", Tag: "iam", StepUp: true, Summary: "Remove an identity provider (its users can no longer sign in through it)", MinRole: RoleAdmin, Audit: true,
			Params: []openapi.Param{idParam},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				id, err := pathID(r)
				if err != nil {
					return nil, err
				}
				return nil, s.b.DeleteProvider(r.Context(), id)
			}},
	}
}

// idpAuthTime is the session's authentication time from an ID token's auth_time claim (seconds).
// A provider that does not say has authenticated the user at an unknown time: the session counts
// as authenticated long ago, so a step-up asks for a forced sign-in (ADR-0159).
func idpAuthTime(v any) time.Time {
	if f, ok := v.(float64); ok && f > 0 {
		return time.Unix(int64(f), 0)
	}
	return time.Unix(1, 0)
}
