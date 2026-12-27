package api

import (
	"net/http"
	"net/url"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/internal/tenancy"
	"github.com/gencore/ngfw/pkg/openapi"
)

// Step-up re-authentication (CEN-05, ADR-0159). A sensitive change needs the caller's session
// to have proved a credential within ReauthWindow: a local user gives the password again (and
// the second factor), or a security key or passkey; a user of an identity provider signs in
// there again with forced authentication. API tokens are not sessions and are not asked: an
// administrator's token is itself the credential, and its use is audited.
const ReauthWindow = 5 * time.Minute

type reauthRequiredError struct {
	*httpError
	Methods []string
}

// stepUp refuses the request unless the caller's session authenticated within ReauthWindow.
func (s *Server) stepUp(r *http.Request, what string) error {
	return s.stepUpFor(r, principal(r.Context()), what)
}

func (s *Server) stepUpFor(r *http.Request, p Principal, what string) error {
	if p.Kind != KindUser {
		return nil
	}
	if !p.AuthAt.IsZero() && time.Since(p.AuthAt) <= ReauthWindow {
		return nil
	}
	methods := []string{"password"}
	u, err := s.b.GetUser(tenancy.AllTenants(r.Context()), p.TokenID)
	if err != nil {
		return err
	}
	if u.Source != "local" {
		methods = []string{"sso"}
	} else {
		methods = append(methods, mfaMethods(u)...)
	}
	return &reauthRequiredError{httpError: &httpError{http.StatusForbidden, "auth.reauth_required",
		what + " needs a recent sign-in: confirm your identity (POST /api/v1/auth/reauth) and send the request again"}, Methods: methods}
}

// ReauthRequest re-authenticates the session with the password, and the TOTP code when the
// account has TOTP.
type ReauthRequest struct {
	Password string `json:"password" jsonschema:"required"`
	OTP      string `json:"otp,omitempty" jsonschema:"description=TOTP code (accounts with TOTP)"`
}

// ReauthWebAuthnBegin starts re-authenticating with a security key or passkey. Without the
// password the key must verify the user itself (PIN or biometrics: a passkey).
type ReauthWebAuthnBegin struct {
	Password string `json:"password,omitempty"`
}

// ReauthResult is when the session counts as authenticated from now.
type ReauthResult struct {
	AuthenticatedAt time.Time `json:"authenticated_at"`
	// ValidFor is the step-up window in seconds.
	ValidFor int `json:"valid_for"`
}

func (s *Server) reauthenticated(r *http.Request) (any, error) {
	p := principal(r.Context())
	if err := s.b.MarkAuthenticated(r.Context(), p.SessionID); err != nil {
		return nil, err
	}
	return ReauthResult{AuthenticatedAt: time.Now().UTC(), ValidFor: int(ReauthWindow / time.Second)}, nil
}

// caller is the session's user, checked to be local (identity-provider users step up there).
func (s *Server) localCaller(r *http.Request) (store.User, error) {
	p := principal(r.Context())
	u, err := s.b.GetUser(tenancy.AllTenants(r.Context()), p.TokenID)
	if err != nil {
		return store.User{}, err
	}
	if u.Source != "local" {
		return store.User{}, errf(http.StatusConflict, "auth.reauth_sso", "this account signs in through an identity provider: re-authenticate there (GET /api/v1/auth/reauth/sso)")
	}
	return u, nil
}

func (s *Server) reauthRoutes() []Route {
	self := func(rt Route) Route {
		rt.MinRole, rt.SelfService, rt.SessionOnly, rt.Tag = RoleSelf, true, true, "auth"
		return rt
	}
	return []Route{
		self(Route{Method: "POST", Path: "/api/v1/auth/reauth", ID: "auth.reauth", Audit: true,
			Summary:     "Re-authenticate the session with the password (and the TOTP code) for a sensitive change",
			Description: "A sensitive change answers 403 auth.reauth_required when the session last proved a credential more than five minutes ago (ADR-0159). An account with security keys only answers auth.mfa_required here: use /api/v1/auth/reauth/webauthn.",
			Request:     ReauthRequest{}, Response: ReauthResult{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				var in ReauthRequest
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				me, err := s.localCaller(r)
				if err != nil {
					return nil, err
				}
				u, creds, err := s.checkPassword(w, r, me.Username, in.Password)
				if err != nil {
					return nil, err
				}
				if u.ID != me.ID {
					return nil, errBadCredentials
				}
				if err := s.secondFactor(r.Context(), u, creds, in.OTP); err != nil {
					return nil, err
				}
				return s.reauthenticated(r)
			}}),
		self(Route{Method: "POST", Path: "/api/v1/auth/reauth/webauthn/begin", ID: "auth.reauth_webauthn_begin",
			Summary: "Re-authenticate with a security key (with the password) or a passkey (without), step 1: assertion options",
			Request: ReauthWebAuthnBegin{}, Response: WebAuthnBegin{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				rp, err := s.relyingParty()
				if err != nil {
					return nil, err
				}
				var in ReauthWebAuthnBegin
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				u, err := s.localCaller(r)
				if err != nil {
					return nil, err
				}
				purpose := "reauth_uv"
				var opts []webauthn.LoginOption
				if in.Password != "" {
					pu, _, err := s.checkPassword(w, r, u.Username, in.Password)
					if err != nil {
						return nil, err
					}
					if pu.ID != u.ID {
						return nil, errBadCredentials
					}
					purpose = "reauth"
				} else {
					opts = append(opts, webauthn.WithUserVerification(protocol.VerificationRequired))
				}
				wu, _, err := s.waUser(r, u)
				if err != nil {
					return nil, err
				}
				if len(wu.creds) == 0 {
					return nil, errf(http.StatusConflict, "webauthn.no_keys", "this account has no security key; re-authenticate with the password")
				}
				assertion, sd, err := rp.BeginLogin(wu, opts...)
				if err != nil {
					return nil, err
				}
				return s.saveCeremony(r, u.ID, purpose, sd, assertion)
			}}),
		self(Route{Method: "POST", Path: "/api/v1/auth/reauth/webauthn/finish", ID: "auth.reauth_webauthn_finish", Audit: true,
			Summary: "Re-authenticate with a security key or passkey, step 2: verify the assertion",
			Request: WebAuthnLoginFinish{}, Response: ReauthResult{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				rp, err := s.relyingParty()
				if err != nil {
					return nil, err
				}
				var in WebAuthnLoginFinish
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				if !s.limiter.allow(clientIP(r)) {
					w.Header().Set("Retry-After", "60")
					return nil, errf(http.StatusTooManyRequests, "auth.rate_limited", "too many login attempts from this address")
				}
				u, err := s.localCaller(r)
				if err != nil {
					return nil, err
				}
				// Either ceremony: with the password checked at begin, or user-verifying.
				userID, sd, err := s.takeCeremony(r, in.ChallengeID, "reauth")
				if err != nil {
					userID, sd, err = s.takeCeremony(r, in.ChallengeID, "reauth_uv")
					if err == nil && sd.UserVerification != protocol.VerificationRequired {
						return nil, errCeremony
					}
				}
				if err != nil {
					return nil, err
				}
				if userID != u.ID {
					return nil, errCeremony
				}
				if err := s.verifyAssertion(r, rp, u, sd, in.Credential); err != nil {
					return nil, err
				}
				return s.reauthenticated(r)
			}}),
		self(Route{Method: "GET", Path: "/api/v1/auth/reauth/sso", ID: "auth.reauth_sso",
			Summary:     "Re-authenticate at the account's identity provider (a forced sign-in), then return",
			Description: "Redirects to the provider's sign-in with prompt=login and max_age=0 (OIDC) or ForceAuthn (SAML). The new session counts as authenticated at the provider's authentication time.",
			Params:      []openapi.Param{{Name: "return_to", In: "query", Description: "Local path to open afterwards", Schema: map[string]any{"type": "string"}}},
			Status:      http.StatusFound, RawSuccess: map[string]any{"description": "Redirect to the identity provider"},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				p := principal(r.Context())
				source, id, err := s.b.UserProvider(tenancy.AllTenants(r.Context()), p.TokenID)
				if err != nil {
					return nil, err
				}
				if id == "" {
					return nil, errf(http.StatusConflict, "auth.reauth_local", "this account signs in with a password: POST /api/v1/auth/reauth")
				}
				q := url.Values{"reauth": {"1"}, "return_to": {localPath(r.URL.Query().Get("return_to"))}}
				http.Redirect(w, r, "/api/v1/auth/"+source+"/"+id+"/start?"+q.Encode(), http.StatusFound)
				return nil, nil
			}}),
	}
}
