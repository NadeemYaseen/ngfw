package api

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/internal/tenancy"
	"github.com/gencore/ngfw/pkg/authn"
	"github.com/gencore/ngfw/pkg/openapi"
)

// WebAuthn security keys as a second factor (ADR-0024).

// WebAuthnBegin starts a ceremony: options for navigator.credentials and the id to finish it.
type WebAuthnBegin struct {
	ChallengeID string `json:"challenge_id"`
	// Options is PublicKeyCredentialCreationOptions or ...RequestOptions under "publicKey"
	// (binary fields base64url).
	Options any `json:"options"`
}

// WebAuthnRegister finishes a registration.
type WebAuthnRegister struct {
	ChallengeID string          `json:"challenge_id" jsonschema:"required"`
	Name        string          `json:"name" jsonschema:"required,minLength=1,maxLength=64,description=Label shown in the key list"`
	Credential  json.RawMessage `json:"credential" jsonschema:"required,description=PublicKeyCredential (toJSON form)"`
	// Passkey finishes a ceremony begun with ?passkey=true (ADR-0108).
	Passkey bool `json:"passkey,omitempty"`
}

// LoginOptions tells the login page which sign-in methods it can offer.
type LoginOptions struct {
	// Passkeys is true when passwordless passkey sign-in is available (ADR-0108).
	Passkeys bool `json:"passkeys"`
}

// WebAuthnLoginBegin is the first factor of a security-key sign-in.
type WebAuthnLoginBegin struct {
	Username string `json:"username" jsonschema:"required"`
	Password string `json:"password" jsonschema:"required"`
}

// WebAuthnLoginFinish carries the assertion.
type WebAuthnLoginFinish struct {
	ChallengeID string          `json:"challenge_id" jsonschema:"required"`
	Credential  json.RawMessage `json:"credential" jsonschema:"required,description=PublicKeyCredential (toJSON form)"`
}

// waUser adapts a Central user to the library.
type waUser struct {
	u     store.User
	creds []webauthn.Credential
}

func (w waUser) WebAuthnID() []byte {
	b, _ := hex.DecodeString(strings.ReplaceAll(w.u.ID, "-", ""))
	return b
}
func (w waUser) WebAuthnName() string { return w.u.Username }
func (w waUser) WebAuthnDisplayName() string {
	if w.u.DisplayName != "" {
		return w.u.DisplayName
	}
	return w.u.Username
}
func (w waUser) WebAuthnCredentials() []webauthn.Credential { return w.creds }

// relyingParty builds the WebAuthn configuration from the public URL; without it WebAuthn is off.
func (s *Server) relyingParty() (*webauthn.WebAuthn, error) {
	u, err := url.Parse(s.publicURL)
	if s.publicURL == "" || err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Hostname() != "localhost") {
		return nil, errf(http.StatusServiceUnavailable, "webauthn.unavailable", "security keys need GENCORE_CENTRAL_PUBLIC_URL (https) to be set")
	}
	return webauthn.New(&webauthn.Config{
		RPID: u.Hostname(), RPDisplayName: "Gencore Central", RPOrigins: []string{u.Scheme + "://" + u.Host},
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Enforce: true, Timeout: store.WebAuthnChallengeTTL},
			Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: store.WebAuthnChallengeTTL},
		},
	})
}

func (s *Server) waUser(r *http.Request, u store.User) (waUser, []store.WebAuthnCredential, error) {
	rows, err := s.b.WebAuthnCredentials(r.Context(), u.ID)
	if err != nil {
		return waUser{}, nil, err
	}
	wu := waUser{u: u}
	for _, row := range rows {
		var c webauthn.Credential
		if err := json.Unmarshal(row.Record, &c); err != nil {
			return waUser{}, nil, err
		}
		wu.creds = append(wu.creds, c)
	}
	return wu, rows, nil
}

func (s *Server) saveCeremony(r *http.Request, userID, purpose string, sess *webauthn.SessionData, options any) (WebAuthnBegin, error) {
	raw, err := json.Marshal(sess)
	if err != nil {
		return WebAuthnBegin{}, err
	}
	id, err := s.b.SaveWebAuthnChallenge(r.Context(), userID, purpose, raw)
	return WebAuthnBegin{ChallengeID: id, Options: options}, err
}

var errCeremony = errf(http.StatusBadRequest, "webauthn.challenge_invalid", "the security-key request expired or was already used; start again")

func (s *Server) takeCeremony(r *http.Request, id, purpose string) (string, webauthn.SessionData, error) {
	var sd webauthn.SessionData
	if !reUUID.MatchString(id) {
		return "", sd, errCeremony
	}
	userID, raw, err := s.b.TakeWebAuthnChallenge(r.Context(), id, purpose)
	if errors.Is(err, store.ErrNotFound) {
		return "", sd, errCeremony
	}
	if err != nil {
		return "", sd, err
	}
	return userID, sd, json.Unmarshal(raw, &sd)
}

var keyIDParam = openapi.Param{Name: "id", In: "path", Description: "Security key id", Schema: map[string]any{"type": "string", "format": "uuid"}}

func (s *Server) webauthnRoutes() []Route {
	self := func(rt Route) Route { rt.MinRole, rt.SelfService, rt.SessionOnly = RoleSelf, true, true; return rt }
	return []Route{
		self(Route{Method: "GET", Path: "/api/v1/auth/mfa/webauthn", ID: "auth.webauthn_list", Tag: "auth", Summary: "The caller's security keys", Response: []store.WebAuthnKey{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				rows, err := s.b.WebAuthnCredentials(r.Context(), principal(r.Context()).TokenID)
				if err != nil {
					return nil, err
				}
				out := make([]store.WebAuthnKey, 0, len(rows))
				for _, row := range rows {
					out = append(out, row.WebAuthnKey)
				}
				return out, nil
			}}),
		self(Route{Method: "POST", Path: "/api/v1/auth/mfa/webauthn/register/begin", ID: "auth.webauthn_register_begin", Tag: "auth", Summary: "Start registering a security key, or with passkey=true a passkey (options for navigator.credentials.create)", Response: WebAuthnBegin{},
			Params: []openapi.Param{{Name: "passkey", In: "query", Description: "true: a passkey (discoverable, user verification required) that can sign in without a password; local accounts only", Schema: map[string]any{"type": "boolean"}}},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				rp, err := s.relyingParty()
				if err != nil {
					return nil, err
				}
				u, err := s.b.GetUser(r.Context(), principal(r.Context()).TokenID)
				if err != nil {
					return nil, err
				}
				wu, _, err := s.waUser(r, u)
				if err != nil {
					return nil, err
				}
				if len(wu.creds) >= 10 {
					return nil, errf(http.StatusConflict, "webauthn.too_many", "at most 10 security keys per user")
				}
				purpose := "register"
				selection := webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementDiscouraged)
				if r.URL.Query().Get("passkey") == "true" {
					// A passkey replaces the password, which federated users do not have: their
					// sign-in stays with their identity provider.
					if u.Source != "local" {
						return nil, errf(http.StatusConflict, "webauthn.passkey_federated", "accounts that sign in through an identity provider cannot add passkeys")
					}
					purpose = "register_passkey"
					yes := true
					selection = webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
						ResidentKey: protocol.ResidentKeyRequirementRequired, RequireResidentKey: &yes,
						UserVerification: protocol.VerificationRequired,
					})
				}
				conveyance, err := s.registrationOptions(r.Context())
				if err != nil {
					return nil, err
				}
				creation, sd, err := rp.BeginRegistration(wu,
					webauthn.WithExclusions(webauthn.Credentials(wu.creds).CredentialDescriptors()),
					selection, conveyance)
				if err != nil {
					return nil, err
				}
				return s.saveCeremony(r, u.ID, purpose, sd, creation)
			}}),
		self(Route{Method: "POST", Path: "/api/v1/auth/mfa/webauthn/register/finish", ID: "auth.webauthn_register_finish", Tag: "auth", Summary: "Finish registering a security key", Audit: true,
			Request: WebAuthnRegister{}, Response: store.WebAuthnKey{}, Status: http.StatusCreated,
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				rp, err := s.relyingPartyFor(r.Context())
				if err != nil {
					return nil, err
				}
				var in WebAuthnRegister
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				in.Name = strings.TrimSpace(in.Name)
				if in.Name == "" || len(in.Name) > 64 || strings.ContainsAny(in.Name, "\r\n\x00") {
					return nil, errf(http.StatusUnprocessableEntity, "resource.invalid", "name: 1-64 characters on one line")
				}
				p := principal(r.Context())
				purpose := "register"
				if in.Passkey {
					purpose = "register_passkey"
				}
				// The purpose is the server's record of the ceremony: claiming passkey for a
				// security-key ceremony finds no challenge.
				userID, sd, err := s.takeCeremony(r, in.ChallengeID, purpose)
				if err != nil {
					return nil, err
				}
				if userID != p.TokenID {
					return nil, errCeremony
				}
				u, err := s.b.GetUser(r.Context(), p.TokenID)
				if err != nil {
					return nil, err
				}
				wu, _, err := s.waUser(r, u)
				if err != nil {
					return nil, err
				}
				parsed, err := protocol.ParseCredentialCreationResponseBytes(in.Credential)
				if err != nil {
					return nil, errf(http.StatusBadRequest, "webauthn.invalid", "the security key's response is malformed: %v", protocolDetail(err))
				}
				cred, err := rp.CreateCredential(wu, sd, parsed)
				if err != nil {
					return nil, errf(http.StatusUnprocessableEntity, "webauthn.invalid", "the security key's response did not verify: %v", protocolDetail(err))
				}
				att, err := s.checkAttestation(r.Context(), cred)
				if err != nil {
					return nil, err
				}
				rec, err := json.Marshal(cred)
				if err != nil {
					return nil, err
				}
				k, err := s.b.AddWebAuthnCredential(r.Context(), u.ID, in.Name, cred.ID, rec, in.Passkey, att)
				if errors.Is(err, store.ErrConflict) {
					return nil, errf(http.StatusConflict, "webauthn.duplicate", "this security key is already registered")
				}
				return k, err
			}}),
		self(Route{Method: "DELETE", Path: "/api/v1/auth/mfa/webauthn/{id}", ID: "auth.webauthn_delete", Tag: "auth", Summary: "Remove one of the caller's security keys (password required)", Audit: true,
			Params: []openapi.Param{keyIDParam}, Request: PasswordConfirm{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				id, err := pathID(r)
				if err != nil {
					return nil, err
				}
				var in PasswordConfirm
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				p := principal(r.Context())
				creds, err := s.b.Credentials(r.Context(), p.TokenID)
				if err != nil {
					return nil, err
				}
				if ok, _ := authn.VerifyPassword(creds.PasswordHash, in.Password); !ok {
					return nil, errf(http.StatusForbidden, "auth.invalid_credentials", "the password is wrong")
				}
				u, err := s.b.GetUser(r.Context(), p.TokenID)
				if err != nil {
					return nil, err
				}
				if !u.TOTPEnabled && u.SecurityKeys <= 1 {
					if err := s.keepAdminMFA(r, u); err != nil {
						return nil, err
					}
				}
				return nil, s.b.DeleteWebAuthnCredential(r.Context(), u.ID, id)
			}}),
		{Method: "POST", Path: "/api/v1/auth/login/webauthn/begin", ID: "auth.webauthn_login_begin", Tag: "auth", Summary: "Security-key sign-in, step 1: check the password and get assertion options",
			Request: WebAuthnLoginBegin{}, Response: WebAuthnBegin{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				rp, err := s.relyingParty()
				if err != nil {
					return nil, err
				}
				var in WebAuthnLoginBegin
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				u, _, err := s.checkPassword(w, r, in.Username, in.Password)
				if err != nil {
					return nil, err
				}
				wu, _, err := s.waUser(r, u)
				if err != nil {
					return nil, err
				}
				if len(wu.creds) == 0 {
					return nil, errf(http.StatusConflict, "webauthn.no_keys", "this account has no security key; sign in with a code")
				}
				assertion, sd, err := rp.BeginLogin(wu)
				if err != nil {
					return nil, err
				}
				return s.saveCeremony(r, u.ID, "login", sd, assertion)
			}},
		{Method: "POST", Path: "/api/v1/auth/login/webauthn/finish", ID: "auth.webauthn_login_finish", Tag: "auth", Summary: "Security-key sign-in, step 2: verify the assertion and start a session", Audit: true,
			Request: WebAuthnLoginFinish{}, Response: LoginResponse{},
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
				userID, sd, err := s.takeCeremony(r, in.ChallengeID, "login")
				if err != nil {
					return nil, err
				}
				u, err := s.b.GetUser(tenancy.AllTenants(r.Context()), userID)
				if err != nil {
					return nil, err
				}
				setActor(r, u.Username)
				if u.Disabled || (u.LockedUntil != nil && u.LockedUntil.After(time.Now())) {
					return nil, errBadCredentials
				}
				if err := s.verifyAssertion(r, rp, u, sd, in.Credential); err != nil {
					return nil, err
				}
				return s.startSession(w, r, u)
			}},
		{Method: "GET", Path: "/api/v1/auth/login-options", ID: "auth.login_options", Tag: "auth", Summary: "Sign-in methods the login page can offer", Response: LoginOptions{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				_, err := s.relyingParty()
				return LoginOptions{Passkeys: err == nil}, nil
			}},
		{Method: "POST", Path: "/api/v1/auth/login/passkey/begin", ID: "auth.passkey_login_begin", Tag: "auth", Summary: "Passkey sign-in, step 1: assertion options for any passkey of this site (no user name)", Response: WebAuthnBegin{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				rp, err := s.relyingParty()
				if err != nil {
					return nil, err
				}
				if !s.limiter.allow(clientIP(r)) {
					w.Header().Set("Retry-After", "60")
					return nil, errf(http.StatusTooManyRequests, "auth.rate_limited", "too many login attempts from this address")
				}
				assertion, sd, err := rp.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
				if err != nil {
					return nil, err
				}
				return s.saveCeremony(r, "", "passkey_login", sd, assertion)
			}},
		{Method: "POST", Path: "/api/v1/auth/login/passkey/finish", ID: "auth.passkey_login_finish", Tag: "auth", Summary: "Passkey sign-in, step 2: verify the assertion (user verification required) and start a session", Audit: true,
			Request: WebAuthnLoginFinish{}, Response: LoginResponse{},
			Handler: s.passkeyLoginFinish},
	}
}

var errPasskey = errf(http.StatusUnauthorized, "auth.passkey_failed", "the passkey was not accepted")

// passkeyLoginFinish verifies a discoverable assertion: the user comes from the passkey's user
// handle, only credentials registered as passkeys count, and the authenticator must have
// verified the user (PIN or biometric), so the passkey alone is multi-factor (ADR-0108).
func (s *Server) passkeyLoginFinish(w http.ResponseWriter, r *http.Request) (any, error) {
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
	_, sd, err := s.takeCeremony(r, in.ChallengeID, "passkey_login")
	if err != nil {
		return nil, err
	}
	if sd.UserVerification != protocol.VerificationRequired {
		return nil, errCeremony
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(in.Credential)
	if err != nil {
		return nil, errPasskey
	}
	var user store.User
	var userRows []store.WebAuthnCredential
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		if len(userHandle) != 16 {
			return nil, errPasskey
		}
		h := hex.EncodeToString(userHandle)
		u, err := s.b.GetUser(tenancy.AllTenants(r.Context()), h[0:8]+"-"+h[8:12]+"-"+h[12:16]+"-"+h[16:20]+"-"+h[20:32])
		if err != nil {
			return nil, errPasskey
		}
		rows, err := s.b.WebAuthnCredentials(r.Context(), u.ID)
		if err != nil {
			return nil, err
		}
		userRows = rows
		wu := waUser{u: u}
		for _, row := range rows {
			if !row.Passkey {
				continue // security keys registered as second factors stay second factors
			}
			var c webauthn.Credential
			if err := json.Unmarshal(row.Record, &c); err != nil {
				return nil, err
			}
			wu.creds = append(wu.creds, c)
		}
		user = u
		return wu, nil
	}
	_, cred, err := rp.ValidatePasskeyLogin(handler, sd, parsed)
	if user.ID != "" {
		setActor(r, user.Username)
	}
	if err != nil {
		if user.ID != "" {
			_ = s.b.RecordLoginFailure(r.Context(), user.ID)
		}
		return nil, errf(http.StatusUnauthorized, "auth.passkey_failed", "the passkey was not accepted: %v", protocolDetail(err))
	}
	if user.Source != "local" || user.Disabled || (user.LockedUntil != nil && user.LockedUntil.After(time.Now())) {
		return nil, errPasskey
	}
	if cred.Authenticator.CloneWarning {
		_ = s.b.RecordLoginFailure(r.Context(), user.ID)
		return nil, errf(http.StatusUnauthorized, "auth.passkey_failed", "the passkey's signature counter went backwards; it may have been cloned. Remove it and register it again")
	}
	if err := s.keyRevoked(r.Context(), userRows, cred.ID); err != nil {
		_ = s.b.RecordLoginFailure(r.Context(), user.ID)
		return nil, err
	}
	rec, err := json.Marshal(cred)
	if err != nil {
		return nil, err
	}
	if err := s.b.TouchWebAuthnCredential(r.Context(), user.ID, cred.ID, rec); err != nil {
		return nil, err
	}
	return s.startSession(w, r, user)
}

// protocolDetail returns the library's specific reason when it has one.
func protocolDetail(err error) string {
	var pe *protocol.Error
	if errors.As(err, &pe) && pe.DevInfo != "" {
		return pe.Details + ": " + pe.DevInfo
	}
	return err.Error()
}

// verifyAssertion checks a security key's or passkey's assertion for u against the ceremony sd
// and records the key's new counter; a failure counts as a failed sign-in.
func (s *Server) verifyAssertion(r *http.Request, rp *webauthn.WebAuthn, u store.User, sd webauthn.SessionData, credential json.RawMessage) error {
	wu, rows, err := s.waUser(r, u)
	if err != nil {
		return err
	}
	fail := func(format string, a ...any) error {
		_ = s.b.RecordLoginFailure(r.Context(), u.ID)
		return errf(http.StatusUnauthorized, "auth.webauthn_failed", format, a...)
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(credential)
	if err != nil {
		return fail("the security key's response is malformed: %v", protocolDetail(err))
	}
	cred, err := rp.ValidateLogin(wu, sd, parsed)
	if err != nil {
		return fail("the security key did not verify: %v", protocolDetail(err))
	}
	if cred.Authenticator.CloneWarning {
		return fail("the security key's signature counter went backwards; it may have been cloned. Remove it and register it again")
	}
	if err := s.keyRevoked(r.Context(), rows, cred.ID); err != nil {
		_ = s.b.RecordLoginFailure(r.Context(), u.ID)
		return err
	}
	rec, err := json.Marshal(cred)
	if err != nil {
		return err
	}
	return s.b.TouchWebAuthnCredential(r.Context(), u.ID, cred.ID, rec)
}
