package api

import (
	"context"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/pkg/authn"
	"github.com/gencore/ngfw/pkg/openapi"
)

// Session cookie and CSRF header (ADR-0016 §3).
const (
	SessionCookie = "gc_session"
	CSRFHeader    = "X-Gencore-CSRF"
)

// ipLimiter is a per-replica token bucket per client address for login attempts.
type ipLimiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
	rate    float64 // tokens per second
	burst   float64
	now     func() time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

func newIPLimiter() *ipLimiter {
	return &ipLimiter{buckets: map[string]*bucket{}, rate: 10.0 / 60, burst: 10, now: time.Now}
}

func (l *ipLimiter) allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b, ok := l.buckets[ip]
	if !ok {
		if len(l.buckets) > 100000 {
			l.buckets = map[string]*bucket{} // bounded memory under address spraying
		}
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[ip] = b
	}
	b.tokens = min(l.burst, b.tokens+now.Sub(b.last).Seconds()*l.rate)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// LoginRequest signs a user in.
type LoginRequest struct {
	Username string `json:"username" jsonschema:"required"`
	Password string `json:"password" jsonschema:"required"`
	OTP      string `json:"otp,omitempty" jsonschema:"description=TOTP code; required when the account has MFA (the first attempt without it answers auth.mfa_required)"`
}

// mfaRequiredError answers a password-only login of an account with a second factor; the client
// learns which methods to offer.
type mfaRequiredError struct {
	*httpError
	Methods []string
}

// keepAdminMFA refuses removing an administrator's last second factor under require_admin_mfa.
func (s *Server) keepAdminMFA(r *http.Request, u store.User) error {
	for _, b := range u.Bindings {
		if req, _ := s.b.Setting(r.Context(), "require_admin_mfa"); req && b.Role == RoleAdmin {
			return errf(http.StatusConflict, "auth.mfa_required_by_policy", "administrators must keep a second factor while require_admin_mfa is on")
		}
	}
	return nil
}

// LoginResponse carries the session.
type LoginResponse struct {
	Token      string     `json:"token" jsonschema:"description=Session token (gcs_…) for API clients; browsers use the cookie"`
	CSRFToken  string     `json:"csrf_token" jsonschema:"description=Send as X-Gencore-CSRF on cookie-authenticated changes"`
	ExpiresAt  time.Time  `json:"expires_at"`
	User       store.User `json:"user"`
	Restricted bool       `json:"restricted" jsonschema:"description=true when an admin must enrol MFA before doing anything else"`
}

// Me describes the caller.
type Me struct {
	Kind       string          `json:"kind" jsonschema:"enum=user,enum=token"`
	ID         string          `json:"id"`
	Name       string          `json:"name"`
	Role       string          `json:"role" jsonschema:"description=Global role (empty when only group-scoped)"`
	Bindings   []store.Binding `json:"bindings"`
	MFAEnabled bool            `json:"mfa_enabled"`
	// TOTPEnabled and SecurityKeys say which second factors the user has (ADR-0024).
	TOTPEnabled  bool `json:"totp_enabled"`
	SecurityKeys int  `json:"security_keys"`
	Restricted   bool `json:"restricted"`
	// Provider is true for principals of the provider operating Central; TenantID is the
	// tenant of a tenant principal (CEN-09, ADR-0136).
	Provider bool    `json:"provider"`
	TenantID *string `json:"tenant_id"`
	// Tenant is the tenant this request ran in; Tenants are those the caller may choose with
	// the X-Gencore-Tenant header.
	Tenant  string      `json:"tenant"`
	Tenants []TenantRef `json:"tenants"`
}

// PasswordChange changes the caller's password.
type PasswordChange struct {
	Current string `json:"current" jsonschema:"required"`
	New     string `json:"new" jsonschema:"required,minLength=12,maxLength=256"`
}

// TOTPSetup is a pending TOTP enrolment.
type TOTPSetup struct {
	Secret string `json:"secret"`
	URI    string `json:"uri" jsonschema:"description=otpauth:// URI for authenticator apps"`
}

// TOTPCode confirms TOTP enrolment.
type TOTPCode struct {
	Code string `json:"code" jsonschema:"required,minLength=6,maxLength=6"`
}

// PasswordConfirm re-authenticates a sensitive self-service change.
type PasswordConfirm struct {
	Password string `json:"password" jsonschema:"required"`
}

// UserInput creates a local user.
type UserInput struct {
	Username    string          `json:"username" jsonschema:"required,pattern=^[a-z0-9][a-z0-9._@-]{0\\,63}$"`
	DisplayName string          `json:"display_name,omitempty"`
	Email       string          `json:"email,omitempty"`
	Password    string          `json:"password" jsonschema:"required,minLength=12,maxLength=256"`
	Bindings    []store.Binding `json:"bindings" jsonschema:"required"`
}

// PasswordReset sets another user's password (admin).
type PasswordReset struct {
	Password string `json:"password" jsonschema:"required,minLength=12,maxLength=256"`
}

// SecuritySettings are fleet-wide login settings.
type SecuritySettings struct {
	RequireAdminMFA bool `json:"require_admin_mfa"`
}

func (s *Server) setSessionCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: SessionCookie, Value: value, Path: "/", MaxAge: maxAge, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
}

var errBadCredentials = errf(http.StatusUnauthorized, "auth.invalid_credentials", "user name or password is wrong")

// checkPassword is the first factor shared by password and security-key sign-in: per-address
// rate limit, constant-cost unknown users, lockout and failure counting.
func (s *Server) checkPassword(w http.ResponseWriter, r *http.Request, username, password string) (store.User, store.Credentials, error) {
	if !s.limiter.allow(clientIP(r)) {
		w.Header().Set("Retry-After", "60")
		return store.User{}, store.Credentials{}, errf(http.StatusTooManyRequests, "auth.rate_limited", "too many login attempts from this address")
	}
	if len(password) > authn.MaxPasswordLen*4 || len(username) > 64 {
		return store.User{}, store.Credentials{}, errBadCredentials
	}
	setActor(r, username)
	ctx := r.Context()
	u, creds, err := s.b.UserByName(ctx, username)
	if err == nil {
		setTenant(r, u.TenantID)
	}
	if err != nil || u.Disabled || creds.TenantDisabled || creds.PasswordHash == "" {
		authn.BurnVerification(password)
		if err != nil && err != store.ErrNotFound {
			return u, creds, err
		}
		return store.User{}, store.Credentials{}, errBadCredentials
	}
	if u.LockedUntil != nil && u.LockedUntil.After(time.Now()) {
		authn.BurnVerification(password)
		w.Header().Set("Retry-After", strconv.Itoa(int(time.Until(*u.LockedUntil).Seconds())+1))
		return store.User{}, store.Credentials{}, errf(http.StatusTooManyRequests, "auth.locked", "the account is locked after repeated failures")
	}
	ok, err := authn.VerifyPassword(creds.PasswordHash, password)
	if err != nil {
		return store.User{}, store.Credentials{}, err
	}
	if !ok {
		_ = s.b.RecordLoginFailure(ctx, u.ID)
		return store.User{}, store.Credentials{}, errBadCredentials
	}
	return u, creds, nil
}

// LogoutResult is the sign-out outcome.
type LogoutResult struct {
	// Redirect, when set, is the identity provider's single logout URL to open next, ending
	// the IdP session too (SAML, ADR-0109).
	Redirect string `json:"redirect,omitempty"`
}

// mfaMethods are the second factors a user can sign in with.
func mfaMethods(u store.User) []string {
	var m []string
	if u.TOTPEnabled {
		m = append(m, "totp")
	}
	if u.SecurityKeys > 0 {
		m = append(m, "webauthn")
	}
	return m
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) (any, error) {
	var in LoginRequest
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	u, creds, err := s.checkPassword(w, r, in.Username, in.Password)
	if err != nil {
		return nil, err
	}
	if err := s.secondFactor(r.Context(), u, creds, in.OTP); err != nil {
		return nil, err
	}
	return s.startSession(w, r, u)
}

// secondFactor checks a user's TOTP code after the password, when the user has a second
// factor: none given asks for one (auth.mfa_required with the methods to offer).
func (s *Server) secondFactor(ctx context.Context, u store.User, creds store.Credentials, otp string) error {
	if !u.MFAEnabled {
		return nil
	}
	if otp == "" {
		return &mfaRequiredError{httpError: &httpError{http.StatusUnauthorized, "auth.mfa_required", "a second factor is required"}, Methods: mfaMethods(u)}
	}
	if !u.TOTPEnabled {
		return errf(http.StatusUnauthorized, "auth.invalid_otp", "this account signs in with a security key, not a code")
	}
	if s.box == nil {
		return errf(http.StatusServiceUnavailable, "secrets.unavailable", "the secrets key is not configured")
	}
	secret, err := s.box.Open(creds.TOTPSealed, u.ID)
	if err != nil {
		return err
	}
	step, match := authn.MatchTOTP(secret, otp, time.Now(), creds.TOTPLastStep)
	if match {
		match, err = s.b.UseTOTPStep(ctx, u.ID, step)
		if err != nil {
			return err
		}
	}
	if !match {
		_ = s.b.RecordLoginFailure(ctx, u.ID)
		return errf(http.StatusUnauthorized, "auth.invalid_otp", "the code is wrong or was already used")
	}
	return nil
}

// startSession records a successful sign-in and issues the session cookie.
func (s *Server) startSession(w http.ResponseWriter, r *http.Request, u store.User) (any, error) {
	ctx := r.Context()
	setTenant(r, u.TenantID)
	if err := s.b.RecordLoginSuccess(ctx, u.ID); err != nil {
		return nil, err
	}
	sess, token, csrf, err := s.b.CreateSession(ctx, u.ID, u.MFAEnabled, clientIP(r), r.UserAgent(), time.Time{})
	if err != nil {
		return nil, err
	}
	s.setSessionCookie(w, token, int(store.SessionLifetime/time.Second))
	s.setCSRFCookie(w, csrf)
	restricted := false
	if !u.MFAEnabled {
		for _, b := range u.Bindings {
			if b.Role == RoleAdmin {
				restricted, _ = s.b.Setting(ctx, "require_admin_mfa")
			}
		}
	}
	return LoginResponse{Token: token, CSRFToken: csrf, ExpiresAt: sess.ExpiresAt, User: u, Restricted: restricted}, nil
}

func (s *Server) lastAdminGuard(r *http.Request, userID string) error {
	n, err := s.b.CountGlobalAdmins(r.Context(), userID)
	if err != nil {
		return err
	}
	if n == 0 {
		return errf(http.StatusConflict, "iam.last_admin", "this is the last enabled global administrator")
	}
	return nil
}

func isGlobalAdmin(bs []store.Binding) bool {
	for _, b := range bs {
		if b.GroupID == nil && b.Role == RoleAdmin {
			return true
		}
	}
	return false
}

func (s *Server) iamRoutes() []Route {
	self := func(rt Route) Route { rt.MinRole, rt.SelfService = RoleSelf, true; return rt }
	userOnly := func(rt Route) Route { rt = self(rt); rt.SessionOnly = true; return rt }
	return []Route{
		{Method: "POST", Path: "/api/v1/auth/login", ID: "auth.login", Tag: "auth", Summary: "Sign in with user name, password and (if enrolled) a TOTP code", Audit: true,
			Request: LoginRequest{}, Response: LoginResponse{}, Handler: s.login},
		userOnly(Route{Method: "POST", Path: "/api/v1/auth/logout", ID: "auth.logout", Tag: "auth", Summary: "End the current session: 204, or 200 with the IdP's single logout URL after a SAML sign-in", Audit: true,
			Response: LogoutResult{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				p := principal(r.Context())
				var out LogoutResult
				if l, err := s.b.SAMLSession(r.Context(), p.SessionID); err == nil {
					out.Redirect = s.samlLogoutURL(w, r, l)
				}
				s.setSessionCookie(w, "", -1)
				http.SetCookie(w, &http.Cookie{Name: CSRFCookie, Value: "", Path: "/", MaxAge: -1, Secure: true, SameSite: http.SameSiteStrictMode})
				if err := s.b.DeleteSession(r.Context(), p.TokenID, p.SessionID); err != nil {
					return nil, err
				}
				if out.Redirect == "" {
					return nil, nil // 204, as before
				}
				return out, nil
			}}),
		self(Route{Method: "GET", Path: "/api/v1/auth/me", ID: "auth.me", Tag: "auth", Summary: "The caller: kind, global role, group bindings, MFA state", Response: Me{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				p := principal(r.Context())
				me := Me{Kind: p.Kind, ID: p.TokenID, Name: p.Name, Role: p.Role, Bindings: []store.Binding{}, Restricted: p.Restricted,
					Provider: p.provider(), Tenant: p.Scope.Tenant}
				if !p.provider() {
					me.TenantID = &p.Tenant
				}
				ts, err := s.availableTenants(r.Context(), p)
				if err != nil {
					return nil, err
				}
				me.Tenants = ts
				if p.Kind == KindUser {
					u, err := s.b.GetUser(r.Context(), p.TokenID)
					if err != nil {
						return nil, err
					}
					me.Bindings, me.MFAEnabled, me.TOTPEnabled, me.SecurityKeys = u.Bindings, u.MFAEnabled, u.TOTPEnabled, u.SecurityKeys
				} else if p.Role != "" {
					me.Bindings = []store.Binding{{Role: p.Role}}
				}
				return me, nil
			}}),
		userOnly(Route{Method: "POST", Path: "/api/v1/auth/password", ID: "auth.password", Tag: "auth", Summary: "Change the caller's password (other sessions are signed out)", Audit: true,
			Request: PasswordChange{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				p := principal(r.Context())
				var in PasswordChange
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				creds, err := s.b.Credentials(r.Context(), p.TokenID)
				if err != nil {
					return nil, err
				}
				if ok, _ := authn.VerifyPassword(creds.PasswordHash, in.Current); !ok {
					return nil, errf(http.StatusForbidden, "auth.invalid_credentials", "the current password is wrong")
				}
				if err := authn.CheckPasswordPolicy(in.New, p.Name); err != nil {
					return nil, errf(http.StatusUnprocessableEntity, "auth.weak_password", "%v", err)
				}
				hash, err := authn.HashPassword(in.New)
				if err != nil {
					return nil, err
				}
				return nil, s.b.SetPassword(r.Context(), p.TokenID, hash, p.SessionID)
			}}),
		userOnly(Route{Method: "POST", Path: "/api/v1/auth/mfa/totp", ID: "auth.totp_setup", Tag: "auth", Summary: "Start TOTP enrolment (returns the secret and otpauth URI)", Audit: true,
			Response: TOTPSetup{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				if s.box == nil {
					return nil, errf(http.StatusServiceUnavailable, "secrets.unavailable", "the secrets key is not configured (GENCORE_CENTRAL_SECRETS_KEY_FILE)")
				}
				p := principal(r.Context())
				secret := authn.NewTOTPSecret()
				sealed, err := s.box.Seal(secret, p.TokenID)
				if err != nil {
					return nil, err
				}
				if err := s.b.SetPendingTOTP(r.Context(), p.TokenID, sealed); err != nil {
					return nil, err
				}
				return TOTPSetup{Secret: secret, URI: authn.TOTPURI("Gencore Central", p.Name, secret)}, nil
			}}),
		userOnly(Route{Method: "POST", Path: "/api/v1/auth/mfa/totp/confirm", ID: "auth.totp_confirm", Tag: "auth", Summary: "Confirm TOTP enrolment with a first code", Audit: true,
			Request: TOTPCode{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				if s.box == nil {
					return nil, errf(http.StatusServiceUnavailable, "secrets.unavailable", "the secrets key is not configured")
				}
				p := principal(r.Context())
				var in TOTPCode
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				creds, err := s.b.Credentials(r.Context(), p.TokenID)
				if err != nil {
					return nil, err
				}
				if creds.TOTPPending == "" {
					return nil, errf(http.StatusConflict, "auth.no_pending_totp", "start enrolment first")
				}
				secret, err := s.box.Open(creds.TOTPPending, p.TokenID)
				if err != nil {
					return nil, err
				}
				step, ok := authn.MatchTOTP(secret, in.Code, time.Now(), creds.TOTPLastStep)
				if ok {
					ok, err = s.b.UseTOTPStep(r.Context(), p.TokenID, step)
					if err != nil {
						return nil, err
					}
				}
				if !ok {
					return nil, errf(http.StatusUnprocessableEntity, "auth.invalid_otp", "the code is wrong or was already used")
				}
				return nil, s.b.ActivateTOTP(r.Context(), p.TokenID)
			}}),
		userOnly(Route{Method: "DELETE", Path: "/api/v1/auth/mfa/totp", ID: "auth.totp_disable", Tag: "auth", Summary: "Remove the caller's TOTP (password required)", Audit: true,
			Request: PasswordConfirm{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				p := principal(r.Context())
				var in PasswordConfirm
				if err := decode(r, &in); err != nil {
					return nil, err
				}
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
				if u.SecurityKeys == 0 {
					if err := s.keepAdminMFA(r, u); err != nil {
						return nil, err
					}
				}
				return nil, s.b.ClearTOTP(r.Context(), p.TokenID)
			}}),
		userOnly(Route{Method: "GET", Path: "/api/v1/auth/sessions", ID: "auth.sessions", Tag: "auth", Summary: "The caller's live sessions", Response: []store.Session{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				p := principal(r.Context())
				list, err := s.b.ListSessions(r.Context(), p.TokenID)
				for i := range list {
					list[i].Current = list[i].ID == p.SessionID
				}
				return list, err
			}}),
		userOnly(Route{Method: "DELETE", Path: "/api/v1/auth/sessions/{id}", ID: "auth.session_revoke", Tag: "auth", Summary: "Sign one of the caller's sessions out", Audit: true,
			Params: []openapi.Param{idParam},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				id, err := pathID(r)
				if err != nil {
					return nil, err
				}
				return nil, s.b.DeleteSession(r.Context(), principal(r.Context()).TokenID, id)
			}}),

		{Method: "GET", Path: "/api/v1/settings/security", ID: "settings.security_get", Tag: "iam", Summary: "Login security settings", MinRole: RoleAdmin, Response: SecuritySettings{}, Provider: true,
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				v, err := s.b.Setting(r.Context(), "require_admin_mfa")
				return SecuritySettings{RequireAdminMFA: v}, err
			}},
		{Method: "PUT", Path: "/api/v1/settings/security", ID: "settings.security_put", Tag: "iam", Summary: "Change login security settings", MinRole: RoleAdmin, Audit: true, Provider: true,
			Request: SecuritySettings{}, Response: SecuritySettings{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				var in SecuritySettings
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				return in, s.b.SetSetting(r.Context(), "require_admin_mfa", in.RequireAdminMFA)
			}},
	}
}
