package api

import (
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gencore/ngfw/agent/internal/audit"
	"github.com/gencore/ngfw/agent/internal/auth"
	"github.com/gencore/ngfw/agent/internal/prefs"
	"github.com/gencore/ngfw/agent/internal/secrets"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// LoginRequest is a local user login.
type LoginRequest struct {
	Username string `json:"username" jsonschema:"required"`
	Password string `json:"password" jsonschema:"required"`
	// OTP is the 6-digit TOTP code; required when the user has enrolled a second factor
	// (the first attempt without it answers 401 auth.mfa_required).
	OTP string `json:"otp,omitempty" jsonschema:"pattern=^[0-9]{6}$"`
}

// LoginResponse returns the session token (also set as the gencore_session cookie) and the CSRF
// token that cookie-authenticated mutations must send in X-CSRF-Token.
type LoginResponse struct {
	Token       string         `json:"token"`
	CSRFToken   string         `json:"csrf_token"`
	User        string         `json:"user"`
	Role        appconfig.Role `json:"role"`
	ExpiresAt   time.Time      `json:"expires_at"`
	Permissions []Permission   `json:"permissions"`
	// MFAEnrollmentRequired: policy requires a second factor the user has not enrolled; the
	// session can only reach the enrolment endpoints until it is confirmed.
	MFAEnrollmentRequired bool `json:"mfa_enrollment_required,omitempty"`
}

// SessionInfo describes the calling principal.
type SessionInfo struct {
	User        string         `json:"user"`
	Role        appconfig.Role `json:"role"`
	Method      string         `json:"method" jsonschema:"enum=session,enum=apikey"`
	KeyID       string         `json:"key_id,omitempty"`
	CSRFToken   string         `json:"csrf_token,omitempty"`
	ExpiresAt   time.Time      `json:"expires_at,omitzero"`
	Permissions []Permission   `json:"permissions"`
	// MFAEnrollmentRequired mirrors LoginResponse.MFAEnrollmentRequired for the current session.
	MFAEnrollmentRequired bool `json:"mfa_enrollment_required,omitempty"`
}

// SetupStatus reports whether first-boot credential setup is still required.
type SetupStatus struct {
	Required bool     `json:"required"`
	Users    []string `json:"users,omitempty" jsonschema:"description=Enabled admin users that have no credential yet"`
}

// SetupRequest sets the first admin password.
type SetupRequest struct {
	Username string `json:"username" jsonschema:"required"`
	Password string `json:"password" jsonschema:"required"`
}

// ChangePasswordRequest changes the caller's own password.
type ChangePasswordRequest struct {
	CurrentPassword string `json:"current_password" jsonschema:"required"`
	NewPassword     string `json:"new_password" jsonschema:"required"`
}

// ResetPasswordRequest sets another user's password (admin).
type ResetPasswordRequest struct {
	NewPassword string `json:"new_password" jsonschema:"required"`
}

// UserInfo is a local user as seen by administrators (never includes hashes).
type UserInfo struct {
	Name          string         `json:"name"`
	Role          appconfig.Role `json:"role"`
	Disabled      bool           `json:"disabled"`
	CredentialSet bool           `json:"credential_set"`
	CredentialRef string         `json:"credential_ref,omitempty" jsonschema:"description=secret:// reference holding the password hash; empty when the hash is inline in the configuration"`
	MFA           bool           `json:"mfa" jsonschema:"description=A TOTP second factor is enrolled"`
	SSHKeys       int            `json:"ssh_keys"`
	Sessions      int            `json:"sessions"`
}

// UserList lists local users.
type UserList struct {
	Users []UserInfo `json:"users"`
}

// SessionList lists live sessions.
type SessionList struct {
	Sessions []auth.Session `json:"sessions"`
}

// APIKeyCreateRequest creates an API key.
type APIKeyCreateRequest struct {
	Name        string             `json:"name" jsonschema:"required,maxLength=64"`
	Description string             `json:"description,omitempty" jsonschema:"maxLength=256"`
	Role        appconfig.Role     `json:"role" jsonschema:"required,enum=admin,enum=operator,enum=auditor"`
	TTL         appconfig.Duration `json:"ttl,omitempty" jsonschema:"description=Lifetime (e.g. \"720h\"); empty = never expires"`
}

// APIKeyCreateResponse returns the key once; the token is not retrievable later.
type APIKeyCreateResponse struct {
	Key   auth.APIKey `json:"key"`
	Token string      `json:"token"`
}

// APIKeyList lists keys without secrets.
type APIKeyList struct {
	Keys []auth.APIKey `json:"keys"`
}

// credential resolves a user's password hash. set is false when no credential exists yet.
func (s *Server) credential(u appconfig.AdminUser) (hash string, set bool, err error) {
	if u.PasswordHash == "" {
		return "", false, nil
	}
	if id, ok := secrets.ParseRef(u.PasswordHash); ok {
		h, err := s.opts.Secrets.Get(id)
		if errors.Is(err, secrets.ErrNotFound) {
			return "", false, nil
		}
		return h, err == nil && h != "", err
	}
	return u.PasswordHash, true, nil
}

// setupRequired is true while no enabled admin has a usable credential.
func (s *Server) setupRequired(v *view) (bool, []string) {
	var missing []string
	usable := 0
	for _, u := range v.users {
		if u.Disabled || u.Role != appconfig.RoleAdmin {
			continue
		}
		_, set, err := s.credential(u)
		if err != nil {
			s.log.Warn("cannot resolve credential", "user", u.Name, "err", err)
		}
		if set {
			usable++
		} else {
			missing = append(missing, u.Name)
		}
	}
	sort.Strings(missing)
	return usable == 0, missing
}

func (s *Server) rateLimit(r *http.Request) error {
	if !s.opts.Lockout.AllowIP(clientIP(r)) {
		return errf(http.StatusTooManyRequests, "auth.rate_limited", "too many authentication attempts from this address; retry later")
	}
	return nil
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	if err := s.rateLimit(r); err != nil {
		return nil, err
	}
	var req LoginRequest
	if err := decodeJSON(r, &req, false); err != nil {
		return nil, err
	}
	if req.Username == "" || req.Password == "" || len(req.Username) > 64 || len(req.Password) > auth.MaxPasswordLen {
		return nil, errf(http.StatusBadRequest, "request.bad_credentials", "username and password are required")
	}
	actor := audit.Actor{Name: req.Username, Method: "none"}
	fail := func(code, detail string, status int) (any, error) {
		s.auditEvent(r, "auth.login", actor, audit.ResultDenied, status, map[string]any{"error": code})
		return nil, errf(status, code, "%s", detail)
	}
	if until, locked := s.opts.Lockout.Locked(req.Username); locked {
		w.Header().Set("Retry-After", strconv.Itoa(int(time.Until(until).Seconds())+1))
		return fail("auth.locked", "the account is temporarily locked after repeated failures", http.StatusTooManyRequests)
	}
	u, ok := s.view().users[req.Username]
	hash, set, err := s.credential(u)
	if err != nil {
		s.log.Error("credential lookup failed", "user", req.Username, "err", err)
	}
	if !ok || u.Disabled || !set || err != nil {
		auth.BurnVerification(req.Password)
		return fail("auth.invalid_credentials", "invalid user name or password", http.StatusUnauthorized)
	}
	valid, err := auth.VerifyPassword(hash, req.Password)
	if err != nil {
		s.log.Error("unusable password hash", "user", req.Username, "err", err)
		return fail("auth.invalid_credentials", "invalid user name or password", http.StatusUnauthorized)
	}
	if !valid {
		if s.opts.Lockout.Fail(req.Username) {
			s.auditEvent(r, "auth.lockout", actor, audit.ResultFailure, 0, map[string]any{"user": req.Username})
			s.log.Warn("account locked after repeated failures", "user", req.Username, "src", clientIP(r))
		}
		return fail("auth.invalid_credentials", "invalid user name or password", http.StatusUnauthorized)
	}
	pending := false
	if secret, enrolled := s.totpSecret(u.Name); enrolled {
		if req.OTP == "" {
			// Correct password, second factor missing: ask for it without counting a failure.
			return fail("auth.mfa_required", "enter the code from your authenticator app", http.StatusUnauthorized)
		}
		if !s.opts.TOTP.Verify(u.Name, secret, req.OTP) {
			if s.opts.Lockout.Fail(req.Username) {
				s.auditEvent(r, "auth.lockout", actor, audit.ResultFailure, 0, map[string]any{"user": req.Username})
			}
			return fail("auth.invalid_otp", "the authenticator code is not valid", http.StatusUnauthorized)
		}
	} else if s.mfaRequired(s.view(), u.Role) {
		pending = true
	}
	s.opts.Lockout.Reset(req.Username)
	token, sess := s.opts.Sessions.Create(u.Name, u.Role, clientIP(r), r.UserAgent())
	if pending {
		s.opts.Sessions.SetMFAPending(token, true)
	}
	s.setSessionCookie(w, token, sess.ExpiresAt)
	s.auditEvent(r, "auth.login", audit.Actor{Name: u.Name, Role: string(u.Role), Method: methodSession}, audit.ResultSuccess, http.StatusOK, map[string]any{"mfa": req.OTP != "", "mfa_enrollment_required": pending})
	return LoginResponse{Token: token, CSRFToken: sess.CSRF, User: u.Name, Role: u.Role, ExpiresAt: sess.ExpiresAt, Permissions: Permissions(u.Role), MFAEnrollmentRequired: pending}, nil
}

func (s *Server) handleLogout(w http.ResponseWriter, _ *http.Request, p *Principal) (any, error) {
	s.opts.Sessions.Revoke(p.token)
	s.clearSessionCookie(w)
	return nil, nil
}

func (s *Server) handleSession(_ http.ResponseWriter, _ *http.Request, p *Principal) (any, error) {
	out := SessionInfo{User: p.User, Role: p.Role, Method: p.Method, KeyID: p.KeyID, Permissions: Permissions(p.Role)}
	if p.Method == methodSession {
		out.CSRFToken = p.session.CSRF
		out.ExpiresAt = p.session.ExpiresAt
		out.MFAEnrollmentRequired = p.session.MFAPending
	}
	return out, nil
}

func (s *Server) handleSetupStatus(_ http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	required, missing := s.setupRequired(s.view())
	if !required {
		missing = nil
	}
	return SetupStatus{Required: required, Users: missing}, nil
}

func (s *Server) handleSetup(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	if err := s.rateLimit(r); err != nil {
		return nil, err
	}
	var req SetupRequest
	if err := decodeJSON(r, &req, false); err != nil {
		return nil, err
	}
	v := s.view()
	required, _ := s.setupRequired(v)
	if !required {
		return nil, errf(http.StatusConflict, "auth.setup_done", "initial setup is complete; log in and use the password endpoints")
	}
	u, ok := v.users[req.Username]
	if !ok || u.Disabled || u.Role != appconfig.RoleAdmin {
		return nil, errf(http.StatusUnprocessableEntity, "auth.setup_user", "username must be an enabled admin user of the running configuration")
	}
	if err := s.storePassword(u, req.Password); err != nil {
		return nil, err
	}
	s.auditEvent(r, "auth.setup", audit.Actor{Name: u.Name, Role: string(u.Role), Method: "setup"}, audit.ResultSuccess, http.StatusNoContent, nil)
	s.log.Info("initial admin credential set", "user", u.Name, "src", clientIP(r))
	return nil, nil
}

// storePassword hashes and stores a password for u, which must reference a secret.
func (s *Server) storePassword(u appconfig.AdminUser, password string) error {
	if err := auth.CheckPasswordPolicy(password, u.Name); err != nil {
		return err
	}
	id, ok := secrets.ParseRef(u.PasswordHash)
	if !ok {
		return errf(http.StatusConflict, "auth.password_not_managed", "the password of %q is stored inline in the configuration (system.admin_users[].password_hash); change it to a secret:// reference first", u.Name)
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		return err
	}
	return s.opts.Secrets.Set(id, hash)
}

func (s *Server) handleChangePassword(_ http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	var req ChangePasswordRequest
	if err := decodeJSON(r, &req, false); err != nil {
		return nil, err
	}
	u, ok := s.view().users[p.User]
	if !ok {
		return nil, errf(http.StatusUnauthorized, "auth.session_invalid", "user no longer exists")
	}
	hash, set, err := s.credential(u)
	if err != nil {
		return nil, err
	}
	valid := false
	if set {
		valid, err = auth.VerifyPassword(hash, req.CurrentPassword)
		if err != nil {
			return nil, err
		}
	}
	if !valid {
		return nil, errf(http.StatusForbidden, "auth.invalid_credentials", "current password is incorrect")
	}
	if err := s.storePassword(u, req.NewPassword); err != nil {
		return nil, err
	}
	revoked := s.opts.Sessions.RevokeUser(p.User, p.token)
	auditDetail(r, "sessions_revoked", revoked)
	return nil, nil
}

func (s *Server) handleResetPassword(_ http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	name := r.PathValue("name")
	var req ResetPasswordRequest
	if err := decodeJSON(r, &req, false); err != nil {
		return nil, err
	}
	u, ok := s.view().users[name]
	if !ok {
		return nil, errf(http.StatusNotFound, "auth.user_not_found", "user %q is not in the running configuration", name)
	}
	if err := s.storePassword(u, req.NewPassword); err != nil {
		return nil, err
	}
	keep := ""
	if p.User == name {
		keep = p.token
	}
	revoked := s.opts.Sessions.RevokeUser(name, keep)
	auditDetail(r, "user", name)
	auditDetail(r, "sessions_revoked", revoked)
	return nil, nil
}

func (s *Server) handleUsers(_ http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	v := s.view()
	out := UserList{Users: []UserInfo{}}
	for _, u := range v.users {
		_, set, _ := s.credential(u)
		_, mfa := s.totpSecret(u.Name)
		ui := UserInfo{Name: u.Name, Role: u.Role, Disabled: u.Disabled, CredentialSet: set, MFA: mfa, SSHKeys: len(u.SSHKeys), Sessions: len(s.opts.Sessions.List(u.Name))}
		if secrets.IsRef(u.PasswordHash) {
			ui.CredentialRef = u.PasswordHash
		}
		out.Users = append(out.Users, ui)
	}
	sort.Slice(out.Users, func(i, j int) bool { return out.Users[i].Name < out.Users[j].Name })
	return out, nil
}

func (s *Server) handleSessions(_ http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	list := s.opts.Sessions.List("")
	sort.Slice(list, func(i, j int) bool { return list[i].CreatedAt.Before(list[j].CreatedAt) })
	if list == nil {
		list = []auth.Session{}
	}
	return SessionList{Sessions: list}, nil
}

func (s *Server) handleRevokeUserSessions(_ http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	name := r.PathValue("name")
	keep := ""
	if p.User == name && p.Method == methodSession {
		keep = p.token
	}
	n := s.opts.Sessions.RevokeUser(name, keep)
	auditDetail(r, "user", name)
	auditDetail(r, "sessions_revoked", n)
	return nil, nil
}

func (s *Server) handleAPIKeys(_ http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	keys := s.opts.APIKeys.List()
	if keys == nil {
		keys = []auth.APIKey{}
	}
	return APIKeyList{Keys: keys}, nil
}

func (s *Server) handleAPIKeyCreate(_ http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	var req APIKeyCreateRequest
	if err := decodeJSON(r, &req, false); err != nil {
		return nil, err
	}
	if RoleRank(req.Role) == 0 {
		return nil, errf(http.StatusBadRequest, "request.bad_role", "role must be admin, operator or auditor")
	}
	if RoleRank(req.Role) > RoleRank(p.Role) {
		return nil, errf(http.StatusForbidden, "auth.role_escalation", "an API key may not hold a higher role than its creator")
	}
	ttl := req.TTL.Std()
	if ttl < 0 {
		return nil, errf(http.StatusBadRequest, "request.bad_ttl", "ttl must not be negative")
	}
	createdBy := p.User
	if p.Method == methodAPIKey {
		createdBy = fmt.Sprintf("apikey:%s", p.KeyID)
	}
	token, key, err := s.opts.APIKeys.Create(req.Name, req.Description, req.Role, createdBy, ttl)
	if err != nil {
		if errors.Is(err, auth.ErrKeyExists) || errors.Is(err, auth.ErrTooManyKeys) {
			return nil, err
		}
		return nil, errf(http.StatusBadRequest, "request.bad_api_key", "%s", err.Error())
	}
	auditDetail(r, "key_id", key.ID)
	auditDetail(r, "name", key.Name)
	auditDetail(r, "role", key.Role)
	return APIKeyCreateResponse{Key: key, Token: token}, nil
}

func (s *Server) handleAPIKeyDelete(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	id := r.PathValue("id")
	auditDetail(r, "key_id", id)
	return nil, s.opts.APIKeys.Delete(id)
}

// SavedViews are an administrator's saved views of one explorer (ADR-0155).
type SavedViews struct {
	Views []prefs.View `json:"views" jsonschema:"required"`
}

func (s *Server) viewsStore(r *http.Request) (*prefs.Views, string, error) {
	if s.opts.Views == nil {
		return nil, "", errf(http.StatusServiceUnavailable, "views.unavailable", "saved views are not available")
	}
	view := r.PathValue("view")
	if !prefs.ValidView(view) {
		return nil, "", errf(http.StatusBadRequest, "request.bad_path", "explorer id %q is not valid", view)
	}
	return s.opts.Views, view, nil
}

func (s *Server) handleViewsGet(_ http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	st, view, err := s.viewsStore(r)
	if err != nil {
		return nil, err
	}
	return SavedViews{Views: st.Get(p.User, view)}, nil
}

func (s *Server) handleViewsPut(_ http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	st, view, err := s.viewsStore(r)
	if err != nil {
		return nil, err
	}
	var req SavedViews
	if err := decodeJSON(r, &req, false); err != nil {
		return nil, err
	}
	if err := st.Put(p.User, view, req.Views); err != nil {
		if errors.Is(err, prefs.ErrInvalid) {
			return nil, errf(http.StatusUnprocessableEntity, "views.invalid", "%s", strings.TrimPrefix(err.Error(), "prefs: invalid saved views: "))
		}
		s.log.Warn("saving views failed", "user", p.User, "err", err)
		return nil, errf(http.StatusInternalServerError, "views.store_failed", "the saved views could not be stored")
	}
	return SavedViews{Views: st.Get(p.User, view)}, nil
}
