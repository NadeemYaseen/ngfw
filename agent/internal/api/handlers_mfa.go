package api

import (
	"errors"
	"net/http"
	"time"

	"github.com/gencore/ngfw/agent/internal/auth"
	"github.com/gencore/ngfw/agent/internal/secrets"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// MFAStatus describes the caller's second factor.
type MFAStatus struct {
	Enabled bool `json:"enabled"`
	// Required is true when system.api.require_admin_mfa applies to the caller.
	Required bool `json:"required"`
	// EnrollmentRequired is true while the caller's session is restricted to enrolment.
	EnrollmentRequired bool `json:"enrollment_required"`
}

// MFAEnrollResponse returns a new secret to load into an authenticator app.
type MFAEnrollResponse struct {
	Secret    string    `json:"secret" jsonschema:"description=Base32 TOTP secret (RFC 6238; SHA1\\, 6 digits\\, 30 s)"`
	URI       string    `json:"uri" jsonschema:"description=otpauth:// URI for QR codes"`
	ExpiresAt time.Time `json:"expires_at" jsonschema:"description=Confirm before this time"`
}

// MFAConfirmRequest proves possession of the enrolled secret.
type MFAConfirmRequest struct {
	Code string `json:"code" jsonschema:"required,pattern=^[0-9]{6}$"`
}

// MFADisableRequest turns the caller's second factor off.
type MFADisableRequest struct {
	Password string `json:"password" jsonschema:"required"`
	Code     string `json:"code" jsonschema:"required,pattern=^[0-9]{6}$"`
}

const enrollTTL = 10 * time.Minute

type pendingEnrollment struct {
	secret  string
	expires time.Time
}

// mfaAllowed lists operations a session restricted to MFA enrolment may still call.
var mfaAllowed = map[string]bool{
	"auth.session": true, "auth.logout": true, "auth.mfa_status": true, "auth.mfa_enroll": true, "auth.mfa_confirm": true,
}

// totpSecret returns the user's TOTP secret, if enrolled.
func (s *Server) totpSecret(user string) (string, bool) {
	v, err := s.opts.Secrets.Get(auth.TOTPSecretID(user))
	if err != nil || v == "" {
		return "", false
	}
	return v, true
}

// mfaRequired reports whether policy forces a second factor on this user.
func (s *Server) mfaRequired(v *view, role appconfig.Role) bool {
	return v.requireAdminMFA && role == appconfig.RoleAdmin
}

func (s *Server) handleMFAStatus(_ http.ResponseWriter, _ *http.Request, p *Principal) (any, error) {
	_, enabled := s.totpSecret(p.User)
	return MFAStatus{Enabled: enabled, Required: s.mfaRequired(s.view(), p.Role), EnrollmentRequired: p.session.MFAPending}, nil
}

func (s *Server) handleMFAEnroll(_ http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	if _, enabled := s.totpSecret(p.User); enabled {
		return nil, errf(http.StatusConflict, "auth.mfa_enabled", "a second factor is already enrolled; disable it first")
	}
	secret := auth.NewTOTPSecret()
	exp := s.opts.Now().Add(enrollTTL)
	s.mfaMu.Lock()
	s.enrollments[p.User] = pendingEnrollment{secret: secret, expires: exp}
	s.mfaMu.Unlock()
	account := p.User
	if h := s.view().hostname; h != "" {
		account = p.User + "@" + h
	}
	auditDetail(r, "user", p.User)
	return MFAEnrollResponse{Secret: secret, URI: auth.TOTPURI("Gencore NGFW", account, secret), ExpiresAt: exp}, nil
}

func (s *Server) handleMFAConfirm(_ http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	var req MFAConfirmRequest
	if err := decodeJSON(r, &req, false); err != nil {
		return nil, err
	}
	s.mfaMu.Lock()
	pe, ok := s.enrollments[p.User]
	s.mfaMu.Unlock()
	if !ok || s.opts.Now().After(pe.expires) {
		return nil, errf(http.StatusConflict, "auth.mfa_no_enrollment", "no enrolment in progress or it expired; start again")
	}
	if !s.opts.TOTP.Verify(p.User, pe.secret, req.Code) {
		return nil, errf(http.StatusUnprocessableEntity, "auth.invalid_otp", "the code does not match; check the authenticator app and the appliance clock")
	}
	if err := s.opts.Secrets.Set(auth.TOTPSecretID(p.User), pe.secret); err != nil {
		return nil, err
	}
	s.mfaMu.Lock()
	delete(s.enrollments, p.User)
	s.mfaMu.Unlock()
	s.opts.Sessions.SetMFAPending(p.token, false)
	auditDetail(r, "user", p.User)
	return MFAStatus{Enabled: true, Required: s.mfaRequired(s.view(), p.Role)}, nil
}

func (s *Server) handleMFADisable(_ http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	var req MFADisableRequest
	if err := decodeJSON(r, &req, false); err != nil {
		return nil, err
	}
	if s.mfaRequired(s.view(), p.Role) {
		return nil, errf(http.StatusConflict, "auth.mfa_required_by_policy", "system.api.require_admin_mfa forbids admins without a second factor")
	}
	secret, enabled := s.totpSecret(p.User)
	if !enabled {
		return nil, errf(http.StatusConflict, "auth.mfa_not_enabled", "no second factor is enrolled")
	}
	if err := s.reauth(p, req.Password); err != nil {
		return nil, err
	}
	if !s.opts.TOTP.Verify(p.User, secret, req.Code) {
		return nil, errf(http.StatusForbidden, "auth.invalid_otp", "the code does not match")
	}
	if err := s.opts.Secrets.Delete(auth.TOTPSecretID(p.User)); err != nil {
		return nil, err
	}
	s.opts.TOTP.Forget(p.User)
	auditDetail(r, "user", p.User)
	return nil, nil
}

func (s *Server) handleMFAReset(_ http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	name := r.PathValue("name")
	if _, ok := s.view().users[name]; !ok {
		return nil, errf(http.StatusNotFound, "auth.user_not_found", "user %q is not in the running configuration", name)
	}
	if err := s.opts.Secrets.Delete(auth.TOTPSecretID(name)); err != nil && !errors.Is(err, secrets.ErrNotFound) {
		return nil, err
	}
	s.opts.TOTP.Forget(name)
	keep := ""
	if p.User == name && p.Method == methodSession {
		keep = p.token
	}
	revoked := s.opts.Sessions.RevokeUser(name, keep)
	auditDetail(r, "user", name)
	auditDetail(r, "sessions_revoked", revoked)
	return nil, nil
}
