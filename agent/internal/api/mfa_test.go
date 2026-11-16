package api

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/auth"
	"github.com/gencore/ngfw/agent/internal/configstore"
)

func code(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	c, err := auth.TOTPCode(secret, at)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestMFAEnrolLoginDisable(t *testing.T) {
	env := newEnv(t, true)
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	env.srv.opts.TOTP.SetNow(func() time.Time { return now })
	op := env.login("op", opPW)

	st := decode[MFAStatus](t, op.expect(http.MethodGet, "/api/v1/auth/mfa", nil, 200))
	if st.Enabled || st.Required || st.EnrollmentRequired {
		t.Fatalf("initial status = %+v", st)
	}
	if body := op.expect(http.MethodPost, "/api/v1/auth/mfa/confirm", MFAConfirmRequest{Code: "123456"}, 409); errCode(t, body) != "auth.mfa_no_enrollment" {
		t.Fatalf("confirm without enrol: %s", body)
	}
	en := decode[MFAEnrollResponse](t, op.expect(http.MethodPost, "/api/v1/auth/mfa/enroll", nil, 200))
	if len(en.Secret) != 32 || !strings.HasPrefix(en.URI, "otpauth://totp/Gencore%20NGFW:op@") {
		t.Fatalf("enrol = %+v", en)
	}
	if body := op.expect(http.MethodPost, "/api/v1/auth/mfa/confirm", MFAConfirmRequest{Code: "000000"}, 422); errCode(t, body) != "auth.invalid_otp" {
		t.Fatalf("wrong confirm code: %s", body)
	}
	op.expect(http.MethodPost, "/api/v1/auth/mfa/confirm", MFAConfirmRequest{Code: code(t, en.Secret, now)}, 200)
	if body := op.expect(http.MethodPost, "/api/v1/auth/mfa/enroll", nil, 409); errCode(t, body) != "auth.mfa_enabled" {
		t.Fatalf("second enrol: %s", body)
	}

	// Login now needs the code.
	anon := env.anon()
	if body := anon.expect(http.MethodPost, "/api/v1/auth/login", LoginRequest{Username: "op", Password: opPW}, 401); errCode(t, body) != "auth.mfa_required" {
		t.Fatalf("login without otp: %s", body)
	}
	if body := anon.expect(http.MethodPost, "/api/v1/auth/login", LoginRequest{Username: "op", Password: opPW, OTP: "000000"}, 401); errCode(t, body) != "auth.invalid_otp" {
		t.Fatalf("login with wrong otp: %s", body)
	}
	if body := anon.expect(http.MethodPost, "/api/v1/auth/login", LoginRequest{Username: "op", Password: "wrong-password-1", OTP: code(t, en.Secret, now)}, 401); errCode(t, body) != "auth.invalid_credentials" {
		t.Fatalf("wrong password reveals mfa state: %s", body)
	}
	now = now.Add(30 * time.Second)
	good := code(t, en.Secret, now)
	lr := decode[LoginResponse](t, anon.expect(http.MethodPost, "/api/v1/auth/login", LoginRequest{Username: "op", Password: opPW, OTP: good}, 200))
	if lr.User != "op" || lr.MFAEnrollmentRequired {
		t.Fatalf("login = %+v", lr)
	}
	if body := anon.expect(http.MethodPost, "/api/v1/auth/login", LoginRequest{Username: "op", Password: opPW, OTP: good}, 401); errCode(t, body) != "auth.invalid_otp" {
		t.Fatalf("replayed otp accepted: %s", body)
	}

	// Users list shows MFA; disabling needs password and a fresh code.
	admin := env.login("admin", adminPW)
	users := decode[UserList](t, admin.expect(http.MethodGet, "/api/v1/auth/users", nil, 200))
	for _, u := range users.Users {
		if u.Name == "op" && !u.MFA {
			t.Fatal("users list does not report MFA")
		}
	}
	now = now.Add(30 * time.Second)
	if body := op.expect(http.MethodDelete, "/api/v1/auth/mfa", MFADisableRequest{Password: "nope-nope-nope", Code: code(t, en.Secret, now)}, 403); errCode(t, body) != "auth.reauth_failed" {
		t.Fatalf("disable with wrong password: %s", body)
	}
	op.expect(http.MethodDelete, "/api/v1/auth/mfa", MFADisableRequest{Password: opPW, Code: code(t, en.Secret, now)}, 204)
	env.login("op", opPW) // no code needed any more

	// Admin reset of a lost device.
	op2 := env.login("op", opPW)
	en2 := decode[MFAEnrollResponse](t, op2.expect(http.MethodPost, "/api/v1/auth/mfa/enroll", nil, 200))
	now = now.Add(30 * time.Second)
	op2.expect(http.MethodPost, "/api/v1/auth/mfa/confirm", MFAConfirmRequest{Code: code(t, en2.Secret, now)}, 200)
	admin.expect(http.MethodDelete, "/api/v1/auth/users/op/mfa", nil, 204)
	op2.expect(http.MethodGet, "/api/v1/auth/session", nil, 401) // sessions revoked
	env.login("op", opPW)
	admin.expect(http.MethodDelete, "/api/v1/auth/users/ghost/mfa", nil, 404)
}

func TestRequireAdminMFAPolicy(t *testing.T) {
	env := newEnv(t, true)
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	env.srv.opts.TOTP.SetNow(func() time.Time { return now })
	run, _ := env.store.Running()
	run.System.API.RequireAdminMFA = true
	if err := env.store.SetCandidate(run); err != nil {
		t.Fatal(err)
	}
	if _, err := env.store.Commit(context.Background(), configstore.CommitOptions{Author: "test", Source: "cli"}); err != nil {
		t.Fatal(err)
	}
	// Admin without MFA gets a restricted session.
	c := &client{env: env}
	resp, body := c.do(http.MethodPost, "/api/v1/auth/login", LoginRequest{Username: "admin", Password: adminPW}, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("login: %d %s", resp.StatusCode, body)
	}
	lr := decode[LoginResponse](t, body)
	if !lr.MFAEnrollmentRequired {
		t.Fatal("enrolment not required")
	}
	c.token = lr.Token
	info := decode[SessionInfo](t, c.expect(http.MethodGet, "/api/v1/auth/session", nil, 200))
	if !info.MFAEnrollmentRequired {
		t.Fatal("session info lacks the restriction")
	}
	if body := c.expect(http.MethodGet, "/api/v1/config/running", nil, 403); errCode(t, body) != "auth.mfa_enrollment_required" {
		t.Fatalf("restricted session reached config: %s", body)
	}
	en := decode[MFAEnrollResponse](t, c.expect(http.MethodPost, "/api/v1/auth/mfa/enroll", nil, 200))
	c.expect(http.MethodPost, "/api/v1/auth/mfa/confirm", MFAConfirmRequest{Code: code(t, en.Secret, now)}, 200)
	c.expect(http.MethodGet, "/api/v1/config/running", nil, 200) // restriction lifted
	if body := c.expect(http.MethodDelete, "/api/v1/auth/mfa", MFADisableRequest{Password: adminPW, Code: "123456"}, 409); errCode(t, body) != "auth.mfa_required_by_policy" {
		t.Fatalf("disable under policy: %s", body)
	}
	// Operators are not affected by the admin policy.
	env.login("op", opPW).expect(http.MethodGet, "/api/v1/config/running", nil, 200)
}
