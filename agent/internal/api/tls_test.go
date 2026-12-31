package api

import (
	"context"
	"errors"
	"net/http"
	"testing"
)

type fakeTLS struct{ imported, renewed int }

func (f *fakeTLS) CA() (TLSInspectionCA, error) {
	return TLSInspectionCA{PEM: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n", SHA256: "ab"}, nil
}

func (f *fakeTLS) Import(_ context.Context, c, _ string) (TLSInspectionCA, error) {
	if c == "bad" {
		return TLSInspectionCA{}, errors.New("not a CA")
	}
	f.imported++
	return TLSInspectionCA{PEM: c, SHA256: "cd"}, nil
}

func (f *fakeTLS) Renew(context.Context) (TLSInspectionCA, error) {
	f.renewed++
	return TLSInspectionCA{SHA256: "ef"}, nil
}

func TestTLSInspectionAPI(t *testing.T) {
	env := newEnv(t, true)
	op := env.login("op", opPW)
	aud := env.login("aud", audPW)
	aud.expect(http.MethodGet, "/api/v1/security/tls-inspection/ca", nil, 503)

	f := &fakeTLS{}
	env.srv.opts.TLSInspection = f
	if ca := decode[TLSInspectionCA](t, aud.expect(http.MethodGet, "/api/v1/security/tls-inspection/ca", nil, 200)); ca.PEM == "" {
		t.Fatal("no CA")
	}
	imp := map[string]any{"cert_pem": "C", "key_pem": "K"}
	aud.expect(http.MethodPut, "/api/v1/security/tls-inspection/ca", imp, 403) // auditors read only
	op.expect(http.MethodPut, "/api/v1/security/tls-inspection/ca", imp, 200)
	if body := op.expect(http.MethodPut, "/api/v1/security/tls-inspection/ca", map[string]any{"cert_pem": "bad", "key_pem": "K"}, 400); errCode(t, body) != "tls.ca_invalid" {
		t.Fatalf("bad import: %s", body)
	}
	op.expect(http.MethodPost, "/api/v1/security/tls-inspection/ca/renew", nil, 200)
	if f.imported != 1 || f.renewed != 1 {
		t.Fatalf("imported %d renewed %d", f.imported, f.renewed)
	}

	// The CA's entry cannot be read, listed or replaced through the secrets API.
	if err := env.secrets.Set("tls-inspection-ca", "k"); err != nil {
		t.Fatal(err)
	}
	op.expect(http.MethodPut, "/api/v1/secrets/tls-inspection-ca", map[string]any{"value": "x"}, 403)
	op.expect(http.MethodDelete, "/api/v1/secrets/tls-inspection-ca", nil, 403)
	for _, s := range decode[SecretList](t, aud.expect(http.MethodGet, "/api/v1/secrets", nil, 200)).Secrets {
		if s.ID == "tls-inspection-ca" {
			t.Fatal("the CA is listed")
		}
	}
}
