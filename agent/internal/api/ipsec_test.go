package api

import (
	"context"
	"errors"
	"net/http"
	"testing"
)

type fakeIPsec struct{ disconnected []string }

func (f *fakeIPsec) CA() (string, error) {
	return "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n", nil
}

func (f *fakeIPsec) Disconnect(_ context.Context, user string) error {
	if user == "nobody" {
		return errors.New("nobody is not connected")
	}
	f.disconnected = append(f.disconnected, user)
	return nil
}

func TestIPsecAPI(t *testing.T) {
	env := newEnv(t, true)
	op := env.login("op", opPW)
	aud := env.login("aud", audPW)

	// Without a data plane: unavailable.
	aud.expect(http.MethodGet, "/api/v1/vpn/ipsec/ca", nil, 503)

	f := &fakeIPsec{}
	env.srv.opts.IPsec = f
	if ca := decode[IPsecCA](t, aud.expect(http.MethodGet, "/api/v1/vpn/ipsec/ca", nil, 200)); ca.PEM == "" {
		t.Fatal("no CA")
	}
	aud.expect(http.MethodPost, "/api/v1/vpn/ipsec/clients/alice/disconnect", nil, 403) // auditors read only
	op.expect(http.MethodPost, "/api/v1/vpn/ipsec/clients/alice/disconnect", nil, 204)
	op.expect(http.MethodPost, "/api/v1/vpn/ipsec/clients/nobody/disconnect", nil, 409)
	if len(f.disconnected) != 1 || f.disconnected[0] != "alice" {
		t.Fatalf("disconnected %v", f.disconnected)
	}

	// The appliance's own CA key cannot be read, listed or replaced through the secrets API.
	if err := env.secrets.Set("ipsec-ra-ca.key", "k"); err != nil {
		t.Fatal(err)
	}
	if body := op.expect(http.MethodPut, "/api/v1/secrets/ipsec-ra-ca.key", map[string]any{"value": "x"}, 403); errCode(t, body) != "secrets.protected" {
		t.Fatalf("protected: %s", body)
	}
	op.expect(http.MethodDelete, "/api/v1/secrets/ipsec-ra-ca.key", nil, 403)
	for _, s := range decode[SecretList](t, aud.expect(http.MethodGet, "/api/v1/secrets", nil, 200)).Secrets {
		if s.ID == "ipsec-ra-ca.key" {
			t.Fatal("the CA key is listed")
		}
	}
}
