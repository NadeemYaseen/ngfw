package api

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
)

func TestSecretsAPI(t *testing.T) {
	env := newEnv(t, true)
	op := env.login("op", opPW)
	aud := env.login("aud", audPW)

	// Write-only: set, listed by id, never returned.
	op.expect(http.MethodPut, "/api/v1/secrets/ipsec-branch", map[string]any{"value": "a-long-pre-shared-key-1234"}, 200)
	l := decode[SecretList](t, aud.expect(http.MethodGet, "/api/v1/secrets", nil, 200))
	found := false
	for _, s := range l.Secrets {
		if s.ID == "ipsec-branch" {
			found = true
		}
		if s.ID == "op-password" {
			t.Fatal("authentication secrets must not be listed")
		}
	}
	if !found {
		t.Fatalf("list = %+v", l)
	}
	// How the values are kept at rest (SEC-05); the test store is a plaintext one.
	if p := l.Protection; p == nil || p.Protection != "file" || p.Plaintext == 0 || p.Encrypted != 0 {
		t.Fatalf("protection = %+v", l.Protection)
	}
	aud.expect(http.MethodPut, "/api/v1/secrets/x", map[string]any{"value": "v"}, 403) // auditors read only

	// Authentication material cannot be reached: the operator's own password hash, TOTP seeds,
	// and password hashes stored under a new id.
	if body := op.expect(http.MethodPut, "/api/v1/secrets/op-password", map[string]any{"value": "x"}, 403); errCode(t, body) != "secrets.protected" {
		t.Fatalf("protected: %s", body)
	}
	op.expect(http.MethodPut, "/api/v1/secrets/totp-admin", map[string]any{"value": "x"}, 403)
	op.expect(http.MethodPut, "/api/v1/secrets/new", map[string]any{"value": "$argon2id$v=19$m=65536,t=3,p=4$abc$def"}, 400)
	op.expect(http.MethodPut, "/api/v1/secrets/bad%20id", map[string]any{"value": "x"}, 400)

	// WireGuard: generate a key, read its public key, refuse to overwrite silently.
	g := decode[WireGuardPublic](t, op.expect(http.MethodPost, "/api/v1/secrets/wg0-key/wireguard-key", nil, 200))
	if len(g.PublicKey) != 44 {
		t.Fatalf("generated: %+v", g)
	}
	if p := decode[WireGuardPublic](t, aud.expect(http.MethodGet, "/api/v1/secrets/wg0-key/wireguard-key", nil, 200)); p.PublicKey != g.PublicKey {
		t.Fatalf("public %s != %s", p.PublicKey, g.PublicKey)
	}
	op.expect(http.MethodPost, "/api/v1/secrets/wg0-key/wireguard-key", nil, 409)
	if r := decode[WireGuardPublic](t, op.expect(http.MethodPost, "/api/v1/secrets/wg0-key/wireguard-key", map[string]any{"replace": true}, 200)); r.PublicKey == g.PublicKey {
		t.Fatal("replace kept the key")
	}
	aud.expect(http.MethodGet, "/api/v1/secrets/ipsec-branch/wireguard-key", nil, 409) // not a key

	kp := decode[WireGuardKeyPair](t, op.expect(http.MethodPost, "/api/v1/vpn/wireguard/keypair", nil, 200))
	if pub, err := wgPublic(kp.PrivateKey); err != nil || pub != kp.PublicKey || len(kp.PresharedKey) != 44 {
		t.Fatalf("keypair %+v (%v)", kp, err)
	}

	op.expect(http.MethodDelete, "/api/v1/secrets/ipsec-branch", nil, 204)
	op.expect(http.MethodDelete, "/api/v1/secrets/ipsec-branch", nil, 404)
}

type fakeTester struct {
	err  error
	got  appconfig.Notifications
	host string
}

func (f *fakeTester) Test(_ context.Context, cfg appconfig.Notifications, host string) error {
	f.got, f.host = cfg, host
	return f.err
}

func TestNotificationTestEndpoint(t *testing.T) {
	env := newEnv(t, true)
	op := env.login("op", opPW)
	body := map[string]any{"email": map[string]any{"host": "smtp.example.com", "port": 587, "from": "fw@example.com", "to": []string{"noc@example.com"}}}
	op.expect(http.MethodPost, "/api/v1/system/notifications/test", body, 503)
	ft := &fakeTester{}
	env.srv.opts.Notifier = ft
	op.expect(http.MethodPost, "/api/v1/system/notifications/test", body, 200)
	if ft.got.Email == nil || ft.got.Email.Host != "smtp.example.com" || ft.host == "" {
		t.Fatalf("tested %+v on %q", ft.got, ft.host)
	}
	ft.err = errors.New("535 authentication failed")
	if b := op.expect(http.MethodPost, "/api/v1/system/notifications/test", body, 502); errCode(t, b) != "notify.failed" {
		t.Fatalf("failure: %s", b)
	}
}
