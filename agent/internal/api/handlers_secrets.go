package api

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/crypto/curve25519"

	"github.com/gencore/ngfw/agent/internal/keyring"
	"github.com/gencore/ngfw/agent/internal/secrets"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// Secrets referenced from the configuration as secret://<id> (VPN keys, PSKs, routing and
// service passwords). Values are write-only: the API never returns one. Secrets the agent keeps
// for authentication (password hashes, TOTP seeds) are not reachable here, so config:write cannot
// be turned into a login.

// SecretInfo describes one stored secret (never its value).
type SecretInfo struct {
	ID string `json:"id"`
	// ReferencedBy lists the configuration paths (running or candidate) that name it.
	ReferencedBy []string `json:"referenced_by"`
}

// SecretList is the list of configuration secrets.
type SecretList struct {
	Secrets []SecretInfo `json:"secrets"`
	// Protection says how the stored values are protected at rest (SEC-05, ADR-0124).
	Protection *SecretProtection `json:"protection,omitempty"`
}

// SecretProtection is how secrets are kept at rest.
type SecretProtection struct {
	// Protection: "tpm" (the key-encryption key is sealed to this appliance's TPM 2.0) or "file"
	// (a root-only key file on the data partition).
	Protection keyring.Protection `json:"protection"`
	TPMPresent bool               `json:"tpm_present"`
	Detail     string             `json:"detail,omitempty"`
	// Encrypted and Plaintext count every stored value (authentication secrets included).
	Encrypted int `json:"encrypted"`
	Plaintext int `json:"plaintext"`
}

// SecretSetRequest stores a value.
type SecretSetRequest struct {
	Value string `json:"value" jsonschema:"required,minLength=1,maxLength=8192"`
}

// WireGuardKeyRequest generates a private key into a secret.
type WireGuardKeyRequest struct {
	// Replace overwrites an existing secret (every peer must then get the new public key).
	Replace bool `json:"replace,omitempty"`
}

// WireGuardPublic is the public key that belongs to a stored private key.
type WireGuardPublic struct {
	ID        string `json:"id"`
	PublicKey string `json:"public_key"`
}

// WireGuardKeyPair is a fresh key pair and pre-shared key for a client (road warrior). Nothing is
// stored: the caller puts the public key and the PSK reference in the configuration and hands
// the private key to the client once.
type WireGuardKeyPair struct {
	PrivateKey   string `json:"private_key"`
	PublicKey    string `json:"public_key"`
	PresharedKey string `json:"preshared_key"`
}

// protectedSecret reports whether id holds authentication material: TOTP seeds and anything an
// admin user's password_hash references in the running or candidate configuration.
// applianceSecretPrefixes mark the keys and certificates the appliance creates for itself (the
// IPsec remote-access CA and server key, ADR-0077 §5; the TLS inspection CA, ADR-0181 §4): not
// listed, not writable through the API.
var applianceSecretPrefixes = []string{"ipsec-ra-", "tls-inspection-"}

func applianceSecret(id string) bool {
	for _, p := range applianceSecretPrefixes {
		if strings.HasPrefix(id, p) {
			return true
		}
	}
	return false
}

func (s *Server) protectedSecret(id string) bool {
	if strings.HasPrefix(id, "totp-") || applianceSecret(id) {
		return true
	}
	for _, c := range s.configs() {
		for _, u := range c.System.AdminUsers {
			if ref, ok := secrets.ParseRef(u.PasswordHash); ok && ref == id {
				return true
			}
		}
	}
	return false
}

func (s *Server) configs() []*appconfig.Config {
	var out []*appconfig.Config
	if c, _ := s.opts.Store.Running(); c != nil {
		out = append(out, c)
	}
	if c, ok := s.opts.Store.Candidate(); ok && c != nil {
		out = append(out, c)
	}
	return out
}

// secretRefs maps secret ids to the configuration paths that reference them.
func (s *Server) secretRefs() map[string][]string {
	refs := map[string][]string{}
	add := func(path, v string) {
		if id, ok := secrets.ParseRef(v); ok && !slices.Contains(refs[id], path) {
			refs[id] = append(refs[id], path)
		}
	}
	for _, c := range s.configs() {
		for i, w := range c.VPN.WireGuard {
			add(jsonPtr("vpn", "wireguard", i, "private_key"), w.PrivateKey)
			for k, p := range w.Peers {
				add(jsonPtr("vpn", "wireguard", i, "peers", k, "preshared_key"), p.PresharedKey)
			}
		}
		for i, c := range c.VPN.IPsec {
			add(jsonPtr("vpn", "ipsec", i, "psk"), c.PSK)
		}
	}
	return refs
}

func jsonPtr(parts ...any) string {
	var b strings.Builder
	for _, p := range parts {
		b.WriteByte('/')
		switch v := p.(type) {
		case string:
			b.WriteString(v)
		case int:
			b.WriteString(strconv.Itoa(v))
		}
	}
	return b.String()
}

func (s *Server) secretID(r *http.Request) (string, error) {
	id := r.PathValue("id")
	if _, ok := secrets.ParseRef(secrets.Scheme + id); !ok {
		return "", errf(http.StatusBadRequest, "request.bad_secret_id", "secret ids are 1-64 characters: letters, digits, '.', '_' and '-'")
	}
	if applianceSecret(id) {
		return "", errf(http.StatusForbidden, "secrets.protected", "secret %q is a certificate authority or key of the appliance's own (IPsec remote access, TLS inspection); it is managed by the appliance", id)
	}
	if s.protectedSecret(id) {
		return "", errf(http.StatusForbidden, "secrets.protected", "secret %q holds authentication material; change passwords under System › Users and My account", id)
	}
	return id, nil
}

func (s *Server) handleSecretsList(_ http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	ids, err := s.opts.Secrets.List()
	if err != nil {
		return nil, err
	}
	refs := s.secretRefs()
	out := SecretList{Secrets: []SecretInfo{}}
	for _, id := range ids {
		if s.protectedSecret(id) {
			continue
		}
		r := refs[id]
		if r == nil {
			r = []string{}
		}
		sort.Strings(r)
		out.Secrets = append(out.Secrets, SecretInfo{ID: id, ReferencedBy: r})
	}
	if s.opts.KeyStatus != nil {
		st := s.opts.KeyStatus()
		p := &SecretProtection{Protection: st.Protection, TPMPresent: st.TPMPresent, Detail: st.Detail}
		if n, err := s.opts.Secrets.Stats(); err == nil {
			p.Encrypted, p.Plaintext = n.Encrypted, n.Plaintext
		}
		out.Protection = p
	}
	return out, nil
}

func (s *Server) handleSecretSet(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	id, err := s.secretID(r)
	if err != nil {
		return nil, err
	}
	var req SecretSetRequest
	if err := decodeJSON(r, &req, false); err != nil {
		return nil, err
	}
	if req.Value == "" || len(req.Value) > 8192 {
		return nil, errf(http.StatusBadRequest, "request.bad_secret", "value must be 1-8192 characters")
	}
	// A password hash stored here could be referenced as an admin password afterwards.
	if strings.HasPrefix(req.Value, "$argon2") || strings.HasPrefix(req.Value, "$2a$") || strings.HasPrefix(req.Value, "$2b$") || strings.HasPrefix(req.Value, "$2y$") {
		return nil, errf(http.StatusBadRequest, "secrets.password_hash", "password hashes cannot be stored through this endpoint")
	}
	if err := s.opts.Secrets.Set(id, req.Value); err != nil {
		return nil, err
	}
	return SecretInfo{ID: id, ReferencedBy: orEmpty(s.secretRefs()[id])}, nil
}

func (s *Server) handleSecretDelete(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	id, err := s.secretID(r)
	if err != nil {
		return nil, err
	}
	if refs := s.secretRefs()[id]; len(refs) > 0 {
		return nil, errf(http.StatusConflict, "secrets.in_use", "secret %q is referenced by %s", id, strings.Join(refs, ", "))
	}
	if !s.opts.Secrets.Exists(id) {
		return nil, errf(http.StatusNotFound, "secrets.not_found", "no secret %q", id)
	}
	if err := s.opts.Secrets.Delete(id); err != nil {
		return nil, err
	}
	return nil, nil
}

// handleWireGuardKeyGenerate stores a new WireGuard private key in a secret and returns its
// public key (the appliance's key for a WireGuard interface).
func (s *Server) handleWireGuardKeyGenerate(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	id, err := s.secretID(r)
	if err != nil {
		return nil, err
	}
	var req WireGuardKeyRequest
	if err := decodeJSON(r, &req, true); err != nil {
		return nil, err
	}
	if s.opts.Secrets.Exists(id) && !req.Replace {
		return nil, errf(http.StatusConflict, "secrets.exists", "secret %q exists; set replace to generate a new key (peers then need the new public key)", id)
	}
	priv, pub, err := wgKeyPair()
	if err != nil {
		return nil, err
	}
	if err := s.opts.Secrets.Set(id, priv); err != nil {
		return nil, err
	}
	return WireGuardPublic{ID: id, PublicKey: pub}, nil
}

// handleWireGuardPublic returns the public key of a stored WireGuard private key.
func (s *Server) handleWireGuardPublic(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	id, err := s.secretID(r)
	if err != nil {
		return nil, err
	}
	v, err := s.opts.Secrets.Get(id)
	if err != nil {
		if errors.Is(err, secrets.ErrNotFound) {
			return nil, errf(http.StatusNotFound, "secrets.not_found", "no secret %q", id)
		}
		return nil, err
	}
	pub, err := wgPublic(v)
	if err != nil {
		return nil, errf(http.StatusConflict, "secrets.not_wireguard", "secret %q is not a WireGuard private key", id)
	}
	return WireGuardPublic{ID: id, PublicKey: pub}, nil
}

func (s *Server) handleWireGuardKeyPair(_ http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	priv, pub, err := wgKeyPair()
	if err != nil {
		return nil, err
	}
	psk := make([]byte, 32)
	if _, err := rand.Read(psk); err != nil {
		return nil, err
	}
	return WireGuardKeyPair{PrivateKey: priv, PublicKey: pub, PresharedKey: base64.StdEncoding.EncodeToString(psk)}, nil
}

func wgKeyPair() (priv, pub string, err error) {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return "", "", err
	}
	// Clamp as wg genkey does (X25519 clamps on use too; this keeps keys identical to wg's).
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
	priv = base64.StdEncoding.EncodeToString(k)
	pub, err = wgPublic(priv)
	return priv, pub, err
}

func wgPublic(priv string) (string, error) {
	k, err := base64.StdEncoding.DecodeString(strings.TrimSpace(priv))
	if err != nil || len(k) != 32 {
		return "", errors.New("not a WireGuard key")
	}
	p, err := curve25519.X25519(k, curve25519.Basepoint)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(p), nil
}

func orEmpty(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

// NotificationTester sends a test notification with the given settings (AGT-12).
type NotificationTester interface {
	Test(ctx context.Context, cfg appconfig.Notifications, host string) error
}

// NotificationTestResult reports a test mail.
type NotificationTestResult struct {
	Sent bool `json:"sent"`
}

func (s *Server) handleNotificationTest(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	if s.opts.Notifier == nil {
		return nil, errf(http.StatusServiceUnavailable, "notify.unavailable", "notifications are not available on this agent")
	}
	var cfg appconfig.Notifications
	if err := decodeJSON(r, &cfg, false); err != nil {
		return nil, err
	}
	host := "gencore"
	if c, _ := s.opts.Store.Running(); c != nil {
		host = c.System.Hostname
	}
	if err := s.opts.Notifier.Test(r.Context(), cfg, host); err != nil {
		return nil, errf(http.StatusBadGateway, "notify.failed", "the test mail was not accepted: %s", err.Error())
	}
	return NotificationTestResult{Sent: true}, nil
}
