// Package oidctest is a minimal OpenID Connect provider for tests: discovery, JWKS, an
// authorisation endpoint that logs a configured user in at once, and a token endpoint that
// checks the client secret and PKCE verifier and returns an ES256-signed ID token.
package oidctest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// User is the identity the provider asserts on the next login.
type User struct {
	Subject, Username, Name, Email string
	Groups                         []string
	AMR                            []string
	// AuthTime is when the provider's own session authenticated the user (auth_time): zero
	// omits the claim. A request with prompt=login or max_age=0 authenticates now.
	AuthTime time.Time
}

// IdP is a running test provider.
type IdP struct {
	*httptest.Server
	ClientID, ClientSecret string

	mu    sync.Mutex
	key   *ecdsa.PrivateKey
	user  User
	codes map[string]grant
	// BadNonce makes the next ID token carry a wrong nonce.
	BadNonce bool
	// ForcedLogins counts authorisation requests with prompt=login or max_age=0.
	ForcedLogins int
}

type grant struct {
	user             User
	nonce, challenge string
	redirect         string
	authTime         time.Time
}

// New starts a provider.
func New(clientID, clientSecret string) *IdP {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p := &IdP{ClientID: clientID, ClientSecret: clientSecret, key: k, codes: map[string]grant{}}
	mux := http.NewServeMux()
	p.Server = httptest.NewServer(mux)
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": p.URL, "authorization_endpoint": p.URL + "/authorize", "token_endpoint": p.URL + "/token",
			"jwks_uri": p.URL + "/jwks", "id_token_signing_alg_values_supported": []string{"ES256"},
			"response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"},
		})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &k.PublicKey, KeyID: "k1", Algorithm: "ES256", Use: "sig"}}})
	})
	mux.HandleFunc("GET /authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("client_id") != p.ClientID || q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" {
			http.Error(w, "bad authorize request", http.StatusBadRequest)
			return
		}
		code := base64.RawURLEncoding.EncodeToString([]byte(time.Now().String()))
		p.mu.Lock()
		at := p.user.AuthTime
		if q.Get("prompt") == "login" || q.Get("max_age") == "0" {
			at = time.Now()
			p.ForcedLogins++
		}
		p.codes[code] = grant{user: p.user, nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), redirect: q.Get("redirect_uri"), authTime: at}
		p.mu.Unlock()
		u, _ := url.Parse(q.Get("redirect_uri"))
		v := u.Query()
		v.Set("code", code)
		v.Set("state", q.Get("state"))
		u.RawQuery = v.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound)
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		id, secret, ok := r.BasicAuth()
		if !ok {
			id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
		}
		p.mu.Lock()
		g, found := p.codes[r.PostForm.Get("code")]
		delete(p.codes, r.PostForm.Get("code"))
		bad := p.BadNonce
		p.BadNonce = false
		p.mu.Unlock()
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		switch {
		case id != p.ClientID || secret != p.ClientSecret:
			http.Error(w, `{"error":"invalid_client"}`, http.StatusUnauthorized)
			return
		case !found || g.redirect != r.PostForm.Get("redirect_uri") || base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge:
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		nonce := g.nonce
		if bad {
			nonce = "wrong"
		}
		now := time.Now()
		claims := map[string]any{"iss": p.URL, "sub": g.user.Subject, "aud": p.ClientID, "exp": now.Add(5 * time.Minute).Unix(), "iat": now.Unix(),
			"nonce": nonce, "preferred_username": g.user.Username, "name": g.user.Name, "email": g.user.Email, "email_verified": true}
		if g.user.Groups != nil {
			claims["groups"] = g.user.Groups
		}
		if g.user.AMR != nil {
			claims["amr"] = g.user.AMR
		}
		if !g.authTime.IsZero() {
			claims["auth_time"] = g.authTime.Unix()
		}
		signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: p.key}, (&jose.SignerOptions{}).WithHeader("kid", "k1"))
		payload, _ := json.Marshal(claims)
		jws, _ := signer.Sign(payload)
		idToken, _ := jws.CompactSerialize()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 300, "id_token": idToken})
	})
	return p
}

// SetUser sets the identity of the next login.
func (p *IdP) SetUser(u User) { p.mu.Lock(); p.user = u; p.mu.Unlock() }
