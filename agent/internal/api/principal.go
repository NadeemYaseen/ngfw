package api

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/gencore/ngfw/agent/internal/auth"
	"github.com/gencore/ngfw/pkg/appconfig"
)

const (
	// CookieName carries the session token for browser clients.
	CookieName = "gencore_session"
	// CSRFHeader must accompany cookie-authenticated mutating requests.
	CSRFHeader = "X-CSRF-Token"
	// APIKeyHeader is an alternative to "Authorization: Bearer" for API keys.
	APIKeyHeader = "X-API-Key"

	methodSession = "session"
	methodAPIKey  = "apikey"
)

// Principal is the authenticated caller of a request.
type Principal struct {
	User   string         `json:"user"`
	Role   appconfig.Role `json:"role"`
	Method string         `json:"method"`           // session | apikey
	KeyID  string         `json:"key_id,omitempty"` // apikey only

	token     string
	viaCookie bool
	session   auth.Session
}

// view is the API's cached projection of the running configuration.
type view struct {
	n               uint64
	hash            string
	hostname        string
	requireAdminMFA bool
	users           map[string]appconfig.AdminUser
	cidrs           []netip.Prefix
}

// view returns the projection of the current running version, rebuilding it after a commit.
func (s *Server) view() *view {
	meta := s.opts.Store.RunningMeta()
	s.viewMu.Lock()
	defer s.viewMu.Unlock()
	if s.cached != nil && s.cached.n == meta.N && s.cached.hash == meta.Hash {
		return s.cached
	}
	cfg, _ := s.opts.Store.Running()
	v := &view{n: meta.N, hash: meta.Hash, hostname: cfg.System.Hostname, requireAdminMFA: cfg.System.API.RequireAdminMFA, users: map[string]appconfig.AdminUser{}}
	for _, u := range cfg.System.AdminUsers {
		v.users[u.Name] = u
	}
	for _, c := range cfg.System.API.AllowedCIDRs {
		if p, err := netip.ParsePrefix(c); err == nil {
			v.cidrs = append(v.cidrs, p.Masked())
		} else if a, err := netip.ParseAddr(c); err == nil {
			v.cidrs = append(v.cidrs, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	if ttl := cfg.System.API.SessionTTL.Std(); ttl > 0 {
		s.opts.Sessions.SetTTL(ttl)
	}
	if s.opts.Views != nil && len(v.users) > 0 {
		// A removed administrator's saved views go with them (only local users sign in).
		keep := make(map[string]bool, len(v.users))
		for name := range v.users {
			keep[name] = true
		}
		if err := s.opts.Views.Prune(keep); err != nil {
			s.log.Warn("pruning saved views failed", "err", err)
		}
	}
	s.cached = v
	return v
}

// invalidateView drops the cached projection (after restores/resets that bypass version numbering).
func (s *Server) invalidateView() {
	s.viewMu.Lock()
	s.cached = nil
	s.viewMu.Unlock()
}

// bearerToken extracts the credential from the request, in order: Authorization: Bearer,
// X-API-Key, session cookie.
func bearerToken(r *http.Request) (token string, viaCookie bool) {
	if h := r.Header.Get("Authorization"); h != "" {
		if scheme, rest, ok := strings.Cut(h, " "); ok && strings.EqualFold(scheme, "Bearer") {
			return strings.TrimSpace(rest), false
		}
		return "", false
	}
	if k := r.Header.Get(APIKeyHeader); k != "" {
		return strings.TrimSpace(k), false
	}
	if c, err := r.Cookie(CookieName); err == nil && c.Value != "" {
		return c.Value, true
	}
	return "", false
}

// authenticate resolves the request's principal or returns a 401/403 error.
func (s *Server) authenticate(r *http.Request) (Principal, *Error) {
	token, viaCookie := bearerToken(r)
	if token == "" {
		return Principal{}, errf(http.StatusUnauthorized, "auth.required", "authentication required")
	}
	switch {
	case auth.IsAPIKey(token):
		key, ok := s.opts.APIKeys.Lookup(token)
		if !ok {
			return Principal{}, errf(http.StatusUnauthorized, "auth.invalid_api_key", "the API key is unknown, expired or revoked")
		}
		return Principal{User: key.Name, Role: key.Role, Method: methodAPIKey, KeyID: key.ID, token: token}, nil
	case strings.HasPrefix(token, auth.SessionPrefix):
		sess, ok := s.opts.Sessions.Lookup(token)
		if !ok {
			return Principal{}, errf(http.StatusUnauthorized, "auth.session_invalid", "the session is unknown or has expired")
		}
		u, ok := s.view().users[sess.User]
		if !ok || u.Disabled {
			s.opts.Sessions.Revoke(token)
			return Principal{}, errf(http.StatusUnauthorized, "auth.session_invalid", "the user no longer exists or is disabled")
		}
		p := Principal{User: sess.User, Role: u.Role, Method: methodSession, token: token, viaCookie: viaCookie, session: sess}
		if viaCookie && !safeMethod(r.Method) && !auth.CheckCSRF(sess, r.Header.Get(CSRFHeader)) {
			return p, errf(http.StatusForbidden, "auth.csrf", "cookie-authenticated requests must send the %s header", CSRFHeader)
		}
		return p, nil
	}
	return Principal{}, errf(http.StatusUnauthorized, "auth.invalid_token", "unrecognised credential")
}

func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

// clientIP returns the remote address without port.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// sourceAllowed applies system.api.allowed_cidrs; loopback is always allowed so a misconfiguration
// can be repaired from the console.
func (v *view) sourceAllowed(ipStr string) bool {
	ip, err := netip.ParseAddr(ipStr)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	if ip.IsLoopback() || len(v.cidrs) == 0 {
		return true
	}
	for _, p := range v.cidrs {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// setSessionCookie writes the session cookie (HttpOnly, SameSite=Strict, Secure unless disabled).
func (s *Server) setSessionCookie(w http.ResponseWriter, token string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name: CookieName, Value: token, Path: "/api", HttpOnly: true, Secure: !s.opts.InsecureCookies,
		SameSite: http.SameSiteStrictMode, Expires: expires,
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: CookieName, Value: "", Path: "/api", HttpOnly: true, Secure: !s.opts.InsecureCookies, SameSite: http.SameSiteStrictMode, MaxAge: -1})
}
