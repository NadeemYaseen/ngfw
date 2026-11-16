package auth

import (
	"crypto/subtle"
	"strings"
	"sync"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// SessionPrefix marks session bearer tokens.
const SessionPrefix = "gst_"

// Session is an authenticated browser/API login.
type Session struct {
	ID        string         `json:"id"` // fingerprint of the token
	User      string         `json:"user"`
	Role      appconfig.Role `json:"role"` // role at login time; the API re-reads the running config
	CSRF      string         `json:"-"`
	CreatedAt time.Time      `json:"created_at"`
	LastSeen  time.Time      `json:"last_seen"`
	ExpiresAt time.Time      `json:"expires_at"`
	RemoteIP  string         `json:"remote_ip,omitempty"`
	UserAgent string         `json:"user_agent,omitempty"`
	// MFAPending marks a session of an admin who must enrol a second factor before using
	// anything but the enrolment endpoints.
	MFAPending bool `json:"mfa_pending,omitempty"`
}

// Sessions is the in-memory session store. Sessions do not survive an agent restart by design
// (an appliance restart invalidates all logins).
type Sessions struct {
	mu   sync.Mutex
	byID map[string]*Session
	ttl  time.Duration // absolute lifetime
	idle time.Duration // inactivity timeout (0 = none)
	max  int
	now  func() time.Time
}

// NewSessions creates a store with the given absolute and idle lifetimes.
func NewSessions(ttl, idle time.Duration) *Sessions {
	if ttl <= 0 {
		ttl = 12 * time.Hour
	}
	return &Sessions{byID: map[string]*Session{}, ttl: ttl, idle: idle, max: 1000, now: time.Now}
}

// SetNow overrides the clock (tests).
func (s *Sessions) SetNow(now func() time.Time) { s.mu.Lock(); s.now = now; s.mu.Unlock() }

// SetTTL changes the absolute lifetime used for new sessions.
func (s *Sessions) SetTTL(ttl time.Duration) {
	if ttl <= 0 {
		return
	}
	s.mu.Lock()
	s.ttl = ttl
	s.mu.Unlock()
}

// TTL returns the current absolute lifetime.
func (s *Sessions) TTL() time.Duration { s.mu.Lock(); defer s.mu.Unlock(); return s.ttl }

// Create issues a session and returns the bearer token (shown once) and the session.
func (s *Sessions) Create(user string, role appconfig.Role, remoteIP, userAgent string) (token string, sess Session) {
	token = SessionPrefix + randomToken(32)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked()
	if len(s.byID) >= s.max {
		s.evictOldestLocked()
	}
	now := s.now()
	sess = Session{
		ID: fingerprint(token), User: user, Role: role, CSRF: randomToken(32),
		CreatedAt: now, LastSeen: now, ExpiresAt: now.Add(s.ttl), RemoteIP: remoteIP, UserAgent: truncate(userAgent, 200),
	}
	cp := sess
	s.byID[sess.ID] = &cp
	return token, sess
}

// Lookup resolves a bearer token, refreshing its idle timer. ok is false for unknown or expired
// tokens.
func (s *Sessions) Lookup(token string) (Session, bool) {
	if !strings.HasPrefix(token, SessionPrefix) {
		return Session{}, false
	}
	id := fingerprint(token)
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.byID[id]
	if !ok {
		return Session{}, false
	}
	now := s.now()
	if s.expiredLocked(sess, now) {
		delete(s.byID, id)
		return Session{}, false
	}
	sess.LastSeen = now
	return *sess, true
}

// SetMFAPending updates the MFA-pending flag of the session identified by token.
func (s *Sessions) SetMFAPending(token string, pending bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sess, ok := s.byID[fingerprint(token)]; ok {
		sess.MFAPending = pending
	}
}

// CheckCSRF compares a presented CSRF token with the session's in constant time.
func CheckCSRF(sess Session, presented string) bool {
	return presented != "" && subtle.ConstantTimeCompare([]byte(sess.CSRF), []byte(presented)) == 1
}

// Revoke deletes the session of token (no-op when unknown).
func (s *Sessions) Revoke(token string) {
	s.mu.Lock()
	delete(s.byID, fingerprint(token))
	s.mu.Unlock()
}

// RevokeUser deletes every session of user except the one identified by keepToken (may be "").
// It returns the number of sessions removed.
func (s *Sessions) RevokeUser(user, keepToken string) int {
	keep := ""
	if keepToken != "" {
		keep = fingerprint(keepToken)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for id, sess := range s.byID {
		if sess.User == user && id != keep {
			delete(s.byID, id)
			n++
		}
	}
	return n
}

// List returns live sessions (all users when user == "").
func (s *Sessions) List(user string) []Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked()
	out := make([]Session, 0, len(s.byID))
	for _, sess := range s.byID {
		if user == "" || sess.User == user {
			cp := *sess
			cp.CSRF = ""
			out = append(out, cp)
		}
	}
	return out
}

// Len returns the number of live sessions.
func (s *Sessions) Len() int { s.mu.Lock(); defer s.mu.Unlock(); s.sweepLocked(); return len(s.byID) }

func (s *Sessions) expiredLocked(sess *Session, now time.Time) bool {
	if !now.Before(sess.ExpiresAt) {
		return true
	}
	return s.idle > 0 && now.Sub(sess.LastSeen) > s.idle
}

func (s *Sessions) sweepLocked() {
	now := s.now()
	for id, sess := range s.byID {
		if s.expiredLocked(sess, now) {
			delete(s.byID, id)
		}
	}
}

func (s *Sessions) evictOldestLocked() {
	var oldest *Session
	var oldestID string
	for id, sess := range s.byID {
		if oldest == nil || sess.LastSeen.Before(oldest.LastSeen) {
			oldest, oldestID = sess, id
		}
	}
	if oldestID != "" {
		delete(s.byID, oldestID)
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
