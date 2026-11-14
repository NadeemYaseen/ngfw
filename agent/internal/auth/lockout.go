package auth

import (
	"sync"
	"time"
)

// Lockout tracks failed logins per user (account lockout) and per source address (rate limit).
type Lockout struct {
	mu        sync.Mutex
	threshold int
	duration  time.Duration
	now       func() time.Time

	users map[string]*userState
	ips   map[string]*bucket
	// IP token bucket: ipBurst attempts, refilled at ipRate per second.
	ipBurst float64
	ipRate  float64
}

type userState struct {
	failures    int
	lockedUntil time.Time
	lastFailure time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

// NewLockout locks a user for duration after threshold consecutive failures. Per-IP login
// attempts are limited to 10 per minute with a burst of 10.
func NewLockout(threshold int, duration time.Duration) *Lockout {
	if threshold <= 0 {
		threshold = 5
	}
	if duration <= 0 {
		duration = 15 * time.Minute
	}
	return &Lockout{
		threshold: threshold, duration: duration, now: time.Now,
		users: map[string]*userState{}, ips: map[string]*bucket{},
		ipBurst: 10, ipRate: 10.0 / 60.0,
	}
}

// SetNow overrides the clock (tests).
func (l *Lockout) SetNow(now func() time.Time) { l.mu.Lock(); l.now = now; l.mu.Unlock() }

// SetIPRate changes the per-address login budget: burst attempts, refilled at perMinute.
func (l *Lockout) SetIPRate(burst, perMinute float64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if burst > 0 {
		l.ipBurst = burst
	}
	if perMinute > 0 {
		l.ipRate = perMinute / 60.0
	}
	l.ips = map[string]*bucket{}
}

// Locked reports whether user is currently locked out and until when.
func (l *Lockout) Locked(user string) (time.Time, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	st, ok := l.users[user]
	if !ok {
		return time.Time{}, false
	}
	now := l.now()
	if now.Before(st.lockedUntil) {
		return st.lockedUntil, true
	}
	return time.Time{}, false
}

// Fail records a failed attempt; it returns true when this failure triggered a lockout.
func (l *Lockout) Fail(user string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	st := l.users[user]
	if st == nil {
		st = &userState{}
		l.users[user] = st
	}
	// Failures older than the lockout window do not accumulate forever.
	if now.Sub(st.lastFailure) > l.duration {
		st.failures = 0
	}
	st.failures++
	st.lastFailure = now
	if st.failures >= l.threshold {
		st.failures = 0
		st.lockedUntil = now.Add(l.duration)
		return true
	}
	return false
}

// Reset clears the failure history of user after a successful login.
func (l *Lockout) Reset(user string) {
	l.mu.Lock()
	delete(l.users, user)
	l.mu.Unlock()
}

// AllowIP consumes one login attempt from the address's token bucket.
func (l *Lockout) AllowIP(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if len(l.ips) > 10000 {
		l.sweepIPsLocked(now)
	}
	b := l.ips[ip]
	if b == nil {
		b = &bucket{tokens: l.ipBurst, last: now}
		l.ips[ip] = b
	}
	b.tokens = min(l.ipBurst, b.tokens+now.Sub(b.last).Seconds()*l.ipRate)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (l *Lockout) sweepIPsLocked(now time.Time) {
	for ip, b := range l.ips {
		if now.Sub(b.last) > 10*time.Minute {
			delete(l.ips, ip)
		}
	}
}
