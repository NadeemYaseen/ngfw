// Package authn checks network users' passwords for the services that log them in by name and
// password: the captive portal (ADR-0112) and the OpenVPN server (ADR-0113). Directory users
// (ADR-0091) are checked first, in constant time; then LDAP (ADR-0152); then the service's
// RADIUS servers (PAP).
// Failures are limited per source address and per user name.
package authn

import (
	"context"
	"crypto/subtle"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gencore/ngfw/agent/internal/ldapdir"
	"github.com/gencore/ngfw/agent/internal/radclient"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// Methods a login was accepted by.
const (
	MethodDirectory = "directory"
	MethodLDAP      = "ldap"
	MethodRADIUS    = "radius"
)

// LDAP is the directory of identity.ldap (ldapdir.Directory).
type LDAP interface {
	// Authenticate binds as the user; ldapdir.ErrCredentials or ldapdir.ErrUnavailable.
	Authenticate(ctx context.Context, user, password string) (ldapdir.Result, error)
	// Cached are the user's cached groups; ok is false when the user is not cached yet.
	Cached(user string) (groups []string, ok bool)
}

// ErrCredentials is a wrong user name or password (or a user not admitted).
var ErrCredentials = errors.New("wrong user name or password")

// Checker checks credentials.
type Checker struct {
	// Secret resolves secret:// references.
	Secret func(ref string) (string, error)
	RADIUS *radclient.Client
	// LDAP checks users the appliance's directory does not admit, when identity.ldap is set.
	LDAP LDAP
	Now  func() time.Time
	Log  *slog.Logger
}

// Policy is who a service admits.
type Policy struct {
	// Service is the directory service the users need (appconfig.ServicePortal, ServiceVPN).
	Service string
	// Groups are the directory groups admitted ("*": every user with the service).
	Groups []string
	RADIUS []appconfig.RADIUSServer
	// NAS identifies the appliance to RADIUS (its host name).
	NAS string
}

// Attempt is one login.
type Attempt struct {
	User, Password string
	// CallingStation is the client's MAC (portal) or address (VPN), for RADIUS.
	CallingStation string
	// Framed is the client's address, for RADIUS.
	Framed netip.Addr
}

func (c *Checker) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Checker) log() *slog.Logger {
	if c.Log != nil {
		return c.Log
	}
	return slog.Default()
}

// ValidUser reports whether a submitted user name is acceptable to check at all.
func ValidUser(user string) bool {
	return user != "" && len(user) <= 64 && !strings.ContainsFunc(user, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

// Check verifies a password: the directory users the policy admits first (by the name they
// are known by, which it returns), then the RADIUS servers. radclient.ErrNoAnswer means no
// server answered; every other failure is ErrCredentials.
func (c *Checker) Check(ctx context.Context, cfg *appconfig.Config, p Policy, a Attempt) (method, name string, err error) {
	if !ValidUser(a.User) || a.Password == "" || len(a.Password) > 128 {
		return "", "", ErrCredentials
	}
	if len(p.Groups) > 0 {
		for _, u := range cfg.DirectoryUsers(p.Service, p.Groups, c.now()) {
			if !strings.EqualFold(u.Name, a.User) {
				continue
			}
			if c.Secret == nil {
				return "", "", ErrCredentials
			}
			want, err := c.Secret(u.Password)
			if err != nil || subtle.ConstantTimeCompare([]byte(want), []byte(a.Password)) != 1 {
				return "", "", ErrCredentials
			}
			return MethodDirectory, u.Name, nil
		}
	}
	ldapDown := false
	if named := ldapGroups(p.Groups); c.LDAP != nil && cfg.Identity != nil && cfg.Identity.LDAP != nil && len(named) > 0 {
		r, err := c.LDAP.Authenticate(ctx, a.User, a.Password)
		switch {
		case err == nil && admits(named, r.Groups):
			return MethodLDAP, a.User, nil
		case errors.Is(err, ldapdir.ErrUnavailable):
			c.log().Warn("directory not available for a login", "err", err)
			ldapDown = true
		}
	}
	servers := c.servers(p.RADIUS)
	if len(p.RADIUS) == 0 {
		if ldapDown {
			return "", "", radclient.ErrNoAnswer
		}
		return "", "", ErrCredentials
	}
	if len(servers) == 0 {
		return "", "", radclient.ErrNoAnswer
	}
	rc := c.RADIUS
	if rc == nil {
		rc = &radclient.Client{}
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	err = rc.Authenticate(ctx, servers, radclient.Request{User: a.User, Password: a.Password, NASIdentifier: p.NAS,
		CallingStation: a.CallingStation, Framed: a.Framed})
	switch {
	case err == nil:
		return MethodRADIUS, a.User, nil
	case errors.Is(err, radclient.ErrNoAnswer):
		return "", "", err
	default:
		return "", "", ErrCredentials
	}
}

// Admitted reports whether a directory user the policy admitted is still admitted (enabled, not
// expired, in an admitted group, with the service). A RADIUS user is not known here: true.
func (c *Checker) Admitted(cfg *appconfig.Config, p Policy, method, name string) bool {
	if method == MethodLDAP {
		// While the directory is configured and its cached groups (kept while it cannot be
		// reached) still include an admitted group.
		if cfg.Identity == nil || cfg.Identity.LDAP == nil || c.LDAP == nil {
			return false
		}
		g, ok := c.LDAP.Cached(name)
		return !ok || admits(ldapGroups(p.Groups), g)
	}
	if method != MethodDirectory {
		return true
	}
	return slices.ContainsFunc(cfg.DirectoryUsers(p.Service, p.Groups, c.now()), func(u appconfig.NetworkUser) bool { return strings.EqualFold(u.Name, name) })
}

// ldapGroups are the admitted groups LDAP users can be in: "*" admits the appliance's own users
// only (ADR-0152 §5).
func ldapGroups(gs []string) []string {
	return slices.DeleteFunc(slices.Clone(gs), func(g string) bool { return g == "*" })
}

// admits reports whether one of a user's groups is admitted (case-insensitively).
func admits(admitted, groups []string) bool {
	return slices.ContainsFunc(groups, func(g string) bool {
		return slices.ContainsFunc(admitted, func(a string) bool { return strings.EqualFold(a, g) })
	})
}

func (c *Checker) servers(rs []appconfig.RADIUSServer) []radclient.Server {
	var out []radclient.Server
	for _, r := range rs {
		a, err := netip.ParseAddr(r.Address)
		if err != nil || c.Secret == nil {
			continue
		}
		sec, err := c.Secret(r.Secret)
		if err != nil {
			c.log().Warn("RADIUS server secret", "server", r.Address, "err", err)
			continue
		}
		port := r.Port
		if port == 0 {
			port = 1812
		}
		out = append(out, radclient.Server{Addr: netip.AddrPortFrom(a, uint16(port)), Secret: []byte(sec)})
	}
	return out
}

// Failure limits per minute (ADR-0112 §4, ADR-0113).
const (
	FailuresPerAddress = 5
	FailuresPerUser    = 10
	failWindow         = time.Minute
	maxKeys            = 100000
)

// Limiter counts failed logins per source address and per user name.
type Limiter struct {
	Now   func() time.Time
	mu    sync.Mutex
	fails map[string][]time.Time
}

func (l *Limiter) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

// Allow reports whether the address and the user are under their failure limits.
func (l *Limiter) Allow(addr netip.Addr, user string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	recent := func(k string) int {
		ts := slices.DeleteFunc(l.fails[k], func(t time.Time) bool { return now.Sub(t) >= failWindow })
		if len(ts) == 0 {
			delete(l.fails, k)
		} else {
			l.fails[k] = ts
		}
		return len(ts)
	}
	return recent("a:"+addr.String()) < FailuresPerAddress && recent("u:"+strings.ToLower(user)) < FailuresPerUser
}

// Failed records a failed login.
func (l *Limiter) Failed(addr netip.Addr, user string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fails == nil {
		l.fails = map[string][]time.Time{}
	}
	now := l.now()
	for _, k := range []string{"a:" + addr.String(), "u:" + strings.ToLower(user)} {
		if len(l.fails) < maxKeys || l.fails[k] != nil { // bounded under a flood of names
			l.fails[k] = append(l.fails[k], now)
		}
	}
}
