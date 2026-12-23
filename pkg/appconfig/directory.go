package appconfig

import (
	"slices"
	"strings"
	"time"
)

// The network user directory (ADR-0091).

// Admitted reports whether the user may connect by service now: enabled, not expired, the
// service allowed and, unless groups holds "*", in one of groups.
func (u NetworkUser) Admitted(service string, groups []string, now time.Time) bool {
	if u.Disabled || u.ExpiredAt(now) {
		return false
	}
	if len(u.Services) > 0 && !slices.Contains(u.Services, service) {
		return false
	}
	for _, g := range groups {
		if g == "*" || slices.ContainsFunc(u.Groups, func(x string) bool { return strings.EqualFold(x, g) }) {
			return true
		}
	}
	return false
}

// ExpiredAt reports whether the user's expiry has passed at now (an unparsable expiry counts as
// expired: validation refuses it).
func (u NetworkUser) ExpiredAt(now time.Time) bool {
	if u.Expires == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339, u.Expires)
	return err != nil || !now.Before(t)
}

// DirectoryUsers returns the directory users admitted for service by groups at now.
func (c *Config) DirectoryUsers(service string, groups []string, now time.Time) []NetworkUser {
	if c == nil || c.Identity == nil || len(groups) == 0 {
		return nil
	}
	var out []NetworkUser
	for _, u := range c.Identity.Users {
		if u.Admitted(service, groups, now) {
			out = append(out, u)
		}
	}
	return out
}
