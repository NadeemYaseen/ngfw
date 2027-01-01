package pppoesrv

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// Quotas, usage and the standing of a user (DP-21, ADR-0093).

// Counters are a session interface's byte counters in VPP: In from the subscriber (rx), Out to
// them (tx).
type Counters struct{ In, Out uint64 }

// Usage is a user's traffic and online time in the current day and month (the appliance's time
// zone). A megabyte is 10^6 bytes, as ISPs count.
type Usage struct {
	Day          string `json:"day"`
	DayBytes     uint64 `json:"day_bytes"`
	DaySeconds   uint64 `json:"day_seconds"`
	Month        string `json:"month"`
	MonthBytes   uint64 `json:"month_bytes"`
	MonthSeconds uint64 `json:"month_seconds"`
}

// Notice reasons.
const (
	NoticeExpired      = "expired"
	NoticeQuotaDaily   = "quota-daily"
	NoticeQuotaMonthly = "quota-monthly"
)

var noticeText = map[string]string{
	NoticeExpired:      "the account expired",
	NoticeQuotaDaily:   "the daily quota is used up",
	NoticeQuotaMonthly: "the monthly quota is used up",
}

// Stop causes of accounting records (and their RFC 2866 Acct-Terminate-Cause).
const (
	causeClient    = "user-request" // pppd ended without the agent: PADT, LCP terminate or echo timeout
	causeAdmin     = "admin-reset"
	causeRevoked   = "revoked"
	causeQuota     = "quota"
	causeExpired   = "expired"
	causeNotice    = "notice-change"
	causeDuplicate = "duplicate"
	causeServer    = "server-stop"
)

// causeFor maps the reason the agent ends a session to its stop cause.
func causeFor(reason string) string {
	switch {
	case strings.Contains(reason, "expired"):
		return causeExpired
	case strings.Contains(reason, "quota"):
		return causeQuota
	case strings.Contains(reason, "redial"):
		return causeNotice
	case strings.Contains(reason, "server is off"):
		return causeServer
	case strings.Contains(reason, "dialled in again"), strings.Contains(reason, "in use by a newer"):
		return causeDuplicate
	}
	return causeRevoked
}

// standing is what a user should have now.
type standing struct {
	// profile is the profile in force: the user's, or its over-quota profile.
	profile appconfig.PPPoEProfile
	// notice is why the user gets notice mode (or is refused without a notice address).
	notice string
	// quota is the quota reached ("" none), also when the user moved to a slower profile.
	quota string
	// timeLeft is the online time left before a time quota blocks the user (0: no limit).
	timeLeft time.Duration
}

// standingOf decides a member's standing. s.mu is held.
func (s *Service) standingOf(cfg *appconfig.Config, srv *appconfig.PPPoEServer, u appconfig.NetworkUser, now time.Time) standing {
	base, _ := srv.Profile(u)
	st := standing{profile: base}
	if u.ExpiredAt(now) {
		st.notice = NoticeExpired
		return st
	}
	q := base.Quota
	if !q.Limited() {
		return st
	}
	use := s.usageOf(cfg, u.Name, now)
	const mb = 1_000_000
	switch {
	case q.DailyMB > 0 && use.DayBytes >= q.DailyMB*mb, q.DailyMinutes > 0 && use.DaySeconds >= uint64(q.DailyMinutes)*60:
		st.quota = NoticeQuotaDaily
	case q.MonthlyMB > 0 && use.MonthBytes >= q.MonthlyMB*mb, q.MonthlyMinutes > 0 && use.MonthSeconds >= uint64(q.MonthlyMinutes)*60:
		st.quota = NoticeQuotaMonthly
	}
	if st.quota == "" {
		// Not reached: without a profile to move to, the session ends when a time quota runs
		// out. Both are below their limit here, so what is left is positive.
		if base.OverQuotaProfile == "" {
			if q.DailyMinutes > 0 {
				st.timeLeft = time.Duration(uint64(q.DailyMinutes)*60-use.DaySeconds) * time.Second
			}
			if q.MonthlyMinutes > 0 {
				if m := time.Duration(uint64(q.MonthlyMinutes)*60-use.MonthSeconds) * time.Second; st.timeLeft == 0 || m < st.timeLeft {
					st.timeLeft = m
				}
			}
		}
		return st
	}
	for _, p := range srv.Profiles {
		if base.OverQuotaProfile != "" && p.Name == base.OverQuotaProfile {
			st.profile = p
			return st
		}
	}
	st.notice = st.quota
	return st
}

// location is the appliance's time zone.
func (s *Service) location(cfg *appconfig.Config) *time.Location {
	name := "UTC"
	if cfg != nil && cfg.System.Timezone != "" {
		name = cfg.System.Timezone
	}
	if s.loc == nil || s.locName != name {
		loc, err := time.LoadLocation(name)
		if err != nil {
			loc = time.UTC
		}
		s.loc, s.locName = loc, name
	}
	return s.loc
}

// usageOf returns a user's usage, rolled over to now's day and month. s.mu is held.
func (s *Service) usageOf(cfg *appconfig.Config, user string, now time.Time) *Usage {
	key := strings.ToLower(user)
	u := s.usage[key]
	if u == nil {
		u = &Usage{}
		s.usage[key] = u
	}
	t := now.In(s.location(cfg))
	if d := t.Format("2006-01-02"); u.Day != d {
		u.Day, u.DayBytes, u.DaySeconds = d, 0, 0
	}
	if m := t.Format("2006-01"); u.Month != m {
		u.Month, u.MonthBytes, u.MonthSeconds = m, 0, 0
	}
	return u
}

// sessionAcct is the accounting of one live session.
type sessionAcct struct {
	s            Session
	id           string // Acct-Session-Id
	seen         Counters
	in, out      uint64
	last         time.Time
	lastInterim  time.Time
	haveCounters bool
}

func acctKey(x Session) string { return fmt.Sprintf("%s/%d/%d", x.Interface, x.ID, x.pid) }

// account counts the live sessions' traffic and time, writes their accounting records and
// reports quota changes. s.mu is held.
func (s *Service) account(cfg *appconfig.Config, srv *appconfig.PPPoEServer, live map[string]Session, counters map[uint16]Counters, now time.Time) {
	first := !s.counted
	if counters != nil {
		s.counted = true
	}
	interim := 5 * time.Minute
	if srv != nil {
		interim = srv.Interim()
	}
	ended := false
	seen := map[string]bool{}
	for _, x := range live {
		key := acctKey(x)
		seen[key] = true
		a := s.acct[key]
		if a == nil {
			since := x.Since
			if since.IsZero() || since.After(now) {
				since = now
			}
			a = &sessionAcct{s: x, id: sessionID(x.ID, since), last: now, lastInterim: now}
			if c, ok := counters[x.ID]; ok && first {
				a.seen, a.haveCounters = c, true // traffic from before this agent started was counted by it
			}
			s.acct[key] = a
			s.record(cfg, a, "start", "", now)
		}
		a.s.Profile, a.s.Notice = x.Profile, x.Notice
		use := s.usageOf(cfg, x.User, now)
		if c, ok := counters[x.ID]; ok {
			dIn, dOut := c.In, c.Out
			if a.haveCounters && c.In >= a.seen.In && c.Out >= a.seen.Out {
				dIn, dOut = c.In-a.seen.In, c.Out-a.seen.Out
			}
			a.seen, a.haveCounters = c, true
			a.in, a.out = a.in+dIn, a.out+dOut
			if x.Notice == "" { // notice mode reaches only the appliance: not service
				use.DayBytes += dIn + dOut
				use.MonthBytes += dIn + dOut
			}
		}
		if dt := now.Sub(a.last); dt > 0 {
			if x.Notice == "" {
				use.DaySeconds += uint64(dt / time.Second)
				use.MonthSeconds += uint64(dt / time.Second)
			}
			a.last = a.last.Add(dt / time.Second * time.Second)
		}
		if now.Sub(a.lastInterim) >= interim {
			s.record(cfg, a, "interim", "", now)
			a.lastInterim = now
		}
		// The profile in force follows the usage just counted (ADR-0093 §3).
		if srv != nil {
			if u, ok := member(cfg, srv, x.User); ok {
				st := s.standingOf(cfg, srv, u, now)
				x.Profile = st.profile.Name
				live[x.Interface] = x
				a.s.Profile = x.Profile
				s.reportStanding(u.Name, st, srv)
			}
		}
	}
	for key, a := range s.acct {
		if seen[key] {
			continue
		}
		cause := s.causes[a.s.pid]
		if cause == "" {
			cause = causeClient
		}
		delete(s.causes, a.s.pid)
		s.record(cfg, a, "stop", cause, now)
		delete(s.acct, key)
		ended = true
	}
	if ended || now.Sub(s.saved) >= time.Minute {
		s.saveUsage()
		s.saved = now
	}
}

// reportStanding tells the operator when a user reaches a quota or enters notice mode, once per
// change. s.mu is held.
func (s *Service) reportStanding(user string, st standing, srv *appconfig.PPPoEServer) {
	key := strings.ToLower(user)
	tag, line := "", ""
	switch {
	case st.notice != "" && srv.NoticeAddress != "":
		tag, line = "notice:"+st.notice, fmt.Sprintf("user %q: %s; in notice mode", user, noticeText[st.notice])
	case st.notice != "":
		tag, line = "blocked:"+st.notice, fmt.Sprintf("user %q: %s; blocked", user, noticeText[st.notice])
	case st.quota != "":
		tag, line = "moved:"+st.profile.Name, fmt.Sprintf("user %q: %s; moved to profile %q", user, noticeText[st.quota], st.profile.Name)
	}
	if s.standing[key] == tag {
		return
	}
	s.standing[key] = tag
	if tag == "" {
		return
	}
	s.Log.Info("PPPoE subscriber standing", "user", user, "standing", tag)
	if s.Notify != nil {
		s.Notify(line)
	}
}

// end ends a session's pppd, recording why. s.mu is held.
func (s *Service) end(x Session, reason, cause string) {
	s.Log.Info("ending PPPoE session", "user", x.User, "address", x.Address, "reason", reason)
	s.causes[x.pid] = cause
	_ = s.Kill(x.pid)
}

// ---- persistence

func (s *Service) usageFile() string {
	if s.StateDir == "" {
		return ""
	}
	return filepath.Join(s.StateDir, "usage.json")
}

func (s *Service) loadUsage() map[string]*Usage {
	out := map[string]*Usage{}
	if f := s.usageFile(); f != "" {
		if b, err := os.ReadFile(f); err == nil {
			_ = json.Unmarshal(b, &out)
		}
	}
	return out
}

// saveUsage writes the usage atomically. s.mu is held.
func (s *Service) saveUsage() {
	f := s.usageFile()
	if f == "" {
		return
	}
	b, err := json.Marshal(s.usage)
	if err == nil {
		err = writeAtomic(f, b, 0o600)
	}
	if err != nil {
		s.Log.Warn("saving PPPoE usage", "err", err)
	}
}

func writeAtomic(path string, b []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// UserUsage is one user's usage against their profile's quota.
type UserUsage struct {
	User    string `json:"user"`
	Profile string `json:"profile"`
	// Current is the profile in force (another when over quota); Notice the notice reason.
	Current string                `json:"current"`
	Notice  string                `json:"notice,omitempty"`
	Online  bool                  `json:"online"`
	Quota   *appconfig.PPPoEQuota `json:"quota,omitempty"`
	Usage
}

// UsageReport is every member's usage (ADR-0093 §5).
func (s *Service) UsageReport() []UserUsage {
	now := s.Now()
	cfg, srv := s.server()
	if srv == nil {
		return []UserUsage{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	online := map[string]bool{}
	for _, x := range s.sessions {
		online[strings.ToLower(x.User)] = true
	}
	out := []UserUsage{}
	for _, u := range cfg.Identity.Users {
		if _, ok := member(cfg, srv, u.Name); !ok {
			continue
		}
		base, _ := srv.Profile(u)
		st := s.standingOf(cfg, srv, u, now)
		r := UserUsage{User: u.Name, Profile: base.Name, Current: st.profile.Name, Notice: st.notice, Online: online[strings.ToLower(u.Name)],
			Quota: base.Quota, Usage: *s.usageOf(cfg, u.Name, now)}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].User < out[j].User })
	return out
}

func sessionID(id uint16, since time.Time) string { return fmt.Sprintf("%04X%08X", id, since.Unix()) }

// SessionID is the accounting id of a session (Record.SessionID).
func SessionID(x Session) string { return sessionID(x.ID, x.Since) }
