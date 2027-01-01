// Package pppoesrv is the agent side of the PPPoE server (DP-17, ADR-0092): the RADIUS server
// pppd authenticates against, the addresses it hands out, and the live sessions.
//
// pppoe-server runs on the control tap in the data-plane namespace and starts one pppd per
// client. pppd asks the agent over RADIUS (127.0.0.1 in that namespace) whether the user may
// dial in and which address they get; the agent checks the network user directory (ADR-0091).
// Once IPCP completes, pppd's ip-up hook writes the session to <Dir>/<ppp interface>.session;
// the agent reads it, and the VPP renderer registers the session so VPP carries its traffic.
// Users who lose their right to a session are cut off: the agent ends their pppd.
package pppoesrv

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gencore/ngfw/agent/internal/netns"
	"github.com/gencore/ngfw/agent/internal/pppoe"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// Defaults.
const (
	DefaultDir = "/run/gencore/pppoe-server"
	// AuthPort and AcctPort are where pppd's radius plugin sends its requests (127.0.0.1).
	AuthPort = 18120
	AcctPort = 18130
	// holdFor keeps an address given in an Access-Accept from another user until the session
	// is up.
	holdFor = 60 * time.Second
)

// Session is a live PPPoE server session.
type Session struct {
	// Interface is pppd's interface in the data-plane namespace (ppp0, ppp1, ...).
	Interface string     `json:"interface"`
	User      string     `json:"user"`
	MAC       string     `json:"mac"`
	Address   netip.Addr `json:"address"`
	// Profile is the user's profile now: another one when over quota (ADR-0093 §3).
	Profile string    `json:"profile"`
	ID      uint16    `json:"session_id"`
	Since   time.Time `json:"since"`
	// Notice is why the session is in notice mode (ADR-0093 §4): expired, quota-daily,
	// quota-monthly; empty: normal service.
	Notice string `json:"notice,omitempty"`

	device  string
	ifindex int
	pid     int
}

type hold struct {
	user  string
	until time.Time
}

// Options configure the service. Config and Secret are required.
type Options struct {
	Config func() *appconfig.Config
	Secret func(ref string) (string, error)
	// Netns is the data-plane namespace (e.g. /run/netns/dataplane), where RADIUS listens.
	Netns string
	Dir   string
	Probe pppoe.Probe
	Alive func(pid int) bool
	Kill  func(pid int) error
	Now   func() time.Time
	Log   *slog.Logger
	// SecretFile keeps the RADIUS secret across agent restarts (a new secret would re-render
	// pppd's files and restart the server, ending every session). Empty: a secret per start.
	SecretFile string
	// StateDir keeps usage and accounting records (ADR-0093); empty: in memory only.
	StateDir string
	// Counters returns the byte counters of the sessions' VPP interfaces, by PPPoE session ID;
	// nil: no usage is counted.
	Counters func() map[uint16]Counters
	// Notify reports subscriber events to the operator (quota reached, notice mode).
	Notify func(line string)
	// OnRecord is called with every accounting record (the login history, ADR-0183); it must
	// not block or call back.
	OnRecord func(Record)
}

// Service holds the server's state.
type Service struct {
	Options

	secret []byte

	mu       sync.Mutex
	sessions map[string]Session
	version  uint64
	held     map[netip.Addr]hold
	last     map[string]netip.Addr // a user's last address, to give it again
	granted  map[string]string     // user → fingerprint of the password they were admitted with
	errs     map[string]string
	// mode is what a user's last login was given: "" (service) or the notice reason; their
	// session must be redialled when what they should have differs.
	mode map[string]string
	// causes are why the agent ended a pppd (by PID), for the stop records.
	causes map[int]string

	usage    map[string]*Usage // by lower-case user
	acct     map[string]*sessionAcct
	counted  bool // the first count after start takes the counters as they are
	saved    time.Time
	standing map[string]string // a user's last reported standing, for notifications
	loc      *time.Location
	locName  string
	acctQ    chan acctRequest
	notice   noticeState
}

// New returns a service with a fresh RADIUS secret.
func New(o Options) *Service {
	sv := &Service{Options: o}
	// The secret is the hex text: what the servers file gives pppd's radius plugin.
	sv.secret = []byte(hex.EncodeToString(loadSecret(o.SecretFile)))
	if sv.Dir == "" {
		sv.Dir = DefaultDir
	}
	if sv.Alive == nil {
		sv.Alive = func(pid int) bool {
			err := syscall.Kill(pid, 0)
			return err == nil || errors.Is(err, syscall.EPERM)
		}
	}
	if sv.Kill == nil {
		sv.Kill = func(pid int) error { return syscall.Kill(pid, syscall.SIGTERM) }
	}
	if sv.Now == nil {
		sv.Now = time.Now
	}
	if sv.Log == nil {
		sv.Log = slog.Default()
	}
	sv.sessions, sv.held, sv.last, sv.granted = map[string]Session{}, map[netip.Addr]hold{}, map[string]netip.Addr{}, map[string]string{}
	sv.mode, sv.causes, sv.acct, sv.standing = map[string]string{}, map[int]string{}, map[string]*sessionAcct{}, map[string]string{}
	sv.usage = sv.loadUsage()
	sv.acctQ = make(chan acctRequest, 1024)
	return sv
}

// loadSecret reads the secret kept in path, or makes and keeps a new one.
func loadSecret(path string) []byte {
	if path != "" {
		if b, err := os.ReadFile(path); err == nil {
			if s, err := hex.DecodeString(strings.TrimSpace(string(b))); err == nil && len(s) == 16 {
				return s
			}
		}
	}
	s := make([]byte, 16)
	_, _ = rand.Read(s)
	if path != "" {
		_ = os.MkdirAll(filepath.Dir(path), 0o700)
		_ = os.WriteFile(path, []byte(hex.EncodeToString(s)+"\n"), 0o600)
	}
	return s
}

// RadiusSecret is the shared secret pppd's radius plugin uses (rendered into its servers file).
func (s *Service) RadiusSecret() string { return string(s.secret) }

// server returns the enabled PPPoE server of the running configuration.
func (s *Service) server() (*appconfig.Config, *appconfig.PPPoEServer) {
	cfg := s.Config()
	if cfg == nil || cfg.Network.PPPoEServer == nil || cfg.Network.PPPoEServer.Disabled {
		return cfg, nil
	}
	return cfg, cfg.Network.PPPoEServer
}

// member returns the directory user name, if they may use the PPPoE server at all: enabled,
// allowed PPPoE and in an admitted group. Expiry is not checked here: an expired user gets
// notice mode, or is refused, by their standing (ADR-0093 §4).
func member(cfg *appconfig.Config, srv *appconfig.PPPoEServer, name string) (appconfig.NetworkUser, bool) {
	if cfg == nil || cfg.Identity == nil {
		return appconfig.NetworkUser{}, false
	}
	for _, u := range cfg.Identity.Users {
		// The zero time: Admitted's expiry check never fires.
		if strings.EqualFold(u.Name, name) && u.Admitted(appconfig.ServicePPPoE, srv.DirectoryGroups, time.Time{}) {
			return u, true
		}
	}
	return appconfig.NetworkUser{}, false
}

func fingerprint(pw string) string {
	h := sha256.Sum256([]byte(pw))
	return hex.EncodeToString(h[:8])
}

// ---- RADIUS

// Serve answers pppd's RADIUS requests on 127.0.0.1 in the data-plane namespace until ctx ends.
func (s *Service) Serve(ctx context.Context) error {
	var conns []*net.UDPConn
	err := func() error {
		for _, port := range []int{AuthPort, AcctPort} {
			c, err := netns.ListenUDPNetwork(ctx, s.Netns, "udp4", "127.0.0.1:"+strconv.Itoa(port))
			if err != nil {
				return err
			}
			conns = append(conns, c)
		}
		return nil
	}()
	if err != nil {
		for _, c := range conns {
			_ = c.Close()
		}
		return fmt.Errorf("pppoe server radius: %w", err)
	}
	var wg sync.WaitGroup
	for _, c := range conns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 4096)
			for {
				n, from, err := c.ReadFromUDP(buf)
				if err != nil {
					return
				}
				if out := s.Handle(buf[:n]); out != nil {
					_, _ = c.WriteToUDP(out, from)
				}
			}
		}()
	}
	<-ctx.Done()
	for _, c := range conns {
		_ = c.Close()
	}
	wg.Wait()
	return nil
}

// Handle answers one RADIUS request; nil drops it.
func (s *Service) Handle(b []byte) []byte {
	req, err := parse(b)
	if err != nil {
		return nil
	}
	switch req.code {
	case codeAccessRequest:
		return s.access(req).reply(req, s.secret)
	case codeAccountingRequest:
		if !s.validAcct(b) {
			return nil
		}
		// Byte counts come from VPP (the data bypasses pppd); pppd only needs the answer.
		return (&packet{code: codeAccountingResponse}).reply(req, s.secret)
	}
	return nil
}

// validAcct checks an Accounting-Request's authenticator (RFC 2866 §3).
func (s *Service) validAcct(b []byte) bool {
	n := int(binary.BigEndian.Uint16(b[2:4]))
	c := slices.Clone(b[:n])
	got := slices.Clone(c[4:20])
	clear(c[4:20])
	return subtle.ConstantTimeCompare(got, (&packet{}).sign(c, s.secret)) == 1
}

func (p *packet) sign(b, secret []byte) []byte {
	h := md5New()
	h.Write(b)
	h.Write(secret)
	return h.Sum(nil)
}

// access decides an Access-Request.
func (s *Service) access(req *packet) *packet {
	now := s.Now()
	name, _ := req.get(0, attrUserName)
	mac, _ := req.get(0, attrCallingStationID)
	user := string(name)
	reject := func(reason string) *packet {
		s.Log.Info("PPPoE login refused", "user", user, "mac", string(mac), "reason", reason)
		p := &packet{code: codeAccessReject}
		p.add(attrReplyMessage, []byte("authentication failed"))
		if _, ok := req.get(vendorMicrosoft, msCHAP2Response); ok {
			p.addVendor(vendorMicrosoft, msCHAPError, []byte("\x00E=691 R=0 V=3"))
		}
		return p
	}
	cfg, srv := s.server()
	if srv == nil {
		return reject("no PPPoE server configured")
	}
	u, ok := member(cfg, srv, user)
	if !ok {
		return reject("not an admitted network user")
	}
	pw, err := s.Secret(u.Password)
	if err != nil {
		return reject("password not set")
	}
	allow := func(m string) bool { return slices.Contains(srv.AuthMethods(), m) }
	accept := &packet{code: codeAccessAccept}
	switch {
	case hasAttr(req, 0, attrUserPassword):
		enc, _ := req.get(0, attrUserPassword)
		got, ok := papPassword(enc, req.auth, s.secret)
		if !allow(appconfig.PPPoEAuthPAP) || !ok || subtle.ConstantTimeCompare([]byte(got), []byte(pw)) != 1 {
			return reject("wrong password (PAP)")
		}
	case hasAttr(req, 0, attrCHAPPassword):
		if !allow(appconfig.PPPoEAuthCHAP) || !checkCHAP(req, pw) {
			return reject("wrong password (CHAP)")
		}
	case hasAttr(req, vendorMicrosoft, msCHAP2Response):
		challenge, _ := req.get(vendorMicrosoft, msCHAPChallenge)
		resp, _ := req.get(vendorMicrosoft, msCHAP2Response)
		ok, good := verifyMSCHAPv2(challenge, resp, user, pw)
		if !allow(appconfig.PPPoEAuthMSCHAPv2) || !good {
			return reject("wrong password (MS-CHAPv2)")
		}
		accept.addVendor(vendorMicrosoft, msCHAP2Success, ok)
	default:
		return reject("unsupported authentication method")
	}
	profile, ok := srv.Profile(u)
	if !ok {
		return reject("no profile")
	}
	s.mu.Lock()
	st := s.standingOf(cfg, srv, u, now)
	notice := ""
	if st.notice != "" {
		if srv.NoticeAddress == "" {
			s.mu.Unlock()
			return reject(noticeText[st.notice])
		}
		notice = st.notice
	}
	addr, err := s.allocate(cfg, u, profile, now)
	if err == nil {
		key := strings.ToLower(u.Name)
		s.held[addr] = hold{user: key, until: now.Add(holdFor)}
		s.last[key] = addr
		s.granted[key] = fingerprint(pw)
		s.mode[key] = notice
	}
	timeout := st.timeLeft
	s.mu.Unlock()
	if err != nil {
		return reject(err.Error())
	}
	accept.addAddr(attrFramedIPAddress, addr)
	dns := profile.DNS
	if len(dns) == 0 {
		dns = []string{srv.Address}
	}
	if notice != "" {
		dns = []string{srv.NoticeAddress} // every name leads to the notice page (ADR-0093 §4)
	}
	for k, d := range dns {
		if a, err := netip.ParseAddr(d); err == nil && a.Is4() && k < 2 {
			b := a.As4()
			accept.addVendor(vendorMicrosoft, []byte{msPrimaryDNSServer, msSecondaryDNSServer}[k], b[:])
		}
	}
	// The session ends by itself when the user expires or their time quota runs out; the
	// agent's checks remain the authority (ADR-0093 §8).
	if notice == "" {
		if u.Expires != "" {
			if t, err := time.Parse(time.RFC3339, u.Expires); err == nil && (timeout == 0 || t.Sub(now) < timeout) {
				timeout = t.Sub(now)
			}
		}
		if timeout > 0 {
			accept.addUint32(attrSessionTimeout, uint32(max(1, timeout/time.Second)))
		}
	}
	s.Log.Info("PPPoE login", "user", u.Name, "mac", string(mac), "address", addr, "profile", st.profile.Name, "notice", notice)
	return accept
}

func hasAttr(p *packet, vendor uint32, typ byte) bool {
	_, ok := p.get(vendor, typ)
	return ok
}

// ---- addresses

// allocate picks the user's address: their static one, else the address they had last, else
// the first free one from a point their name hashes to, so a user tends to keep their address.
// s.mu is held.
func (s *Service) allocate(cfg *appconfig.Config, u appconfig.NetworkUser, profile appconfig.PPPoEProfile, now time.Time) (netip.Addr, error) {
	key := strings.ToLower(u.Name)
	used := map[netip.Addr]bool{}
	for _, x := range cfg.Identity.Users {
		if a, err := netip.ParseAddr(x.PPPoEAddress); err == nil && !strings.EqualFold(x.Name, u.Name) {
			used[a] = true
		}
	}
	for _, x := range s.sessions {
		if !strings.EqualFold(x.User, u.Name) {
			used[x.Address] = true
		}
	}
	for a, h := range s.held {
		if now.After(h.until) {
			delete(s.held, a)
		} else if h.user != key {
			used[a] = true
		}
	}
	if u.PPPoEAddress != "" {
		a, err := netip.ParseAddr(u.PPPoEAddress)
		if err != nil {
			return netip.Addr{}, fmt.Errorf("static address %q", u.PPPoEAddress)
		}
		if used[a] {
			return netip.Addr{}, fmt.Errorf("static address %s is in use", a)
		}
		return a, nil
	}
	pool, err := netip.ParsePrefix(profile.Pool)
	if err != nil || !pool.Addr().Is4() {
		return netip.Addr{}, fmt.Errorf("profile %s: pool %q", profile.Name, profile.Pool)
	}
	pool = pool.Masked()
	if a, ok := s.last[key]; ok && appconfig.PoolUsable(pool, a) && !used[a] {
		return a, nil
	}
	size := uint32(1)<<(32-pool.Bits()) - 2 // without the network and broadcast addresses
	base := binary.BigEndian.Uint32(pool.Addr().AsSlice()) + 1
	h := fnv.New32a()
	h.Write([]byte(key))
	start := h.Sum32() % size
	for i := uint32(0); i < size; i++ {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], base+(start+i)%size)
		if a := netip.AddrFrom4(b); !used[a] {
			return a, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("profile %s: pool %s is exhausted", profile.Name, pool)
}

// ---- sessions

// parseSession reads a session file written by the server's ip-up hook (KEY=value lines).
func parseSession(name string, b []byte) (Session, error) {
	kv := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		if k, v, ok := strings.Cut(sc.Text(), "="); ok {
			kv[k] = v
		}
	}
	s := Session{Interface: name, User: kv["USER"], MAC: strings.ToLower(kv["MACREMOTE"]), device: kv["DEVICE"]}
	var err error
	if s.Address, err = netip.ParseAddr(kv["REMOTE"]); err != nil || !s.Address.Is4() {
		return s, fmt.Errorf("session %s: client address %q", name, kv["REMOTE"])
	}
	if len(s.MAC) != 17 || s.User == "" || s.device == "" {
		return s, fmt.Errorf("session %s: incomplete (user %q, mac %q)", name, s.User, s.MAC)
	}
	if s.ifindex, err = strconv.Atoi(kv["IFINDEX"]); err != nil || s.ifindex <= 0 {
		return s, fmt.Errorf("session %s: interface index %q", name, kv["IFINDEX"])
	}
	if s.pid, err = strconv.Atoi(kv["PID"]); err != nil || s.pid <= 0 {
		return s, fmt.Errorf("session %s: pppd pid %q", name, kv["PID"])
	}
	if t, err := strconv.ParseInt(kv["SINCE"], 10, 64); err == nil {
		s.Since = time.Unix(t, 0).UTC()
	}
	return s, nil
}

// Refresh re-reads the session files, ends the sessions of users who may no longer have one,
// and reports whether the live sessions changed.
func (s *Service) Refresh() bool {
	now := s.Now()
	cfg, srv := s.server()
	var counters map[uint16]Counters
	if s.Counters != nil {
		counters = s.Counters()
	}
	files, _ := filepath.Glob(filepath.Join(s.Dir, "*.session"))
	var found []Session
	errs := map[string]string{}
	var proc []byte
	for _, f := range files {
		name := strings.TrimSuffix(filepath.Base(f), ".session")
		b, err := os.ReadFile(f)
		if err != nil {
			continue // ended meanwhile
		}
		x, err := parseSession(name, b)
		if err != nil {
			errs[name] = err.Error()
			continue
		}
		if !s.Alive(x.pid) || s.Probe == nil || s.Probe.IfIndex(x.device) != x.ifindex {
			continue // pppd ended, or the control tap was re-created
		}
		if proc == nil {
			if proc, err = s.Probe.ProcNetPPPoE(); err != nil {
				errs[name] = err.Error()
				proc = []byte{}
			}
		}
		id, ok := pppoe.SessionID(proc, x.device, x.MAC)
		if !ok {
			continue
		}
		x.ID = id
		found = append(found, x)
	}
	// Newest first, so the older of two sessions of a user or an address is the one ended.
	sort.Slice(found, func(i, j int) bool {
		if !found[i].Since.Equal(found[j].Since) {
			return found[i].Since.After(found[j].Since)
		}
		return found[i].pid > found[j].pid
	})
	s.mu.Lock()
	defer s.mu.Unlock()
	next := map[string]Session{}
	byUser, byAddr := map[string]bool{}, map[netip.Addr]bool{}
	for _, x := range found {
		reason := ""
		if srv == nil {
			reason = "the PPPoE server is off"
		} else if r := s.revoked(cfg, srv, x, now); r != "" {
			reason = r
		} else if byUser[strings.ToLower(x.User)] {
			reason = "the user dialled in again"
		} else if byAddr[x.Address] {
			reason = "its address is in use by a newer session"
		}
		if reason != "" {
			s.end(x, reason, causeFor(reason))
			continue
		}
		if u, ok := member(cfg, srv, x.User); ok {
			st := s.standingOf(cfg, srv, u, now)
			x.Profile, x.Notice = st.profile.Name, s.mode[strings.ToLower(u.Name)]
		}
		byUser[strings.ToLower(x.User)], byAddr[x.Address] = true, true
		next[x.Interface] = x
		delete(s.held, x.Address)
	}
	s.errs = errs
	s.account(cfg, srv, next, counters, now)
	changed := !maps.EqualFunc(s.sessions, next, func(a, b Session) bool {
		return a.ID == b.ID && a.MAC == b.MAC && a.Address == b.Address && a.User == b.User && a.Profile == b.Profile && a.Notice == b.Notice
	})
	if changed {
		s.sessions = next
		s.version++
	}
	return changed
}

// revoked says why a session's user may no longer hold it ("" = they may).
func (s *Service) revoked(cfg *appconfig.Config, srv *appconfig.PPPoEServer, x Session, now time.Time) string {
	u, ok := member(cfg, srv, x.User)
	if !ok {
		return "the user is disabled, deleted or no longer admitted"
	}
	// The service the user should have now against what their login gave (ADR-0093 §4).
	key := strings.ToLower(u.Name)
	if want := s.standingOf(cfg, srv, u, now).notice; want != s.mode[key] {
		switch {
		case want != "" && srv.NoticeAddress == "":
			return noticeText[want]
		case want != "":
			return noticeText[want] + ": redial into notice mode"
		default:
			return "the reason for notice mode is gone: redial into service"
		}
	}
	if pw, err := s.Secret(u.Password); err != nil {
		return "the user has no password"
	} else if g, ok := s.granted[strings.ToLower(u.Name)]; ok && g != fingerprint(pw) {
		return "the user's password changed"
	} else if !ok {
		s.granted[strings.ToLower(u.Name)] = fingerprint(pw) // a session from before this agent started
	}
	p, ok := srv.Profile(u)
	if !ok {
		return "the user's profile is gone"
	}
	if u.PPPoEAddress != "" {
		if x.Address.String() != u.PPPoEAddress {
			return "the user's static address changed"
		}
		return ""
	}
	pool, err := netip.ParsePrefix(p.Pool)
	if err != nil || !appconfig.PoolUsable(pool, x.Address) {
		return "the address is outside the user's profile pool"
	}
	for _, o := range cfg.Identity.Users {
		if o.PPPoEAddress == x.Address.String() {
			return "the address is now another user's static address"
		}
	}
	return ""
}

// Sessions returns the live sessions, by ppp interface.
func (s *Service) Sessions() map[string]Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	return maps.Clone(s.sessions)
}

// Version changes whenever the live sessions do.
func (s *Service) Version() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.version
}

// Errors are the session files that could not be read.
func (s *Service) Errors() map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return maps.Clone(s.errs)
}

// ErrNoSession is returned by Disconnect for a session that is not live.
var ErrNoSession = errors.New("no such PPPoE session")

// Disconnect ends a live session (by ppp interface); the user may dial in again.
func (s *Service) Disconnect(iface string) error {
	s.mu.Lock()
	x, ok := s.sessions[iface]
	s.mu.Unlock()
	if !ok {
		return ErrNoSession
	}
	s.Log.Info("disconnecting PPPoE session", "user", x.User, "address", x.Address)
	s.mu.Lock()
	s.causes[x.pid] = causeAdmin
	s.mu.Unlock()
	return s.Kill(x.pid)
}
