package appconfig

import (
	"cmp"
	"fmt"
	"net"
	"net/mail"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // embed tz database so Timezone validation works on minimal images
	"unicode/utf8"

	"github.com/gencore/ngfw/pkg/mailer"
	"github.com/gencore/ngfw/pkg/policy"
	"github.com/gencore/ngfw/pkg/urlcat"
)

var (
	reHostname  = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	reIfName    = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_.-]{0,14}$`)
	reUser      = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	reSecretRef = regexp.MustCompile(`^secret://[a-zA-Z0-9_.-]{1,64}$`)
	feedNameRe  = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,64}$`)
	rePPPoEName = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{0,11}$`)
	// rePPPoEText is what pppd's option files can carry in a quoted word.
	rePPPoEText = regexp.MustCompile(`^[^"\\\x00-\x1f\x7f]{0,128}$`)
	// rePPPoEServerWord is a PPPoE server's service or access concentrator name.
	rePPPoEServerWord = regexp.MustCompile(`^[A-Za-z0-9._-]{0,64}$`)
	// rePPPoENotice is the notice page's message: printable, with line breaks.
	rePPPoENotice = regexp.MustCompile(`^[^\x00-\x09\x0b-\x1f\x7f]{0,500}$`)
	reName        = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,32}$`)
	reWANName     = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{0,31}$`)
	reDottedQuad  = regexp.MustCompile(`^(\d{1,3}\.){3}\d{1,3}$`)
)

// l3iface is any interface kind that can carry addresses.
type l3iface struct {
	kind string // interface | vlan | bond | bridge
	path string
	name string
	ip   *IPConfig
}

type validator struct {
	c        *Config
	problems Problems

	ifaces   map[string]l3iface // every named interface of any kind
	order    []string           // interface names in document order (deterministic reports)
	vrfs     map[string]bool
	members  map[string]string // interface name -> "bond:<name>" or "bridge:<name>"
	prefixes []connected
}

type connected struct {
	iface  string
	vrf    string
	prefix netip.Prefix
	path   string
}

// reBypassApp is an nDPI application ("YouTube"), master.application ("TLS.YouTube") or
// category ("cat:Streaming"); gdpi resolves the names when they are applied.
var reBypassApp = regexp.MustCompile(`^(cat:)?[A-Za-z0-9_][A-Za-z0-9_ -]{0,47}(\.[A-Za-z0-9_][A-Za-z0-9_ -]{0,47})?$`)

func (v *validator) err(path, code, format string, args ...any) {
	v.problems = append(v.problems, Problem{Path: path, Code: code, Message: fmt.Sprintf(format, args...), Severity: SeverityError})
}

func (v *validator) warn(path, code, format string, args ...any) {
	v.problems = append(v.problems, Problem{Path: path, Code: code, Message: fmt.Sprintf(format, args...), Severity: SeverityWarning})
}

// Validate performs semantic validation of c and returns every finding. Structural checks
// (types, enums, patterns) are the JSON Schema's job; Validate assumes a structurally sound
// document but is defensive about nil pointers and empty strings.
func Validate(c *Config) Problems {
	if c == nil {
		return Problems{{Path: "", Code: "doc.nil", Message: "configuration is empty", Severity: SeverityError}}
	}
	v := &validator{c: c, ifaces: map[string]l3iface{}, vrfs: map[string]bool{}, members: map[string]string{}}
	v.header()
	v.system()
	v.collectVRFs()
	v.collectInterfaces()
	v.collectTunnels()
	v.checkAddresses()
	v.staticRoutes()
	v.multiWAN()
	v.routing()
	v.dhcp()
	v.ipv6Clients()
	v.dhcp6()
	v.routerAdverts()
	v.lldp()
	v.dns()
	v.policy()
	v.vpn()
	v.security()
	v.ha()
	v.telemetry()
	v.identity()
	return v.problems
}

// identity checks the RADIUS accounting receiver (ADR-0050) and the user directory (ADR-0091).
func (v *validator) identity() {
	v.directory()
	v.accessControl()
	v.ldap()
	if v.c.Identity == nil || v.c.Identity.RADIUSAccounting == nil {
		return
	}
	r := v.c.Identity.RADIUSAccounting
	p := ptr("identity", "radius_accounting")
	if r.Port < 0 || r.Port > 65535 {
		v.err(p+"/port", "identity.port", "port %d is out of range", r.Port)
	}
	if len(r.Clients) == 0 {
		v.err(p+"/clients", "identity.clients", "RADIUS accounting needs at least one client")
	}
	for i, c := range r.Clients {
		cp := ptr("identity", "radius_accounting", "clients", i)
		if _, err := ParseAddrOrPrefix(c.Address); err != nil {
			v.err(cp+"/address", "identity.client_address", "%q is not an IP address or CIDR", c.Address)
		}
		if !strings.HasPrefix(c.Secret, "secret://") {
			v.err(cp+"/secret", "identity.client_secret", "the shared secret must be a secret:// reference (stored in the secret store)")
		}
	}
	if r.SessionTimeout != 0 && r.SessionTimeout.Std() < time.Minute {
		v.err(p+"/session_timeout", "identity.session_timeout", "session_timeout must be at least 1m")
	}
}

var (
	reNetUser  = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,64}$`)
	reNetGroup = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
)

// MaxNetworkUsers bounds the directory: every user is a secret and a line in each daemon's
// secrets (ADR-0091).
const MaxNetworkUsers = 10000

// directory checks identity.users and identity.groups (ADR-0091).
func (v *validator) directory() {
	if v.c.Identity == nil {
		return
	}
	groups := map[string]int{}
	for i, g := range v.c.Identity.Groups {
		gp := ptr("identity", "groups", i)
		if !reNetGroup.MatchString(g.Name) {
			v.err(gp+"/name", "identity.group_name", "invalid group name %q", g.Name)
		}
		if j, dup := groups[strings.ToLower(g.Name)]; dup {
			v.err(gp+"/name", "identity.group_duplicate", "group %q already defined at index %d", g.Name, j)
		}
		groups[strings.ToLower(g.Name)] = i
	}
	if n := len(v.c.Identity.Users); n > MaxNetworkUsers {
		v.err(ptr("identity", "users"), "identity.users_max", "at most %d network users (%d defined)", MaxNetworkUsers, n)
	}
	users := map[string]int{}
	for i, u := range v.c.Identity.Users {
		up := ptr("identity", "users", i)
		if !reNetUser.MatchString(u.Name) {
			v.err(up+"/name", "identity.user_name", "invalid user name %q", u.Name)
		}
		if j, dup := users[strings.ToLower(u.Name)]; dup {
			v.err(up+"/name", "identity.user_duplicate", "user %q already defined at index %d", u.Name, j)
		}
		users[strings.ToLower(u.Name)] = i
		if !reSecretRef.MatchString(u.Password) {
			v.err(up+"/password", "sys.secret_ref", "password must be a secret:// reference (set it with the secret API)")
		}
		for k, g := range u.Groups {
			if _, ok := groups[strings.ToLower(g)]; !ok {
				v.err(up+ptr("groups", k), "identity.user_group", "group %q is not in identity.groups", g)
			}
		}
		for k, s := range u.Services {
			switch s {
			case ServiceVPN, ServicePPPoE, ServicePortal:
			default:
				v.err(up+ptr("services", k), "identity.user_service", "service must be vpn, pppoe or portal, not %q", s)
			}
		}
		if u.Expires != "" {
			if _, err := time.Parse(time.RFC3339, u.Expires); err != nil {
				v.err(up+"/expires", "identity.user_expires", "expires must be an RFC 3339 time such as 2027-01-31T23:59:59Z")
			}
		}
	}
}

// pppoeServer checks network.pppoe_server and the users' PPPoE fields (DP-17, ADR-0092).
func (v *validator) pppoeServer() {
	s := v.c.Network.PPPoEServer
	var users []NetworkUser
	if v.c.Identity != nil {
		users = v.c.Identity.Users
	}
	if s == nil {
		for i, u := range users {
			if u.PPPoEProfile != "" || u.PPPoEAddress != "" {
				v.err(ptr("identity", "users", i, "pppoe_profile"), "identity.user_no_pppoe_server", "user %s has PPPoE settings but no PPPoE server is configured", u.Name)
			}
		}
		return
	}
	p := ptr("network", "pppoe_server")
	if !rePPPoEName.MatchString(s.Name) {
		v.err(p+"/name", "net.pppoe_name", "PPPoE server name %q is invalid (a letter, then up to 11 letters, digits, _ or -)", s.Name)
	}
	local, err := netip.ParseAddr(s.Address)
	if err != nil || !local.Is4() {
		v.err(p+"/address", "net.pppoe_server_address", "%q is not an IPv4 address", s.Address)
	}
	if s.MTU != 0 && (s.MTU < 1280 || s.MTU > PPPoEMTU) {
		v.err(p+"/mtu", "net.pppoe_mtu", "PPPoE MTU %d out of range 1280..%d", s.MTU, PPPoEMTU)
	}
	if s.MaxSessions < 0 || s.MaxSessions > 8000 {
		v.err(p+"/max_sessions", "net.pppoe_server_sessions", "max_sessions is 1..8000")
	}
	// pppoe-server takes them as command-line words.
	for _, f := range []struct{ field, val string }{{"service_name", s.ServiceName}, {"ac_name", s.ACName}} {
		if !rePPPoEServerWord.MatchString(f.val) {
			v.err(p+"/"+f.field, "net.pppoe_text", "%s is at most 64 letters, digits, '.', '_' or '-'", f.field)
		}
	}
	var notice netip.Addr
	if s.NoticeAddress != "" {
		a, err := netip.ParseAddr(s.NoticeAddress)
		switch {
		case err != nil || !a.Is4():
			v.err(p+"/notice_address", "net.pppoe_notice", "%q is not an IPv4 address", s.NoticeAddress)
		case s.NoticeAddress == s.Address:
			v.err(p+"/notice_address", "net.pppoe_notice", "the notice address must differ from the server's address")
		default:
			notice = a
		}
	}
	if !rePPPoENotice.MatchString(s.NoticeMessage) {
		v.err(p+"/notice_message", "net.pppoe_notice", "the notice message is at most 500 characters, without control characters other than line breaks")
	}
	if s.InterimMinutes < 0 || s.InterimMinutes > 60 {
		v.err(p+"/interim_minutes", "net.pppoe_interim", "interim_minutes is 1..60")
	}
	for k, a := range s.AccountingServers {
		ap := p + ptr("accounting_servers", k)
		if ip, err := netip.ParseAddr(a.Address); err != nil || ip.Zone() != "" {
			v.err(ap+"/address", "net.pppoe_acct_server", "%q is not an IP address", a.Address)
		}
		if a.Port < 0 || a.Port > 65535 {
			v.err(ap+"/port", "net.pppoe_acct_server", "port %d out of range", a.Port)
		}
		if !strings.HasPrefix(a.Secret, "secret://") {
			v.err(ap+"/secret", "net.pppoe_acct_server", "the secret must be a secret:// reference")
		}
	}
	if len(s.AccountingServers) > 2 {
		v.err(p+"/accounting_servers", "net.pppoe_acct_server", "at most 2 accounting servers")
	}
	for k, a := range s.Auth {
		switch a {
		case PPPoEAuthPAP, PPPoEAuthCHAP, PPPoEAuthMSCHAPv2:
		default:
			v.err(p+ptr("auth", k), "net.pppoe_auth", "authentication must be pap, chap or mschapv2, not %q", a)
		}
	}
	client := map[string]bool{}
	for _, c := range v.c.Network.PPPoE {
		client[c.Source] = true
	}
	seen := map[string]bool{}
	for k, n := range s.Interfaces {
		ip := p + ptr("interfaces", k)
		it, ok := v.ifaces[n]
		switch {
		case !ok:
			v.err(ip, "net.pppoe_server_if", "interface %q does not exist", n)
		case it.kind != "interface" && it.kind != "vlan" && it.kind != "bond":
			v.err(ip, "net.pppoe_server_if", "%q is a %s; the server runs on interfaces, VLANs and bonds", n, it.kind)
		case v.members[n] != "":
			v.err(ip, "net.pppoe_server_if", "%q is a member of %s", n, v.members[n])
		case it.ip.Management:
			v.err(ip, "net.pppoe_server_if", "%q is a management interface", n)
		case client[n]:
			v.err(ip, "net.pppoe_server_if", "%q carries the PPPoE client", n)
		case seen[n]:
			v.err(ip, "net.pppoe_server_if", "%q is listed twice", n)
		}
		seen[n] = true
	}
	if len(s.DirectoryGroups) == 0 {
		v.err(p+"/directory_groups", "net.pppoe_server_groups", "admit at least one network user group (* = all)")
	}
	v.directoryGroups(p, s.DirectoryGroups)
	if len(s.Profiles) == 0 {
		v.err(p+"/profiles", "net.pppoe_profiles", "add at least one profile")
	}
	pools := map[string]netip.Prefix{}
	for k, pr := range s.Profiles {
		pp := p + ptr("profiles", k)
		if !reNetGroup.MatchString(pr.Name) {
			v.err(pp+"/name", "net.pppoe_profile_name", "invalid profile name %q", pr.Name)
		}
		if _, dup := pools[pr.Name]; dup {
			v.err(pp+"/name", "net.pppoe_profile_duplicate", "profile %q is defined twice", pr.Name)
		}
		pool, err := netip.ParsePrefix(pr.Pool)
		switch {
		case err != nil || !pool.Addr().Is4():
			v.err(pp+"/pool", "net.pppoe_pool", "%q is not an IPv4 prefix", pr.Pool)
			continue
		case pool.Bits() < 16 || pool.Bits() > 30:
			v.err(pp+"/pool", "net.pppoe_pool", "a pool is a /16 to /30")
			continue
		}
		pool = pool.Masked()
		pools[pr.Name] = pool
		if local.IsValid() && pool.Contains(local) {
			v.err(pp+"/pool", "net.pppoe_pool", "the pool %s holds the server's address %s", pool, local)
		}
		for name, other := range pools {
			if name != pr.Name && other.Overlaps(pool) {
				v.err(pp+"/pool", "net.pppoe_pool_overlap", "the pool %s overlaps profile %s's %s", pool, name, other)
			}
		}
		for name, i := range v.ifaces {
			if i.ip == nil || name == s.Name {
				continue
			}
			for _, a := range i.ip.Addresses {
				if q, err := netip.ParsePrefix(a); err == nil && q.Masked().Overlaps(pool) {
					v.err(pp+"/pool", "net.pppoe_pool_overlap", "the pool %s overlaps %s on %s", pool, q.Masked(), name)
				}
			}
		}
		for j, d := range pr.DNS {
			if a, err := netip.ParseAddr(d); err != nil || !a.Is4() {
				v.err(pp+ptr("dns", j), "net.pppoe_dns", "%q is not an IPv4 address", d)
			}
		}
		if len(pr.DNS) > 2 {
			v.err(pp+"/dns", "net.pppoe_dns", "at most 2 DNS servers")
		}
		if notice.IsValid() && pool.Contains(notice) {
			v.err(pp+"/pool", "net.pppoe_pool", "the pool %s holds the notice address %s", pool, notice)
		}
		// Without DNS of its own the profile's users ask the server address, which the
		// resolver answers only on its listen interfaces.
		if r := v.c.Network.DNS.Resolver; len(pr.DNS) == 0 && (r == nil || !slices.Contains(r.ListenInterfaces, s.Name)) {
			v.warn(pp+"/dns", "net.pppoe_dns_unserved", "users of profile %q get %s as DNS, but the DNS resolver does not listen on %q: add it to network.dns.resolver.listen_interfaces or give the profile DNS servers", pr.Name, s.Address, s.Name)
		}
	}
	// Quotas and the profile a user moves to when one is reached (ADR-0093 §1).
	for k, pr := range s.Profiles {
		if pr.OverQuotaProfile == "" {
			continue
		}
		pp := p + ptr("profiles", k)
		switch _, ok := pools[pr.OverQuotaProfile]; {
		case !ok:
			v.err(pp+"/over_quota_profile", "net.pppoe_over_quota", "profile %q is not defined", pr.OverQuotaProfile)
		case pr.OverQuotaProfile == pr.Name:
			v.err(pp+"/over_quota_profile", "net.pppoe_over_quota", "a profile cannot be its own over-quota profile")
		case !pr.Quota.Limited():
			v.err(pp+"/over_quota_profile", "net.pppoe_over_quota", "profile %q has no quota to reach", pr.Name)
		}
	}
	if _, ok := pools[s.DefaultProfile]; !ok {
		v.err(p+"/default_profile", "net.pppoe_default_profile", "profile %q is not defined", s.DefaultProfile)
	}
	statics := map[netip.Addr]string{}
	for i, u := range users {
		up := ptr("identity", "users", i)
		profile := s.DefaultProfile
		if u.PPPoEProfile != "" {
			profile = u.PPPoEProfile
			if _, ok := pools[profile]; !ok {
				v.err(up+"/pppoe_profile", "identity.user_pppoe_profile", "user %s: PPPoE profile %q is not defined", u.Name, profile)
				continue
			}
		}
		if u.PPPoEAddress == "" {
			continue
		}
		a, err := netip.ParseAddr(u.PPPoEAddress)
		if err != nil || !a.Is4() {
			v.err(up+"/pppoe_address", "identity.user_pppoe_address", "user %s: %q is not an IPv4 address", u.Name, u.PPPoEAddress)
			continue
		}
		if pool, ok := pools[profile]; ok && !PoolUsable(pool, a) {
			v.err(up+"/pppoe_address", "identity.user_pppoe_address", "user %s: %s is not a usable address of profile %s's pool %s", u.Name, a, profile, pool)
		}
		if other, dup := statics[a]; dup {
			v.err(up+"/pppoe_address", "identity.user_pppoe_address", "user %s: %s is already %s's address", u.Name, a, other)
		}
		statics[a] = u.Name
	}
}

// PoolUsable says whether a is an address a PPPoE pool gives out: inside the pool, not its
// network or broadcast address (clients mistake them).
func PoolUsable(pool netip.Prefix, a netip.Addr) bool {
	pool = pool.Masked()
	if !pool.Contains(a) || a == pool.Addr() {
		return false
	}
	return a != lastAddr(pool)
}

// lastAddr is the highest address of an IPv4 prefix.
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	n := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	n |= ^uint32(0) >> p.Bits()
	return netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
}

// reLDAPAttr is an LDAP attribute name (RFC 4512 descr).
var reLDAPAttr = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,63}$`)

// ldap checks identity.ldap (ADR-0152).
func (v *validator) ldap() {
	if v.c.Identity == nil || v.c.Identity.LDAP == nil {
		return
	}
	l := v.c.Identity.LDAP
	p := ptr("identity", "ldap")
	if len(l.Servers) == 0 || len(l.Servers) > 4 {
		v.err(p+"/servers", "identity.ldap_servers", "give one to four servers")
	}
	for i, s := range l.Servers {
		u, err := url.Parse(s)
		switch {
		case err != nil || u.Host == "" || u.Hostname() == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.User != nil:
			v.err(p+ptr("servers", i), "identity.ldap_url", "%q is not an ldaps:// or ldap:// URL of a server", s)
		case u.Scheme == "ldap" && !l.StartTLS:
			v.err(p+ptr("servers", i), "identity.ldap_plain", "plain LDAP sends the bind password in clear: use ldaps:// or start_tls")
		case u.Scheme == "ldaps" && l.StartTLS:
			v.err(p+ptr("servers", i), "identity.ldap_starttls", "start_tls is for ldap:// servers; ldaps:// is TLS already")
		case u.Scheme != "ldap" && u.Scheme != "ldaps":
			v.err(p+ptr("servers", i), "identity.ldap_url", "%q is not an ldaps:// or ldap:// URL", s)
		}
	}
	if l.CA != "" && !strings.Contains(l.CA, "-----BEGIN CERTIFICATE-----") {
		v.err(p+"/ca", "identity.ldap_ca", "ca must be PEM certificates")
	}
	for _, f := range []struct{ name, dn string }{{"bind_dn", l.BindDN}, {"base_dn", l.BaseDN}} {
		if !strings.Contains(f.dn, "=") || len(f.dn) > 1024 || strings.ContainsAny(f.dn, "\x00\r\n") {
			v.err(p+"/"+f.name, "identity.ldap_dn", "%s %q is not a DN", f.name, f.dn)
		}
	}
	if !reSecretRef.MatchString(l.BindPassword) {
		v.err(p+"/bind_password", "sys.secret_ref", "bind_password must be a secret:// reference (set it with the secret API)")
	}
	if l.UserAttribute != "" && !reLDAPAttr.MatchString(l.UserAttribute) {
		v.err(p+"/user_attribute", "identity.ldap_attribute", "%q is not an attribute name", l.UserAttribute)
	}
	if f := l.UserFilter; f != "" && (!strings.HasPrefix(f, "(") || !strings.HasSuffix(f, ")") || strings.Count(f, "(") != strings.Count(f, ")") || len(f) > 1024) {
		v.err(p+"/user_filter", "identity.ldap_filter", "%q is not an LDAP filter in parentheses", f)
	}
	if l.Refresh != 0 && (l.Refresh.Std() < time.Minute || l.Refresh.Std() > 24*time.Hour) {
		v.err(p+"/refresh", "identity.ldap_refresh", "refresh must be from 1m to 24h")
	}
}

// ldapGroups reports whether group names may be LDAP groups (identity.ldap is set, ADR-0152).
func (v *validator) ldapGroups() bool { return v.c.Identity != nil && v.c.Identity.LDAP != nil }

// directoryGroups checks a consumer's directory_groups (ADR-0091): "*" or groups that exist
// (or, with identity.ldap, any name: an LDAP group, ADR-0152).
func (v *validator) directoryGroups(p string, gs []string) {
	for k, g := range gs {
		if g == "*" || v.ldapGroups() {
			continue
		}
		ok := v.c.Identity != nil && slices.ContainsFunc(v.c.Identity.Groups, func(x NetworkGroup) bool { return strings.EqualFold(x.Name, g) })
		if !ok {
			v.err(p+ptr("directory_groups", k), "identity.consumer_group", "group %q is not in identity.groups", g)
		}
	}
}

func (v *validator) header() {
	switch {
	case v.c.SchemaVersion <= 0:
		v.err(ptr("schema_version"), "doc.schema_version", "schema_version must be >= 1")
	case v.c.SchemaVersion > SchemaVersion:
		v.err(ptr("schema_version"), "doc.schema_too_new", "schema_version %d is newer than supported %d", v.c.SchemaVersion, SchemaVersion)
	}
	if s := v.c.Metadata.Source; s != "" {
		switch s {
		case "ui", "api", "central", "cli", "system", "ha-sync":
		default:
			v.err(ptr("metadata", "source"), "doc.source", "unknown source %q", s)
		}
	}
}

func (v *validator) system() {
	v.notifications()
	v.snmp()
	s := &v.c.System
	p := ptr("system")
	if !reHostname.MatchString(s.Hostname) {
		v.err(p+"/hostname", "sys.hostname", "hostname %q is not a valid RFC 1123 label", s.Hostname)
	}
	if s.Domain != "" && !validFQDN(s.Domain) {
		v.err(p+"/domain", "sys.domain", "domain %q is not a valid DNS name", s.Domain)
	}
	if s.Timezone != "" {
		if _, err := time.LoadLocation(s.Timezone); err != nil {
			v.err(p+"/timezone", "sys.timezone", "unknown time zone %q", s.Timezone)
		}
	}
	for i, h := range s.NTP.Servers {
		if !validHostOrIP(h) {
			v.err(ptr("system", "ntp", "servers", i), "sys.ntp_server", "%q is not an IP address or hostname", h)
		}
	}
	for i, h := range s.DNSClient.Servers {
		if _, err := netip.ParseAddr(h); err != nil {
			v.err(ptr("system", "dns_client", "servers", i), "sys.dns_server", "%q is not an IP address", h)
		}
	}
	for i, d := range s.DNSClient.SearchDomains {
		if !validFQDN(d) {
			v.err(ptr("system", "dns_client", "search_domains", i), "sys.search_domain", "%q is not a valid DNS name", d)
		}
	}

	seen := map[string]int{}
	admins := 0
	for i, u := range s.AdminUsers {
		up := ptr("system", "admin_users", i)
		if !reUser.MatchString(u.Name) {
			v.err(up+"/name", "sys.user_name", "user name %q is invalid", u.Name)
		}
		if j, dup := seen[u.Name]; dup {
			v.err(up+"/name", "sys.user_duplicate", "user %q already defined at index %d", u.Name, j)
		}
		seen[u.Name] = i
		switch u.Role {
		case RoleAdmin:
			if !u.Disabled {
				admins++
			}
		case RoleOperator, RoleAuditor, RoleIPDR:
		default:
			v.err(up+"/role", "sys.user_role", "unknown role %q", u.Role)
		}
		if u.PasswordHash == "" && len(u.SSHKeys) == 0 {
			v.err(up, "sys.user_no_credential", "user %q has neither password_hash nor ssh_keys", u.Name)
		}
		if u.PasswordHash != "" && !validPasswordHash(u.PasswordHash) {
			v.err(up+"/password_hash", "sys.user_hash", "password_hash must be an argon2id/bcrypt hash or a secret:// reference")
		}
		for k, key := range u.SSHKeys {
			if !strings.HasPrefix(key, "ssh-") && !strings.HasPrefix(key, "ecdsa-") && !strings.HasPrefix(key, "sk-") {
				v.err(ptr("system", "admin_users", i, "ssh_keys", k), "sys.ssh_key", "not an OpenSSH public key line")
			}
		}
	}
	if admins == 0 {
		v.err(p+"/admin_users", "sys.no_admin", "at least one enabled admin user is required")
	}

	if s.API.HTTPSPort != 0 && (s.API.HTTPSPort < 1 || s.API.HTTPSPort > 65535) {
		v.err(p+"/api/https_port", "sys.api_port", "https_port out of range")
	}
	for i, c := range s.API.AllowedCIDRs {
		if _, err := netip.ParsePrefix(c); err != nil {
			v.err(ptr("system", "api", "allowed_cidrs", i), "sys.api_cidr", "%q is not a CIDR prefix", c)
		}
	}
	for i, h := range s.API.HostServices {
		hp := ptr("system", "api", "host_services", i)
		if !reName.MatchString(h.Name) {
			v.err(hp+"/name", "sys.host_service_name", "name %q: letters, digits, _ and -", h.Name)
		}
		if h.Protocol != "tcp" && h.Protocol != "udp" {
			v.err(hp+"/protocol", "sys.host_service_proto", "protocol must be tcp or udp")
		}
		if len(h.Ports) == 0 {
			v.err(hp+"/ports", "sys.host_service_port", "at least one port")
		}
		for _, port := range h.Ports {
			if port < 1 || port > 65535 {
				v.err(hp+"/ports", "sys.host_service_port", "port %d out of range", port)
			}
		}
		for j, c := range h.Sources {
			if _, err := netip.ParsePrefix(c); err != nil {
				v.err(ptr("system", "api", "host_services", i, "sources", j), "sys.host_service_source", "%q is not a CIDR prefix", c)
			}
		}
	}
	if s.API.TLSCert != "" && !reSecretRef.MatchString(s.API.TLSCert) {
		v.err(p+"/api/tls_cert", "sys.secret_ref", "tls_cert must be a secret:// reference")
	}
	if s.API.SessionTTL != 0 && (s.API.SessionTTL.Std() < time.Minute || s.API.SessionTTL.Std() > 30*24*time.Hour) {
		v.err(p+"/api/session_ttl", "sys.session_ttl", "session_ttl must be between 1m and 720h")
	}
	for i, t := range s.Logging.Remote {
		tp := ptr("system", "logging", "remote", i)
		if _, _, err := net.SplitHostPort(t.Address); err != nil {
			v.err(tp+"/address", "sys.syslog_addr", "address must be host:port")
		}
		switch t.Protocol {
		case "", "udp", "tcp", "tls":
		default:
			v.err(tp+"/protocol", "sys.syslog_proto", "unknown protocol %q", t.Protocol)
		}
		switch t.Format {
		case "", "rfc5424", "cef", "json":
		default:
			v.err(tp+"/format", "sys.syslog_format", "unknown format %q", t.Format)
		}
	}
	if u := s.Updates; u != nil {
		if u.Server != "" {
			if err := updateServerError(u.Server); err != "" {
				v.err(p+"/updates/server", "sys.update_server", "%s", err)
			}
		}
		switch u.Channel {
		case "", "stable", "beta":
		default:
			v.err(p+"/updates/channel", "sys.update_channel", "unknown channel %q (stable or beta)", u.Channel)
		}
	}
	switch s.HWProfileOverride {
	case "", "EDGE-8", "ENT-24", "DC-64", "VIRT":
	default:
		v.err(p+"/hw_profile_override", "sys.hw_profile", "unknown hardware profile %q", s.HWProfileOverride)
	}
}

func (v *validator) collectVRFs() {
	tables := map[uint32]int{}
	for i, r := range v.c.Network.VRFs {
		p := ptr("network", "vrfs", i)
		if !reName.MatchString(r.Name) || r.Name == "default" {
			v.err(p+"/name", "net.vrf_name", "VRF name %q is invalid (\"default\" is reserved)", r.Name)
		}
		if v.vrfs[r.Name] {
			v.err(p+"/name", "net.vrf_duplicate", "VRF %q defined twice", r.Name)
		}
		v.vrfs[r.Name] = true
		if r.TableID == 0 {
			v.err(p+"/table_id", "net.vrf_table", "table_id must be >= 1")
		}
		if r.TableID >= WANTableBase && r.TableID <= WANTableBase+0xffff {
			v.err(p+"/table_id", "net.vrf_table_reserved", "table_ids %d..%d are the multi-WAN links' tables", WANTableBase, WANTableBase+0xffff)
		}
		if r.TableID >= ReservedTableBase {
			v.err(p+"/table_id", "net.vrf_table_reserved", "table_ids from %d are the appliance's own (flow export, TLS inspection)", uint32(ReservedTableBase))
		}
		if j, dup := tables[r.TableID]; dup {
			v.err(p+"/table_id", "net.vrf_table_duplicate", "table_id %d already used by VRF at index %d", r.TableID, j)
		}
		tables[r.TableID] = i
	}
}

// collectTunnels registers WireGuard interfaces as L3 interfaces, so zones, routes and DHCP/DNS
// listeners can name them (DP-07).
func (v *validator) collectTunnels() {
	for i := range v.c.VPN.WireGuard {
		w := &v.c.VPN.WireGuard[i]
		v.addIface("WireGuard interface", ptr("vpn", "wireguard", i), w.Name, &IPConfig{Addresses: w.Addresses, MTU: w.MTU, Disabled: w.Disabled})
	}
	for i := range v.c.VPN.IPsec {
		c := &v.c.VPN.IPsec[i]
		if strings.HasPrefix(c.Interface, "ipsec") {
			// Unnumbered: routes and zones name the tunnel.
			v.addIface("IPsec tunnel interface", ptr("vpn", "ipsec", i), c.Interface, &IPConfig{Disabled: c.Disabled})
		}
	}
	if ra := v.c.VPN.IPsecRemoteAccess; ra != nil && strings.HasPrefix(ra.Interface, "ipsec") {
		v.addIface("IPsec remote-access interface", ptr("vpn", "ipsec_remote_access"), ra.Interface, &IPConfig{Disabled: ra.Disabled})
	}
	// The OpenVPN clients' interface holds the server's address in the pool (ADR-0113 §3).
	if o := v.c.VPN.OpenVPN; o != nil && strings.HasPrefix(o.Interface, "ovpn") {
		ipc := &IPConfig{Disabled: o.Disabled}
		if a, ok := o.ServerAddress(); ok {
			ipc.Addresses = []string{a.String()}
		}
		v.addIface("OpenVPN interface", ptr("vpn", "openvpn"), o.Interface, ipc)
	}
	// The PPPoE server's sessions: zones and rules name the server (ADR-0092 §4).
	if s := v.c.Network.PPPoEServer; s != nil {
		var addrs []string
		if a, err := netip.ParseAddr(s.Address); err == nil && a.Is4() {
			addrs = []string{netip.PrefixFrom(a, 32).String()}
		}
		if a, err := netip.ParseAddr(s.NoticeAddress); err == nil && a.Is4() && s.NoticeAddress != s.Address {
			addrs = append(addrs, netip.PrefixFrom(a, 32).String())
		}
		v.addIface("PPPoE server", ptr("network", "pppoe_server"), s.Name, &IPConfig{Addresses: addrs, Disabled: s.Disabled, MTU: s.SessionMTU()})
	}
}

func (v *validator) addIface(kind, path, name string, ip *IPConfig) {
	if !reIfName.MatchString(name) {
		v.err(path+"/name", "net.if_name", "%s name %q is invalid", kind, name)
	}
	if prev, dup := v.ifaces[name]; dup {
		v.err(path+"/name", "net.if_duplicate", "%s %q collides with %s at %s", kind, name, prev.kind, prev.path)
		return
	}
	v.ifaces[name] = l3iface{kind: kind, path: path, name: name, ip: ip}
	v.order = append(v.order, name)
}

func (v *validator) collectInterfaces() {
	n := &v.c.Network
	for i := range n.Interfaces {
		it := &n.Interfaces[i]
		p := ptr("network", "interfaces", i)
		v.addIface("interface", p, it.Name, &it.IPConfig)
		if it.MAC != "" {
			if _, err := net.ParseMAC(it.MAC); err != nil {
				v.err(p+"/mac", "net.mac", "%q is not a MAC address", it.MAC)
			}
		}
	}
	for i := range n.Bonds {
		b := &n.Bonds[i]
		v.addIface("bond", ptr("network", "bonds", i), b.Name, &b.IPConfig)
	}
	for i := range n.VLANs {
		vl := &n.VLANs[i]
		v.addIface("vlan", ptr("network", "vlans", i), vl.Name, &vl.IPConfig)
	}
	for i := range n.Bridges {
		br := &n.Bridges[i]
		v.addIface("bridge", ptr("network", "bridges", i), br.Name, &br.IPConfig)
	}

	// Bonds: members must be physical, exclusive, address-less.
	for i := range n.Bonds {
		b := &n.Bonds[i]
		p := ptr("network", "bonds", i)
		switch b.Mode {
		case BondLACP, BondActiveBackup, BondXOR:
		default:
			v.err(p+"/mode", "net.bond_mode", "unknown bond mode %q", b.Mode)
		}
		if len(b.Members) == 0 {
			v.err(p+"/members", "net.bond_members", "bond needs at least one member")
		}
		for k, m := range b.Members {
			mp := ptr("network", "bonds", i, "members", k)
			v.claimMember(mp, m, "bond:"+b.Name, "interface")
		}
	}
	// VLANs: parent must be interface or bond; (parent,id) unique.
	vids := map[string]int{}
	for i := range n.VLANs {
		vl := &n.VLANs[i]
		p := ptr("network", "vlans", i)
		if vl.ID < 1 || vl.ID > 4094 {
			v.err(p+"/id", "net.vlan_id", "VLAN id %d out of range 1..4094", vl.ID)
		}
		parent, ok := v.ifaces[vl.Parent]
		switch {
		case !ok:
			v.err(p+"/parent", "net.vlan_parent", "parent %q does not exist", vl.Parent)
		case parent.kind != "interface" && parent.kind != "bond":
			v.err(p+"/parent", "net.vlan_parent_kind", "parent %q is a %s; VLANs attach to interfaces or bonds", vl.Parent, parent.kind)
		default:
			if parent.ip.Management != vl.Management {
				v.err(p+"/management", "net.vlan_mgmt_mismatch", "VLAN and parent %q must both be management or both data-plane", vl.Parent)
			}
			// The kernel holds a VLAN to its parent's MTU (default 1500).
			if pm := cmp.Or(parent.ip.MTU, 1500); vl.MTU != 0 && vl.MTU > pm {
				v.err(p+"/mtu", "net.vlan_mtu", "VLAN MTU %d exceeds parent MTU %d", vl.MTU, pm)
			}
			if _, isMember := v.members[vl.Parent]; isMember {
				v.err(p+"/parent", "net.vlan_parent_member", "parent %q is a bond member and cannot carry VLANs", vl.Parent)
			}
		}
		key := vl.Parent + "/" + strconv.Itoa(vl.ID)
		if j, dup := vids[key]; dup {
			v.err(p+"/id", "net.vlan_duplicate", "VLAN %d on %s already defined at index %d", vl.ID, vl.Parent, j)
		}
		vids[key] = i
	}
	// Bridges: members are interfaces, vlans or bonds; exclusive; address-less.
	for i := range n.Bridges {
		br := &n.Bridges[i]
		if len(br.Members) == 0 {
			v.err(ptr("network", "bridges", i, "members"), "net.bridge_members", "bridge needs at least one member")
		}
		for k, m := range br.Members {
			v.claimMember(ptr("network", "bridges", i, "members", k), m, "bridge:"+br.Name, "interface", "vlan", "bond")
		}
	}
	v.pppoe()
	v.shapers()
	// Per-interface L3 checks, in document order so overlap reports are deterministic.
	for _, name := range v.order {
		it := v.ifaces[name]
		v.checkIPConfig(it.path, name, it.ip)
	}
}

// claimMember records m as a member of owner and validates kind/exclusivity.
func (v *validator) claimMember(path, m, owner string, kinds ...string) {
	it, ok := v.ifaces[m]
	if !ok {
		v.err(path, "net.member_missing", "member %q does not exist", m)
		return
	}
	allowed := false
	for _, k := range kinds {
		if it.kind == k {
			allowed = true
		}
	}
	if !allowed {
		v.err(path, "net.member_kind", "member %q is a %s; allowed: %s", m, it.kind, strings.Join(kinds, ", "))
		return
	}
	if prev, used := v.members[m]; used {
		v.err(path, "net.member_exclusive", "%q is already a member of %s", m, prev)
		return
	}
	v.members[m] = owner
	if len(it.ip.Addresses) > 0 || it.ip.DHCPClient {
		v.err(it.path+"/addresses", "net.member_has_address", "%q is a member of %s and must not carry addresses", m, owner)
	}
	if it.ip.Management {
		v.err(it.path+"/management", "net.member_mgmt", "management interface %q cannot be a member of %s", m, owner)
	}
	if it.ip.VRF != "" {
		v.err(it.path+"/vrf", "net.member_vrf", "member %q must not set a VRF; set it on %s", m, owner)
	}
}

// shapers checks network.shapers (ADR-0059): a routed interface, once, with a rate.
func (v *validator) shapers() {
	seen := map[string]int{}
	for i, s := range v.c.Network.Shapers {
		p := ptr("network", "shapers", i)
		it, ok := v.ifaces[s.Interface]
		switch {
		case !ok:
			v.err(p+"/interface", "net.shaper_interface", "interface %q does not exist", s.Interface)
		case v.members[s.Interface] != "":
			v.err(p+"/interface", "net.shaper_interface", "%q is a member of %s; shape %s instead", s.Interface, v.members[s.Interface], v.members[s.Interface])
		case it.ip.Management:
			v.err(p+"/interface", "net.shaper_interface", "%q is the management interface, which the data plane does not carry", s.Interface)
		}
		if j, dup := seen[s.Interface]; dup {
			v.err(p+"/interface", "net.shaper_duplicate", "interface %q is already shaped at index %d", s.Interface, j)
		}
		seen[s.Interface] = i
		if s.UploadKbps == 0 && s.DownloadKbps == 0 {
			v.err(p, "net.shaper_rate", "set upload_kbps, download_kbps or both")
		}
		for f, r := range map[string]uint32{"upload_kbps": s.UploadKbps, "download_kbps": s.DownloadKbps} {
			if r != 0 && (r < MinShaperKbps || r > 400_000_000) {
				v.err(p+"/"+f, "net.shaper_rate", "%s %d out of range %d..400000000", f, r, MinShaperKbps)
			}
		}
		if s.OverheadBytes != nil && *s.OverheadBytes > 256 {
			v.err(p+"/overhead_bytes", "net.shaper_overhead", "overhead_bytes %d out of range 0..256", *s.OverheadBytes)
		}
	}
}

// pppoe registers PPPoE interfaces and claims their sources (ADR-0051).
func (v *validator) pppoe() {
	n := &v.c.Network
	if len(n.PPPoE) > 1 {
		v.err(ptr("network", "pppoe", 1), "net.pppoe_count", "only one PPPoE interface is supported (the data plane has one PPPoE control plane)")
	}
	for i := range n.PPPoE {
		pp := &n.PPPoE[i]
		p := ptr("network", "pppoe", i)
		if !rePPPoEName.MatchString(pp.Name) {
			v.err(p+"/name", "net.pppoe_name", "PPPoE name %q is invalid (a letter, then up to 11 letters, digits, _ or -)", pp.Name)
		}
		// The session is an L3 interface without configured addresses: the ISP assigns them.
		v.addIface("pppoe", p, pp.Name, &IPConfig{Description: pp.Description, Disabled: pp.Disabled, MTU: pp.SessionMTU()})
		if pp.MTU != 0 && (pp.MTU < 576 || pp.MTU > PPPoEMTU) {
			v.err(p+"/mtu", "net.pppoe_mtu", "PPPoE MTU %d out of range 576..%d", pp.MTU, PPPoEMTU)
		}
		if src, ok := v.ifaces[pp.Source]; ok && src.ip.MTU != 0 && src.ip.MTU < pp.SessionMTU()+8 {
			v.err(p+"/mtu", "net.pppoe_mtu", "PPPoE MTU %d needs an MTU of at least %d on %s (8 bytes of PPPoE and PPP headers)", pp.SessionMTU(), pp.SessionMTU()+8, pp.Source)
		}
		v.claimMember(p+"/source", pp.Source, "pppoe:"+pp.Name, "interface", "vlan", "bond")
		if strings.TrimSpace(pp.Username) == "" {
			v.err(p+"/username", "net.pppoe_username", "the PPPoE user name is required")
		}
		if !reSecretRef.MatchString(pp.Password) {
			v.err(p+"/password", "net.pppoe_password", "the PPPoE password must be a secret:// reference (stored in the secret store)")
		}
		for _, f := range []struct {
			field, val string
			max        int
		}{{"username", pp.Username, 128}, {"service_name", pp.ServiceName, 64}, {"ac_name", pp.ACName, 64}} {
			// The values go into pppd's options file as quoted words.
			if !rePPPoEText.MatchString(f.val) || len(f.val) > f.max {
				v.err(p+"/"+f.field, "net.pppoe_text", "%s must be at most %d printable characters, without quotes or backslashes", f.field, f.max)
			}
		}
	}
}

func (v *validator) checkIPConfig(path, name string, ip *IPConfig) {
	if ip.MTU != 0 && (ip.MTU < 68 || ip.MTU > 9216) {
		v.err(path+"/mtu", "net.mtu", "MTU %d out of range 68..9216", ip.MTU)
	}
	if ip.VRF != "" && !v.vrfs[ip.VRF] {
		v.err(path+"/vrf", "net.vrf_missing", "VRF %q does not exist", ip.VRF)
	}
	if ip.Management && ip.VRF != "" {
		v.err(path+"/vrf", "net.mgmt_vrf", "management interfaces live in the host stack and cannot be in a data-plane VRF")
	}
	hasV6 := false
	seen := map[netip.Prefix]bool{}
	for i, a := range ip.Addresses {
		ap := path + ptr("addresses", i)
		pfx, err := netip.ParsePrefix(a)
		if err != nil {
			v.err(ap, "net.address", "%q is not a CIDR address", a)
			continue
		}
		if pfx.Addr().IsUnspecified() || pfx.Addr().IsMulticast() {
			v.err(ap, "net.address_kind", "%q is not a usable unicast address", a)
		}
		if pfx.Addr().Is6() {
			hasV6 = true
		}
		if seen[pfx] {
			v.err(ap, "net.address_duplicate", "address %q repeated", a)
		}
		seen[pfx] = true
		v.prefixes = append(v.prefixes, connected{iface: name, vrf: ip.VRF, prefix: pfx.Masked(), path: ap})
	}
	if hasV6 && ip.MTU != 0 && ip.MTU < 1280 {
		v.err(path+"/mtu", "net.mtu_ipv6", "MTU %d is below the IPv6 minimum of 1280", ip.MTU)
	}
}

// checkAddresses flags overlapping connected prefixes within a VRF.
func (v *validator) checkAddresses() {
	for i := 0; i < len(v.prefixes); i++ {
		for j := i + 1; j < len(v.prefixes); j++ {
			a, b := v.prefixes[i], v.prefixes[j]
			if a.vrf != b.vrf || a.iface == b.iface || a.prefix.Addr().Is4() != b.prefix.Addr().Is4() {
				continue
			}
			if a.prefix.Overlaps(b.prefix) {
				v.err(b.path, "net.address_overlap", "%s on %s overlaps %s on %s (VRF %q)", b.prefix, b.iface, a.prefix, a.iface, vrfName(a.vrf))
			}
		}
	}
}

func vrfName(s string) string {
	if s == "" {
		return "default"
	}
	return s
}

func (v *validator) staticRoutes() {
	for i, r := range v.c.Network.StaticRoutes {
		p := ptr("network", "static_routes", i)
		pfx, err := netip.ParsePrefix(r.Prefix)
		if err != nil {
			v.err(p+"/prefix", "net.route_prefix", "%q is not a CIDR prefix", r.Prefix)
			continue
		}
		if r.VRF != "" && !v.vrfs[r.VRF] {
			v.err(p+"/vrf", "net.vrf_missing", "VRF %q does not exist", r.VRF)
		}
		if r.Metric < 0 || r.Metric > 255 {
			v.err(p+"/metric", "net.route_metric", "metric out of range 0..255")
		}
		set := 0
		if r.NextHop != "" {
			set++
		}
		if r.Blackhole {
			set++
		}
		if r.Interface != "" && r.NextHop == "" {
			set++
		}
		if set != 1 {
			v.err(p, "net.route_target", "exactly one of next_hop (optionally with interface), interface or blackhole is required")
			continue
		}
		if r.Interface != "" {
			it, ok := v.ifaces[r.Interface]
			switch {
			case !ok:
				v.err(p+"/interface", "net.route_if_missing", "interface %q does not exist", r.Interface)
			case it.ip.Management:
				v.err(p+"/interface", "net.route_if_mgmt", "data-plane routes cannot egress a management interface")
			case it.ip.VRF != r.VRF:
				v.err(p+"/interface", "net.route_if_vrf", "interface %q is in VRF %q, route is in VRF %q", r.Interface, vrfName(it.ip.VRF), vrfName(r.VRF))
			}
		}
		if r.NextHop != "" {
			nh, err := netip.ParseAddr(r.NextHop)
			if err != nil {
				v.err(p+"/next_hop", "net.route_nexthop", "%q is not an IP address", r.NextHop)
				continue
			}
			if nh.Is4() != pfx.Addr().Is4() {
				v.err(p+"/next_hop", "net.route_family", "next_hop family does not match prefix family")
				continue
			}
			if !nh.IsLinkLocalUnicast() && !v.reachable(nh, r.VRF, r.Interface) {
				v.err(p+"/next_hop", "net.route_nexthop_unreachable", "next_hop %s is not inside any connected prefix of VRF %q", nh, vrfName(r.VRF))
			}
			if nh.IsLinkLocalUnicast() && r.Interface == "" {
				v.err(p+"/interface", "net.route_ll_interface", "link-local next_hop requires interface")
			}
		}
	}
}

// multiWAN checks network.multi_wan (ADR-0073): up to 8 links, each on its own routed interface
// of the main table, with a gateway it can reach (or one the ISP gives), and no static default
// route beside them: the links route the Internet.
func (v *validator) multiWAN() {
	links := v.c.Network.MultiWAN.Links
	if len(links) > MaxWANLinks {
		v.err(ptr("network", "multi_wan", "links", MaxWANLinks), "net.wan_count", "at most %d links", MaxWANLinks)
	} else if v.c.Security.TLSInspection.Enabled && len(links) == MaxWANLinks {
		v.err(ptr("network", "multi_wan", "links", MaxWANLinks-1), "net.wan_count", "at most %d links with TLS inspection, whose proxy takes one of the data plane's %d", MaxWANLinks-1, MaxWANLinks)
	}
	names, ifaces, prefixes6 := map[string]int{}, map[string]int{}, map[netip.Prefix]int{}
	lan6, lan6Err := netip.Prefix{}, false
	if s := v.c.Network.MultiWAN.IPv6Prefix; s != "" {
		lan6, lan6Err = v.wanPrefix6(ptr("network", "multi_wan", "ipv6_prefix"), s)
		lan6Err = !lan6Err
	}
	for i, l := range links {
		p := ptr("network", "multi_wan", "links", i)
		if !reWANName.MatchString(l.Name) {
			v.err(p+"/name", "net.wan_name", "link name %q is invalid (a letter, then up to 31 letters, digits, _ or -)", l.Name)
		}
		if j, dup := names[l.Name]; dup {
			v.err(p+"/name", "net.wan_duplicate", "link %q is already defined at index %d", l.Name, j)
		}
		names[l.Name] = i
		if j, dup := ifaces[l.Interface]; dup {
			v.err(p+"/interface", "net.wan_interface_duplicate", "interface %q is already link %q", l.Interface, links[j].Name)
		}
		ifaces[l.Interface] = i
		if l.Weight < 0 || l.Weight > 100 {
			v.err(p+"/weight", "net.wan_weight", "weight %d out of range 1..100", l.Weight)
		}
		if l.Tier < 0 || l.Tier > 4 {
			v.err(p+"/tier", "net.wan_tier", "tier %d out of range 1..4", l.Tier)
		}
		v.wanMonitor(p+"/monitor", l.Monitor)
		if l.IPv6Gateway != "" {
			if gw, err := netip.ParseAddr(l.IPv6Gateway); err != nil || !gw.Is6() || gw.Is4In6() || gw.Zone() != "" {
				v.err(p+"/ipv6_gateway", "net.wan_gateway6", "%q is not an IPv6 address", l.IPv6Gateway)
			}
		}
		if l.IPv6Prefix != "" {
			if pfx, ok := v.wanPrefix6(p+"/ipv6_prefix", l.IPv6Prefix); ok {
				if j, dup := prefixes6[pfx]; dup {
					v.err(p+"/ipv6_prefix", "net.wan_prefix6_duplicate", "%s is already link %q's prefix", pfx, links[j].Name)
				}
				prefixes6[pfx] = i
				if lan6.IsValid() && pfx.Bits() != lan6.Bits() {
					v.err(p+"/ipv6_prefix", "net.wan_prefix6_length", "%s: NPTv6 translates between prefixes of one length: make it a /%d like network.multi_wan.ipv6_prefix", pfx, lan6.Bits())
				}
				if lan6.IsValid() && pfx != lan6 && pfx.Overlaps(lan6) {
					v.err(p+"/ipv6_prefix", "net.wan_prefix6_overlap", "%s overlaps network.multi_wan.ipv6_prefix %s without being it", pfx, lan6)
				}
			}
		}
		it, ok := v.requireDataIface(p+"/interface", l.Interface, "net.wan_interface")
		if !ok {
			continue
		}
		if it.ip.VRF != "" {
			v.err(p+"/interface", "net.wan_interface_vrf", "interface %q is in VRF %q; links route the main table", l.Interface, it.ip.VRF)
		}
		givesGateway := it.kind == "pppoe" || it.ip.DHCPClient
		switch {
		case l.Gateway == "" && !givesGateway:
			v.err(p+"/gateway", "net.wan_gateway", "set the gateway: %q gets no address from DHCP or PPPoE", l.Interface)
		case l.Gateway != "":
			gw, err := netip.ParseAddr(l.Gateway)
			switch {
			case err != nil || !gw.Is4():
				v.err(p+"/gateway", "net.wan_gateway", "%q is not an IPv4 address", l.Gateway)
			case it.kind == "pppoe":
				v.err(p+"/gateway", "net.wan_gateway", "a PPPoE link has no gateway address: leave it empty")
			case !it.ip.DHCPClient && !v.reachable(gw, "", l.Interface):
				v.err(p+"/gateway", "net.wan_gateway", "gateway %s is not inside a prefix of %q", gw, l.Interface)
			}
		}
	}
	var rules []policy.WANRule
	if v.c.Policy != nil {
		rules = v.c.Policy.WANRules
	}
	for i, r := range rules {
		if _, ok := names[r.Link]; !ok && r.Link != "" {
			v.err(ptr("policy", "wan_rules", i, "link"), "pol.wan_rule_link", "%q is not a multi-WAN link (network.multi_wan.links)", r.Link)
		}
	}
	if len(links) == 0 {
		if v.c.Network.MultiWAN.IPv6Prefix != "" && !lan6Err {
			v.err(ptr("network", "multi_wan", "ipv6_prefix"), "net.wan_prefix6_links", "no links to spread IPv6 over: add links or remove ipv6_prefix")
		}
		return
	}
	for i, r := range v.c.Network.StaticRoutes {
		pfx, err := netip.ParsePrefix(r.Prefix)
		if err != nil || pfx.Bits() != 0 || r.VRF != "" || r.Blackhole {
			continue
		}
		switch {
		case pfx.Addr().Is4():
			v.err(ptr("network", "static_routes", i, "prefix"), "net.wan_default_route",
				"the multi-WAN links route the Internet: remove this IPv4 default route")
		case lan6.IsValid():
			v.err(ptr("network", "static_routes", i, "prefix"), "net.wan_default_route",
				"the multi-WAN links route the IPv6 Internet (network.multi_wan.ipv6_prefix): remove this IPv6 default route")
		}
	}
}

// wanPrefix6 parses a multi-WAN IPv6 prefix: /16 to /64 (NPTv6's checksum-neutral rewrite
// needs the bits 48-63 or an interface identifier word), no host bits.
func (v *validator) wanPrefix6(p, s string) (netip.Prefix, bool) {
	pfx, err := netip.ParsePrefix(s)
	switch {
	case err != nil || !pfx.Addr().Is6() || pfx.Addr().Is4In6() || pfx.Addr().Zone() != "":
		v.err(p, "net.wan_prefix6", "%q is not an IPv6 prefix", s)
	case pfx.Bits() > 64 || pfx.Bits() < 16:
		v.err(p, "net.wan_prefix6", "%s: the prefix length must be /16 to /64", pfx)
	case pfx != pfx.Masked():
		v.err(p, "net.wan_prefix6", "%s has host bits set: %s", pfx, pfx.Masked())
	default:
		return pfx, true
	}
	return netip.Prefix{}, false
}

func (v *validator) wanMonitor(p string, m WANMonitor) {
	if len(m.Targets) > 4 {
		v.err(p+"/targets", "net.wan_targets", "at most 4 targets")
	}
	for k, t := range m.Targets {
		if a, err := netip.ParseAddr(t); err != nil || !a.Is4() || a.IsUnspecified() || a.IsMulticast() {
			v.err(p+ptr("targets", k), "net.wan_targets", "%q is not a unicast IPv4 address", t)
		}
	}
	for _, f := range []struct {
		name     string
		val, min int
		max      int
	}{{"interval_ms", m.IntervalMS, 100, 10000}, {"down_after", m.DownAfter, 1, 60}, {"up_after", m.UpAfter, 1, 600},
		{"max_loss_percent", m.MaxLossPercent, 1, 100}, {"max_latency_ms", m.MaxLatencyMS, 1, 10000}} {
		if f.val != 0 && (f.val < f.min || f.val > f.max) {
			v.err(p+"/"+f.name, "net.wan_monitor", "%s %d out of range %d..%d", f.name, f.val, f.min, f.max)
		}
	}
}

func (v *validator) reachable(nh netip.Addr, vrf, iface string) bool {
	for _, c := range v.prefixes {
		if c.vrf != vrf || (iface != "" && c.iface != iface) {
			continue
		}
		if c.prefix.Contains(nh) {
			return true
		}
	}
	return false
}

func (v *validator) routing() {
	if b := v.c.Network.Routing.BGP; b != nil {
		p := ptr("network", "routing", "bgp")
		if b.ASN == 0 {
			v.err(p+"/asn", "rt.bgp_asn", "asn must be >= 1")
		}
		if b.RouterID != "" && !isIPv4(b.RouterID) {
			v.err(p+"/router_id", "rt.router_id", "router_id must be an IPv4 address")
		}
		seen := map[string]int{}
		for i, n := range b.Neighbors {
			np := ptr("network", "routing", "bgp", "neighbors", i)
			if _, err := netip.ParseAddr(n.Address); err != nil {
				v.err(np+"/address", "rt.bgp_neighbor", "%q is not an IP address", n.Address)
			}
			if j, dup := seen[n.Address]; dup {
				v.err(np+"/address", "rt.bgp_neighbor_duplicate", "neighbor %s already defined at index %d", n.Address, j)
			}
			seen[n.Address] = i
			if n.RemoteASN == 0 {
				v.err(np+"/remote_asn", "rt.bgp_asn", "remote_asn must be >= 1")
			}
			if n.Password != "" && !reSecretRef.MatchString(n.Password) {
				v.err(np+"/password", "sys.secret_ref", "password must be a secret:// reference")
			}
			switch n.Accept {
			case "", "all", "default":
				if len(n.AcceptPrefixes) > 0 {
					v.err(np+"/accept_prefixes", "rt.bgp_accept", "accept_prefixes needs accept: prefixes")
				}
			case "prefixes":
				if len(n.AcceptPrefixes) == 0 {
					v.err(np+"/accept_prefixes", "rt.bgp_accept", "accept: prefixes needs at least one prefix")
				}
			default:
				v.err(np+"/accept", "rt.bgp_accept", "accept must be all, default or prefixes")
			}
			for k, m := range n.AcceptPrefixes {
				mp := np + ptr("accept_prefixes", k)
				pfx, err := netip.ParsePrefix(m.Prefix)
				if err != nil {
					v.err(mp+"/prefix", "rt.bgp_prefix", "%q is not a CIDR prefix", m.Prefix)
					continue
				}
				if m.MaxLength != 0 && (m.MaxLength < pfx.Bits() || m.MaxLength > pfx.Addr().BitLen()) {
					v.err(mp+"/max_length", "rt.bgp_prefix_len", "max_length must be between %d and %d", pfx.Bits(), pfx.Addr().BitLen())
				}
			}
			if n.Prepend < 0 || n.Prepend > 10 {
				v.err(np+"/prepend", "rt.bgp_prepend", "prepend must be between 0 and 10")
			}
		}
		for i, n := range b.Networks {
			if _, err := netip.ParsePrefix(n); err != nil {
				v.err(ptr("network", "routing", "bgp", "networks", i), "rt.bgp_network", "%q is not a CIDR prefix", n)
			}
		}
	}
	if o := v.c.Network.Routing.OSPF; o != nil {
		p := ptr("network", "routing", "ospf")
		if o.RouterID != "" && !isIPv4(o.RouterID) {
			v.err(p+"/router_id", "rt.router_id", "router_id must be an IPv4 address")
		}
		used := map[string]string{}
		for i, a := range o.Areas {
			ap := ptr("network", "routing", "ospf", "areas", i)
			if !validArea(a.ID) {
				v.err(ap+"/id", "rt.ospf_area", "area id %q must be an integer or dotted quad", a.ID)
			}
			for k, name := range append(append([]string{}, a.Interfaces...), a.Passive...) {
				ip := ap + ptr("interfaces", k)
				if k >= len(a.Interfaces) {
					ip = ap + ptr("passive", k-len(a.Interfaces))
				}
				v.requireDataIface(ip, name, "rt.ospf_interface")
				if prev, dup := used[name]; dup && prev != a.ID {
					v.err(ip, "rt.ospf_interface_area", "interface %q is in area %s and %s", name, prev, a.ID)
				}
				used[name] = a.ID
			}
		}
	}
}

// requireDataIface checks that name is an existing non-management interface that is not a member.
func (v *validator) requireDataIface(path, name, code string) (l3iface, bool) {
	it, ok := v.ifaces[name]
	if !ok {
		v.err(path, code, "interface %q does not exist", name)
		return it, false
	}
	if it.ip.Management {
		v.err(path, code+"_mgmt", "interface %q is a management interface", name)
		return it, false
	}
	if owner, member := v.members[name]; member {
		v.err(path, code+"_member", "interface %q is a member of %s; reference %s instead", name, owner, owner[strings.IndexByte(owner, ':')+1:])
		return it, false
	}
	return it, true
}

// lldp checks the LLDP ports: physical data-plane interfaces (bond and bridge members included:
// LLDP runs per link).
func (v *validator) lldp() {
	l := v.c.Network.LLDP
	if l == nil {
		return
	}
	p := ptr("network", "lldp", "interfaces")
	if len(l.Interfaces) == 0 {
		v.err(p, "lldp.no_interfaces", "LLDP needs at least one interface")
	}
	seen := map[string]bool{}
	for i, name := range l.Interfaces {
		it, ok := v.ifaces[name]
		switch {
		case !ok:
			v.err(p+ptr(i), "lldp.interface", "interface %q does not exist", name)
		case it.kind != "interface":
			v.err(p+ptr(i), "lldp.interface_kind", "LLDP runs on physical interfaces; %q is a %s", name, it.kind)
		case it.ip.Management:
			v.err(p+ptr(i), "lldp.interface_mgmt", "interface %q is a management interface (the host's own LLDP daemon serves it)", name)
		case seen[name]:
			v.err(p+ptr(i), "lldp.duplicate", "interface %q is listed twice", name)
		}
		seen[name] = true
	}
}

// routerAdverts checks the IPv6 router advertisements (ADR-0074).
func (v *validator) routerAdverts() {
	seen := map[string]int{}
	for i, ra := range v.c.Network.RouterAdverts {
		p := ptr("network", "router_advertisements", i)
		if j, dup := seen[ra.Interface]; dup {
			v.err(p+"/interface", "ra.duplicate", "interface %q already has router advertisements at index %d", ra.Interface, j)
			continue
		}
		seen[ra.Interface] = i
		it, ok := v.requireDataIface(p+"/interface", ra.Interface, "ra.interface")
		if !ok {
			continue
		}
		switch it.kind {
		case "interface", "vlan", "bond", "bridge":
		default:
			v.err(p+"/interface", "ra.interface_kind", "router advertisements need an Ethernet interface; %q is a %s", ra.Interface, it.kind)
			continue
		}
		var own []netip.Prefix
		for _, a := range it.ip.Addresses {
			if ap, err := netip.ParsePrefix(a); err == nil && ap.Addr().Is6() && !ap.Addr().IsLinkLocalUnicast() {
				own = append(own, ap.Masked())
			}
		}
		delegated := it.ip.IPv6Delegated != nil
		if len(own) == 0 && !delegated {
			v.err(p+"/interface", "ra.no_ipv6", "interface %q has no global IPv6 address and no delegated prefix", ra.Interface)
			continue
		}
		adv := own
		if len(ra.Prefixes) > 0 {
			adv = nil
			for k, s := range ra.Prefixes {
				pfx, err := netip.ParsePrefix(s)
				if err != nil || !pfx.Addr().Is6() {
					v.err(p+ptr("prefixes", k), "ra.prefix", "%q is not an IPv6 prefix", s)
					continue
				}
				if !slices.ContainsFunc(own, func(o netip.Prefix) bool { return o.Bits() <= pfx.Bits() && o.Contains(pfx.Addr()) }) {
					v.err(p+ptr("prefixes", k), "ra.prefix_outside", "prefix %s is not inside an address of interface %q", pfx, ra.Interface)
					continue
				}
				adv = append(adv, pfx.Masked())
			}
		}
		switch ra.Mode {
		case "", RASLAAC, RARouterOnly, RADHCPv6, RAAssisted:
		default:
			v.err(p+"/mode", "ra.mode", "mode %q is not slaac, router-only, dhcpv6 or assisted", ra.Mode)
		}
		if (ra.Mode == RADHCPv6 || ra.Mode == RAAssisted) && !v.servesDHCP6(ra.Interface) {
			v.err(p+"/mode", "ra.no_dhcp6", "mode %s needs a DHCPv6 subnet on interface %q (network.dhcp.server6)", ra.Mode, ra.Interface)
		}
		if (ra.Mode == "" || ra.Mode == RASLAAC || ra.Mode == RAAssisted) && !delegated && len(adv) > 0 && !slices.ContainsFunc(adv, func(x netip.Prefix) bool { return x.Bits() == 64 }) {
			v.err(p+"/mode", "ra.slaac_64", "SLAAC needs a /64 prefix; interface %q advertises none (use mode router-only, or a /64)", ra.Interface)
		}
		for k, s := range ra.DNS {
			if a, err := netip.ParseAddr(s); err != nil || !a.Is6() || a.Is4In6() {
				v.err(p+ptr("dns", k), "ra.dns", "%q is not an IPv6 address", s)
			}
		}
		for k, d := range ra.SearchDomains {
			if !validFQDN(d) {
				v.err(p+ptr("search_domains", k), "ra.domain", "%q is not a valid DNS name", d)
			}
		}
		if d := ra.Interval.Std(); d != 0 && (d < RAIntervalMin || d > RAIntervalMax) {
			v.err(p+"/interval", "ra.interval", "interval must be between %s and %s", RAIntervalMin, RAIntervalMax)
		}
	}
}

func (v *validator) dhcp() {
	if s := v.c.Network.DHCP.Server; s != nil {
		if len(s.Subnets) == 0 {
			v.err(ptr("network", "dhcp", "server", "subnets"), "dhcp.no_subnets", "server needs at least one subnet")
		}
		seenSubnet := map[netip.Prefix]int{}
		for i, sn := range s.Subnets {
			p := ptr("network", "dhcp", "server", "subnets", i)
			pfx, err := netip.ParsePrefix(sn.Subnet)
			if err != nil || !pfx.Addr().Is4() {
				v.err(p+"/subnet", "dhcp.subnet", "%q is not an IPv4 CIDR", sn.Subnet)
				continue
			}
			pfx = pfx.Masked()
			if j, dup := seenSubnet[pfx]; dup {
				v.err(p+"/subnet", "dhcp.subnet_duplicate", "subnet %s already served at index %d", pfx, j)
			}
			seenSubnet[pfx] = i
			if it, ok := v.requireDataIface(p+"/interface", sn.Interface, "dhcp.interface"); ok {
				has := false
				for _, a := range it.ip.Addresses {
					if ap, err := netip.ParsePrefix(a); err == nil && ap.Masked() == pfx {
						has = true
					}
				}
				if !has {
					v.err(p+"/interface", "dhcp.interface_subnet", "interface %q has no address in %s", sn.Interface, pfx)
				}
			}
			if len(sn.Pools) == 0 {
				v.err(p+"/pools", "dhcp.no_pools", "subnet needs at least one pool")
			}
			for k, pool := range sn.Pools {
				lo, hi, err := parseRange(pool)
				if err != nil {
					v.err(p+ptr("pools", k), "dhcp.pool", "%q: %v", pool, err)
					continue
				}
				if !pfx.Contains(lo) || !pfx.Contains(hi) {
					v.err(p+ptr("pools", k), "dhcp.pool_outside", "pool %q is not inside %s", pool, pfx)
				}
			}
			if sn.Gateway != "" {
				gw, err := netip.ParseAddr(sn.Gateway)
				if err != nil || !pfx.Contains(gw) {
					v.err(p+"/gateway", "dhcp.gateway", "gateway %q must be an address inside %s", sn.Gateway, pfx)
				}
			}
			for k, d := range sn.DNS {
				if _, err := netip.ParseAddr(d); err != nil {
					v.err(p+ptr("dns", k), "dhcp.dns", "%q is not an IP address", d)
				}
			}
			if sn.Domain != "" && !validFQDN(sn.Domain) {
				v.err(p+"/domain", "dhcp.domain", "%q is not a valid DNS name", sn.Domain)
			}
			if sn.LeaseTime != 0 && (sn.LeaseTime.Std() < time.Minute || sn.LeaseTime.Std() > 30*24*time.Hour) {
				v.err(p+"/lease_time", "dhcp.lease_time", "lease_time must be between 1m and 720h")
			}
			seenMAC := map[string]int{}
			for k, r := range sn.Reservations {
				rp := p + ptr("reservations", k)
				mac, err := net.ParseMAC(r.MAC)
				if err != nil {
					v.err(rp+"/mac", "dhcp.reservation_mac", "%q is not a MAC address", r.MAC)
				} else {
					if j, dup := seenMAC[mac.String()]; dup {
						v.err(rp+"/mac", "dhcp.reservation_duplicate", "MAC %s already reserved at index %d", mac, j)
					}
					seenMAC[mac.String()] = k
				}
				if a, err := netip.ParseAddr(r.Address); err != nil || !pfx.Contains(a) {
					v.err(rp+"/address", "dhcp.reservation_addr", "address %q must be inside %s", r.Address, pfx)
				}
			}
		}
	}
	if r := v.c.Network.DHCP.Relay; r != nil {
		p := ptr("network", "dhcp", "relay")
		if len(r.Interfaces) == 0 {
			v.err(p+"/interfaces", "dhcp.relay_interfaces", "relay needs at least one interface")
		}
		for i, name := range r.Interfaces {
			v.requireDataIface(p+ptr("interfaces", i), name, "dhcp.relay_interface")
		}
		if len(r.Servers) == 0 {
			v.err(p+"/servers", "dhcp.relay_servers", "relay needs at least one server")
		}
		relay6 := false
		for i, s := range r.Servers {
			a, err := netip.ParseAddr(s)
			if err != nil {
				v.err(p+ptr("servers", i), "dhcp.relay_server", "%q is not an IP address", s)
			} else if !a.Unmap().Is4() {
				relay6 = true
			}
		}
		// Clients ask DHCPv6 for an address only when the router advertisements say so.
		for i, name := range r.Interfaces {
			if relay6 && v.c.Network.DHCP.Server6 == nil && !v.managedRA(name) {
				v.warn(p+ptr("interfaces", i), "dhcp.relay6_without_managed_ra",
					"DHCPv6 is relayed on %q, but its router advertisements do not send clients to DHCPv6 (mode dhcpv6 or assisted)", name)
			}
		}
		if v.c.Network.DHCP.Server != nil {
			for i, name := range r.Interfaces {
				for _, sn := range v.c.Network.DHCP.Server.Subnets {
					if sn.Interface == name {
						v.err(p+ptr("interfaces", i), "dhcp.relay_and_server", "interface %q cannot both serve and relay DHCP", name)
					}
				}
			}
		}
	}
}

// ipv6Clients checks IPv6 from the ISP and delegated prefixes (ADR-0079).
func (v *validator) ipv6Clients() {
	subnets := map[string]map[int]string{} // WAN → subnet id → interface
	for _, name := range v.order {
		it := v.ifaces[name]
		if c := it.ip.IPv6Client; c != nil {
			p := it.path + "/ipv6_client"
			switch {
			case it.ip.Management:
				v.err(p, "net.ipv6_client_mgmt", "a management interface is configured by the host, not the data plane")
			case it.kind != "interface" && it.kind != "vlan" && it.kind != "bond":
				v.err(p, "net.ipv6_client_kind", "IPv6 from the ISP needs an Ethernet interface, VLAN or bond; %q is a %s", name, it.kind)
			case it.ip.VRF != "":
				v.err(p, "net.ipv6_client_vrf", "IPv6 from the ISP works in the default table only")
			case it.ip.IPv6Delegated != nil:
				v.err(p, "net.ipv6_client_delegated", "an interface cannot both take IPv6 from the ISP and a delegated prefix")
			}
		}
		d := it.ip.IPv6Delegated
		if d == nil {
			continue
		}
		p := it.path + "/ipv6_delegated"
		if it.ip.Management {
			v.err(p, "net.ipv6_delegated_mgmt", "a management interface is configured by the host, not the data plane")
			continue
		}
		switch it.kind {
		case "interface", "vlan", "bond", "bridge":
		default:
			v.err(p, "net.ipv6_delegated_kind", "a delegated prefix needs an Ethernet interface, VLAN, bond or bridge; %q is a %s", name, it.kind)
			continue
		}
		if it.ip.VRF != "" {
			v.err(p, "net.ipv6_delegated_vrf", "delegated prefixes work in the default table only")
		}
		wan, ok := v.ifaces[d.From]
		if !ok || wan.ip.IPv6Client == nil || !wan.ip.IPv6Client.PrefixDelegation {
			v.err(p+"/from", "net.ipv6_delegated_from", "%q does not ask for a delegated prefix (ipv6_client.prefix_delegation)", d.From)
			continue
		}
		if d.SubnetID < 0 || d.SubnetID > 0xffff {
			v.err(p+"/subnet_id", "net.ipv6_subnet_id", "subnet_id must be between 0 and 65535")
			continue
		}
		if subnets[d.From] == nil {
			subnets[d.From] = map[int]string{}
		}
		if other, dup := subnets[d.From][d.SubnetID]; dup {
			v.err(p+"/subnet_id", "net.ipv6_subnet_duplicate", "subnet %d of %s is already used by %s", d.SubnetID, d.From, other)
			continue
		}
		subnets[d.From][d.SubnetID] = name
	}
}

// servesDHCP6 says whether network.dhcp.server6 has a subnet on the interface.
// managedRA reports whether the interface's router advertisements set the managed flag.
func (v *validator) managedRA(iface string) bool {
	for _, ra := range v.c.Network.RouterAdverts {
		if ra.Interface == iface && (ra.Mode == RADHCPv6 || ra.Mode == RAAssisted) {
			return true
		}
	}
	return false
}

func (v *validator) servesDHCP6(iface string) bool {
	s := v.c.Network.DHCP.Server6
	return s != nil && slices.ContainsFunc(s.Subnets, func(sn DHCPSubnet6) bool { return sn.Interface == iface })
}

// dhcp6 checks the DHCPv6 server (ADR-0078).
func (v *validator) dhcp6() {
	s := v.c.Network.DHCP.Server6
	if s == nil {
		return
	}
	if len(s.Subnets) == 0 {
		v.err(ptr("network", "dhcp", "server6", "subnets"), "dhcp6.no_subnets", "server6 needs at least one subnet")
	}
	seen := map[netip.Prefix]int{}
	seenIf := map[string]int{}
	for i, sn := range s.Subnets {
		p := ptr("network", "dhcp", "server6", "subnets", i)
		pfx, err := netip.ParsePrefix(sn.Subnet)
		if err != nil || !pfx.Addr().Is6() || pfx.Addr().Is4In6() || pfx.Addr().IsLinkLocalUnicast() {
			v.err(p+"/subnet", "dhcp6.subnet", "%q is not a global IPv6 prefix", sn.Subnet)
			continue
		}
		pfx = pfx.Masked()
		if j, dup := seen[pfx]; dup {
			v.err(p+"/subnet", "dhcp6.subnet_duplicate", "subnet %s already served at index %d", pfx, j)
		}
		seen[pfx] = i
		if j, dup := seenIf[sn.Interface]; dup {
			v.err(p+"/interface", "dhcp6.interface_duplicate", "interface %q already has a DHCPv6 subnet at index %d", sn.Interface, j)
		}
		seenIf[sn.Interface] = i
		if it, ok := v.requireDataIface(p+"/interface", sn.Interface, "dhcp6.interface"); ok {
			if !slices.ContainsFunc(it.ip.Addresses, func(a string) bool {
				ap, err := netip.ParsePrefix(a)
				return err == nil && ap.Addr().Is6() && pfx.Contains(ap.Addr())
			}) {
				v.err(p+"/interface", "dhcp6.interface_subnet", "interface %q has no address in %s", sn.Interface, pfx)
			}
		}
		if len(sn.Pools) == 0 {
			v.err(p+"/pools", "dhcp6.no_pools", "subnet needs at least one pool")
		}
		for k, pool := range sn.Pools {
			lo, hi, err := parseRange6(pool)
			if err != nil {
				v.err(p+ptr("pools", k), "dhcp6.pool", "%q: %v", pool, err)
				continue
			}
			if !pfx.Contains(lo) || !pfx.Contains(hi) {
				v.err(p+ptr("pools", k), "dhcp6.pool_outside", "pool %q is not inside %s", pool, pfx)
			}
		}
		for k, d := range sn.DNS {
			if a, err := netip.ParseAddr(d); err != nil || !a.Is6() || a.Is4In6() {
				v.err(p+ptr("dns", k), "dhcp6.dns", "%q is not an IPv6 address", d)
			}
		}
		for k, d := range sn.SearchDomains {
			if !validFQDN(d) {
				v.err(p+ptr("search_domains", k), "dhcp6.domain", "%q is not a valid DNS name", d)
			}
		}
		if sn.LeaseTime != 0 && (sn.LeaseTime.Std() < 10*time.Minute || sn.LeaseTime.Std() > 30*24*time.Hour) {
			v.err(p+"/lease_time", "dhcp6.lease_time", "lease_time must be between 10m and 720h")
		}
		seenDUID := map[string]int{}
		for k, r := range sn.Reservations {
			rp := p + ptr("reservations", k)
			duid, ok := normDUID(r.DUID)
			if !ok {
				v.err(rp+"/duid", "dhcp6.reservation_duid", "%q is not a DUID (2 to 130 hex bytes)", r.DUID)
			} else {
				if j, dup := seenDUID[duid]; dup {
					v.err(rp+"/duid", "dhcp6.reservation_duplicate", "DUID already reserved at index %d", j)
				}
				seenDUID[duid] = k
			}
			if a, err := netip.ParseAddr(r.Address); err != nil || !a.Is6() || !pfx.Contains(a) {
				v.err(rp+"/address", "dhcp6.reservation_addr", "address %q must be inside %s", r.Address, pfx)
			}
			if r.Hostname != "" && !validFQDN(r.Hostname) {
				v.err(rp+"/hostname", "dhcp6.reservation_hostname", "%q is not a valid host name", r.Hostname)
			}
		}
	}
	if r := v.c.Network.DHCP.Relay; r != nil {
		for i, name := range r.Interfaces {
			if v.servesDHCP6(name) {
				v.err(ptr("network", "dhcp", "relay", "interfaces", i), "dhcp.relay_and_server", "interface %q cannot both serve DHCPv6 and relay DHCP", name)
			}
		}
	}
}

// parseRange6 parses "a::1-a::2" (IPv6, start <= end).
func parseRange6(s string) (lo, hi netip.Addr, err error) {
	a, b, ok := strings.Cut(s, "-")
	if !ok {
		return lo, hi, fmt.Errorf("range must be start-end")
	}
	lo, err1 := netip.ParseAddr(strings.TrimSpace(a))
	hi, err2 := netip.ParseAddr(strings.TrimSpace(b))
	if err1 != nil || err2 != nil || !lo.Is6() || !hi.Is6() || lo.Is4In6() || hi.Is4In6() {
		return lo, hi, fmt.Errorf("start and end must be IPv6 addresses")
	}
	if hi.Less(lo) {
		return lo, hi, fmt.Errorf("end is before start")
	}
	return lo, hi, nil
}

// NormDUID returns a DUID as lower-case colon-separated hex ("00:01:…"), or false.
func NormDUID(s string) (string, bool) { return normDUID(s) }

func normDUID(s string) (string, bool) {
	h := strings.ToLower(strings.NewReplacer(":", "", "-", "", " ", "").Replace(s))
	if len(h) < 4 || len(h) > 260 || len(h)%2 != 0 {
		return "", false
	}
	var b strings.Builder
	for i := 0; i < len(h); i += 2 {
		c := h[i : i+2]
		if strings.Trim(c, "0123456789abcdef") != "" {
			return "", false
		}
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(c)
	}
	return b.String(), true
}

func (v *validator) dns() {
	r := v.c.Network.DNS.Resolver
	if r == nil {
		return
	}
	p := ptr("network", "dns", "resolver")
	if len(r.ListenInterfaces) == 0 {
		v.err(p+"/listen_interfaces", "dns.listen", "resolver needs at least one listen interface")
	}
	for i, name := range r.ListenInterfaces {
		v.requireDataIface(p+ptr("listen_interfaces", i), name, "dns.listen_interface")
	}
	if r.ISPDNS && len(r.Upstreams) > 0 {
		v.warn(p+"/isp_dns", "dns.isp_dns_ignored", "the ISP's DNS servers are not used while upstreams are set")
	}
	for i, u := range r.Upstreams {
		up := p + ptr("upstreams", i)
		host := u
		if h, _, err := net.SplitHostPort(u); err == nil {
			host = h
		}
		if r.DoT {
			if !validHostOrIP(host) {
				v.err(up, "dns.upstream", "%q is not a hostname or IP", u)
			}
		} else if _, err := netip.ParseAddr(host); err != nil {
			v.err(up, "dns.upstream_ip", "%q must be an IP[:port] unless dot is enabled", u)
		}
	}
	if r.DNS64 {
		if _, ok := v.c.Policy.NAT64Prefix(); !ok {
			v.err(p+"/dns64", "dns.dns64_without_nat64", "DNS64 needs an enabled NAT64 rule whose prefix is one IPv6 prefix (or the well-known 64:ff9b::/96)")
		}
	}
	if r.CacheSizeMB != 0 && (r.CacheSizeMB < 4 || r.CacheSizeMB > 4096) {
		v.err(p+"/cache_size_mb", "dns.cache", "cache_size_mb out of range 4..4096")
	}
	seen := map[string]int{}
	for i, f := range r.RPZ {
		fp := p + ptr("rpz", i)
		if !reName.MatchString(f.Name) {
			v.err(fp+"/name", "dns.rpz_name", "invalid RPZ name %q", f.Name)
		}
		if j, dup := seen[f.Name]; dup {
			v.err(fp+"/name", "dns.rpz_duplicate", "RPZ %q already defined at index %d", f.Name, j)
		}
		seen[f.Name] = i
		if !strings.HasPrefix(f.URL, "https://") && !strings.HasPrefix(f.URL, "file://") {
			v.err(fp+"/url", "dns.rpz_url", "RPZ url must be https:// or file://")
		}
		switch f.Action {
		case "", "nxdomain", "nodata", "drop", "passthru":
		default:
			v.err(fp+"/action", "dns.rpz_action", "unknown action %q", f.Action)
		}
		// A feed for some zones (ENG-04): the zones exist, and the resolver serves some of their
		// interfaces (else no client of the zone asks it).
		for j, z := range f.Zones {
			var zone *policy.Zone
			if v.c.Policy != nil {
				for k := range v.c.Policy.Zones {
					if v.c.Policy.Zones[k].Name == z {
						zone = &v.c.Policy.Zones[k]
					}
				}
			}
			zp := fp + ptr("zones", j)
			if zone == nil {
				v.err(zp, "dns.rpz_zone", "RPZ %q: zone %q is not defined", f.Name, z)
				continue
			}
			served := false
			for _, i := range zone.Interfaces {
				served = served || slices.Contains(r.ListenInterfaces, i)
			}
			if !served {
				v.warn(zp, "dns.rpz_zone_not_served", "RPZ %q: the resolver listens on no interface of zone %q, so no client there uses the feed", f.Name, z)
			}
		}
	}
}

func (v *validator) policy() {
	pol := v.c.Policy
	if pol == nil {
		// A data-plane interface without any policy would forward nothing (default deny) or
		// everything depending on defaults; flag it.
		for name, it := range v.ifaces {
			if !it.ip.Management {
				if _, member := v.members[name]; !member {
					v.warn(ptr("policy"), "pol.missing", "data-plane interfaces exist but no policy is defined; default action applies")
					break
				}
			}
		}
		return
	}
	if err := policy.Validate(pol); err != nil {
		// policy.Validate returns a joined error; surface it as one problem per line.
		lines := strings.Split(err.Error(), "\n")
		if len(lines) > 1 {
			lines = lines[1:] // drop the "policy invalid: N problem(s):" header
		}
		for _, line := range lines {
			line = strings.TrimPrefix(strings.TrimSpace(line), "- ")
			if line == "" {
				continue
			}
			v.err(ptr("policy"), "pol.invalid", "%s", line)
		}
	}
	zoned := map[string]string{}
	for zi, z := range pol.Zones {
		for ii, name := range z.Interfaces {
			ip := ptr("policy", "zones", zi, "interfaces", ii)
			if _, ok := v.requireDataIface(ip, name, "pol.zone_interface"); !ok {
				continue
			}
			if prev, dup := zoned[name]; dup && prev != z.Name {
				v.err(ip, "pol.zone_interface_twice", "interface %q is in zone %q and %q", name, prev, z.Name)
			}
			zoned[name] = z.Name
		}
	}
	for _, name := range v.order {
		it := v.ifaces[name]
		if it.ip.Management || it.ip.Disabled {
			continue
		}
		if _, member := v.members[name]; member {
			continue
		}
		if len(it.ip.Addresses) == 0 && !it.ip.DHCPClient && it.kind != "pppoe" {
			continue // L2-only parent (e.g. a bond carrying VLANs) forwards nothing itself
		}
		if _, ok := zoned[name]; !ok {
			v.warn(it.path, "pol.unzoned_interface", "%s %q is not assigned to any zone; policy default action applies", it.kind, name)
		}
	}
	// Cross-section references: IPS and capture profiles named in rules must exist.
	ips := map[string]bool{}
	for _, p := range v.c.Security.IPSProfiles {
		ips[p.Name] = true
	}
	caps := map[string]bool{}
	for _, p := range v.c.Security.CaptureProfiles {
		caps[p.Name] = true
	}
	for ri, r := range pol.Rules {
		if r.IPSProfile != "" && !ips[r.IPSProfile] {
			v.err(ptr("policy", "rules", ri, "ips_profile"), "pol.ips_profile_missing", "IPS profile %q is not defined in security.ips_profiles", r.IPSProfile)
		}
		if r.CaptureProfile != "" && !caps[r.CaptureProfile] {
			v.err(ptr("policy", "rules", ri, "capture_profile"), "pol.capture_profile_missing", "capture profile %q is not defined in security.capture_profiles", r.CaptureProfile)
		}
	}
}

// remoteAccess checks vpn.ipsec_remote_access (DP-19, ADR-0077).
func (v *validator) remoteAccess() {
	ra := v.c.VPN.IPsecRemoteAccess
	if ra == nil {
		return
	}
	p := ptr("vpn", "ipsec_remote_access")
	if !reTunnelIPsec.MatchString(ra.Interface) {
		v.err(p+"/interface", "vpn.if_name", "the remote-access interface is named ipsecN")
	}
	if !validHostOrIP(ra.ServerName) {
		v.err(p+"/server_name", "vpn.ra_server_name", "%q is not a DNS name or IP address", ra.ServerName)
	}
	if ra.LocalAddr != "" {
		if a, err := netip.ParseAddr(ra.LocalAddr); err != nil {
			v.err(p+"/local_addr", "vpn.local", "%q is not an IP address", ra.LocalAddr)
		} else if !v.hasAddress(a) {
			v.err(p+"/local_addr", "vpn.local_not_configured", "%s is not configured on any interface", a)
		}
	}
	pool, err := netip.ParsePrefix(ra.Pool)
	switch {
	case err != nil || !pool.Addr().Is4():
		v.err(p+"/pool", "vpn.ra_pool", "%q is not an IPv4 prefix", ra.Pool)
	case pool.Bits() < 16 || pool.Bits() > 30:
		v.err(p+"/pool", "vpn.ra_pool", "the pool is a /16 to /30")
	default:
		pool = pool.Masked()
		for name, i := range v.ifaces {
			if i.ip == nil {
				continue
			}
			for _, a := range i.ip.Addresses {
				if q, err := netip.ParsePrefix(a); err == nil && q.Masked().Overlaps(pool) {
					v.err(p+"/pool", "vpn.ra_pool_overlap", "the pool %s overlaps %s on %s", pool, q.Masked(), name)
				}
			}
		}
	}
	if len(ra.DNS) > 2 {
		v.err(p+"/dns", "vpn.ra_dns", "at most 2 DNS servers")
	}
	for k, d := range ra.DNS {
		if a, err := netip.ParseAddr(d); err != nil || !a.Is4() {
			v.err(p+ptr("dns", k), "vpn.ra_dns", "%q is not an IPv4 address", d)
		}
	}
	for k, n := range ra.Networks {
		if q, err := netip.ParsePrefix(n); err != nil || !q.Addr().Is4() {
			v.err(p+ptr("networks", k), "vpn.ts", "%q is not an IPv4 prefix", n)
		}
	}
	if len(ra.Users) == 0 && len(ra.DirectoryGroups) == 0 {
		v.err(p+"/users", "vpn.ra_no_users", "add at least one user, or admit directory groups")
	}
	v.directoryGroups(p, ra.DirectoryGroups)
	names := map[string]int{}
	for k, u := range ra.Users {
		up := p + ptr("users", k)
		if !reVPNUser.MatchString(u.Name) {
			v.err(up+"/name", "vpn.ra_user", "invalid user name %q", u.Name)
		}
		if j, dup := names[strings.ToLower(u.Name)]; dup {
			v.err(up+"/name", "vpn.ra_user_duplicate", "user %q already defined at index %d", u.Name, j)
		}
		names[strings.ToLower(u.Name)] = k
		if v.c.Identity != nil && slices.ContainsFunc(v.c.Identity.Users, func(d NetworkUser) bool { return strings.EqualFold(d.Name, u.Name) }) {
			v.err(up+"/name", "vpn.ra_user_directory", "user %q is also a directory user (identity.users): keep one", u.Name)
		}
		if !reSecretRef.MatchString(u.Password) {
			v.err(up+"/password", "sys.secret_ref", "password must be a secret:// reference")
		}
	}
}

var (
	reTunnelIPsec = regexp.MustCompile(`^ipsec[0-9]{1,4}$`)
	reVPNUser     = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,64}$`)
)

func (v *validator) vpn() {
	seen := map[string]int{}
	for i, c := range v.c.VPN.IPsec {
		p := ptr("vpn", "ipsec", i)
		if !reName.MatchString(c.Name) {
			v.err(p+"/name", "vpn.name", "invalid connection name %q", c.Name)
		}
		if j, dup := seen[c.Name]; dup {
			v.err(p+"/name", "vpn.duplicate", "connection %q already defined at index %d", c.Name, j)
		}
		seen[c.Name] = i
		if c.RemoteAddr != "%any" && !validHostOrIP(c.RemoteAddr) {
			v.err(p+"/remote_addr", "vpn.remote", "%q is not an IP, hostname or %%any", c.RemoteAddr)
		}
		if c.LocalAddr != "" {
			if a, err := netip.ParseAddr(c.LocalAddr); err != nil {
				v.err(p+"/local_addr", "vpn.local", "%q is not an IP address", c.LocalAddr)
			} else if !v.hasAddress(a) {
				v.err(p+"/local_addr", "vpn.local_not_configured", "%s is not configured on any interface", a)
			}
		}
		if c.PSK != "" && !reSecretRef.MatchString(c.PSK) {
			v.err(p+"/psk", "sys.secret_ref", "psk must be a secret:// reference")
		}
		if c.Certificate != "" && !reSecretRef.MatchString(c.Certificate) {
			v.err(p+"/certificate", "sys.secret_ref", "certificate must be a secret:// reference")
		}
		switch c.Auth {
		case "", "psk":
			if c.PSK == "" && c.Disabled {
				v.warn(p+"/psk", "vpn.no_psk", "connection %q has no pre-shared key: set one, or auth: certificate, before enabling it", c.Name)
			} else if c.PSK == "" {
				v.err(p+"/psk", "vpn.no_psk", "connection %q needs a pre-shared key, or auth: certificate", c.Name)
			}
			if c.Certificate != "" || c.PeerCA != "" {
				v.err(p+"/auth", "vpn.auth", "certificate and peer_ca need auth: certificate")
			}
		case "certificate":
			// ADR-0083: the peer is pinned by its identity, not only by the CA.
			if c.PeerCA == "" {
				v.err(p+"/peer_ca", "vpn.peer_ca", "auth: certificate needs the peer's CA certificate (peer_ca)")
			} else if !strings.Contains(c.PeerCA, "-----BEGIN CERTIFICATE-----") {
				v.err(p+"/peer_ca", "vpn.peer_ca", "peer_ca must be one or more PEM certificates")
			}
			if _, err := netip.ParseAddr(c.RemoteAddr); err != nil && c.RemoteID == "" {
				v.err(p+"/remote_id", "vpn.remote_id", "a peer given by host name or %%any needs remote_id: the identity its certificate must carry")
			}
			if c.PSK != "" {
				v.err(p+"/psk", "vpn.auth", "a pre-shared key is not used with auth: certificate")
			}
		default:
			v.err(p+"/auth", "vpn.auth", "auth must be psk or certificate")
		}
		for k, ts := range c.LocalTS {
			if _, err := netip.ParsePrefix(ts); err != nil {
				v.err(p+ptr("local_ts", k), "vpn.ts", "%q is not a CIDR prefix", ts)
			}
		}
		for k, ts := range c.RemoteTS {
			if _, err := netip.ParsePrefix(ts); err != nil {
				v.err(p+ptr("remote_ts", k), "vpn.ts", "%q is not a CIDR prefix", ts)
			}
		}
		if c.Interface != "" {
			// ipsecN names are registered as interfaces (collectTunnels), which reports duplicates.
			if _, exists := v.ifaces[c.Interface]; exists && !strings.HasPrefix(c.Interface, "ipsec") {
				v.err(p+"/interface", "vpn.if_collision", "tunnel interface %q collides with a configured interface", c.Interface)
			}
			if !strings.HasPrefix(c.Interface, "ipsec") {
				v.err(p+"/interface", "vpn.if_name", "route-based tunnel interfaces are named ipsecN")
			}
		}
	}
	v.remoteAccess()
	v.openVPN()
	v.pppoeServer()
	ports := map[int]int{}
	for i, w := range v.c.VPN.WireGuard {
		p := ptr("vpn", "wireguard", i)
		if w.Source != "" {
			if _, err := netip.ParseAddr(w.Source); err != nil {
				v.err(p+"/source", "vpn.wg_source", "source must be an IP address")
			}
		}
		if w.ListenPort < 1 || w.ListenPort > 65535 {
			v.err(p+"/listen_port", "vpn.wg_port", "listen_port out of range")
		}
		if j, dup := ports[w.ListenPort]; dup {
			v.err(p+"/listen_port", "vpn.wg_port_duplicate", "listen_port %d already used at index %d", w.ListenPort, j)
		}
		ports[w.ListenPort] = i
		if !reSecretRef.MatchString(w.PrivateKey) {
			v.err(p+"/private_key", "sys.secret_ref", "private_key must be a secret:// reference")
		}
		for k, a := range w.Addresses {
			if _, err := netip.ParsePrefix(a); err != nil {
				v.err(p+ptr("addresses", k), "net.address", "%q is not a CIDR address", a)
			}
		}
		if w.MTU != 0 && (w.MTU < 1280 || w.MTU > 9216) {
			v.err(p+"/mtu", "net.mtu", "MTU out of range 1280..9216")
		}
		keys := map[string]int{}
		for k, peer := range w.Peers {
			pp := p + ptr("peers", k)
			if len(peer.PublicKey) != 44 {
				v.err(pp+"/public_key", "vpn.wg_key", "public_key must be a 44-character base64 key")
			}
			if j, dup := keys[peer.PublicKey]; dup {
				v.err(pp+"/public_key", "vpn.wg_peer_duplicate", "peer key already used at index %d", j)
			}
			keys[peer.PublicKey] = k
			if peer.PresharedKey != "" && !reSecretRef.MatchString(peer.PresharedKey) {
				v.err(pp+"/preshared_key", "sys.secret_ref", "preshared_key must be a secret:// reference")
			}
			if peer.Endpoint != "" {
				if h, _, err := net.SplitHostPort(peer.Endpoint); err != nil || !validHostOrIP(h) {
					v.err(pp+"/endpoint", "vpn.wg_endpoint", "endpoint must be host:port")
				}
			}
			if len(peer.AllowedIPs) == 0 {
				v.err(pp+"/allowed_ips", "vpn.wg_allowed", "peer needs at least one allowed prefix")
			}
			for m, a := range peer.AllowedIPs {
				if _, err := netip.ParsePrefix(a); err != nil {
					v.err(pp+ptr("allowed_ips", m), "vpn.wg_allowed", "%q is not a CIDR prefix", a)
				}
			}
		}
	}
}

func (v *validator) hasAddress(a netip.Addr) bool {
	for _, it := range v.ifaces {
		for _, s := range it.ip.Addresses {
			if p, err := netip.ParsePrefix(s); err == nil && p.Addr() == a {
				return true
			}
		}
	}
	return false
}

func (v *validator) security() {
	if r := v.c.Security.ControlPlane.RatePPS; r != 0 && (r < 100 || r > 10_000_000) {
		v.err(ptr("security", "control_plane", "rate_pps"), "sec.copp_rate", "rate_pps must be between 100 and 10000000 (0 = default %d)", DefaultControlPlanePPS)
	}
	seen := map[string]int{}
	for i, p := range v.c.Security.IPSProfiles {
		pp := ptr("security", "ips_profiles", i)
		if !reName.MatchString(p.Name) {
			v.err(pp+"/name", "sec.name", "invalid profile name %q", p.Name)
		}
		if j, dup := seen[p.Name]; dup {
			v.err(pp+"/name", "sec.duplicate", "profile %q already defined at index %d", p.Name, j)
		}
		seen[p.Name] = i
		switch p.Mode {
		case "ids", "ips":
		default:
			v.err(pp+"/mode", "sec.ips_mode", "mode must be ids or ips")
		}
		if p.DropOnSeverity < 0 || p.DropOnSeverity > 4 {
			v.err(pp+"/drop_on_severity", "sec.ips_severity", "drop_on_severity out of range 0..4")
		}
		if p.Mode == "ids" && p.DropOnSeverity != 0 {
			v.warn(pp+"/drop_on_severity", "sec.ips_drop_in_ids", "drop_on_severity has no effect in ids mode")
		}
		b := p.Block
		if b.OnSeverity < 0 || b.OnSeverity > 4 {
			v.err(pp+"/block/on_severity", "sec.block_severity", "block.on_severity out of range 0..4")
		}
		switch b.Address {
		case "", "none", "source", "destination", "both":
		default:
			v.err(pp+"/block/address", "sec.block_address", "block.address must be none, source, destination or both")
		}
		if b.AddressMinutes < 0 || b.AddressMinutes > 10080 {
			v.err(pp+"/block/address_minutes", "sec.block_minutes", "block.address_minutes out of range 0..10080 (7 days)")
		}
		if b.OnSeverity == 0 && (len(b.Categories) > 0 || (b.Address != "" && b.Address != "none") || b.AddressMinutes != 0) {
			v.warn(pp+"/block", "sec.block_off", "blocking settings have no effect while block.on_severity is 0")
		}
		if p.BypassAfterMB < 0 || p.BypassAfterMB > MaxBypassMB {
			v.err(pp+"/bypass_after_mb", "sec.bypass_mb", "bypass_after_mb out of range 0..%d", MaxBypassMB)
		}
		if len(p.BypassApps) > 64 {
			v.err(pp+"/bypass_apps", "sec.bypass_apps", "at most 64 bypass applications")
		}
		for j, a := range p.BypassApps {
			if !reBypassApp.MatchString(a) || strings.Contains(a, ",") {
				v.err(fmt.Sprintf("%s/bypass_apps/%d", pp, j), "sec.bypass_app", "invalid application name %q (an nDPI name such as YouTube, TLS.Netflix or cat:Streaming)", a)
			}
		}
		if (p.BypassAfterMB > 0 || len(p.BypassApps) > 0) && v.c.Security.DPI.Disabled {
			v.warn(pp, "sec.bypass_no_dpi", "flow bypass needs DPI (security.dpi), which is disabled: flows are inspected in full")
		}
	}
	if n := len(v.c.Security.IPSProfiles); n > MaxIPSProfiles {
		v.err(ptr("security", "ips_profiles"), "sec.ips_profiles_max", "at most %d IPS profiles (%d defined)", MaxIPSProfiles, n)
	}
	for i, c := range v.c.Security.BlockExceptions {
		if _, err := netip.ParsePrefix(c); err != nil {
			if _, err2 := netip.ParseAddr(c); err2 != nil {
				v.err(ptr("security", "block_exceptions", i), "sec.block_exception", "%q is not an address or network (CIDR)", c)
			}
		}
	}
	v.tlsInspection()
	if n := len(v.c.Security.Suppressions); n > MaxSuppressions {
		v.err(ptr("security", "suppressions"), "sec.suppressions_max", "at most %d suppressions (%d defined)", MaxSuppressions, n)
	}
	for i, s := range v.c.Security.Suppressions {
		sp := ptr("security", "suppressions", i)
		if s.SID == 0 {
			v.err(sp+"/sid", "sec.suppress_sid", "a signature id is required")
		}
		switch s.Track {
		case "":
			if len(s.IPs) > 0 {
				v.err(sp+"/ips", "sec.suppress_ips", "addresses need a track (by_src, by_dst or by_either)")
			}
		case "by_src", "by_dst", "by_either":
			if len(s.IPs) == 0 {
				v.err(sp+"/ips", "sec.suppress_ips", "track %s needs at least one address", s.Track)
			}
		default:
			v.err(sp+"/track", "sec.suppress_track", "track must be by_src, by_dst or by_either")
		}
		for j, a := range s.IPs {
			if _, err := netip.ParsePrefix(a); err != nil {
				if _, err2 := netip.ParseAddr(a); err2 != nil {
					v.err(fmt.Sprintf("%s/ips/%d", sp, j), "sec.suppress_ip", "%q is not an address or network (CIDR)", a)
				}
			}
		}
		if len(s.Note) > 200 || strings.ContainsAny(s.Note, "\n\r") {
			v.err(sp+"/note", "sec.suppress_note", "the note is one line of at most 200 characters")
		}
	}
	for i, a := range v.c.Security.L2Guard.Protected {
		if _, err := netip.ParseAddr(a); err != nil {
			v.err(ptr("security", "l2_guard", "protected", i), "sec.l2_protected", "%q is not an IP address", a)
		}
	}
	if g := v.c.Security.L2Guard; g.StormPPS != 0 && g.StormPPS < 100 {
		v.err(ptr("security", "l2_guard", "storm_pps"), "sec.l2_storm", "storm_pps must be at least 100")
	}
	v.zeek()
	seen = map[string]int{}
	for i, p := range v.c.Security.CaptureProfiles {
		pp := ptr("security", "capture_profiles", i)
		if !reName.MatchString(p.Name) {
			v.err(pp+"/name", "sec.name", "invalid profile name %q", p.Name)
		}
		if j, dup := seen[p.Name]; dup {
			v.err(pp+"/name", "sec.duplicate", "profile %q already defined at index %d", p.Name, j)
		}
		seen[p.Name] = i
		if p.Snaplen != 0 && (p.Snaplen < 64 || p.Snaplen > 65535) {
			v.err(pp+"/snaplen", "sec.snaplen", "snaplen out of range 64..65535")
		}
		if p.MaxMBPerDay < 0 || p.MaxMBPerDay > 1000000 {
			v.err(pp+"/max_mb_per_day", "sec.capture_limit", "max_mb_per_day out of range 0..1000000")
		}
	}
	if n := len(v.c.Security.CaptureProfiles); n > MaxCaptureProfiles {
		v.err(ptr("security", "capture_profiles"), "sec.capture_profiles", "%d capture profiles; at most %d", n, MaxCaptureProfiles)
	}
	switch v.c.Security.FirewallEngine {
	case "", FirewallEngineV1, FirewallEngineV2Shadow, FirewallEngineV2:
	default:
		v.err(ptr("security", "firewall_engine"), "sec.firewall_engine", "firewall_engine %q: v1, v2-shadow or v2", v.c.Security.FirewallEngine)
	}
	if d := v.c.Security.CaptureDiskPercent; d != 0 && (d < 1 || d > 80) {
		v.err(ptr("security", "capture_disk_percent"), "sec.capture_disk_percent", "capture_disk_percent out of range 1..80")
	}
	if u := v.c.Security.URLCategories; u.Source != "" && u.Source != URLCategorySourceUpdates && (!strings.HasPrefix(u.Source, "https://") || !strings.HasSuffix(u.Source, "/")) {
		v.err(ptr("security", "url_categories", "source"), "sec.urlcat_source", "url_categories source must be an https:// URL ending in '/', or %q", URLCategorySourceUpdates)
	}
	if u := v.c.Security.URLCategories; u.Interval != 0 && u.Interval.Std() < time.Hour {
		v.err(ptr("security", "url_categories", "interval"), "sec.urlcat_interval", "url_categories interval must be >= 1h")
	}
	v.reportCategories()
	v.customRules()
	seen = map[string]int{}
	for i, f := range v.c.Security.Feeds {
		fp := ptr("security", "feeds", i)
		if j, dup := seen[f.Name]; dup {
			v.err(fp+"/name", "sec.duplicate", "feed %q already defined at index %d", f.Name, j)
		}
		seen[f.Name] = i
		switch f.Type {
		case "ip", "domain", "url", "suricata-rules":
		default:
			v.err(fp+"/type", "sec.feed_type", "unknown feed type %q", f.Type)
		}
		if f.URL != "" && !strings.HasPrefix(f.URL, "https://") {
			v.err(fp+"/url", "sec.feed_url", "feed url must use https://")
		}
		if f.Interval != 0 && f.Interval.Std() < 5*time.Minute {
			v.err(fp+"/interval", "sec.feed_interval", "interval must be >= 5m")
		}
		switch f.Type {
		case "ip":
			// The name is a file name on the appliance and in the update repository (ADR-0088).
			if !feedNameRe.MatchString(f.Name) {
				v.err(fp+"/name", "sec.feed_name", "IP feed name %q: letters, digits, '.', '_' and '-', up to 64", f.Name)
			}
		case "suricata-rules":
			// Without a URL the name is a target in the update repository (rulesets/<name>.tar.gz).
			if f.URL == "" && !feedNameRe.MatchString(f.Name) {
				v.err(fp+"/name", "sec.feed_name", "rule feed name %q: letters, digits, '.', '_' and '-', up to 64", f.Name)
			}
		case "domain":
			// The feed is the web category feed-<name> (ADR-0148).
			if !urlcat.FeedNameRe.MatchString(f.Name) {
				v.err(fp+"/name", "sec.feed_name", "domain feed name %q: lower-case letters, digits, '_' and '-', up to 26, starting with a letter or digit", f.Name)
			}
		case "url":
			if !f.Disabled {
				v.warn(fp+"/type", "sec.feed_unused", "feed %q: url feeds are not used; a domain feed blocks whole sites by name (web category feed-<name>)", f.Name)
			}
		}
	}
	// Web categories of domain feeds name an enabled domain feed (ADR-0148).
	if v.c.Policy != nil {
		domain := map[string]bool{}
		for _, f := range v.c.Security.Feeds {
			if f.Type == "domain" && !f.Disabled {
				domain[f.Name] = true
			}
		}
		for i, a := range v.c.Policy.AppObjects {
			for j, w := range a.WebCategories {
				if n, ok := urlcat.FeedOf(w); ok && !domain[n] {
					v.err(ptr("policy", "app_objects", i, "web_categories", j), "sec.feed_unknown", "app object %q: web category %q needs an enabled domain feed %q in security.feeds", a.Name, w, n)
				}
			}
		}
	}
	// Address objects of type feed name IP feeds (ADR-0088).
	if v.c.Policy != nil {
		types := map[string]string{}
		for _, f := range v.c.Security.Feeds {
			types[f.Name] = f.Type
		}
		for i, a := range v.c.Policy.AddressObjects {
			if a.Type != policy.AddressFeed {
				continue
			}
			for j, n := range a.Values {
				fp := ptr("policy", "address_objects", i, "values", j)
				switch t, ok := types[n]; {
				case !ok:
					v.err(fp, "sec.feed_unknown", "address object %q: no feed %q in security.feeds", a.Name, n)
				case t != "ip":
					v.err(fp, "sec.feed_not_ip", "address object %q: feed %q is a %s feed; address objects take IP feeds", a.Name, n, t)
				}
			}
		}
	}
	v.customApps()
}

// customApps checks the custom application signatures (ADR-0120). Whether a name collides with
// one of nDPI's applications only gdpi can tell; the commit fails there.
func (v *validator) customApps() {
	apps := v.c.Security.DPI.CustomApps
	base := ptr("security", "dpi", "custom_apps")
	if len(apps) > MaxCustomApps {
		v.err(base, "dpi.custom_too_many", "at most %d custom applications, not %d", MaxCustomApps, len(apps))
	}
	seen := map[string]int{}
	for i, a := range apps {
		ap := ptr("security", "dpi", "custom_apps", i)
		if !customAppNameRe.MatchString(a.Name) {
			v.err(ap+"/name", "dpi.custom_name", "custom application name %q: a letter, then letters, digits, _ or -, at most 48", a.Name)
		}
		if j, dup := seen[strings.ToLower(a.Name)]; dup {
			v.err(ap+"/name", "sec.duplicate", "custom application %q already defined at index %d", a.Name, j)
		} else {
			seen[strings.ToLower(a.Name)] = i
		}
		if len(a.Description) > 200 {
			v.err(ap+"/description", "dpi.custom_description", "description longer than 200 characters")
		}
		if len(a.Hosts)+len(a.Prefixes)+len(a.Ports) == 0 {
			v.err(ap, "sec.app_empty", "custom application %q has no hosts, prefixes or ports", a.Name)
		}
		if len(a.Hosts) > MaxCustomAppHosts {
			v.err(ap+"/hosts", "dpi.custom_hosts", "at most %d host names", MaxCustomAppHosts)
		}
		for k, h := range a.Hosts {
			if !customHostRe.MatchString(h) || len(h) > 253 {
				v.err(ap+ptr("hosts", k), "dpi.custom_host", "%q is not a host name (lower-case letters, digits, - and ., no wildcard: example.com matches its subdomains)", h)
			}
		}
		if len(a.Prefixes) > MaxCustomAppPrefixes {
			v.err(ap+"/prefixes", "dpi.custom_prefixes", "at most %d prefixes", MaxCustomAppPrefixes)
		}
		for k, p := range a.Prefixes {
			if pf, err := netip.ParsePrefix(p); err != nil || pf.Masked() != pf {
				v.err(ap+ptr("prefixes", k), "sec.app_prefix", "%q is not a network in CIDR form (host bits zero)", p)
			}
		}
		count := map[string]int{}
		for k, p := range a.Ports {
			proto, spec, ok := strings.Cut(p, ":")
			if !ok || (proto != "tcp" && proto != "udp") {
				v.err(ap+ptr("ports", k), "sec.app_port", "%q must be tcp:<port>, udp:<port> or a range such as tcp:8000-8100", p)
				continue
			}
			if _, _, ok := parseCustomPort(spec); !ok {
				v.err(ap+ptr("ports", k), "sec.app_port", "%q: one port or one range low-high (1-65535)", p)
				continue
			}
			if count[proto]++; count[proto] == MaxCustomAppPorts+1 {
				v.err(ap+ptr("ports", k), "dpi.custom_ports", "at most %d %s ports or ranges per application (nDPI's limit)", MaxCustomAppPorts, proto)
			}
		}
	}
	if len(apps) > 0 && v.c.Security.DPI.Disabled {
		v.warn(base, "dpi.custom_unused", "DPI is disabled: custom applications are not used")
	}
}

var (
	customAppNameRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,47}$`)
	customHostRe    = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// parseCustomPort reads "443" or "8000-8100".
func parseCustomPort(s string) (lo, hi uint16, ok bool) {
	a, b, isRange := strings.Cut(s, "-")
	l, err1 := strconv.ParseUint(a, 10, 16)
	h := l
	var err2 error
	if isRange {
		h, err2 = strconv.ParseUint(b, 10, 16)
	}
	if err1 != nil || err2 != nil || l == 0 || h < l {
		return 0, 0, false
	}
	return uint16(l), uint16(h), true
}

// ParseCustomAppPort reads a custom application port ("tcp:443", "udp:5000-5010", ADR-0120).
func ParseCustomAppPort(p string) (proto string, lo, hi uint16, ok bool) {
	proto, spec, found := strings.Cut(p, ":")
	if !found || (proto != "tcp" && proto != "udp") {
		return "", 0, 0, false
	}
	lo, hi, ok = parseCustomPort(spec)
	return proto, lo, hi, ok
}

func (v *validator) ha() {
	h := &v.c.HA
	p := ptr("ha")
	switch h.Mode {
	case "", "standalone":
		if h.PeerAddr != "" || len(h.VRRP) > 0 || h.Role != "" {
			v.err(p+"/mode", "ha.standalone_with_peer", "role, peer_addr and vrrp require mode active-passive")
		}
		return
	case "active-passive":
	default:
		v.err(p+"/mode", "ha.mode", "unknown HA mode %q", h.Mode)
		return
	}
	if h.Role != HAPrimary && h.Role != HASecondary {
		v.err(p+"/role", "ha.role", "role must be primary or secondary")
	}
	if _, err := netip.ParseAddr(h.PeerAddr); err != nil {
		v.err(p+"/peer_addr", "ha.peer", "peer_addr must be an IP address")
	} else if _, _, ok := v.c.SyncAddr(); !ok {
		v.err(p+"/peer_addr", "ha.peer_subnet", "peer_addr %s is not in a subnet of this node's interfaces (static addresses): the nodes need a link to sync over", h.PeerAddr)
	}
	if !reSecretRef.MatchString(h.PairKey) {
		v.err(p+"/pair_key", "ha.pair_key", "pair_key must be a secret:// reference (the same key on both nodes)")
	}
	if len(h.VRRP) == 0 {
		v.err(p+"/vrrp", "ha.no_vrrp", "active-passive requires at least one VRRP group")
	}
	seen := map[string]int{}
	for i, g := range h.VRRP {
		gp := ptr("ha", "vrrp", i)
		it, ok := v.requireDataIface(gp+"/interface", g.Interface, "ha.vrrp_interface")
		if g.VRID < 1 || g.VRID > 255 {
			v.err(gp+"/vrid", "ha.vrid", "vrid out of range 1..255")
		}
		key := g.Interface + "/" + strconv.Itoa(g.VRID)
		if j, dup := seen[key]; dup {
			v.err(gp+"/vrid", "ha.vrid_duplicate", "vrid %d on %s already defined at index %d", g.VRID, g.Interface, j)
		}
		seen[key] = i
		if g.Priority != 0 && (g.Priority < 2 || g.Priority > 254) {
			v.err(gp+"/priority", "ha.priority", "priority out of range 2..254")
		}
		if a := g.AdvertisementMS; a != 0 && (a < 100 || a > 40950 || a%10 != 0) {
			v.err(gp+"/advertisement_ms", "ha.advert", "advertisement_ms must be 100..40950 in steps of 10")
		}
		if ok && (it.ip.DHCPClient || it.ip.IPv6Client != nil || it.ip.IPv6Delegated != nil) {
			v.err(gp+"/interface", "ha.vrrp_dynamic", "%s takes its address dynamically; a VRRP interface needs static addresses", g.Interface)
		}
		if len(g.VIPs) == 0 {
			v.err(gp+"/vips", "ha.no_vips", "VRRP group needs at least one virtual address")
		}
		fam := 0 // 4 or 6: one family per group (a VR is IPv4 or IPv6)
		for k, vip := range g.VIPs {
			vp, err := netip.ParsePrefix(vip)
			if err != nil {
				v.err(gp+ptr("vips", k), "ha.vip", "%q is not a CIDR address", vip)
				continue
			}
			f := 4
			if vp.Addr().Is6() {
				f = 6
			}
			if fam == 0 {
				fam = f
			} else if f != fam {
				v.err(gp+ptr("vips", k), "ha.vip_family", "a group's virtual addresses are all IPv4 or all IPv6")
			}
			if ok {
				inSubnet := false
				for _, a := range it.ip.Addresses {
					ap, err := netip.ParsePrefix(a)
					if err != nil {
						continue
					}
					if ap.Addr() == vp.Addr() {
						v.err(gp+ptr("vips", k), "ha.vip_own", "virtual address %s is %s's own address; give the interface another one", vp.Addr(), g.Interface)
					}
					if ap.Masked().Contains(vp.Addr()) {
						inSubnet = true
					}
				}
				if !inSubnet {
					v.err(gp+ptr("vips", k), "ha.vip_subnet", "virtual address %s is not in a subnet of %s", vip, g.Interface)
				}
			}
		}
		dec := 0
		tracked := map[string]bool{}
		for k, tr := range g.Track {
			tp := gp + ptr("track", k)
			tt, tok := v.requireDataIface(tp+"/interface", tr.Interface, "ha.track_interface")
			if tracked[tr.Interface] {
				v.err(tp+"/interface", "ha.track_duplicate", "%s is tracked twice", tr.Interface)
			}
			tracked[tr.Interface] = true
			if tr.Decrement != 0 && (tr.Decrement < 1 || tr.Decrement > 254) {
				v.err(tp+"/decrement", "ha.track_decrement", "decrement must be 1..254")
			}
			if tr.Decrement == 0 {
				dec += VRRPDefaultDecrement
			} else {
				dec += tr.Decrement
			}
			// VPP counts a tracked interface as up only with an address of the group's family.
			if tok && fam != 0 && !tt.ip.DHCPClient && !hasFamily(tt.ip.Addresses, fam) && (fam != 6 || tt.ip.IPv6Client == nil) {
				v.err(tp+"/interface", "ha.track_no_address", "%s has no IPv%d address: it would always count as down", tr.Interface, fam)
			}
		}
		if len(g.Track) > 0 && !g.PreemptOn() {
			v.warn(gp+"/preempt", "ha.track_no_preempt", "tracking hands over only when the other node preempts; turn preempt on")
		}
		if len(g.Track) > 0 && dec <= VRRPSecondaryOffset {
			v.warn(gp+"/track", "ha.track_too_small", "the decrements add up to %d: a lost interface leaves the primary above the secondary (100 lower), so it does not hand over", dec)
		}
		for k, peer := range g.Peers {
			pa, err := netip.ParseAddr(peer)
			if err != nil || (fam == 4 && !pa.Is4()) || (fam == 6 && !pa.Is6()) {
				v.err(gp+ptr("peers", k), "ha.peer_addr", "%q is not an address of the group's family", peer)
			}
		}
	}
	v.haVPN()
}

// haVPN warns about VPN endpoints of an HA pair that are not on a virtual address: their peers
// would lose the tunnel at a takeover (ADR-0122 §3).
func (v *validator) haVPN() {
	vips := map[netip.Addr]bool{}
	for _, g := range v.c.HA.VRRP {
		for _, s := range g.VIPs {
			if p, err := netip.ParsePrefix(s); err == nil {
				vips[p.Addr()] = true
			}
		}
	}
	check := func(path, addr, what string) {
		if a, err := netip.ParseAddr(addr); err != nil || !vips[a] {
			v.warn(path, "ha.vpn_endpoint", "%s should be one of the pair's virtual addresses, so the tunnels move with the active node", what)
		}
	}
	for i, c := range v.c.VPN.IPsec {
		if !c.Disabled {
			check(ptr("vpn", "ipsec", i, "local_addr"), c.LocalAddr, "local_addr")
		}
	}
	if ra := v.c.VPN.IPsecRemoteAccess; ra != nil && !ra.Disabled {
		check(ptr("vpn", "ipsec_remote_access", "local_addr"), ra.LocalAddr, "local_addr")
	}
	for i, w := range v.c.VPN.WireGuard {
		if !w.Disabled {
			check(ptr("vpn", "wireguard", i, "source"), w.Source, "source")
		}
	}
}

// hasFamily reports whether addrs holds an address of family 4 or 6 (link-local IPv6 aside).
func hasFamily(addrs []string, fam int) bool {
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a); err == nil && (p.Addr().Is4()) == (fam == 4) && !p.Addr().IsLinkLocalUnicast() {
			return true
		}
	}
	return false
}

func (v *validator) telemetry() {
	t := &v.c.Telemetry
	if t.Flows.ActiveTimeout != 0 && (t.Flows.ActiveTimeout.Std() < 10*time.Second || t.Flows.ActiveTimeout.Std() > time.Hour) {
		v.err(ptr("telemetry", "flows", "active_timeout"), "tel.active_timeout", "active_timeout must be between 10s and 1h")
	}
	if t.Flows.IdleTimeout != 0 && (t.Flows.IdleTimeout.Std() < time.Second || t.Flows.IdleTimeout.Std() > 10*time.Minute) {
		v.err(ptr("telemetry", "flows", "idle_timeout"), "tel.idle_timeout", "idle_timeout must be between 1s and 10m")
	}
	if t.Flows.Sampling < 0 {
		v.err(ptr("telemetry", "flows", "sampling"), "tel.sampling", "sampling must be >= 1")
	}
	if t.Central.URL != "" && !strings.HasPrefix(t.Central.URL, "https://") {
		v.err(ptr("telemetry", "central", "url"), "tel.central_url", "central url must use https://")
	}
	if t.Central.Enrolled && t.Central.URL == "" {
		v.err(ptr("telemetry", "central", "enrolled"), "tel.central_enrolled", "enrolled requires a central url")
	}
	v.reports()
	r := t.Retention
	for name, d := range map[string]int{"flows_days": r.FlowsDays, "sessions_days": r.SessionsDays, "web_days": r.WebDays, "alerts_days": r.AlertsDays,
		"nat_days": r.NATDays, "stats_days": r.StatsDays, "traffic_days": r.TrafficDays, "summary_days": r.SummaryDays, "health_days": r.HealthDays, "logins_days": r.LoginsDays, "ipdr_days": r.IPDRDays, "captures_days": r.CapturesDays} {
		if d != 0 && (d < 1 || d > MaxRetentionDays) {
			v.err(ptr("telemetry", "retention", name), "tel.retention", "%s out of range 1..%d (two years)", name, MaxRetentionDays)
		}
	}
	// What IPDR answers from must not expire before the time the law asks for (ADR-0183 §6).
	for name, d := range map[string]int{"sessions_days": r.SessionsDays, "nat_days": r.NATDays, "logins_days": r.LoginsDays} {
		if d != 0 && d < r.IPDRDays {
			v.err(ptr("telemetry", "retention", name), "tel.retention_ipdr", "%s is %d, but IPDR records must be kept %d days (ipdr_days)", name, d, r.IPDRDays)
		}
	}
}

// ---------------------------------------------------------------------------------------------
// helpers

func validFQDN(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(s, "."), ".") {
		if !reHostname.MatchString(label) {
			return false
		}
	}
	return true
}

func validHostOrIP(s string) bool {
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	return validFQDN(s)
}

func isIPv4(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.Is4()
}

func validArea(s string) bool {
	if reDottedQuad.MatchString(s) {
		return isIPv4(s)
	}
	n, err := strconv.ParseUint(s, 10, 32)
	return err == nil && n <= 4294967295
}

func validPasswordHash(s string) bool {
	return reSecretRef.MatchString(s) || strings.HasPrefix(s, "$argon2id$") || strings.HasPrefix(s, "$2a$") || strings.HasPrefix(s, "$2b$")
}

// parseRange parses "a.b.c.d-e.f.g.h" into ordered IPv4 bounds.
func parseRange(s string) (lo, hi netip.Addr, err error) {
	a, b, ok := strings.Cut(s, "-")
	if !ok {
		return lo, hi, fmt.Errorf("range must be start-end")
	}
	lo, err = netip.ParseAddr(strings.TrimSpace(a))
	if err != nil || !lo.Is4() {
		return lo, hi, fmt.Errorf("start %q is not an IPv4 address", a)
	}
	hi, err = netip.ParseAddr(strings.TrimSpace(b))
	if err != nil || !hi.Is4() {
		return lo, hi, fmt.Errorf("end %q is not an IPv4 address", b)
	}
	if hi.Less(lo) {
		return lo, hi, fmt.Errorf("end precedes start")
	}
	return lo, hi, nil
}

func (v *validator) notifications() {
	n := v.c.System.Notifications
	p := ptr("system", "notifications")
	for k, e := range n.Events {
		if !slices.Contains(NotificationEvents, e) {
			v.err(p+ptr("events", k), "sys.notify_event", "unknown event %q (health, vpn, ids)", e)
		}
	}
	if n.IDSSeverity != 0 && (n.IDSSeverity < 1 || n.IDSSeverity > 3) {
		v.err(p+"/ids_severity", "sys.notify_severity", "ids_severity must be 1, 2 or 3")
	}
	e := n.Email
	if e == nil {
		return
	}
	if err := mailer.Validate(mailer.Config{Host: e.Host, Port: e.Port, From: e.From, To: e.To, Username: e.Username, TLS: e.TLS}); err != nil {
		v.err(p+"/email", "sys.notify_email", "%v", err)
	}
	if e.Password != "" && !reSecretRef.MatchString(e.Password) {
		v.err(p+"/email/password", "sys.secret_ref", "password must be a secret:// reference")
	}
	if e.Username != "" && e.Password == "" {
		v.warn(p+"/email/password", "sys.notify_password", "username without password: the server must accept the login without one")
	}
}

// SNMPAuths are the SNMPv3 authentication protocols (ADR-0080).
var SNMPAuths = []string{"sha", "sha256", "sha512"}

var reSNMPUser = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,32}$`)

// snmp checks system.snmp (ADR-0080). Secret values are checked when rendered.
func (v *validator) snmp() {
	s := v.c.System.SNMP
	if s == nil {
		return
	}
	p := ptr("system", "snmp")
	for k, f := range map[string]string{"location": s.Location, "contact": s.Contact} {
		if len(f) > 255 || strings.ContainsFunc(f, func(r rune) bool { return r < 0x20 || r == 0x7f || r == '"' || r == '\\' }) {
			v.err(p+"/"+k, "snmp.text", "%s may not be longer than 255 characters or contain quotes, backslashes or control characters", k)
		}
	}
	for i, c := range s.Communities {
		cp := p + ptr("communities", i)
		if !reSecretRef.MatchString(c.Community) {
			v.err(cp+"/community", "sys.secret_ref", "community must be a secret:// reference")
		}
		if len(c.Sources) == 0 {
			v.err(cp+"/sources", "snmp.sources", "a community needs the networks of the monitoring systems: it is sent in clear text")
		}
		for j, src := range c.Sources {
			if _, err := ParseAddrOrPrefix(src); err != nil {
				v.err(cp+ptr("sources", j), "snmp.source", "%q is not an address or network", src)
			}
		}
	}
	seen := map[string]bool{}
	for i, u := range s.Users {
		up := p + ptr("users", i)
		if !reSNMPUser.MatchString(u.Name) {
			v.err(up+"/name", "snmp.user", "user name %q: 1 to 32 letters, digits, dot, dash or underscore", u.Name)
		}
		if seen[u.Name] {
			v.err(up+"/name", "snmp.user_duplicate", "user %q appears twice", u.Name)
		}
		seen[u.Name] = true
		if u.Auth != "" && !slices.Contains(SNMPAuths, u.Auth) {
			v.err(up+"/auth", "snmp.auth", "auth must be sha, sha256 or sha512")
		}
		for f, ref := range map[string]string{"auth_password": u.AuthPassword, "privacy_password": u.PrivacyPassword} {
			if !reSecretRef.MatchString(ref) {
				v.err(up+"/"+f, "sys.secret_ref", "%s must be a secret:// reference", f)
			}
		}
	}
	if s.Enabled && len(s.Communities) == 0 && len(s.Users) == 0 {
		v.warn(p, "snmp.no_access", "SNMP is on but has no community or user: nobody can query it")
	}
	if s.Enabled && len(s.Users) > 0 && len(v.c.System.API.AllowedCIDRs) == 0 {
		v.warn(p+"/users", "snmp.v3_open", "SNMPv3 is reachable from every address: system.api.allowed_cidrs is empty")
	}
}

// ParseAddrOrPrefix accepts an IP address (as a host prefix) or a CIDR prefix.
func ParseAddrOrPrefix(s string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// updateServerError checks an update server URL (ADR-0085): HTTPS, or HTTP to a private
// address (an isolated site's own mirror); no credentials, query or fragment. TUF verifies the
// content either way; TLS keeps what is installed private on the Internet.
func updateServerError(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Opaque != "" {
		return fmt.Sprintf("%q is not a URL like https://updates.example.com/gencore", raw)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "the update server URL takes no user, query or fragment"
	}
	switch u.Scheme {
	case "https":
		return ""
	case "http":
		if a, err := netip.ParseAddr(u.Hostname()); err == nil && (a.IsPrivate() || a.IsLoopback()) {
			return ""
		}
		return "http:// is allowed only for a private address; use https://"
	}
	return fmt.Sprintf("scheme %q: use https://", u.Scheme)
}

var (
	reCustomAction = regexp.MustCompile(`^(alert|drop|reject|rejectsrc|rejectdst|rejectboth|pass)\s+\S`)
	reCustomSID    = regexp.MustCompile(`[;(]\s*sid\s*:\s*(\d+)\s*;`)
)

// customRules checks security.custom_rules line by line: what Suricata needs to load a rule
// at all (an action and a sid, one per line). Keywords are Suricata's to check; a rule it cannot
// load is left out when the ruleset is installed.
func (v *validator) customRules() {
	text := v.c.Security.CustomRules
	if text == "" {
		return
	}
	p := ptr("security", "custom_rules")
	if len(text) > MaxCustomRulesBytes {
		v.err(p, "sec.custom_rules_size", "custom rules are %d KiB; at most %d KiB", len(text)>>10, MaxCustomRulesBytes>>10)
		return
	}
	if strings.ContainsRune(text, 0) || !utf8.ValidString(text) {
		v.err(p, "sec.custom_rules_text", "custom rules must be UTF-8 text")
		return
	}
	sids := map[uint64]int{}
	for i, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		n := i + 1
		if !reCustomAction.MatchString(l) {
			v.err(p, "sec.custom_rule", "custom rules line %d: a rule starts with alert, drop, reject or pass", n)
			continue
		}
		if !strings.HasSuffix(l, ")") {
			v.err(p, "sec.custom_rule", "custom rules line %d: a rule ends with its options in ( ) on the same line", n)
			continue
		}
		m := reCustomSID.FindStringSubmatch(l)
		if m == nil {
			v.err(p, "sec.custom_rule_sid", "custom rules line %d: a rule needs sid:<number>;", n)
			continue
		}
		id, err := strconv.ParseUint(m[1], 10, 32)
		if err != nil || id == 0 {
			v.err(p, "sec.custom_rule_sid", "custom rules line %d: sid %s is out of range", n, m[1])
			continue
		}
		if j, dup := sids[id]; dup {
			v.err(p, "sec.custom_rule_sid", "custom rules line %d: sid %d is already used on line %d", n, id, j)
			continue
		}
		sids[id] = n
		// 1000000-1999999 is the range reserved for local rules; others may clash with a feed's.
		if id < 1000000 || id > 1999999 {
			v.warn(p, "sec.custom_rule_sid_range", "custom rules line %d: sid %d is outside 1000000-1999999, the range for local rules; a feed may use it", n, id)
		}
	}
}

// reports checks the report templates (TEL-15, ADR-0111).
func (v *validator) reports() {
	zones := map[string]bool{}
	if v.c.Policy != nil {
		for _, z := range v.c.Policy.Zones {
			zones[z.Name] = true
		}
	}
	seen := map[string]bool{}
	for i, r := range v.c.Telemetry.Reports {
		p := func(segs ...any) string { return ptr(append([]any{"telemetry", "reports", i}, segs...)...) }
		if !reportNameRE.MatchString(r.Name) {
			v.err(p("name"), "report.name", "report name must be 1-32 letters, digits, - or _")
		} else if seen[r.Name] {
			v.err(p("name"), "report.duplicate", "report %q is defined twice", r.Name)
		}
		seen[r.Name] = true
		if len(r.Title) > 100 || mailer.HeaderSafe(r.Title) != r.Title {
			v.err(p("title"), "report.title", "title must be one line of at most 100 characters")
		}
		for k, s := range r.Sections {
			if !slices.Contains(ReportSections, s) {
				v.err(p("sections", k), "report.section", "unknown section %q (one of %s)", s, strings.Join(ReportSections, ", "))
			}
		}
		for k, c := range r.Clients {
			if _, err := netip.ParsePrefix(c); err != nil {
				if _, err := netip.ParseAddr(c); err != nil {
					v.err(p("clients", k), "report.client", "%q is not an address or network", c)
				}
			}
		}
		for k, u := range r.Users {
			if u == "" || len(u) > 128 {
				v.err(p("users", k), "report.user", "user names must be 1-128 characters")
			}
		}
		for k, z := range r.Zones {
			if !zones[z] {
				v.err(p("zones", k), "report.zone", "zone %q is not defined", z)
			}
		}
		if r.Top != 0 && (r.Top < 1 || r.Top > 100) {
			v.err(p("top"), "report.top", "top must be 1..100")
		}
		if r.Schedule != "" && !slices.Contains(ReportSchedules, r.Schedule) {
			v.err(p("schedule"), "report.schedule", "schedule must be daily, weekly or monthly")
		}
		for k, f := range r.Formats {
			if f != "pdf" && f != "csv" {
				v.err(p("formats", k), "report.format", "format must be pdf or csv")
			}
		}
		for k, to := range r.To {
			if a, err := mail.ParseAddress(to); err != nil || a.Address != to {
				v.err(p("to", k), "report.to", "%q is not an e-mail address", to)
			}
		}
		if r.Schedule != "" && !r.Disabled && v.c.System.Notifications.Email == nil {
			v.err(p("schedule"), "report.no_mail", "a scheduled report is mailed: set the mail server in system.notifications.email")
		}
	}
}

var reportNameRE = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,32}$`)

// accessControl checks identity.access_control (FW-15, ADR-0112).
func (v *validator) accessControl() {
	if v.c.Identity == nil || v.c.Identity.AccessControl == nil {
		return
	}
	a := v.c.Identity.AccessControl
	p := ptr("identity", "access_control")
	zones := map[string]bool{}
	objects := map[string]bool{}
	if v.c.Policy != nil {
		for _, z := range v.c.Policy.Zones {
			zones[z.Name] = true
		}
		for _, o := range v.c.Policy.AddressObjects {
			objects[o.Name] = true // a group is an address object of type group
		}
	}
	if len(a.Zones) == 0 {
		v.err(p+"/zones", "access.zones", "name at least one zone to control")
	}
	for i, z := range a.Zones {
		if !zones[z] {
			v.err(ptr("identity", "access_control", "zones", i), "access.zone", "zone %q is not defined", z)
			continue
		}
		// The operating systems find the portal through the appliance's resolver (ADR-0112 §5).
		var listen []string
		if r := v.c.Network.DNS.Resolver; r != nil {
			listen = r.ListenInterfaces
		}
		for _, pz := range v.c.Policy.Zones {
			if pz.Name != z {
				continue
			}
			for _, ifc := range pz.Interfaces {
				if !slices.Contains(listen, ifc) {
					v.warn(ptr("identity", "access_control", "zones", i), "access.no_resolver",
						"zone %s: the DNS resolver does not listen on %s, so devices there will not open the login page by themselves (users can still browse to the appliance's address)", z, ifc)
				}
			}
		}
	}
	switch a.Mode {
	case "", AccessApproval, AccessPortal, AccessApprovalOrPortal:
	default:
		v.err(p+"/mode", "access.mode", "mode must be approval, portal or approval_or_portal")
	}
	for i, e := range a.Exempt {
		if !objects[e] {
			v.err(ptr("identity", "access_control", "exempt", i), "access.exempt", "%q is not an address object", e)
		}
	}
	pt := a.Portal
	if pt == nil {
		if a.Mode == AccessPortal {
			v.err(p+"/portal", "access.portal", "mode portal needs the portal settings: who may log in")
		}
		return
	}
	pp := p + "/portal"
	if len(pt.Title) > 80 || mailer.HeaderSafe(pt.Title) != pt.Title {
		v.err(pp+"/title", "access.title", "title must be one line of at most 80 characters")
	}
	if len(pt.Message) > 2000 {
		v.err(pp+"/message", "access.message", "message is longer than 2000 characters")
	}
	if len(pt.Terms) > 8000 {
		v.err(pp+"/terms", "access.terms", "terms are longer than 8000 characters")
	}
	if pt.SessionMinutes != 0 && (pt.SessionMinutes < 5 || pt.SessionMinutes > 43200) {
		v.err(pp+"/session_minutes", "access.session", "session_minutes must be 5..43200 (30 days)")
	}
	groups := map[string]bool{"*": true}
	for _, g := range v.c.Identity.Groups {
		groups[strings.ToLower(g.Name)] = true
	}
	for i, g := range pt.DirectoryGroups {
		if !groups[strings.ToLower(g)] && !v.ldapGroups() {
			v.err(ptr("identity", "access_control", "portal", "directory_groups", i), "access.group", "group %q is not defined in identity.groups", g)
		}
	}
	if len(pt.RADIUS) > 2 {
		v.err(pp+"/radius", "access.radius_count", "at most two RADIUS servers")
	}
	for i, r := range pt.RADIUS {
		rp := ptr("identity", "access_control", "portal", "radius", i)
		if _, err := netip.ParseAddr(r.Address); err != nil {
			v.err(rp+"/address", "access.radius_address", "%q is not an IP address", r.Address)
		}
		if r.Port < 0 || r.Port > 65535 {
			v.err(rp+"/port", "access.radius_port", "port out of range")
		}
		if !strings.HasPrefix(r.Secret, "secret://") {
			v.err(rp+"/secret", "sys.secret_ref", "the shared secret must be a secret:// reference")
		}
	}
	if a.PortalAllowed() && len(pt.DirectoryGroups) == 0 && len(pt.RADIUS) == 0 {
		v.err(pp, "access.no_users", "nobody can log in: set directory_groups or a RADIUS server")
	}
}

// openVPN checks vpn.openvpn (DP-20, ADR-0113).
func (v *validator) openVPN() {
	o := v.c.VPN.OpenVPN
	if o == nil {
		return
	}
	p := ptr("vpn", "openvpn")
	if !reTunnelOpenVPN.MatchString(o.Interface) {
		v.err(p+"/interface", "vpn.if_name", "the OpenVPN interface is named ovpnN")
	}
	if !validHostOrIP(o.ServerName) {
		v.err(p+"/server_name", "vpn.ovpn_server_name", "%q is not a DNS name or IP address", o.ServerName)
	}
	if o.Port < 0 || o.Port > 65535 {
		v.err(p+"/port", "vpn.ovpn_port", "port %d is out of range", o.Port)
	}
	switch o.Protocol {
	case "", "udp", "tcp":
	default:
		v.err(p+"/protocol", "vpn.ovpn_protocol", "protocol must be udp or tcp")
	}
	if o.MaxClients < 0 || o.MaxClients > 4096 {
		v.err(p+"/max_clients", "vpn.ovpn_max_clients", "max_clients must be 1..4096")
	}
	pool, err := netip.ParsePrefix(o.Pool)
	switch {
	case err != nil || !pool.Addr().Is4():
		v.err(p+"/pool", "vpn.ovpn_pool", "%q is not an IPv4 prefix", o.Pool)
	case pool.Bits() < 16 || pool.Bits() > 29:
		v.err(p+"/pool", "vpn.ovpn_pool", "the pool is a /16 to /29")
	default:
		pool = pool.Masked()
		for name, i := range v.ifaces {
			if i.ip == nil || name == o.Interface {
				continue
			}
			for _, a := range i.ip.Addresses {
				if q, err := netip.ParsePrefix(a); err == nil && q.Masked().Overlaps(pool) {
					v.err(p+"/pool", "vpn.ovpn_pool_overlap", "the pool %s overlaps %s on %s", pool, q.Masked(), name)
				}
			}
		}
	}
	if len(o.DNS) > 2 {
		v.err(p+"/dns", "vpn.ovpn_dns", "at most 2 DNS servers")
	}
	for k, d := range o.DNS {
		if a, err := netip.ParseAddr(d); err != nil || !a.Is4() {
			v.err(p+ptr("dns", k), "vpn.ovpn_dns", "%q is not an IPv4 address", d)
		}
	}
	for k, n := range o.Networks {
		if q, err := netip.ParsePrefix(n); err != nil || !q.Addr().Is4() {
			v.err(p+ptr("networks", k), "vpn.ts", "%q is not an IPv4 prefix", n)
		}
	}
	if len(o.DirectoryGroups) == 0 && len(o.RADIUS) == 0 {
		v.err(p+"/directory_groups", "vpn.ovpn_no_users", "nobody can connect: admit directory groups or add a RADIUS server")
	}
	v.directoryGroups(p, o.DirectoryGroups)
	if len(o.RADIUS) > 2 {
		v.err(p+"/radius", "vpn.ovpn_radius", "at most two RADIUS servers")
	}
	for k, r := range o.RADIUS {
		rp := p + ptr("radius", k)
		if _, err := netip.ParseAddr(r.Address); err != nil {
			v.err(rp+"/address", "vpn.ovpn_radius", "%q is not an IP address", r.Address)
		}
		if r.Port < 0 || r.Port > 65535 {
			v.err(rp+"/port", "vpn.ovpn_radius", "port out of range")
		}
		if !reSecretRef.MatchString(r.Secret) {
			v.err(rp+"/secret", "sys.secret_ref", "the shared secret must be a secret:// reference")
		}
	}
}

var reTunnelOpenVPN = regexp.MustCompile(`^ovpn[0-9]{1,4}$`)

// zeek checks security.zeek (IDS-10, ADR-0126): the zones must exist.
func (v *validator) zeek() {
	z := v.c.Security.Zeek
	if len(z.Zones) > 64 {
		v.err(ptr("security", "zeek", "zones"), "sec.zeek_zones_max", "at most 64 zones")
	}
	zones := map[string]bool{}
	if v.c.Policy != nil {
		for _, zn := range v.c.Policy.Zones {
			zones[zn.Name] = true
		}
	}
	seen := map[string]bool{}
	for i, name := range z.Zones {
		if seen[name] {
			v.err(ptr("security", "zeek", "zones", i), "sec.zeek_zone_duplicate", "zone %q is listed twice", name)
		}
		seen[name] = true
		if !zones[name] {
			v.err(ptr("security", "zeek", "zones", i), "sec.zeek_zone", "zone %q is not defined", name)
		}
	}
}

// reportCategories checks security.url_categories.report (TEL-14): valid names, no
// duplicates, domain feeds that exist, and with the app objects' categories at most 64.
func (v *validator) reportCategories() {
	report := v.c.Security.URLCategories.Report
	if len(report) == 0 {
		return
	}
	domain := map[string]bool{}
	for _, f := range v.c.Security.Feeds {
		if f.Type == "domain" && !f.Disabled {
			domain[f.Name] = true
		}
	}
	all := map[string]bool{}
	if v.c.Policy != nil {
		for _, a := range v.c.Policy.AppObjects {
			for _, w := range a.WebCategories {
				all[w] = true
			}
		}
	}
	seen := map[string]bool{}
	for i, w := range report {
		p := ptr("security", "url_categories", "report", i)
		switch {
		case !policy.ValidWebCategory(w):
			v.err(p, "sec.urlcat_report", "report category %q: a UT1 list name (lower-case letters, digits, '_' and '-')", w)
		case seen[w]:
			v.err(p, "sec.duplicate", "report category %q listed twice", w)
		default:
			if n, ok := urlcat.FeedOf(w); ok && !domain[n] {
				v.err(p, "sec.feed_unknown", "report category %q needs an enabled domain feed %q in security.feeds", w, n)
			}
		}
		seen[w] = true
		all[w] = true
	}
	if len(all) > policy.MaxWebCategories {
		v.err(ptr("security", "url_categories", "report"), "sec.urlcat_report_max", "app objects and reporting name %d web categories together; at most %d can be used", len(all), policy.MaxWebCategories)
	}
}

// tlsInspection checks security.tls_inspection (DPI-10, ADR-0181).
func (v *validator) tlsInspection() {
	t := v.c.Security.TLSInspection
	p := ptr("security", "tls_inspection")
	prefixes := func(field string, list []string) {
		for i, c := range list {
			a := c
			if pr, err := netip.ParsePrefix(c); err == nil {
				a = pr.Addr().String()
			}
			ad, err := netip.ParseAddr(a)
			switch {
			case err != nil:
				v.err(fmt.Sprintf("%s/%s/%d", p, field, i), "sec.tls_address", "%q is not an address or network (CIDR)", c)
			case ad.Is4In6():
				// IPv6 sources are steered as IPv6 (ADR-0181 addendum 2026-12-31): a mapped
				// address would match no IPv4 client.
				v.err(fmt.Sprintf("%s/%s/%d", p, field, i), "sec.tls_address", "%q is an IPv4-mapped IPv6 address: write it as IPv4", c)
			}
		}
	}
	prefixes("sources", t.Sources)
	prefixes("exclude_clients", t.ExcludeClients)
	for i, d := range t.BypassDomains {
		if !validFQDN(strings.TrimSuffix(strings.ToLower(d), ".")) {
			v.err(fmt.Sprintf("%s/bypass_domains/%d", p, i), "sec.tls_domain", "%q is not a domain name", d)
		}
	}
	for i, c := range t.BypassCategories {
		if !reBypassApp.MatchString(c) || strings.ContainsAny(c, ",:") {
			v.err(fmt.Sprintf("%s/bypass_categories/%d", p, i), "sec.tls_category", "%q is not a category name", c)
		}
	}
	if !t.Enabled {
		return
	}
	if !t.NoticeAccepted {
		v.err(p+"/notice_accepted", "sec.tls_notice", "TLS inspection decrypts users' HTTPS: accept the notice (users must be told, and local law may require their consent)")
	}
	if len(t.Sources) == 0 {
		v.err(p+"/sources", "sec.tls_sources", "list the clients whose HTTPS is decrypted")
	}
	if v.c.Security.DPI.Disabled {
		v.err(p, "sec.tls_no_dpi", "TLS inspection steers connections with DPI (security.dpi), which is disabled")
	}
}
