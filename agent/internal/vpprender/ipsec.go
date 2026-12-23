package vpprender

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/gencore/ngfw/pkg/appconfig"
	"time"
)

// IPsec (ADR-0077): strongSwan negotiates every IKEv2 SA and VPP carries the ESP. The renderer
// makes the tunnel interfaces (VPP ipsec interfaces named ipsecN), their routes and the NAT
// identity mappings for IKE, and compiles the IPsecPlan that the ipsec service loads into
// charon. The service's SA copier protects the interfaces with the SAs charon installs.

// IKEProfile is a VPP IKEv2 profile left by an agent before ADR-0077 (read back to be deleted).
type IKEProfile struct {
	Conn string // configuration name
	Name string // VPP profile name: gc-<conn>-<fingerprint>
}

// IPsecPlan is what charon is configured with.
type IPsecPlan struct {
	Conns        []IKEConn
	RemoteAccess *RemoteAccess
}

// IKEConn is one site-to-site connection.
type IKEConn struct {
	Name      string
	Interface string // the ipsecN interface its SAs protect
	Local     netip.Addr
	// Remote is the peer's address or host name; "%any" answers any peer (dynamic address).
	Remote string
	// LocalID and RemoteID are identities in strongSwan syntax; empty: the address.
	LocalID, RemoteID string
	PSK               []byte
	// Cert: X.509 authentication (ADR-0083). LocalCerts and LocalKey come from an imported bundle
	// (leaf first); both empty: the appliance's VPN CA issues the certificate for the local
	// identity. PeerCAs are the authorities the peer's certificate must chain to.
	Cert       bool
	LocalCerts []string
	LocalKey   string
	PeerCAs    []string
	// LocalTS and RemoteTS are the traffic selectors; empty: everything of the family.
	LocalTS, RemoteTS []netip.Prefix
	IKEProposal       string
	ESPProposal       string
}

// RemoteAccess is the IKEv2 remote-access server (DP-19).
type RemoteAccess struct {
	Interface  string // the point-to-multipoint ipsecN interface
	Local      netip.Addr
	ServerName string
	Pool       netip.Prefix
	// Gateway is the pool's first address: the appliance's own address on the interface, so the
	// clients reach its services (DNS) through the tunnel (DP-15, ADR-0075); clients get the
	// addresses after it.
	Gateway netip.Addr
	DNS     []netip.Addr
	// Networks are the local traffic selectors; empty: 0.0.0.0/0 (full tunnel).
	Networks    []netip.Prefix
	Users       []RAUser
	IKEProposal string
	ESPProposal string
}

// RAUser is an EAP-MSCHAPv2 user.
type RAUser struct {
	Name     string
	Password []byte
}

func (p IPsecPlan) clone() IPsecPlan {
	c := IPsecPlan{Conns: slices.Clone(p.Conns)}
	for i := range c.Conns {
		c.Conns[i].PSK = slices.Clone(c.Conns[i].PSK)
		c.Conns[i].LocalTS, c.Conns[i].RemoteTS = slices.Clone(c.Conns[i].LocalTS), slices.Clone(c.Conns[i].RemoteTS)
	}
	if p.RemoteAccess != nil {
		ra := *p.RemoteAccess
		ra.DNS, ra.Networks, ra.Users = slices.Clone(ra.DNS), slices.Clone(ra.Networks), slices.Clone(ra.Users)
		c.RemoteAccess = &ra
	}
	return c
}

// Sources are the local addresses IKE runs on (NAT identity mappings for UDP 500 and 4500).
func (p IPsecPlan) Sources() []netip.Addr {
	var out []netip.Addr
	for _, c := range p.Conns {
		out = append(out, c.Local)
	}
	if p.RemoteAccess != nil {
		out = append(out, p.RemoteAccess.Local)
	}
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return slices.Compact(out)
}

const (
	defaultIKEProposal = "aes256gcm16-prfsha384-modp3072"
	defaultESPProposal = "aes256gcm16"
	// The remote-access defaults are what the built-in clients offer (ADR-0077 §5): Windows
	// proposes AES-CBC with SHA-256 and MODP 2048 unless told otherwise; Apple and Android
	// accept AES-GCM with ECP groups.
	defaultRAIKEProposal = "aes256gcm16-prfsha384-ecp384,aes256gcm16-prfsha256-ecp256,aes256-sha256-modp2048,aes256-sha384-ecp384"
	defaultRAESPProposal = "aes256gcm16,aes128gcm16,aes256-sha256,aes256-sha1"
)

// ipsecName is the ipsecN interface naming (VPP names ipsec interfaces by user instance).
var ipsecName = regexp.MustCompile(`^ipsec([0-9]{1,4})$`)

// compileIPsec adds the tunnel interfaces and routes of vpn.ipsec and vpn.ipsec_remote_access
// and compiles st.IPsec.
func compileIPsec(cfg *appconfig.Config, st *State, secret SecretFunc) appconfig.Problems {
	var probs appconfig.Problems
	for k, c := range cfg.VPN.IPsec {
		path := fmt.Sprintf("/vpn/ipsec/%d", k)
		if c.Disabled {
			continue
		}
		fail := func(field, format string, a ...any) {
			p := path
			if field != "" {
				p += "/" + field
			}
			probs = append(probs, problem(p, "dataplane.ipsec", "IPsec %s: "+format, append([]any{c.Name}, a...)...))
		}
		if !ipsecName.MatchString(c.Interface) {
			fail("interface", "set a tunnel interface (ipsecN); policy-based IPsec is not supported by the data plane, route through the tunnel instead")
			continue
		}
		remote := strings.TrimSpace(c.RemoteAddr)
		if remote == "" {
			fail("remote_addr", "set the peer's address or host name (%%any to accept any peer)")
			continue
		}
		local, err := tunnelSource(cfg, st, c.LocalAddr)
		if err != nil {
			fail("local_addr", "%v", err)
			continue
		}
		if a, err := netip.ParseAddr(remote); err == nil && a.Is4() != local.Is4() {
			fail("local_addr", "local and peer addresses must be of the same family")
			continue
		}
		if remote == "%any" && c.RemoteID == "" {
			fail("remote_id", "a peer accepted from any address needs its identity (remote_id)")
			continue
		}
		conn := IKEConn{Name: c.Name, Interface: c.Interface, Local: local, Remote: remote,
			LocalID: c.LocalID, RemoteID: c.RemoteID}
		if c.Auth == "certificate" {
			if err := certAuth(&conn, c, secret); err != nil {
				fail(err.field, "%s", err.msg)
				continue
			}
		} else {
			psk, err := resolveSecret(secret, c.PSK)
			if err != nil {
				fail("psk", "%v", err)
				continue
			}
			if len(psk) < 16 {
				fail("psk", "a pre-shared key of at least 16 characters is required, or auth: certificate")
				continue
			}
			conn.PSK = []byte(psk)
		}
		for _, id := range []struct{ field, v string }{{"local_id", c.LocalID}, {"remote_id", c.RemoteID}} {
			if id.v != "" && !reIKEIdentity.MatchString(id.v) {
				fail(id.field, "identity %q contains characters that are not allowed", id.v)
			}
		}
		ikeP, espP := or(c.IKEProposal, defaultIKEProposal), or(c.ESPProposal, defaultESPProposal)
		if err := checkProposals(ikeP, false); err != nil {
			fail("ike_proposal", "%v", err)
			continue
		}
		if err := checkProposals(espP, true); err != nil {
			fail("esp_proposal", "%v", err)
			continue
		}
		lts, err := selectors(c.LocalTS, local.Is4())
		if err != nil {
			fail("local_ts", "%v", err)
			continue
		}
		rts, err := selectors(c.RemoteTS, local.Is4())
		if err != nil {
			fail("remote_ts", "%v", err)
			continue
		}
		unnumbered := carrierOf(st, local)
		if unnumbered == "" {
			fail("local_addr", "%s is not an address of a data-plane interface", local)
			continue
		}
		conn.LocalTS, conn.RemoteTS, conn.IKEProposal, conn.ESPProposal = lts, rts, ikeP, espP
		st.IPsec.Conns = append(st.IPsec.Conns, conn)
		// Up is the SA copier's to set (attrsDiffer ignores it for point-to-point tunnels).
		st.Interfaces[c.Interface] = Interface{Name: c.Interface, Kind: KindIPsec, MTU: defaultIPsecMTU, Unnumbered: unnumbered}
		for _, p := range rts {
			if p.Bits() > 0 {
				key := RouteKey{Prefix: p, Interface: c.Interface}
				st.Routes[key] = Route{RouteKey: key, Preference: 1}
			}
		}
	}
	probs = append(probs, compileRemoteAccess(cfg, st, secret)...)
	return probs
}

// compileRemoteAccess adds the point-to-multipoint interface of vpn.ipsec_remote_access. Each
// client's route (its virtual IP) is the SA copier's.
func compileRemoteAccess(cfg *appconfig.Config, st *State, secret SecretFunc) appconfig.Problems {
	ra := cfg.VPN.IPsecRemoteAccess
	if ra == nil || ra.Disabled {
		return nil
	}
	var probs appconfig.Problems
	fail := func(field, format string, a ...any) {
		probs = append(probs, problem("/vpn/ipsec_remote_access/"+field, "dataplane.ipsec", "IPsec remote access: "+format, a...))
	}
	if !ipsecName.MatchString(ra.Interface) {
		fail("interface", "the interface is named ipsecN")
		return probs
	}
	local, err := tunnelSource(cfg, st, ra.LocalAddr)
	if err != nil {
		fail("local_addr", "%v", err)
		return probs
	}
	if !local.Is4() {
		fail("local_addr", "remote access listens on IPv4")
		return probs
	}
	if carrierOf(st, local) == "" {
		fail("local_addr", "%s is not an address of a data-plane interface", local)
		return probs
	}
	pool, err := netip.ParsePrefix(ra.Pool)
	if err != nil || !pool.Addr().Is4() {
		fail("pool", "%q is not an IPv4 prefix", ra.Pool)
		return probs
	}
	if pool.Bits() > 30 {
		fail("pool", "the pool is a /16 to /30")
		return probs
	}
	pool = pool.Masked()
	plan := &RemoteAccess{Interface: ra.Interface, Local: local, ServerName: ra.ServerName, Pool: pool, Gateway: pool.Addr().Next(),
		IKEProposal: or(ra.IKEProposal, defaultRAIKEProposal), ESPProposal: or(ra.ESPProposal, defaultRAESPProposal)}
	if err := checkProposals(plan.IKEProposal, false); err != nil {
		fail("ike_proposal", "%v", err)
		return probs
	}
	if err := checkProposals(plan.ESPProposal, true); err != nil {
		fail("esp_proposal", "%v", err)
		return probs
	}
	for _, d := range ra.DNS {
		if a, err := netip.ParseAddr(d); err == nil {
			plan.DNS = append(plan.DNS, a)
		}
	}
	for _, n := range ra.Networks {
		if p, err := netip.ParsePrefix(n); err == nil {
			plan.Networks = append(plan.Networks, p.Masked())
		}
	}
	for k, u := range ra.Users {
		if u.Disabled {
			continue
		}
		pw, err := resolveSecret(secret, u.Password)
		if err != nil {
			fail(fmt.Sprintf("users/%d/password", k), "user %s: %v", u.Name, err)
			continue
		}
		plan.Users = append(plan.Users, RAUser{Name: u.Name, Password: []byte(pw)})
	}
	// Directory users of the admitted groups (ADR-0091): enabled, not expired, allowed vpn.
	for _, u := range cfg.DirectoryUsers(appconfig.ServiceVPN, ra.DirectoryGroups, time.Now()) {
		pw, err := resolveSecret(secret, u.Password)
		if err != nil {
			probs = append(probs, warning("/identity/users", "vpn.ra_directory_password",
				"directory user %s cannot connect by VPN: %v (set the password)", u.Name, err))
			continue
		}
		plan.Users = append(plan.Users, RAUser{Name: u.Name, Password: []byte(pw)})
	}
	st.IPsec.RemoteAccess = plan
	// Numbered with the gateway, with a linux-cp TUN: the namespace has the clients' network
	// and the resolver can listen on the tunnel (DP-15). The clients' /32 routes are the SA
	// copier's.
	st.Interfaces[ra.Interface] = Interface{Name: ra.Interface, Kind: KindIPsec, P2MP: true, Up: true, MTU: defaultIPsecMTU,
		Addresses: []netip.Prefix{netip.PrefixFrom(plan.Gateway, pool.Bits())}, LCP: true}
	return probs
}

// resolveSecret reads a secret:// reference (a literal value is taken as is).
func resolveSecret(secret SecretFunc, ref string) (string, error) {
	if !strings.HasPrefix(ref, "secret://") {
		return ref, nil
	}
	if secret == nil {
		return "", fmt.Errorf("no secret store available")
	}
	return secret(ref)
}

// carrierOf is the interface that has address a.
func carrierOf(st *State, a netip.Addr) string {
	for _, n := range st.ordered() {
		if slices.ContainsFunc(st.Interfaces[n].Addresses, func(p netip.Prefix) bool { return p.Addr() == a }) {
			return n
		}
	}
	return ""
}

// defaultIPsecMTU leaves room for ESP in tunnel mode over IPv4 (up to 73 bytes with AES-GCM and
// NAT-T) on a 1500 path.
const defaultIPsecMTU = 1400

func or(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

// tunnelSource is an explicit local address, or else the first IPv4 address of the interface
// whose connected subnet holds the default route's next hop.
func tunnelSource(cfg *appconfig.Config, st *State, explicit string) (netip.Addr, error) {
	return wgSource(cfg, st, appconfig.WireGuardInterface{Source: explicit})
}

// selectors reads traffic selectors: none means everything of the family.
func selectors(list []string, v4 bool) ([]netip.Prefix, error) {
	if len(list) == 0 {
		if v4 {
			return []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, nil
		}
		return []netip.Prefix{netip.MustParsePrefix("::/0")}, nil
	}
	out := make([]netip.Prefix, 0, len(list))
	for _, s := range list {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("%q is not a CIDR prefix", s)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// reIKEIdentity: an IP, FQDN, user@FQDN or distinguished name; quoted for charon.
var reIKEIdentity = regexp.MustCompile(`^[A-Za-z0-9 .,=@_:+/*-]{1,255}$`)

// strongSwan proposal keywords the appliance accepts. ESP is limited to what VPP carries
// (ADR-0077 §3); IKE is charon's own and takes any of its common algorithms.
var (
	propEncrIKE = set("aes128", "aes192", "aes256", "aes128ctr", "aes192ctr", "aes256ctr",
		"aes128gcm16", "aes192gcm16", "aes256gcm16", "aes128gcm", "aes192gcm", "aes256gcm", "chacha20poly1305")
	propEncrESP = set("aes128", "aes192", "aes256", "aes128ctr", "aes192ctr", "aes256ctr",
		"aes128gcm16", "aes192gcm16", "aes256gcm16", "aes128gcm", "aes192gcm", "aes256gcm", "chacha20poly1305")
	propAEAD  = set("aes128gcm16", "aes192gcm16", "aes256gcm16", "aes128gcm", "aes192gcm", "aes256gcm", "chacha20poly1305")
	propInteg = set("sha1", "sha256", "sha384", "sha512")
	propPRF   = set("prfsha1", "prfsha256", "prfsha384", "prfsha512")
	propDH    = set("modp2048", "modp3072", "modp4096", "modp6144", "modp8192", "ecp256", "ecp384", "ecp521", "curve25519", "x25519")
	// modp1024 and modp1536 are refused: too weak (RFC 8247 §2.4).
	propWeakDH = set("modp768", "modp1024", "modp1536")
)

func set(v ...string) map[string]bool {
	m := make(map[string]bool, len(v))
	for _, s := range v {
		m[s] = true
	}
	return m
}

// checkProposals validates a comma-separated list of strongSwan proposals. An ESP proposal may
// carry a DH group (PFS) and esn/noesn.
func checkProposals(s string, esp bool) error {
	for _, prop := range strings.Split(strings.TrimSpace(s), ",") {
		var encr, integ, dh int
		var isAEAD bool
		for _, tok := range strings.Split(prop, "-") {
			switch {
			case (esp && propEncrESP[tok]) || (!esp && propEncrIKE[tok]):
				encr++
				isAEAD = propAEAD[tok]
			case propInteg[tok]:
				integ++
			case !esp && propPRF[tok]:
			case propDH[tok]:
				dh++
			case propWeakDH[tok]:
				return fmt.Errorf("DH group %s is too weak; use modp2048 or stronger, or an ECP group", tok)
			case esp && (tok == "esn" || tok == "noesn"):
			case tok == "":
				return fmt.Errorf("empty proposal in %q", s)
			default:
				if esp {
					return fmt.Errorf("unsupported ESP algorithm %q (the data plane carries AES-CBC/CTR/GCM and ChaCha20-Poly1305 with SHA-1/2)", tok)
				}
				return fmt.Errorf("unsupported IKE algorithm %q", tok)
			}
		}
		switch {
		case encr == 0:
			return fmt.Errorf("no encryption algorithm in %q", prop)
		case isAEAD && integ != 0:
			return fmt.Errorf("an AEAD cipher takes no integrity algorithm (%q)", prop)
		case !isAEAD && integ == 0:
			return fmt.Errorf("no integrity algorithm in %q", prop)
		case !esp && dh == 0:
			return fmt.Errorf("no Diffie-Hellman group in %q", prop)
		}
	}
	return nil
}

// ikeConnOf returns the connection of a legacy VPP profile name (gc-<conn>-<fingerprint>).
func ikeConnOf(name string) (string, bool) {
	rest, ok := strings.CutPrefix(name, TagPrefix[:len(TagPrefix)-1]+"-")
	if !ok {
		return "", false
	}
	i := strings.LastIndexByte(rest, '-')
	if i <= 0 {
		return "", false
	}
	return rest[:i], true
}
