package vpprender

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// Route-based site-to-site IPsec with VPP's IKEv2 plugin (DP-07, ADR-0042): one ipip tunnel
// interface (ipsecN) per connection, protected by the child SA that the IKEv2 profile negotiates.

// IKEID is an IKEv2 identity (RFC 7296 §3.5 ID types).
type IKEID struct {
	Type uint8
	Data string
}

// IANA IKEv2 identification types.
const (
	ikeIDIPv4  uint8 = 1
	ikeIDFQDN  uint8 = 2
	ikeIDEmail uint8 = 3
	ikeIDIPv6  uint8 = 5
)

// IKETransforms is one IKE proposal (IANA transform ids; key size in bits).
type IKETransforms struct {
	Encr, Integ, PRF, DH uint8
	KeyBits              uint32
}

// ESPTransforms is one ESP proposal.
type ESPTransforms struct {
	Encr, Integ uint8
	KeyBits     uint32
}

// IKEProfile is one IKEv2 profile with its tunnel (desired state carries every parameter; the
// observed state only Name, which embeds a fingerprint of them, and Up).
type IKEProfile struct {
	Conn      string // configuration name
	Name      string // VPP profile name: gc-<conn>-<fingerprint>
	Interface string // ipsecN
	Local     netip.Addr
	Remote    netip.Addr
	LocalID   IKEID
	RemoteID  IKEID
	PSK       []byte
	LocalTS   netip.Prefix
	RemoteTS  netip.Prefix
	IKE       IKETransforms
	ESP       ESPTransforms
	Lifetime  uint64 // seconds
	// Up: an IKE SA is established (or an initiation was just sent).
	Up bool
}

const (
	defaultIKEProposal = "aes256gcm16-prfsha384-modp3072"
	defaultESPProposal = "aes256gcm16"
	ikeLifetime        = 3600 * 8
)

func ikeProfileName(conn, fp string) string {
	return TagPrefix[:len(TagPrefix)-1] + "-" + conn + "-" + fp
}

// ikeConnOf returns the connection of a VPP profile name made by ikeProfileName.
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

// compileIPsec adds the tunnel interfaces, IKEv2 profiles and routes of vpn.ipsec.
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
		if c.Interface == "" {
			fail("interface", "set a tunnel interface (ipsecN); policy-based IPsec is not supported by the data plane, route through the tunnel instead")
			continue
		}
		remote, err := netip.ParseAddr(c.RemoteAddr)
		if err != nil {
			fail("remote_addr", "the peer address must be an IP address (a host name or %%any is not supported yet)")
			continue
		}
		local, err := tunnelSource(cfg, st, c.LocalAddr)
		if err != nil {
			fail("local_addr", "%v", err)
			continue
		}
		if local.Is4() != remote.Is4() {
			fail("local_addr", "local and peer addresses must be of the same family")
			continue
		}
		if c.PSK == "" {
			fail("psk", "a pre-shared key is required (certificates are not supported yet)")
			continue
		}
		psk := c.PSK
		if strings.HasPrefix(psk, "secret://") {
			if secret == nil {
				fail("psk", "no secret store available")
				continue
			}
			if psk, err = secret(psk); err != nil {
				fail("psk", "%v", err)
				continue
			}
		}
		if len(psk) < 16 {
			fail("psk", "the pre-shared key must have at least 16 characters")
			continue
		}
		ike, err := parseIKEProposal(or(c.IKEProposal, defaultIKEProposal))
		if err != nil {
			fail("ike_proposal", "%v", err)
			continue
		}
		esp, err := parseESPProposal(or(c.ESPProposal, defaultESPProposal))
		if err != nil {
			fail("esp_proposal", "%v", err)
			continue
		}
		lts, err := oneTS(c.LocalTS, local.Is4())
		if err != nil {
			fail("local_ts", "%v", err)
			continue
		}
		rts, err := oneTS(c.RemoteTS, local.Is4())
		if err != nil {
			fail("remote_ts", "%v", err)
			continue
		}
		p := IKEProfile{Conn: c.Name, Interface: c.Interface, Local: local, Remote: remote, LocalID: parseIKEID(c.LocalID, local),
			RemoteID: parseIKEID(c.RemoteID, remote), PSK: []byte(psk), LocalTS: lts, RemoteTS: rts, IKE: ike, ESP: esp, Lifetime: ikeLifetime}
		p.Name = ikeProfileName(c.Name, p.fingerprint())
		st.IKE[c.Name] = p
		// Up is IKEv2's to set (attrsDiffer ignores it for tunnels).
		tun := Interface{Name: c.Interface, Kind: KindIPsec, MTU: defaultIPsecMTU, TunSrc: local, TunDst: remote}
		for _, n := range st.ordered() {
			if slices.ContainsFunc(st.Interfaces[n].Addresses, func(a netip.Prefix) bool { return a.Addr() == local }) {
				tun.Unnumbered = n
			}
		}
		if tun.Unnumbered == "" {
			fail("local_addr", "%s is not an address of a data-plane interface", local)
			continue
		}
		st.Interfaces[c.Interface] = tun
		if rts.Bits() > 0 {
			key := RouteKey{Prefix: rts, Interface: c.Interface}
			st.Routes[key] = Route{RouteKey: key, Preference: 1}
		}
	}
	return probs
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

func (p IKEProfile) fingerprint() string {
	h := sha256.New()
	fmt.Fprintf(h, "%s|%s|%s|%s|%d:%s|%d:%s|%s|%s|%+v|%+v|%d|", p.Conn, p.Interface, p.Local, p.Remote, p.LocalID.Type, p.LocalID.Data,
		p.RemoteID.Type, p.RemoteID.Data, p.LocalTS, p.RemoteTS, p.IKE, p.ESP, p.Lifetime)
	h.Write(p.PSK)
	return hex.EncodeToString(h.Sum(nil)[:4])
}

// tunnelSource is an explicit local address, or else the first IPv4 address of the interface
// whose connected subnet holds the default route's next hop.
func tunnelSource(cfg *appconfig.Config, st *State, explicit string) (netip.Addr, error) {
	return wgSource(cfg, st, appconfig.WireGuardInterface{Source: explicit})
}

// oneTS reads the traffic selector: none means everything of the family. The data plane
// negotiates one selector per side; routes decide what enters the tunnel.
func oneTS(list []string, v4 bool) (netip.Prefix, error) {
	if len(list) == 0 {
		if v4 {
			return netip.MustParsePrefix("0.0.0.0/0"), nil
		}
		return netip.MustParsePrefix("::/0"), nil
	}
	if len(list) > 1 {
		return netip.Prefix{}, fmt.Errorf("one traffic selector per side is supported; use 0.0.0.0/0 on both sides and static routes through the tunnel for several networks")
	}
	p, err := netip.ParsePrefix(list[0])
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q is not a CIDR prefix", list[0])
	}
	return p.Masked(), nil
}

// prefixRange returns the first and last address of a prefix.
func prefixRange(p netip.Prefix) (netip.Addr, netip.Addr) {
	first := p.Masked().Addr()
	b := first.AsSlice()
	bits := p.Bits()
	for i := range b {
		for j := 0; j < 8; j++ {
			if i*8+j >= bits {
				b[i] |= 0x80 >> j
			}
		}
	}
	last, _ := netip.AddrFromSlice(b)
	return first, last
}

// parseIKEID reads an identity as strongSwan writes it: an IP address, user@domain (email),
// @fqdn or a plain host name (FQDN). Empty means the local or peer address.
func parseIKEID(s string, addr netip.Addr) IKEID {
	s = strings.TrimSpace(s)
	if s == "" {
		s = addr.String()
	}
	if a, err := netip.ParseAddr(s); err == nil {
		if a.Is4() {
			return IKEID{Type: ikeIDIPv4, Data: string(a.AsSlice())}
		}
		return IKEID{Type: ikeIDIPv6, Data: string(a.AsSlice())}
	}
	if strings.Contains(s, "@") && !strings.HasPrefix(s, "@") {
		return IKEID{Type: ikeIDEmail, Data: s}
	}
	return IKEID{Type: ikeIDFQDN, Data: strings.TrimPrefix(s, "@")}
}

// IANA IKEv2 transform ids (RFC 7296 §3.3.2 and the IKEv2 registry).
var (
	ikeEncr = map[string]struct {
		id   uint8
		bits uint32
	}{
		"aes128": {12, 128}, "aes192": {12, 192}, "aes256": {12, 256},
		"aes128ctr": {13, 128}, "aes192ctr": {13, 192}, "aes256ctr": {13, 256},
		"aes128gcm16": {20, 128}, "aes192gcm16": {20, 192}, "aes256gcm16": {20, 256},
		"aes128gcm": {20, 128}, "aes192gcm": {20, 192}, "aes256gcm": {20, 256},
		"chacha20poly1305": {28, 256},
	}
	ikeInteg = map[string]uint8{"sha1": 2, "sha256": 12, "sha384": 13, "sha512": 14}
	ikePRF   = map[string]uint8{"prfsha1": 2, "prfsha256": 5, "prfsha384": 6, "prfsha512": 7}
	ikeDH    = map[string]uint8{"modp2048": 14, "modp3072": 15, "modp4096": 16, "modp6144": 17, "modp8192": 18,
		"ecp256": 19, "ecp384": 20, "ecp521": 21}
	// integ → the PRF strongSwan pairs with it when none is given.
	integPRF = map[uint8]uint8{2: 2, 12: 5, 13: 6, 14: 7}
)

func aead(encr uint8) bool { return encr == 20 || encr == 28 }

// parseIKEProposal reads the first proposal of a strongSwan IKE proposal string
// ("aes256gcm16-prfsha384-ecp384").
func parseIKEProposal(s string) (IKETransforms, error) {
	var t IKETransforms
	for _, tok := range strings.Split(strings.Split(strings.TrimSpace(s), ",")[0], "-") {
		switch {
		case ikeEncr[tok].id != 0:
			t.Encr, t.KeyBits = ikeEncr[tok].id, ikeEncr[tok].bits
		case ikeInteg[tok] != 0:
			t.Integ = ikeInteg[tok]
		case ikePRF[tok] != 0:
			t.PRF = ikePRF[tok]
		case ikeDH[tok] != 0:
			if strings.HasPrefix(tok, "ecp") {
				// VPP 26.10's IKEv2 derives different keys than strongSwan with elliptic-curve
				// groups: IKE_AUTH fails its integrity check (lab, 2026-11-27).
				return t, fmt.Errorf("elliptic-curve group %s does not interoperate yet; use modp3072 (or modp2048, modp4096)", tok)
			}
			t.DH = ikeDH[tok]
		default:
			return t, fmt.Errorf("unsupported IKE algorithm %q", tok)
		}
	}
	switch {
	case t.Encr == 0:
		return t, fmt.Errorf("no encryption algorithm in %q", s)
	case t.DH == 0:
		return t, fmt.Errorf("no Diffie-Hellman group in %q", s)
	case aead(t.Encr) && t.Integ != 0:
		return t, fmt.Errorf("an AEAD cipher takes no integrity algorithm")
	case !aead(t.Encr) && t.Integ == 0:
		return t, fmt.Errorf("no integrity algorithm in %q", s)
	}
	if t.PRF == 0 {
		if t.PRF = integPRF[t.Integ]; t.PRF == 0 {
			t.PRF = 5 // prfsha256 for AEAD without an explicit PRF
		}
	}
	return t, nil
}

// parseESPProposal reads the first ESP proposal ("aes256gcm16" or "aes256-sha256"). A DH group
// (PFS) is refused: VPP's IKEv2 does not negotiate PFS for child SAs, and a peer that requires it
// would fail at the first rekey.
func parseESPProposal(s string) (ESPTransforms, error) {
	var t ESPTransforms
	for _, tok := range strings.Split(strings.Split(strings.TrimSpace(s), ",")[0], "-") {
		switch {
		case ikeEncr[tok].id != 0:
			t.Encr, t.KeyBits = ikeEncr[tok].id, ikeEncr[tok].bits
		case ikeInteg[tok] != 0:
			t.Integ = ikeInteg[tok]
		case ikeDH[tok] != 0:
			return t, fmt.Errorf("PFS (%s) is not supported by the data plane for child SAs; remove the group and disable PFS on the peer", tok)
		case tok == "esn" || tok == "noesn":
		default:
			return t, fmt.Errorf("unsupported ESP algorithm %q", tok)
		}
	}
	switch {
	case t.Encr == 0:
		return t, fmt.Errorf("no encryption algorithm in %q", s)
	case aead(t.Encr) && t.Integ != 0:
		return t, fmt.Errorf("an AEAD cipher takes no integrity algorithm")
	case !aead(t.Encr) && t.Integ == 0:
		return t, fmt.Errorf("no integrity algorithm in %q", s)
	}
	return t, nil
}
