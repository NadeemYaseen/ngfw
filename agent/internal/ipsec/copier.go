// Package ipsec runs IKEv2 in strongSwan and ESP in VPP (ADR-0077): it configures charon over
// VICI and copies the SAs charon installs in the data-plane namespace's kernel into VPP, where
// they protect the ipsecN interfaces the renderer creates.
package ipsec

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"github.com/gencore/ngfw/agent/internal/vpprender"
)

// Child is one CHILD_SA as charon reports it (VICI list-sas).
type Child struct {
	Conn   string // charon connection name (connName, raConn)
	IKEID  string // the IKE SA's unique id
	Name   string // child name (empty: an IKE SA without a child yet)
	ReqID  uint32
	State  string     // INSTALLED, REKEYING, …
	Local  netip.Addr // the IKE SA's local and remote hosts
	Remote netip.Addr
	// VIPs are the virtual IPs given to a remote-access client.
	VIPs []netip.Addr
	// User is the client's EAP identity (remote access) or the peer's IKE identity.
	User          string
	SPIIn, SPIOut uint32
	// Established is the IKE SA's age in seconds.
	Established int64
}

// KernelSA is an ESP SA in the namespace's XFRM state, mapped to VPP's algorithms.
type KernelSA struct {
	SPI      uint32
	Src, Dst netip.Addr
	ReqID    uint32
	// AddTime orders the SAs of a reqid (seconds; the newest outbound SA is the one in use).
	AddTime uint64
	// SA is what VPP needs (ID unset). Unsupported says why it cannot be copied.
	SA          vpprender.IPsecSA
	Unsupported string
}

// Dataplane is the VPP side (vpprender.GoVPP).
type Dataplane interface {
	IPsecSAs(ctx context.Context) ([]vpprender.IPsecSA, error)
	AddIPsecSA(ctx context.Context, sa vpprender.IPsecSA) error
	DelIPsecSA(ctx context.Context, id uint32) error
	IPsecProtections(ctx context.Context) ([]vpprender.IPsecProtection, error)
	ProtectIPsec(ctx context.Context, p vpprender.IPsecProtection) error
	UnprotectIPsec(ctx context.Context, itf string, nh netip.Addr) error
	IPsecUp(ctx context.Context, itf string) (bool, error)
	SetIPsecUp(ctx context.Context, itf string, up bool) error
	IPsecHostRoutes(ctx context.Context) ([]vpprender.IPsecHostRoute, error)
	SetIPsecHostRoute(ctx context.Context, r vpprender.IPsecHostRoute, add bool) error
}

// Connection names in charon: one per site-to-site connection and one for remote access. Only
// names with the prefix are the agent's.
const (
	connPrefix = "gc-"
	raConn     = connPrefix + "ra"
)

func connName(name string) string { return connPrefix + "s2s-" + name }

// ConnName is charon's name of a site-to-site connection (Child.Conn).
func ConnName(name string) string { return connName(name) }

// RemoteAccessConn is charon's name of the remote-access connection (Child.Conn).
const RemoteAccessConn = raConn

// maxInbound is how many inbound SAs VPP keeps per protection (ipsec_tun_protect).
const maxInbound = 4

// target is where a child's SAs go.
type target struct {
	itf string
	nh  netip.Addr // remote access: the client's virtual IP
	p2p bool       // site-to-site: the copier owns the admin state
}

type protKey struct {
	itf string
	nh  netip.Addr
}

// CopyResult is what one pass did and found.
type CopyResult struct {
	// Ops are the changes made, for the log.
	Ops []string
	// Unsupported lists SAs that could not be copied (algorithm VPP lacks), by connection.
	Unsupported map[string]string
}

// Copy makes VPP's SAs, protections, client routes and tunnel admin states match charon's
// children and the kernel SAs (ADR-0077 §3). Order matters: new SAs are added before the
// protections that use them, and old ones deleted after (VPP refuses to delete an SA in use).
func Copy(ctx context.Context, dp Dataplane, plan vpprender.IPsecPlan, children []Child, kernel []KernelSA) (CopyResult, error) {
	res := CopyResult{Unsupported: map[string]string{}}
	targets := map[uint32]target{}
	connOf := map[uint32]string{}
	localOf := map[uint32]netip.Addr{}
	p2p := map[string]bool{} // every site-to-site interface of the plan
	for _, c := range plan.Conns {
		p2p[c.Interface] = true
	}
	owned := maps(p2p)
	if plan.RemoteAccess != nil {
		owned[plan.RemoteAccess.Interface] = true
	}
	for _, c := range children {
		t, ok := targetOf(plan, c)
		if !ok {
			continue
		}
		targets[c.ReqID], connOf[c.ReqID], localOf[c.ReqID] = t, c.Conn, c.Local
	}

	// Desired SAs and protections.
	type group struct {
		t       target
		in, out []KernelSA
	}
	groups := map[protKey]*group{}
	for _, k := range kernel {
		t, ok := targets[k.ReqID]
		if !ok {
			continue
		}
		if k.Unsupported != "" {
			res.Unsupported[connOf[k.ReqID]] = k.Unsupported
			continue
		}
		key := protKey{t.itf, t.nh}
		g := groups[key]
		if g == nil {
			g = &group{t: t}
			groups[key] = g
		}
		switch localOf[k.ReqID] {
		case k.Dst:
			if k.SA.AntiReplay == 0 {
				// With ESN the kernel keeps the window in an attribute the netlink library does
				// not parse; inbound SAs always check replays.
				k.SA.AntiReplay = 64
			}
			k.SA.Inbound = true
			g.in = append(g.in, k)
		case k.Src:
			g.out = append(g.out, k)
		}
	}
	cur, err := dp.IPsecSAs(ctx)
	if err != nil {
		return res, err
	}
	have := map[saKey]vpprender.IPsecSA{}
	used := map[uint32]bool{}
	for _, s := range cur {
		have[keyOf(s)] = s
		used[s.ID] = true
	}
	nextID := vpprender.IPsecSAIDBase
	alloc := func() (uint32, error) {
		for ; nextID <= vpprender.IPsecSAIDLast; nextID++ {
			if !used[nextID] {
				used[nextID] = true
				return nextID, nil
			}
		}
		return 0, errors.New("ipsec: no free SA id")
	}
	want := map[protKey]vpprender.IPsecProtection{}
	keep := map[uint32]bool{}
	var errs []error
	// ensure returns the VPP id of a kernel SA, adding it if needed.
	ensure := func(k KernelSA) (uint32, bool) {
		sa := k.SA
		if h, ok := have[keyOf(sa)]; ok && h.Crypto == sa.Crypto && h.Integ == sa.Integ && h.UDPSrc == sa.UDPSrc && h.UDPDst == sa.UDPDst {
			keep[h.ID] = true
			return h.ID, true
		}
		id, err := alloc()
		if err != nil {
			errs = append(errs, err)
			return 0, false
		}
		sa.ID = id
		if err := dp.AddIPsecSA(ctx, sa); err != nil {
			errs = append(errs, err)
			return 0, false
		}
		have[keyOf(sa)] = sa
		keep[id] = true
		res.Ops = append(res.Ops, fmt.Sprintf("add sa %#x spi %#x %s->%s", id, sa.SPI, sa.Src, sa.Dst))
		return id, true
	}
	for key, g := range groups {
		if len(g.out) == 0 || len(g.in) == 0 {
			continue // charon installs inbound first; the outbound SA follows within milliseconds
		}
		newest := func(a, b KernelSA) int {
			if a.AddTime != b.AddTime {
				return int(b.AddTime) - int(a.AddTime)
			}
			return int(b.SPI) - int(a.SPI)
		}
		slices.SortFunc(g.out, newest)
		slices.SortFunc(g.in, newest)
		if len(g.in) > maxInbound {
			g.in = g.in[:maxInbound]
		}
		out, ok := ensure(g.out[0])
		if !ok {
			continue
		}
		p := vpprender.IPsecProtection{Interface: key.itf, NH: key.nh, Out: out}
		for _, k := range g.in {
			if id, ok := ensure(k); ok {
				p.In = append(p.In, id)
			}
		}
		if len(p.In) > 0 {
			want[key] = p
		}
	}

	// Protections.
	prots, err := dp.IPsecProtections(ctx)
	if err != nil {
		return res, err
	}
	curProt := map[protKey]vpprender.IPsecProtection{}
	for _, p := range prots {
		if owned[p.Interface] {
			curProt[protKey{p.Interface, p.NH}] = p
		}
	}
	for _, key := range sortedProt(want) {
		w := want[key]
		if c, ok := curProt[key]; ok && c.Out == w.Out && slices.Equal(sortedIDs(c.In), sortedIDs(w.In)) {
			continue
		}
		if err := dp.ProtectIPsec(ctx, w); err != nil {
			errs = append(errs, err)
			continue
		}
		res.Ops = append(res.Ops, fmt.Sprintf("protect %s %s out %#x in %x", key.itf, nhString(key.nh), w.Out, w.In))
	}
	for _, key := range sortedProt(curProt) {
		if _, ok := want[key]; ok {
			continue
		}
		if err := dp.UnprotectIPsec(ctx, key.itf, key.nh); err != nil {
			errs = append(errs, err)
			continue
		}
		res.Ops = append(res.Ops, fmt.Sprintf("unprotect %s %s", key.itf, nhString(key.nh)))
	}

	// Routes to remote-access clients.
	routes, err := dp.IPsecHostRoutes(ctx)
	if err != nil {
		return res, err
	}
	curRoute := map[vpprender.IPsecHostRoute]bool{}
	for _, r := range routes {
		curRoute[r] = true
	}
	wantRoute := map[vpprender.IPsecHostRoute]bool{}
	for key := range want {
		if key.nh.IsValid() {
			wantRoute[vpprender.IPsecHostRoute{Interface: key.itf, Addr: key.nh}] = true
		}
	}
	for r := range wantRoute {
		if !curRoute[r] {
			if err := dp.SetIPsecHostRoute(ctx, r, true); err != nil {
				errs = append(errs, err)
			} else {
				res.Ops = append(res.Ops, fmt.Sprintf("route %s via %s", r.Addr, r.Interface))
			}
		}
	}
	for r := range curRoute {
		if !wantRoute[r] {
			if err := dp.SetIPsecHostRoute(ctx, r, false); err != nil {
				errs = append(errs, err)
			} else {
				res.Ops = append(res.Ops, fmt.Sprintf("unroute %s via %s", r.Addr, r.Interface))
			}
		}
	}

	// SAs nobody uses any more.
	for _, s := range cur {
		if keep[s.ID] {
			continue
		}
		if err := dp.DelIPsecSA(ctx, s.ID); err != nil {
			errs = append(errs, fmt.Errorf("delete sa %#x: %w", s.ID, err))
			continue
		}
		res.Ops = append(res.Ops, fmt.Sprintf("del sa %#x spi %#x", s.ID, s.SPI))
	}

	// Site-to-site tunnels are up exactly while protected (ADR-0042 §4).
	for _, itf := range sortedKeys(p2p) {
		_, protected := want[protKey{itf: itf}]
		up, err := dp.IPsecUp(ctx, itf)
		if err != nil {
			continue // the renderer has not created it yet
		}
		if up != protected {
			if err := dp.SetIPsecUp(ctx, itf, protected); err != nil {
				errs = append(errs, err)
				continue
			}
			res.Ops = append(res.Ops, fmt.Sprintf("%s up=%t", itf, protected))
		}
	}
	return res, errors.Join(errs...)
}

// targetOf maps a child to the interface (and peer) its SAs protect.
func targetOf(plan vpprender.IPsecPlan, c Child) (target, bool) {
	if c.Conn == raConn && plan.RemoteAccess != nil {
		for _, v := range c.VIPs {
			if v.Is4() {
				return target{itf: plan.RemoteAccess.Interface, nh: v}, true
			}
		}
		return target{}, false
	}
	for _, conn := range plan.Conns {
		if connName(conn.Name) == c.Conn {
			return target{itf: conn.Interface, p2p: true}, true
		}
	}
	return target{}, false
}

type saKey struct {
	spi     uint32
	dst     netip.Addr
	inbound bool
}

func keyOf(s vpprender.IPsecSA) saKey { return saKey{s.SPI, s.Dst, s.Inbound} }

func maps(m map[string]bool) map[string]bool {
	out := make(map[string]bool, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func sortedIDs(ids []uint32) []uint32 {
	out := slices.Clone(ids)
	slices.Sort(out)
	return out
}

func sortedProt[V any](m map[protKey]V) []protKey {
	out := make([]protKey, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].itf != out[j].itf {
			return out[i].itf < out[j].itf
		}
		return out[i].nh.Less(out[j].nh)
	})
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func nhString(a netip.Addr) string {
	if !a.IsValid() {
		return "p2p"
	}
	return a.String()
}

// kernelAlgorithms maps an XFRM SA's algorithms to VPP's (ADR-0077 §3). aead, crypt and auth are
// the kernel names; keys include the 4-octet salt where the kernel appends it.
func kernelAlgorithms(sa *vpprender.IPsecSA, aead, crypt, auth string, aeadKey, cryptKey, authKey []byte, icvBits, truncBits int) error {
	salted := func(k []byte) ([]byte, uint32, error) {
		if len(k) < 4 {
			return nil, 0, fmt.Errorf("key too short")
		}
		n := len(k) - 4
		return k[:n], uint32(k[n])<<24 | uint32(k[n+1])<<16 | uint32(k[n+2])<<8 | uint32(k[n+3]), nil
	}
	switch {
	case aead == "rfc4106(gcm(aes))":
		if icvBits != 128 {
			return fmt.Errorf("AES-GCM with a %d-bit ICV", icvBits)
		}
		k, salt, err := salted(aeadKey)
		if err != nil {
			return err
		}
		switch len(k) {
		case 16:
			sa.Crypto = vpprender.CryptoAESGCM128
		case 24:
			sa.Crypto = vpprender.CryptoAESGCM192
		case 32:
			sa.Crypto = vpprender.CryptoAESGCM256
		default:
			return fmt.Errorf("AES-GCM key of %d octets", len(k))
		}
		sa.CryptoKey, sa.Salt, sa.Integ = k, salt, vpprender.IntegNone
		return nil
	case aead == "rfc7539esp(chacha20,poly1305)":
		k, salt, err := salted(aeadKey)
		if err != nil || len(k) != 32 {
			return fmt.Errorf("ChaCha20-Poly1305 key of %d octets", len(aeadKey))
		}
		sa.Crypto, sa.CryptoKey, sa.Salt, sa.Integ = vpprender.CryptoChaCha20, k, salt, vpprender.IntegNone
		return nil
	case aead != "":
		return fmt.Errorf("AEAD %s", aead)
	}
	switch crypt {
	case "cbc(aes)":
		switch len(cryptKey) {
		case 16:
			sa.Crypto = vpprender.CryptoAESCBC128
		case 24:
			sa.Crypto = vpprender.CryptoAESCBC192
		case 32:
			sa.Crypto = vpprender.CryptoAESCBC256
		default:
			return fmt.Errorf("AES-CBC key of %d octets", len(cryptKey))
		}
		sa.CryptoKey = cryptKey
	case "rfc3686(ctr(aes))":
		k, salt, err := salted(cryptKey)
		if err != nil {
			return err
		}
		switch len(k) {
		case 16:
			sa.Crypto = vpprender.CryptoAESCTR128
		case 24:
			sa.Crypto = vpprender.CryptoAESCTR192
		case 32:
			sa.Crypto = vpprender.CryptoAESCTR256
		default:
			return fmt.Errorf("AES-CTR key of %d octets", len(k))
		}
		sa.CryptoKey, sa.Salt = k, salt
	default:
		return fmt.Errorf("cipher %q", crypt)
	}
	switch {
	case auth == "hmac(sha1)" && truncBits == 96:
		sa.Integ = vpprender.IntegSHA1_96
	case auth == "hmac(sha256)" && truncBits == 128:
		sa.Integ = vpprender.IntegSHA256_128
	case auth == "hmac(sha384)" && truncBits == 192:
		sa.Integ = vpprender.IntegSHA384_192
	case auth == "hmac(sha512)" && truncBits == 256:
		sa.Integ = vpprender.IntegSHA512_256
	default:
		return fmt.Errorf("integrity %s/%d", strings.TrimSpace(auth), truncBits)
	}
	sa.IntegKey = authKey
	return nil
}
