package vpprender

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"

	"github.com/gencore/ngfw/agent/internal/vppapi/fib"
	"github.com/gencore/ngfw/agent/internal/vppapi/fib_types"
	interfaces "github.com/gencore/ngfw/agent/internal/vppapi/interface"
	"github.com/gencore/ngfw/agent/internal/vppapi/interface_types"
	"github.com/gencore/ngfw/agent/internal/vppapi/ip"
	"github.com/gencore/ngfw/agent/internal/vppapi/ip_types"
	"github.com/gencore/ngfw/agent/internal/vppapi/ipsec"
	"github.com/gencore/ngfw/agent/internal/vppapi/ipsec_types"
	"github.com/gencore/ngfw/agent/internal/vppapi/tunnel_types"
)

// The SA copier's view of VPP (ADR-0077 §3): the SAs it owns, the protections of the owned
// ipsec interfaces and the routes to remote-access clients. These calls run outside the
// renderer's diff: SAs are negotiated state, not configuration.

// IPsecSAIDBase and IPsecSAIDLast bound the SA ids the copier allocates ("GC" in the high bits).
const (
	IPsecSAIDBase uint32 = 0x47430000
	IPsecSAIDLast uint32 = 0x4743ffff
)

// IPsecRouteSource is the FIB source of the routes to remote-access clients.
const IPsecRouteSource = "gencore-ipsec"

// IPsecSA is one ESP SA in VPP. The algorithms are VPP's (ipsec_types) values.
type IPsecSA struct {
	ID        uint32
	SPI       uint32
	Src, Dst  netip.Addr // tunnel endpoints
	Inbound   bool
	Crypto    uint32 // ipsec_types.IpsecCryptoAlg
	CryptoKey []byte
	Salt      uint32
	Integ     uint32 // ipsec_types.IpsecIntegAlg
	IntegKey  []byte
	// UDPSrc and UDPDst are the NAT-T ports; 0: plain ESP.
	UDPSrc, UDPDst uint16
	// AntiReplay is the replay window (inbound); 0: no anti-replay check.
	AntiReplay uint32
	ESN        bool
}

// IPsecProtection binds SAs to an owned ipsec interface; NH is the peer on a
// point-to-multipoint interface (a remote-access client's virtual IP), invalid on a
// point-to-point one.
type IPsecProtection struct {
	Interface string
	NH        netip.Addr
	Out       uint32
	In        []uint32
}

// VPP's crypto and integrity algorithm values (ipsec_types).
const (
	CryptoAESCBC128 = uint32(ipsec_types.IPSEC_API_CRYPTO_ALG_AES_CBC_128)
	CryptoAESCBC192 = uint32(ipsec_types.IPSEC_API_CRYPTO_ALG_AES_CBC_192)
	CryptoAESCBC256 = uint32(ipsec_types.IPSEC_API_CRYPTO_ALG_AES_CBC_256)
	CryptoAESCTR128 = uint32(ipsec_types.IPSEC_API_CRYPTO_ALG_AES_CTR_128)
	CryptoAESCTR192 = uint32(ipsec_types.IPSEC_API_CRYPTO_ALG_AES_CTR_192)
	CryptoAESCTR256 = uint32(ipsec_types.IPSEC_API_CRYPTO_ALG_AES_CTR_256)
	CryptoAESGCM128 = uint32(ipsec_types.IPSEC_API_CRYPTO_ALG_AES_GCM_128)
	CryptoAESGCM192 = uint32(ipsec_types.IPSEC_API_CRYPTO_ALG_AES_GCM_192)
	CryptoAESGCM256 = uint32(ipsec_types.IPSEC_API_CRYPTO_ALG_AES_GCM_256)
	CryptoChaCha20  = uint32(ipsec_types.IPSEC_API_CRYPTO_ALG_CHACHA20_POLY1305)
	IntegNone       = uint32(ipsec_types.IPSEC_API_INTEG_ALG_NONE)
	IntegSHA1_96    = uint32(ipsec_types.IPSEC_API_INTEG_ALG_SHA1_96)
	IntegSHA256_128 = uint32(ipsec_types.IPSEC_API_INTEG_ALG_SHA_256_128)
	IntegSHA384_192 = uint32(ipsec_types.IPSEC_API_INTEG_ALG_SHA_384_192)
	IntegSHA512_256 = uint32(ipsec_types.IPSEC_API_INTEG_ALG_SHA_512_256)
)

// IPsecSAs reads the SAs in the copier's id range.
func (g *GoVPP) IPsecSAs(ctx context.Context) ([]IPsecSA, error) {
	s, err := ipsec.NewServiceClient(g.conn).IpsecSaV5Dump(ctx, &ipsec.IpsecSaV5Dump{SaID: noInterface})
	if err != nil {
		return nil, err
	}
	ds, err := collect(s.Recv)
	if err != nil {
		return nil, fmt.Errorf("ipsec_sa_v5_dump: %w", err)
	}
	var out []IPsecSA
	for _, d := range ds {
		e := d.Entry
		if e.SadID < IPsecSAIDBase || e.SadID > IPsecSAIDLast {
			continue
		}
		sa := IPsecSA{ID: e.SadID, SPI: e.Spi, Src: fromAddress(e.Tunnel.Src), Dst: fromAddress(e.Tunnel.Dst),
			Inbound: e.Flags&ipsec_types.IPSEC_API_SAD_FLAG_IS_INBOUND != 0, Crypto: uint32(e.CryptoAlgorithm), Integ: uint32(e.IntegrityAlgorithm),
			ESN: e.Flags&ipsec_types.IPSEC_API_SAD_FLAG_USE_ESN != 0}
		if e.Flags&ipsec_types.IPSEC_API_SAD_FLAG_UDP_ENCAP != 0 {
			sa.UDPSrc, sa.UDPDst = e.UDPSrcPort, e.UDPDstPort
		}
		if e.Flags&ipsec_types.IPSEC_API_SAD_FLAG_USE_ANTI_REPLAY != 0 {
			sa.AntiReplay = e.AntiReplayWindowSize
		}
		out = append(out, sa)
	}
	return out, nil
}

// AddIPsecSA creates a tunnel-mode ESP SA.
func (g *GoVPP) AddIPsecSA(ctx context.Context, sa IPsecSA) error {
	if sa.ID < IPsecSAIDBase || sa.ID > IPsecSAIDLast {
		return fmt.Errorf("ipsec sa id %#x outside the copier's range", sa.ID)
	}
	flags := ipsec_types.IPSEC_API_SAD_FLAG_IS_TUNNEL
	if sa.Dst.Is6() {
		flags |= ipsec_types.IPSEC_API_SAD_FLAG_IS_TUNNEL_V6
	}
	if sa.Inbound {
		flags |= ipsec_types.IPSEC_API_SAD_FLAG_IS_INBOUND
	}
	if sa.UDPSrc != 0 {
		flags |= ipsec_types.IPSEC_API_SAD_FLAG_UDP_ENCAP
	}
	if sa.AntiReplay > 0 {
		flags |= ipsec_types.IPSEC_API_SAD_FLAG_USE_ANTI_REPLAY
	}
	if sa.ESN {
		flags |= ipsec_types.IPSEC_API_SAD_FLAG_USE_ESN
	}
	window := sa.AntiReplay
	if window == 0 {
		window = 64
	}
	_, err := ipsec.NewServiceClient(g.conn).IpsecSadEntryAddV2(ctx, &ipsec.IpsecSadEntryAddV2{Entry: ipsec_types.IpsecSadEntryV4{
		SadID: sa.ID, Spi: sa.SPI, Protocol: ipsec_types.IPSEC_API_PROTO_ESP,
		CryptoAlgorithm: ipsec_types.IpsecCryptoAlg(sa.Crypto), CryptoKey: ipsecKey(sa.CryptoKey),
		IntegrityAlgorithm: ipsec_types.IpsecIntegAlg(sa.Integ), IntegrityKey: ipsecKey(sa.IntegKey),
		Flags: flags, Salt: sa.Salt, UDPSrcPort: sa.UDPSrc, UDPDstPort: sa.UDPDst, AntiReplayWindowSize: window,
		Tunnel: tunnel_types.Tunnel{Src: toAddress(sa.Src), Dst: toAddress(sa.Dst), SwIfIndex: interface_types.InterfaceIndex(noInterface),
			Mode: tunnel_types.TUNNEL_API_MODE_P2P},
	}})
	if err != nil {
		return fmt.Errorf("ipsec sa %#x (spi %#x): %w", sa.ID, sa.SPI, err)
	}
	return nil
}

func ipsecKey(k []byte) ipsec_types.Key {
	return ipsec_types.Key{Length: uint8(len(k)), Data: k}
}

// DelIPsecSA deletes an SA of the copier's range (VPP refuses while a protection uses it).
func (g *GoVPP) DelIPsecSA(ctx context.Context, id uint32) error {
	if id < IPsecSAIDBase || id > IPsecSAIDLast {
		return fmt.Errorf("ipsec sa id %#x outside the copier's range", id)
	}
	_, err := ipsec.NewServiceClient(g.conn).IpsecSadEntryDel(ctx, &ipsec.IpsecSadEntryDel{ID: id})
	return err
}

// IPsecProtections reads the protections of the owned ipsec interfaces.
func (g *GoVPP) IPsecProtections(ctx context.Context) ([]IPsecProtection, error) {
	s, err := ipsec.NewServiceClient(g.conn).IpsecTunnelProtectDump(ctx, &ipsec.IpsecTunnelProtectDump{SwIfIndex: interface_types.InterfaceIndex(noInterface)})
	if err != nil {
		return nil, err
	}
	ds, err := collect(s.Recv)
	if err != nil {
		return nil, fmt.Errorf("ipsec_tunnel_protect_dump: %w", err)
	}
	g.mu.Lock()
	names := maps.Clone(g.names)
	g.mu.Unlock()
	var out []IPsecProtection
	for _, d := range ds {
		name, owned := names[d.Tun.SwIfIndex]
		if !owned {
			continue
		}
		p := IPsecProtection{Interface: name, Out: d.Tun.SaOut, In: d.Tun.SaIn}
		if nh := fromAddress(d.Tun.Nh); nh.IsValid() && !nh.IsUnspecified() {
			p.NH = nh
		}
		out = append(out, p)
	}
	return out, nil
}

// ProtectIPsec sets (or replaces) the SAs that protect an interface, or one peer of a
// point-to-multipoint interface.
func (g *GoVPP) ProtectIPsec(ctx context.Context, p IPsecProtection) error {
	sw, err := g.idx(p.Interface)
	if err != nil {
		return err
	}
	nh := ip_types.Address{Af: ip_types.ADDRESS_IP4}
	if p.NH.IsValid() {
		nh = toAddress(p.NH)
	}
	_, err = ipsec.NewServiceClient(g.conn).IpsecTunnelProtectUpdate(ctx, &ipsec.IpsecTunnelProtectUpdate{Tunnel: ipsec.IpsecTunnelProtect{
		SwIfIndex: sw, Nh: nh, SaOut: p.Out, NSaIn: uint8(len(p.In)), SaIn: p.In}})
	if err != nil {
		return fmt.Errorf("protect %s %s: %w", p.Interface, p.NH, err)
	}
	return nil
}

// UnprotectIPsec removes the protection of an interface (or one peer).
func (g *GoVPP) UnprotectIPsec(ctx context.Context, itf string, nh netip.Addr) error {
	sw, err := g.idx(itf)
	if err != nil {
		return err
	}
	a := ip_types.Address{Af: ip_types.ADDRESS_IP4}
	if nh.IsValid() {
		a = toAddress(nh)
	}
	_, err = ipsec.NewServiceClient(g.conn).IpsecTunnelProtectDel(ctx, &ipsec.IpsecTunnelProtectDel{SwIfIndex: sw, Nh: a})
	return err
}

// SetIPsecUp sets a site-to-site tunnel's admin state: up only while SAs protect it.
func (g *GoVPP) SetIPsecUp(ctx context.Context, itf string, up bool) error {
	sw, err := g.idx(itf)
	if err != nil {
		return err
	}
	flags := interface_types.IfStatusFlags(0)
	if up {
		flags = interface_types.IF_STATUS_API_FLAG_ADMIN_UP
	}
	_, err = interfaces.NewServiceClient(g.conn).SwInterfaceSetFlags(ctx, &interfaces.SwInterfaceSetFlags{SwIfIndex: sw, Flags: flags})
	return err
}

// IPsecUp reads the admin state of owned interfaces.
func (g *GoVPP) IPsecUp(ctx context.Context, itf string) (bool, error) {
	sw, err := g.idx(itf)
	if err != nil {
		return false, err
	}
	s, err := interfaces.NewServiceClient(g.conn).SwInterfaceDump(ctx, &interfaces.SwInterfaceDump{SwIfIndex: sw})
	if err != nil {
		return false, err
	}
	ds, err := collect(s.Recv)
	if err != nil || len(ds) == 0 {
		return false, err
	}
	return ds[0].Flags&interface_types.IF_STATUS_API_FLAG_ADMIN_UP != 0, nil
}

// IPsecHostRoute is a /32 (or /128) route to a remote-access client through its interface.
type IPsecHostRoute struct {
	Interface string
	Addr      netip.Addr
}

// ipsecSource returns the FIB source of the client routes, registering it once.
func (g *GoVPP) ipsecSource(ctx context.Context) (uint8, error) {
	g.mu.Lock()
	src, ok := g.ipsecSrc, g.ipsecSrcOK
	g.mu.Unlock()
	if ok {
		return src, nil
	}
	fc := fib.NewServiceClient(g.conn)
	stream, err := fc.FibSourceDump(ctx, &fib.FibSourceDump{})
	if err != nil {
		return 0, err
	}
	for {
		d, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return 0, err
		}
		if d.Src.Name == IPsecRouteSource {
			src, ok = d.Src.ID, true
		}
	}
	if !ok {
		r, err := fc.FibSourceAdd(ctx, &fib.FibSourceAdd{Src: fib.FibSource{Name: IPsecRouteSource, Priority: routeSourcePriority}})
		if err != nil {
			return 0, fmt.Errorf("register FIB source %s: %w", IPsecRouteSource, err)
		}
		src = r.ID
	}
	g.mu.Lock()
	g.ipsecSrc, g.ipsecSrcOK = src, true
	g.mu.Unlock()
	return src, nil
}

// IPsecHostRoutes reads the client routes (main table).
func (g *GoVPP) IPsecHostRoutes(ctx context.Context) ([]IPsecHostRoute, error) {
	src, err := g.ipsecSource(ctx)
	if err != nil {
		return nil, err
	}
	g.mu.Lock()
	names := maps.Clone(g.names)
	g.mu.Unlock()
	var out []IPsecHostRoute
	for _, v6 := range []bool{false, true} {
		s, err := ip.NewServiceClient(g.conn).IPRouteV2Dump(ctx, &ip.IPRouteV2Dump{Src: src, Table: ip.IPTable{IsIP6: v6}})
		if err != nil {
			return nil, err
		}
		rs, err := collect(s.Recv)
		if err != nil {
			return nil, fmt.Errorf("ip_route_v2_dump: %w", err)
		}
		for _, r := range rs {
			if r.Route.Src != src || len(r.Route.Paths) == 0 {
				continue
			}
			name, owned := names[interface_types.InterfaceIndex(r.Route.Paths[0].SwIfIndex)]
			if !owned {
				continue
			}
			out = append(out, IPsecHostRoute{Interface: name, Addr: fromPrefix(r.Route.Prefix).Addr()})
		}
	}
	return out, nil
}

// SetIPsecHostRoute adds or deletes the route to a client: addr/32 via addr on the interface.
func (g *GoVPP) SetIPsecHostRoute(ctx context.Context, r IPsecHostRoute, add bool) error {
	src, err := g.ipsecSource(ctx)
	if err != nil {
		return err
	}
	sw, err := g.idx(r.Interface)
	if err != nil {
		return err
	}
	path := fib_types.FibPath{SwIfIndex: uint32(sw), Weight: 1, Proto: fib_types.FIB_API_PATH_NH_PROTO_IP4}
	if r.Addr.Is6() {
		path.Proto = fib_types.FIB_API_PATH_NH_PROTO_IP6
	}
	path.Nh.Address = toAddress(r.Addr).Un
	_, err = ip.NewServiceClient(g.conn).IPRouteAddDelV2(ctx, &ip.IPRouteAddDelV2{IsAdd: add, IsMultipath: true,
		Route: ip.IPRouteV2{Prefix: toPrefix(netip.PrefixFrom(r.Addr, r.Addr.BitLen())), Src: src, NPaths: 1, Paths: []fib_types.FibPath{path}}})
	return err
}
