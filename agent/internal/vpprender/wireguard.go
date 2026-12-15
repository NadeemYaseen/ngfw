package vpprender

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/curve25519"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// defaultWGMTU leaves room for the WireGuard overhead (60 bytes IPv4, 80 IPv6) on a 1500 path.
const defaultWGMTU = 1420

// SecretFunc resolves secret:// references.
type SecretFunc func(ref string) (string, error)

// compileWireGuard adds the WireGuard interfaces, their peers and the routes to the peers'
// allowed prefixes (DP-07, ADR-0040). It runs after the physical interfaces and VLANs (the tunnel
// source is found on them) and before the static routes, zones and ACLs, which may name the
// tunnels.
func compileWireGuard(cfg *appconfig.Config, st *State, secret SecretFunc) appconfig.Problems {
	var probs appconfig.Problems
	for k, w := range cfg.VPN.WireGuard {
		path := fmt.Sprintf("/vpn/wireguard/%d", k)
		if w.Disabled {
			continue
		}
		priv, err := wgPrivateKey(w.PrivateKey, secret)
		if err != nil {
			probs = append(probs, problem(path+"/private_key", "dataplane.wg_key", "WireGuard %s: %v", w.Name, err))
			continue
		}
		pub, err := curve25519.X25519(priv, curve25519.Basepoint)
		if err != nil {
			probs = append(probs, problem(path+"/private_key", "dataplane.wg_key", "WireGuard %s: %v", w.Name, err))
			continue
		}
		src, err := wgSource(cfg, st, w)
		if err != nil {
			probs = append(probs, problem(path+"/source", "dataplane.wg_source", "WireGuard %s: %v", w.Name, err))
			continue
		}
		// LCP: a TUN device in the data-plane namespace, so the appliance's own services answer
		// the peers and its own traffic routes back into the tunnel (DP-15, ADR-0075).
		i := Interface{Name: w.Name, Kind: KindWireGuard, Up: true, MTU: defaultWGMTU, WGPort: uint16(w.ListenPort), WGSource: src,
			WGPublic: base64.StdEncoding.EncodeToString(pub), WGPrivate: priv, LCP: true}
		if w.MTU > 0 {
			i.MTU = uint32(w.MTU)
		}
		for m, a := range w.Addresses {
			p, err := netip.ParsePrefix(a)
			if err != nil {
				probs = append(probs, problem(fmt.Sprintf("%s/addresses/%d", path, m), "dataplane.bad_address", "%q is not a CIDR address", a))
				continue
			}
			i.Addresses = append(i.Addresses, p)
		}
		sortPrefixes(i.Addresses)
		i.Addresses = slices.Compact(i.Addresses)
		st.Interfaces[i.Name] = i
		for m, peer := range w.Peers {
			pp := fmt.Sprintf("%s/peers/%d", path, m)
			p := WGPeer{Interface: w.Name, PublicKey: peer.PublicKey, Keepalive: uint16(peer.Keepalive)}
			if pk, err := base64.StdEncoding.DecodeString(peer.PublicKey); err != nil || len(pk) != 32 {
				probs = append(probs, problem(pp+"/public_key", "dataplane.wg_key", "WireGuard %s: public key must be 32 bytes in base64", w.Name))
				continue
			}
			if peer.PresharedKey != "" {
				psk, err := wgPrivateKey(peer.PresharedKey, secret)
				if err != nil {
					probs = append(probs, problem(pp+"/preshared_key", "dataplane.wg_key", "WireGuard %s: pre-shared key: %v", w.Name, err))
					continue
				}
				p.PSK, p.PSKID = psk, pskFingerprint(psk)
			}
			if peer.Endpoint != "" {
				ap, err := netip.ParseAddrPort(peer.Endpoint)
				if err != nil {
					probs = append(probs, problem(pp+"/endpoint", "dataplane.wg_endpoint",
						"WireGuard %s: endpoint %q must be an IP address and port (host names are not resolved yet)", w.Name, peer.Endpoint))
					continue
				}
				p.Endpoint = ap
			}
			for n, a := range peer.AllowedIPs {
				pfx, err := netip.ParsePrefix(a)
				if err != nil {
					probs = append(probs, problem(fmt.Sprintf("%s/allowed_ips/%d", pp, n), "dataplane.wg_allowed", "%q is not a CIDR prefix", a))
					continue
				}
				p.Allowed = append(p.Allowed, pfx.Masked())
			}
			sortPrefixes(p.Allowed)
			p.Allowed = slices.Compact(p.Allowed)
			st.WGPeers[p.Key()] = p
			// Traffic to a peer's prefixes leaves through the tunnel. WireGuard interfaces are
			// point-to-multipoint in VPP: a route picks its peer by a next hop inside that peer's
			// allowed prefixes, and the connected tunnel subnet leads to no peer (lab, 2026-11-27).
			// A default route through a tunnel is configured explicitly.
			for _, pfx := range p.Allowed {
				if pfx.Bits() == 0 {
					continue
				}
				key := RouteKey{Prefix: pfx, NextHop: pfx.Addr(), Interface: w.Name}
				st.Routes[key] = Route{RouteKey: key, Preference: 1}
			}
		}
	}
	return probs
}

// wgPrivateKey resolves and decodes a WireGuard key (base64 of 32 bytes): a private or
// pre-shared key.
func wgPrivateKey(ref string, secret SecretFunc) ([]byte, error) {
	v := ref
	if strings.HasPrefix(ref, "secret://") {
		if secret == nil {
			return nil, fmt.Errorf("private key %s: no secret store available", ref)
		}
		var err error
		if v, err = secret(ref); err != nil {
			return nil, fmt.Errorf("private key: %w", err)
		}
	}
	k, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v))
	if err != nil || len(k) != 32 {
		return nil, fmt.Errorf("key must be 32 bytes in base64 (wg genkey / wg genpsk)")
	}
	return k, nil
}

// wgSource is the tunnel's source address: the configured one, else the first IPv4 address of
// the interface whose connected subnet holds the default route's next hop.
func wgSource(cfg *appconfig.Config, st *State, w appconfig.WireGuardInterface) (netip.Addr, error) {
	if w.Source != "" {
		a, err := netip.ParseAddr(w.Source)
		if err != nil {
			return netip.Addr{}, fmt.Errorf("source %q is not an IP address", w.Source)
		}
		return a, nil
	}
	for _, r := range cfg.Network.StaticRoutes {
		if r.VRF != "" || (r.Prefix != "0.0.0.0/0") {
			continue
		}
		nh, err := netip.ParseAddr(r.NextHop)
		if err != nil {
			continue
		}
		for _, n := range st.ordered() {
			i := st.Interfaces[n]
			if r.Interface != "" && r.Interface != n {
				continue
			}
			for _, a := range i.Addresses {
				if a.Addr().Is4() && a.Masked().Contains(nh) {
					return a.Addr(), nil
				}
			}
		}
	}
	return netip.Addr{}, fmt.Errorf("set source: no default route with a next hop on a static address was found (a DHCP WAN needs an explicit source)")
}

// endpointString renders a peer endpoint for logs ("roaming" when unknown).
func endpointString(e netip.AddrPort) string {
	if !e.IsValid() {
		return "roaming"
	}
	return net.JoinHostPort(e.Addr().String(), strconv.Itoa(int(e.Port())))
}

// pskFingerprint identifies a pre-shared key without keeping it in compared state.
func pskFingerprint(psk []byte) string {
	sum := sha256.Sum256(psk)
	return hex.EncodeToString(sum[:8])
}
