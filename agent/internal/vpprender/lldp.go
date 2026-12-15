package vpprender

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"

	"github.com/gencore/ngfw/agent/internal/vppapi/ip_types"
	"github.com/gencore/ngfw/agent/internal/vppapi/lldp"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// compileLLDP lists the LLDP ports (ENG-06, ADR-0076): each announces the hostname, its
// description (else its name) and the management interface's first addresses.
func compileLLDP(cfg *appconfig.Config, st *State) {
	l := cfg.Network.LLDP
	if l == nil {
		return
	}
	var m4, m6 netip.Addr
	desc := map[string]string{}
	for _, i := range cfg.Network.Interfaces {
		desc[i.Name] = i.Description
		if !i.Management {
			continue
		}
		for _, a := range i.Addresses {
			p, err := netip.ParsePrefix(a)
			switch {
			case err != nil:
			case p.Addr().Is4() && !m4.IsValid():
				m4 = p.Addr()
			case p.Addr().Is6() && !p.Addr().IsLinkLocalUnicast() && !m6.IsValid():
				m6 = p.Addr()
			}
		}
	}
	for _, n := range l.Interfaces {
		if _, ok := st.Interfaces[n]; !ok {
			continue
		}
		d := desc[n]
		if d == "" {
			d = n
		}
		if st.LLDP == nil {
			st.LLDP = map[string]LLDPPort{}
		}
		st.LLDP[n] = LLDPPort{Desc: d, MgmtIP4: m4, MgmtIP6: m6}
	}
	if len(st.LLDP) > 0 {
		st.LLDPName = cfg.System.Hostname
		if st.LLDPName == "" {
			st.LLDPName = "gencore"
		}
	}
}

// lowerLLDP drops the LLDP ports when VPP has no lldp plugin; it reports whether it did.
func lowerLLDP(want *State, noLLDP bool) bool {
	if !noLLDP || len(want.LLDP) == 0 {
		return false
	}
	want.LLDP, want.LLDPName = nil, ""
	return true
}

// diffLLDP sets the system name, then each port that differs; ports no longer wanted are turned
// off (a recreated interface comes back without LLDP).
func diffLLDP(cur, want *State, recreate map[string]bool, add func(Op)) {
	if want.LLDPName != "" && cur.LLDPName != want.LLDPName {
		add(Op{Kind: OpSetLLDP, LLDPName: want.LLDPName})
	}
	for _, n := range sortedKeys(want.LLDP) {
		if c, ok := cur.LLDP[n]; !ok || c != want.LLDP[n] || recreate[n] {
			add(Op{Kind: OpSetLLDPPort, Interface: want.Interfaces[n], LLDPPort: want.LLDP[n], On: true})
		}
	}
	for _, n := range sortedKeys(cur.LLDP) {
		if _, ok := want.LLDP[n]; ok || recreate[n] {
			continue
		}
		if w, exists := want.Interfaces[n]; exists {
			add(Op{Kind: OpSetLLDPPort, Interface: w})
		}
	}
}

func (g *GoVPP) setLLDP(ctx context.Context, name string) error {
	_, err := lldp.NewServiceClient(g.conn).LldpConfig(ctx, &lldp.LldpConfig{SystemName: name,
		TxInterval: appconfig.LLDPTxInterval, TxHold: appconfig.LLDPTxHold})
	if isUnknownMsg(err) {
		return fmt.Errorf("LLDP: VPP has no lldp plugin (startup.conf plugins)")
	}
	return err
}

func (g *GoVPP) setLLDPPort(ctx context.Context, op Op) error {
	sw, err := g.idx(op.Interface.Name)
	if err != nil {
		return err
	}
	req := &lldp.SwInterfaceSetLldp{SwIfIndex: sw, Enable: op.On, PortDesc: op.LLDPPort.Desc}
	if a := op.LLDPPort.MgmtIP4; a.IsValid() {
		req.MgmtIP4 = ip_types.IP4Address(a.As4())
	}
	if a := op.LLDPPort.MgmtIP6; a.IsValid() {
		req.MgmtIP6 = ip_types.IP6Address(a.As16())
	}
	_, err = lldp.NewServiceClient(g.conn).SwInterfaceSetLldp(ctx, req)
	return err
}

// LLDPNeighbor is what a port last heard (ENG-06).
type LLDPNeighbor struct {
	Interface string  `json:"interface"`
	Chassis   string  `json:"chassis"`
	Port      string  `json:"port"`
	TTL       uint16  `json:"ttl"`
	AgeSec    float64 `json:"age_seconds"`
	Active    bool    `json:"active"`
}

// dumpLLDP reads the ports' LLDP settings into st (NoLLDP without the plugin) and returns what
// each port heard.
func (g *GoVPP) dumpLLDP(ctx context.Context, st *State) ([]LLDPNeighbor, error) {
	var ds []*lldp.LldpDetails
	s, err := lldp.NewServiceClient(g.conn).LldpDump(ctx, &lldp.LldpDump{})
	for err == nil {
		var d *lldp.LldpDetails
		if d, _, err = s.Recv(); d != nil {
			ds = append(ds, d)
		}
	}
	if errors.Is(err, io.EOF) {
		err = nil
	}
	if isUnknownMsg(err) {
		st.NoLLDP = true
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("lldp_dump: %w", err)
	}
	var nbs []LLDPNeighbor
	for _, d := range ds {
		name := g.Name(uint32(d.SwIfIndex))
		if name == "" {
			continue
		}
		if st.LLDP == nil {
			st.LLDP = map[string]LLDPPort{}
		}
		p := LLDPPort{Desc: cstr(d.PortDesc)}
		if a := netip.AddrFrom4(d.MgmtIP4); !a.IsUnspecified() {
			p.MgmtIP4 = a
		}
		if a := netip.AddrFrom16(d.MgmtIP6); !a.IsUnspecified() {
			p.MgmtIP6 = a
		}
		st.LLDP[name] = p
		st.LLDPName = cstr(d.SystemName)
		if n := min(int(d.ChassisIDLen), len(d.ChassisID)); n > 0 {
			nbs = append(nbs, LLDPNeighbor{Interface: name,
				Chassis: lldpID(d.ChassisID[:n], d.ChassisIDSubtype == lldp.CHASSIS_ID_SUBTYPE_MAC_ADDR),
				Port:    lldpID(d.PortID[:min(int(d.PortIDLen), len(d.PortID))], d.PortIDSubtype == lldp.PORT_ID_SUBTYPE_MAC_ADDR),
				TTL:     d.TTL, AgeSec: d.LastHeardAge, Active: d.Active})
		}
	}
	return nbs, nil
}

// LLDPNeighbors reports what each LLDP port last heard.
func (g *GoVPP) LLDPNeighbors(ctx context.Context) ([]LLDPNeighbor, error) {
	return g.dumpLLDP(ctx, &State{})
}

// cstr is a NUL-terminated byte array as a string.
func cstr(b []byte) string {
	if i := strings.IndexByte(string(b), 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

// lldpID formats a chassis or port ID: a MAC address as such, printable text as is, else hex.
func lldpID(b []byte, mac bool) string {
	if mac && len(b) == 6 {
		return net6(b)
	}
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return fmt.Sprintf("%x", b)
		}
	}
	return string(b)
}

func net6(b []byte) string {
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5])
}
