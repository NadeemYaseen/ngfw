package vpprender

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sync"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// FakeDataplane is an in-memory Dataplane that refuses changes in the orders VPP refuses them
// (tables in use, children before parents, table change with addresses). Tests and the
// development agent use it.
type FakeDataplane struct {
	mu sync.Mutex
	st *State
	// Devices are the NIC names VPP has (KindDevice ports must be among them).
	Devices []string
	// Ops records every executed operation.
	Ops []Op
	// FailOn makes Exec fail for an operation whose String() equals it.
	FailOn string
}

// NewFakeDataplane returns an empty fake with the given devices.
func NewFakeDataplane(devices ...string) *FakeDataplane {
	return &FakeDataplane{st: NewState(), Devices: devices}
}

// Dump implements Dataplane.
func (f *FakeDataplane) Dump(context.Context) (*State, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.st.Clone(), nil
}

// V6Addresses implements V6Reader.
func (f *FakeDataplane) V6Addresses(_ context.Context, names []string) (map[string][]netip.Prefix, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string][]netip.Prefix{}
	for _, n := range names {
		for _, a := range f.st.Interfaces[n].Addresses {
			if a.Addr().Is6() {
				out[n] = append(out[n], a)
			}
		}
	}
	return out, nil
}

// Mutate changes the fake's state behind the renderer's back (drift tests).
func (f *FakeDataplane) Mutate(fn func(*State)) {
	f.mu.Lock()
	fn(f.st)
	f.mu.Unlock()
}

// Reset empties the fake, as a VPP restart would.
func (f *FakeDataplane) Reset() {
	f.mu.Lock()
	f.st = NewState()
	f.mu.Unlock()
}

func (f *FakeDataplane) tableKnown(id uint32) bool {
	_, ok := f.st.Tables[id]
	return id == 0 || ok
}

// Exec implements Dataplane.
func (f *FakeDataplane) Exec(_ context.Context, op Op) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.FailOn != "" && op.String() == f.FailOn {
		return fmt.Errorf("fake: injected failure on %s", op)
	}
	st := f.st
	i := op.Interface
	cur, exists := st.Interfaces[i.Name]
	switch op.Kind {
	case OpCutAddr, OpUncutAddr:
		// No state: only recorded in Ops (ADR-0169).
	case OpAddPPPoECP:
		if st.PPPoE != nil {
			return fmt.Errorf("pppoe control plane exists")
		}
		if _, ok := st.Interfaces[op.PPPoE.Source]; !ok {
			return fmt.Errorf("pppoe uplink %s missing", op.PPPoE.Source)
		}
		p := op.PPPoE
		st.PPPoE = &p
		return nil
	case OpAddPPPoESrvCP:
		if st.PPPoEServer != nil {
			return fmt.Errorf("pppoe server control plane exists")
		}
		fallthrough
	case OpSetPPPoESrvCP:
		for _, n := range op.PPPoEServer.Interfaces {
			if _, ok := st.Interfaces[n]; !ok {
				return fmt.Errorf("pppoe server interface %s missing", n)
			}
		}
		c := op.PPPoEServer
		c.Interfaces = slices.Clone(c.Interfaces)
		st.PPPoEServer = &c
		return nil
	case OpDelPPPoESrvCP:
		if st.PPPoEServer == nil {
			return fmt.Errorf("no pppoe server control plane")
		}
		st.PPPoEServer = nil
		return nil
	case OpSetPunt:
		c, ok := st.Interfaces[op.Interface.Name]
		via, okVia := st.Interfaces[op.Interface.Punt]
		if !ok || (op.Interface.Punt != "" && (!okVia || !via.LCP)) {
			return fmt.Errorf("punt %s via %s: interface or its pair missing", op.Interface.Name, op.Interface.Punt)
		}
		c.Punt = op.Interface.Punt
		st.Interfaces[op.Interface.Name] = c
		return nil
	case OpDelPPPoECP:
		if st.PPPoE == nil {
			return fmt.Errorf("no pppoe control plane")
		}
		st.PPPoE = nil
		return nil
	case OpAddTable:
		if _, ok := st.Tables[op.Table]; ok {
			return fmt.Errorf("table %d exists", op.Table)
		}
		st.Tables[op.Table] = ""
	case OpDelTable:
		for _, x := range st.Interfaces {
			if x.Table == op.Table {
				return fmt.Errorf("table %d in use by %s", op.Table, x.Name)
			}
		}
		for _, r := range st.Routes {
			if r.Table == op.Table {
				return fmt.Errorf("table %d holds route %s", op.Table, r.Prefix)
			}
		}
		if _, ok := st.WAN.Links[op.Table]; ok {
			return fmt.Errorf("table %d is a wan link's", op.Table)
		}
		delete(st.Tables, op.Table)
	case OpDelIKE:
		if _, ok := st.IKE[op.IKE.Conn]; !ok {
			return fmt.Errorf("ike profile %s missing", op.IKE.Name)
		}
		delete(st.IKE, op.IKE.Conn)
	case OpSetCoPP:
		st.CoPP = op.Rate
	case OpAddVRRP:
		if _, ok := st.Interfaces[op.VRRP.Interface]; !ok {
			return fmt.Errorf("vrrp: interface %s missing", op.VRRP.Interface)
		}
		if _, ok := st.VRRP[op.VRRP.VRRPKey]; ok {
			return fmt.Errorf("vrrp: %s vr %d exists", op.VRRP.Interface, op.VRRP.VRID)
		}
		for _, t := range op.VRRP.Track {
			if _, ok := st.Interfaces[t.Interface]; !ok {
				return fmt.Errorf("vrrp: tracked interface %s missing", t.Interface)
			}
		}
		if st.VRRP == nil {
			st.VRRP = map[VRRPKey]VRRP{}
		}
		st.VRRP[op.VRRP.VRRPKey] = op.VRRP.clone()
	case OpDelVRRP:
		if _, ok := st.VRRP[op.VRRP.VRRPKey]; !ok {
			return fmt.Errorf("vrrp: %s vr %d missing", op.VRRP.Interface, op.VRRP.VRID)
		}
		delete(st.VRRP, op.VRRP.VRRPKey)
	case OpSetACLTimeouts:
		if st.NoACLTimeouts {
			return fmt.Errorf("acl_plugin_session_timeouts_set: unknown message")
		}
		st.ACLTimeouts = op.ACLTimeouts
	case OpSetLLDP:
		st.LLDPName = op.LLDPName
	case OpSetLLDPPort:
		if _, ok := st.Interfaces[op.Interface.Name]; !ok {
			return fmt.Errorf("lldp: interface %s missing", op.Interface.Name)
		}
		if st.LLDP == nil {
			st.LLDP = map[string]LLDPPort{}
		}
		if op.On {
			st.LLDP[op.Interface.Name] = op.LLDPPort
		} else {
			delete(st.LLDP, op.Interface.Name)
		}
	case OpSetMSS:
		c, ok := st.Interfaces[op.Interface.Name]
		if !ok {
			return fmt.Errorf("mss clamp: interface %s missing", op.Interface.Name)
		}
		c.MSS = op.Interface.MSS
		st.Interfaces[op.Interface.Name] = c
	case OpSetIPv6:
		c, ok := st.Interfaces[op.Interface.Name]
		if !ok {
			return fmt.Errorf("ipv6 client: interface %s missing", op.Interface.Name)
		}
		w := op.Interface
		c.V6Auto, c.V6AutoUnknown, c.V6Address, c.V6PD, c.V6From, c.V6Suffix = w.V6Auto, false, w.V6Address, w.V6PD, w.V6From, w.V6Suffix
		st.Interfaces[op.Interface.Name] = c
	case OpUnnumbered:
		c, ok := st.Interfaces[op.Interface.Name]
		if _, src := st.Interfaces[op.Interface.Unnumbered]; !ok || !src {
			return fmt.Errorf("unnumbered %s from %s: interface missing", op.Interface.Name, op.Interface.Unnumbered)
		}
		c.Unnumbered = op.Interface.Unnumbered
		st.Interfaces[op.Interface.Name] = c
	case OpClearUnnumbered:
		c, ok := st.Interfaces[op.Interface.Name]
		if !ok {
			return fmt.Errorf("clear unnumbered %s: interface missing", op.Interface.Name)
		}
		c.Unnumbered = ""
		st.Interfaces[op.Interface.Name] = c
	case OpSetURPF:
		if _, ok := st.Interfaces[op.Interface.Name]; !ok {
			return fmt.Errorf("urpf: interface %s missing", op.Interface.Name)
		}
		if op.URPF == "" {
			delete(st.URPF, op.Interface.Name)
		} else {
			st.URPF[op.Interface.Name] = op.URPF
		}
	case OpAddWGPeer:
		if c, ok := st.Interfaces[op.WGPeer.Interface]; !ok || c.Kind != KindWireGuard {
			return fmt.Errorf("wireguard peer: no WireGuard interface %s", op.WGPeer.Interface)
		}
		if _, ok := st.WGPeers[op.WGPeer.Key()]; ok {
			return fmt.Errorf("wireguard peer %s exists", op.WGPeer.Key())
		}
		p := op.WGPeer
		p.Allowed, p.PSK = slices.Clone(p.Allowed), nil
		st.WGPeers[p.Key()] = p
	case OpDelWGPeer:
		if _, ok := st.WGPeers[op.WGPeer.Key()]; !ok {
			return fmt.Errorf("wireguard peer %s missing", op.WGPeer.Key())
		}
		delete(st.WGPeers, op.WGPeer.Key())
	case OpEnableNAT:
		st.NAT.Enabled = true
	case OpEnableDet44:
		st.NAT.Det.Enabled = true
	case OpEnableNAT64:
		st.NAT.N64.Enabled = true
	case OpDet44Timeouts:
		if !st.NAT.Det.Enabled {
			return fmt.Errorf("det44 timeouts: det44 is not enabled")
		}
		st.NAT.Det.Timeouts = op.NATTimeouts
	case OpNATForward:
		if !st.NAT.Enabled {
			return fmt.Errorf("nat44-ed is not enabled")
		}
		st.NAT.Forwarding = op.On
	case OpNATTimeouts:
		if !st.NAT.Enabled {
			return fmt.Errorf("nat44-ed is not enabled")
		}
		st.NAT.Timeouts = op.NATTimeouts
	case OpAddDHCPRelay:
		if st.DHCPRelay == nil {
			st.DHCPRelay = map[DHCPRelay]bool{}
		}
		if st.DHCPRelay[op.DHCPRelay] {
			return fmt.Errorf("dhcp relay %s exists", op.DHCPRelay)
		}
		for r := range st.DHCPRelay {
			if r.Table == op.DHCPRelay.Table && r.Source != op.DHCPRelay.Source {
				return fmt.Errorf("dhcp relay %s: table %d relays from %s", op.DHCPRelay, r.Table, r.Source)
			}
		}
		st.DHCPRelay[op.DHCPRelay] = true
	case OpDelDHCPRelay:
		if !st.DHCPRelay[op.DHCPRelay] {
			return fmt.Errorf("dhcp relay %s missing", op.DHCPRelay)
		}
		delete(st.DHCPRelay, op.DHCPRelay)
	case OpAddDHCPRelayItf, OpDelDHCPRelayItf:
		r := op.DHCPRelayItf
		if _, ok := st.Interfaces[r.Interface]; !ok {
			return fmt.Errorf("dhcp relay interface %s: no such interface", r)
		}
		if op.Kind == OpDelDHCPRelayItf {
			delete(st.DHCPRelayItfs, r)
			break
		}
		if st.DHCPRelayItfs == nil {
			st.DHCPRelayItfs = map[DHCPRelayItf]bool{}
		}
		st.DHCPRelayItfs[r] = true
	case OpNATSessionLimit:
		if !st.NAT.Enabled {
			return fmt.Errorf("nat44-ed is not enabled")
		}
		st.NAT.SessionLimit = op.Rate
	case OpNATLogging:
		if op.On && !st.NAT.Enabled {
			return fmt.Errorf("nat44-ed is not enabled")
		}
		st.NAT.Logging = op.On
	case OpAddTLSTap:
		if st.TLS.Tap {
			return fmt.Errorf("tls tap exists")
		}
		st.TLS.Tap = true
	case OpDelTLSTap:
		st.TLS = TLSSteer{}
		delete(st.GfwV2.Zones, TLSHostIf) // VPP drops an interface's binding with it
	case OpAddExport:
		if st.Flows.Enabled {
			return fmt.Errorf("flow export exists")
		}
		st.Flows.Enabled = true
	case OpDelExport:
		if len(st.Flows.Observe) > 0 {
			return fmt.Errorf("flow export still used by flowprobe")
		}
		st.Flows = FlowExport{Observe: map[string]bool{}}
	case OpFlowParams:
		if len(st.Flows.Observe) > 0 {
			return fmt.Errorf("flowprobe params cannot change while interfaces have the feature")
		}
		st.Flows.Active, st.Flows.Passive = op.Flows.Active, op.Flows.Passive
	case OpAddFlowprobe:
		if !exists || st.Flows.Observe[i.Name] || !st.Flows.Enabled {
			return fmt.Errorf("add flowprobe %s: missing interface, export or duplicate", i.Name)
		}
		st.Flows.Observe[i.Name] = true
	case OpDelFlowprobe:
		if !st.Flows.Observe[i.Name] {
			return fmt.Errorf("del flowprobe %s: not enabled", i.Name)
		}
		delete(st.Flows.Observe, i.Name)
	case OpAddDPI:
		if st.NoDPI {
			return fmt.Errorf("unknown message: gdpi_enable_disable (no gdpi plugin)")
		}
		if !exists || st.DPI[i.Name] {
			return fmt.Errorf("add dpi %s: missing interface or duplicate", i.Name)
		}
		st.DPI[i.Name] = true
	case OpDelDPI:
		if !st.DPI[i.Name] {
			return fmt.Errorf("del dpi %s: not enabled", i.Name)
		}
		for k := range st.QoS.Points {
			if k.Interface == i.Name {
				return fmt.Errorf("del dpi %s: qos point still set", i.Name)
			}
		}
		delete(st.DPI, i.Name)
	case OpSetAppRule:
		if st.NoDPI {
			return fmt.Errorf("unknown message: gdpi_app_rule_set (no gdpi plugin)")
		}
		if op.AppRule.Apps == "" {
			return fmt.Errorf("app rule %d names no application", op.AppIndex)
		}
		st.AppRules[op.AppIndex] = op.AppRule
	case OpDelAppRule:
		delete(st.AppRules, op.AppIndex) // gdpi ignores a missing rule
	case OpSetAppPolicy:
		if !exists || !st.DPI[i.Name] {
			return fmt.Errorf("app policy %s: missing interface or gdpi not enabled", i.Name)
		}
		for _, sg := range op.Segments {
			if _, ok := st.ACLs[sg.ACL]; !ok {
				return fmt.Errorf("app policy %s: ACL %s does not exist", i.Name, sg.ACL)
			}
		}
		st.AppPolicy[op.AppKey] = slices.Clone(op.Segments)
	case OpDelAppPolicy:
		if _, ok := st.AppPolicy[op.AppKey]; !ok {
			return fmt.Errorf("del app policy %s: none", op.AppKey.Interface)
		}
		delete(st.AppPolicy, op.AppKey)
	case OpAddIDS:
		if st.IDS.Enabled && !st.IDS.NoGSO {
			return fmt.Errorf("ids tap exists")
		}
		// A TAP without GSO is replaced with its mirrors, as GoVPP.addIDS does (IDS-11).
		st.IDS = IDSMirror{Enabled: true, Mirror: map[string]bool{}}
	case OpDelIDS:
		if len(st.IDS.Mirror) > 0 {
			return fmt.Errorf("ids tap still mirrored into")
		}
		st.IDS = IDSMirror{Mirror: map[string]bool{}}
	case OpAddMirror:
		if !exists || st.IDS.Mirror[i.Name] || !st.IDS.Enabled {
			return fmt.Errorf("add mirror %s: missing interface, ids tap or duplicate", i.Name)
		}
		st.IDS.Mirror[i.Name] = true
	case OpDelMirror:
		if !st.IDS.Mirror[i.Name] {
			return fmt.Errorf("del mirror %s: not mirrored", i.Name)
		}
		delete(st.IDS.Mirror, i.Name)
	case OpAddZeek:
		if st.Zeek.Enabled && !st.Zeek.NoGSO {
			return fmt.Errorf("zeek tap exists")
		}
		st.Zeek = IDSMirror{Enabled: true, Mirror: map[string]bool{}}
	case OpDelZeek:
		if len(st.Zeek.Mirror) > 0 {
			return fmt.Errorf("zeek tap still mirrored into")
		}
		st.Zeek = IDSMirror{Mirror: map[string]bool{}}
	case OpAddZeekMirror:
		if !exists || st.Zeek.Mirror[i.Name] || !st.Zeek.Enabled {
			return fmt.Errorf("add zeek mirror %s: missing interface, zeek tap or duplicate", i.Name)
		}
		st.Zeek.Mirror[i.Name] = true
	case OpDelZeekMirror:
		if !st.Zeek.Mirror[i.Name] {
			return fmt.Errorf("del zeek mirror %s: not mirrored", i.Name)
		}
		delete(st.Zeek.Mirror, i.Name)
	case OpAddIPS:
		if st.NoSteer || st.IPS.Enabled {
			return fmt.Errorf("add ips: no gsteer, or the tap pair exists")
		}
		st.IPS.Enabled, st.IPS.Memif, st.IPS.FailClosed, st.IPS.BusyFailOpen = true, op.Memif, op.FailClosed, op.BusyFailOpen
	case OpSetIPSFail:
		if !st.IPS.Enabled {
			return fmt.Errorf("set ips fail: no transport")
		}
		st.IPS.FailClosed, st.IPS.BusyFailOpen = op.FailClosed, op.BusyFailOpen
	case OpSetIPSPolicy:
		if st.NoDPI || !st.DPI[op.AppKey.Interface] {
			return fmt.Errorf("set ips policy %s: no gdpi there", op.AppKey.Interface)
		}
		acl, ok := st.ACLs[op.IPSPolicy.ACL]
		if !ok || len(acl) != len(op.IPSPolicy.Modes) {
			return fmt.Errorf("set ips policy %s: acl %s missing or %d entries for %d modes", op.AppKey.Interface, op.IPSPolicy.ACL, len(acl), len(op.IPSPolicy.Modes))
		}
		if len(op.IPSPolicy.Profiles) != len(op.IPSPolicy.Modes) {
			return fmt.Errorf("set ips policy %s: %d profiles for %d modes", op.AppKey.Interface, len(op.IPSPolicy.Profiles), len(op.IPSPolicy.Modes))
		}
		st.IPSPolicy[op.AppKey] = IPSPolicy{ACL: op.IPSPolicy.ACL, Modes: slices.Clone(op.IPSPolicy.Modes), Profiles: slices.Clone(op.IPSPolicy.Profiles)}
	case OpSetDenyLog:
		if st.NoGFW {
			return fmt.Errorf("set deny log %s: no gfw", op.AppKey.Interface)
		}
		acl, ok := st.ACLs[op.DenyLog.ACL]
		if !ok {
			return fmt.Errorf("set deny log %s: acl %s missing", op.AppKey.Interface, op.DenyLog.ACL)
		}
		for _, e := range op.DenyLog.Entries {
			if int(e) >= len(acl) {
				return fmt.Errorf("set deny log %s: entry %d of %d", op.AppKey.Interface, e, len(acl))
			}
		}
		st.DenyLog.Points[op.AppKey] = DenyLogPoint{ACL: op.DenyLog.ACL, Entries: slices.Clone(op.DenyLog.Entries)}
	case OpSetQoSClass:
		if st.NoDPI || st.NoQoS {
			return fmt.Errorf("set qos class: no gdpi qos")
		}
		if op.QoSIndex >= MaxQoSClasses {
			return fmt.Errorf("set qos class %d: out of range", op.QoSIndex)
		}
		st.QoS.Classes[op.QoSIndex] = op.QoSClass
	case OpDelQoSClass:
		if _, ok := st.QoS.Classes[op.QoSIndex]; !ok {
			return fmt.Errorf("del qos class %d: none", op.QoSIndex)
		}
		for p, e := range st.QoS.Queues {
			if e.Class == op.QoSIndex {
				return fmt.Errorf("del qos class %d: queue %s uses it", op.QoSIndex, p)
			}
		}
		delete(st.QoS.Classes, op.QoSIndex)
	case OpSetQoSACL:
		acl, ok := st.ACLs[op.ACL]
		if !ok || len(acl) != len(op.QoSClasses) {
			return fmt.Errorf("set qos acl %s: missing or %d entries for %d classes", op.ACL, len(acl), len(op.QoSClasses))
		}
		for _, c := range op.QoSClasses {
			if _, ok := st.QoS.Classes[c]; c != QoSNone && !ok {
				return fmt.Errorf("set qos acl %s: no class %d", op.ACL, c)
			}
		}
		st.QoS.ACLs[op.ACL] = slices.Clone(op.QoSClasses)
	case OpDelQoSACL:
		if _, ok := st.QoS.ACLs[op.ACL]; !ok {
			return fmt.Errorf("del qos acl %s: none", op.ACL)
		}
		delete(st.QoS.ACLs, op.ACL)
	case OpSetQoSPoint:
		if !st.DPI[op.AppKey.Interface] {
			return fmt.Errorf("set qos point %s: gdpi off", op.AppKey.Interface)
		}
		if _, ok := st.ACLs[op.ACL]; !ok {
			return fmt.Errorf("set qos point %s: acl %s missing", op.AppKey.Interface, op.ACL)
		}
		st.QoS.Points[op.AppKey] = op.ACL
	case OpDelQoSPoint:
		if _, ok := st.QoS.Points[op.AppKey]; !ok {
			return fmt.Errorf("del qos point %s: none", op.AppKey.Interface)
		}
		delete(st.QoS.Points, op.AppKey)
	case OpSetNPT:
		if st.NoNPT {
			return fmt.Errorf("set npt66: no npt66 plugin")
		}
		if _, ok := st.Interfaces[op.Interface.Name]; !ok {
			return fmt.Errorf("set npt66: interface %s missing", op.Interface.Name)
		}
		if op.NPT.Internal.Bits() > 64 || op.NPT.External.Bits() > 64 {
			return fmt.Errorf("set npt66: prefixes longer than /64")
		}
		st.NPT[op.Interface.Name] = op.NPT
	case OpDelNPT:
		if _, ok := st.NPT[op.Interface.Name]; !ok {
			return fmt.Errorf("del npt66 %s: none", op.Interface.Name)
		}
		delete(st.NPT, op.Interface.Name)
	case OpSetWANLinks:
		if st.NoDPI || st.NoWAN {
			return fmt.Errorf("set wan links: no gdpi multi-WAN")
		}
		if len(op.WAN.Links) > appconfig.MaxWANLinks {
			return fmt.Errorf("set wan links: %d links", len(op.WAN.Links))
		}
		for t, l := range op.WAN.Links {
			if _, ok := st.Interfaces[l.Interface]; !ok && (l.Interface != "" || l.Tier != 0) {
				return fmt.Errorf("set wan links: interface %s missing", l.Interface)
			}
			if _, ok := st.Tables[t]; !ok {
				return fmt.Errorf("set wan links: table %d missing", t)
			}
		}
		st.WAN.Links = maps.Clone(op.WAN.Links)
		if st.WAN.Links == nil {
			st.WAN.Links = map[uint32]WANLink{}
		}
		return nil
	case OpSetWANRoutes:
		if st.NoDPI || st.NoWAN {
			return fmt.Errorf("set wan routes: no gdpi multi-WAN")
		}
		if op.WAN.RouteACL != "" {
			rules, ok := st.ACLs[op.WAN.RouteACL]
			if !ok {
				return fmt.Errorf("set wan routes: acl %s missing", op.WAN.RouteACL)
			}
			if len(rules) != len(op.WAN.Routes) {
				return fmt.Errorf("set wan routes: %d routes for %d entries", len(op.WAN.Routes), len(rules))
			}
		}
		st.WAN.RouteACL, st.WAN.Routes = op.WAN.RouteACL, slices.Clone(op.WAN.Routes)
		return nil
	case OpSetQueues:
		if st.NoDPI || st.NoQoS || st.NoQueues {
			return fmt.Errorf("set queues: no gdpi queues")
		}
		if len(op.Queues) > MaxQueueEntries {
			return fmt.Errorf("set queues: %d entries", len(op.Queues))
		}
		for k, e := range op.Queues {
			if _, ok := st.QoS.Classes[e.Class]; !ok || (!k.IsMAC() && (k.Prefix != k.Prefix.Masked() || k.Prefix.Addr().Is4In6())) {
				return fmt.Errorf("set queues: %s -> class %d invalid", k, e.Class)
			}
		}
		st.QoS.Queues = maps.Clone(op.Queues)
		if st.QoS.Queues == nil {
			st.QoS.Queues = map[QueueKey]QueueEntry{}
		}
	case OpSetQoSUsers:
		st.QoS.Users = maps.Clone(op.QoSUsers)
		if st.QoS.Users == nil {
			st.QoS.Users = map[netip.Addr]uint32{}
		}
	case OpDelDenyLog:
		if _, ok := st.DenyLog.Points[op.AppKey]; !ok {
			return fmt.Errorf("del deny log %s: none", op.AppKey.Interface)
		}
		delete(st.DenyLog.Points, op.AppKey)
	case OpSetIPSBypass:
		if st.NoDPI || st.NoBypass {
			return fmt.Errorf("fake: gdpi has no bypass messages")
		}
		if op.Bypass == (IPSBypass{}) {
			delete(st.Bypass, op.Profile)
		} else {
			st.Bypass[op.Profile] = op.Bypass
		}
	case OpLoadCustomApps:
		if st.NoDPI || st.NoCustomApps {
			return fmt.Errorf("fake: gdpi has no custom protocol messages")
		}
		st.CustomApps = CustomApps{ID: op.CustomApps.ID, N: op.CustomApps.N}
	case OpLoadURLDB:
		if st.NoDPI || st.NoURLDB {
			return fmt.Errorf("fake: gdpi has no URL category messages")
		}
		st.URLDB = URLDB{ID: op.URLDB.ID}
	case OpCaptureOn:
		if st.NoDPI || st.NoCapture {
			return fmt.Errorf("capture: no gdpi capture")
		}
		if op.On && len(st.DPI) == 0 {
			return fmt.Errorf("capture: gdpi runs on no interface")
		}
		st.Capture.Enabled = op.On
		st.Capture.RingMB, st.Capture.WindowMB = 0, 0
		if op.On {
			st.Capture.RingMB, st.Capture.WindowMB = op.Capture.RingMB, op.Capture.WindowMB
		}
	case OpSetCaptureProfile:
		if st.NoCapture {
			return fmt.Errorf("capture profile: no gdpi capture")
		}
		st.Capture.Profiles[op.CaptureIndex] = op.CaptureProfile
	case OpDelCaptureProfile:
		if _, ok := st.Capture.Profiles[op.CaptureIndex]; !ok {
			return fmt.Errorf("del capture profile %d: none", op.CaptureIndex)
		}
		delete(st.Capture.Profiles, op.CaptureIndex)
	case OpSetShaper:
		if st.NoShape {
			return fmt.Errorf("set shaper %s: no gshape", op.ShaperKey)
		}
		if _, ok := st.Interfaces[op.ShaperKey.Interface]; !ok {
			return fmt.Errorf("set shaper %s: interface missing", op.ShaperKey)
		}
		if op.Shaper.Kbps < 64 {
			return fmt.Errorf("set shaper %s: rate %d", op.ShaperKey, op.Shaper.Kbps)
		}
		st.Shapers[op.ShaperKey] = op.Shaper
	case OpDelShaper:
		if _, ok := st.Shapers[op.ShaperKey]; !ok {
			return fmt.Errorf("del shaper %s: none", op.ShaperKey)
		}
		delete(st.Shapers, op.ShaperKey)
	case OpSetGfwV2:
		if st.NoGfwV2 {
			return fmt.Errorf("gfw v2: not in VPP")
		}
		st.GfwV2.Mode, st.GfwV2.Timeouts, st.GfwV2.ALGOff = op.GfwV2.Mode, op.GfwV2.Timeouts, op.GfwV2.ALGOff
	case OpSetV2Zone:
		if st.NoGfwV2 {
			return fmt.Errorf("gfw v2: not in VPP")
		}
		if _, ok := st.Interfaces[op.Interface.Name]; !ok {
			switch {
			case op.Interface.Name == TLSHostIf && st.TLS.Tap:
			case op.Interface.Name == TLSHostIf && op.V2Zone == GfwV2ZoneNone:
				delete(st.GfwV2.Zones, TLSHostIf) // the TAP went first (as GoVPP)
				return nil
			default:
				return fmt.Errorf("gfw v2 zone: interface %s missing", op.Interface.Name)
			}
		}
		delete(st.GfwV2.AfterNAT, op.Interface.Name)
		if op.V2Zone == GfwV2ZoneNone {
			delete(st.GfwV2.Zones, op.Interface.Name)
		} else {
			st.GfwV2.Zones[op.Interface.Name] = op.V2Zone
			if op.On {
				st.GfwV2.AfterNAT[op.Interface.Name] = true
			}
		}
	case OpSetV2Pair:
		if st.NoGfwV2 {
			return fmt.Errorf("gfw v2: not in VPP")
		}
		if op.V2Pair.ACL != "" {
			if _, ok := st.ACLs[op.V2Pair.ACL]; !ok {
				return fmt.Errorf("gfw v2 pair %d>%d: acl %s missing", op.V2Key.Src, op.V2Key.Dst, op.V2Pair.ACL)
			}
		}
		p := op.V2Pair
		p.Logged = slices.Clone(p.Logged)
		st.GfwV2.Pairs[op.V2Key] = p
	case OpSetV2Flood:
		if st.NoGfwV2 {
			return fmt.Errorf("gfw v2: not in VPP")
		}
		if op.V2Flood == (GfwV2Flood{}) {
			delete(st.GfwV2.Flood, op.V2Zone)
		} else {
			st.GfwV2.Flood[op.V2Zone] = op.V2Flood
		}
	case OpDelV2Pair:
		if _, ok := st.GfwV2.Pairs[op.V2Key]; !ok {
			return fmt.Errorf("gfw v2 pair %d>%d: none", op.V2Key.Src, op.V2Key.Dst)
		}
		delete(st.GfwV2.Pairs, op.V2Key)
	case OpDenyLogOn:
		if st.NoGFW {
			return fmt.Errorf("deny log: no gfw")
		}
		st.DenyLog.Enabled = op.On
	case OpDelIPSPolicy:
		if _, ok := st.IPSPolicy[op.AppKey]; !ok {
			return fmt.Errorf("del ips policy %s: none", op.AppKey.Interface)
		}
		delete(st.IPSPolicy, op.AppKey)
	case OpDelIPS:
		if len(st.IPS.Steer) > 0 {
			return fmt.Errorf("del ips: interfaces still steered")
		}
		st.IPS = IPSSteer{Steer: map[string]SteerMode{}}
	case OpSetSteer:
		if st.NoSteer || !exists {
			return fmt.Errorf("set steer %s: no gsteer, or missing interface", i.Name)
		}
		if op.Steer == SteerOff {
			if st.IPS.Steer[i.Name] == SteerOff {
				return fmt.Errorf("set steer %s off: not steered", i.Name)
			}
			delete(st.IPS.Steer, i.Name)
			break
		}
		if !st.IPS.Enabled {
			return fmt.Errorf("set steer %s: no transport", i.Name)
		}
		st.IPS.Steer[i.Name] = op.Steer
	case OpAddNAT, OpDelNAT:
		return f.natOp(op)
	case OpSetACL:
		st.ACLs[op.ACL] = slices.Clone(op.Rules)
	case OpDelACL:
		if _, ok := st.ACLs[op.ACL]; !ok {
			return fmt.Errorf("acl %s missing", op.ACL)
		}
		if st.WAN.RouteACL == op.ACL {
			return fmt.Errorf("acl %s holds the wan routes", op.ACL)
		}
		for _, x := range st.Interfaces {
			if x.InACL == op.ACL || x.OutACL == op.ACL {
				return fmt.Errorf("acl %s still bound to %s", op.ACL, x.Name)
			}
		}
		for k, segs := range st.AppPolicy { // the ACL plugin refuses an ACL a lookup context uses
			for _, sg := range segs {
				if sg.ACL == op.ACL {
					return fmt.Errorf("acl %s still in the app policy of %s", op.ACL, k.Interface)
				}
			}
		}
		for k, p := range st.IPSPolicy {
			if p.ACL == op.ACL {
				return fmt.Errorf("acl %s still in the ips policy of %s", op.ACL, k.Interface)
			}
		}
		for k, p := range st.DenyLog.Points {
			if p.ACL == op.ACL {
				return fmt.Errorf("acl %s still in the deny log of %s", op.ACL, k.Interface)
			}
		}
		for k, p := range st.GfwV2.Pairs {
			if p.ACL == op.ACL {
				return fmt.Errorf("acl %s still in gfw v2 pair %d>%d", op.ACL, k.Src, k.Dst)
			}
		}
		for k, p := range st.QoS.Points {
			if p == op.ACL {
				return fmt.Errorf("acl %s still the qos point of %s", op.ACL, k.Interface)
			}
		}
		if _, ok := st.QoS.ACLs[op.ACL]; ok { // its index could be reused by a new ACL
			return fmt.Errorf("acl %s still has a qos map", op.ACL)
		}
		delete(st.ACLs, op.ACL)
	case OpBindACL:
		if !exists {
			return fmt.Errorf("bind acl: interface %s missing", i.Name)
		}
		for _, tag := range []string{i.InACL, i.OutACL} {
			if _, ok := st.ACLs[tag]; tag != "" && !ok {
				return fmt.Errorf("bind acl: %s missing", tag)
			}
		}
		cur.InACL, cur.OutACL = i.InACL, i.OutACL
		st.Interfaces[i.Name] = cur
	case OpAddInterface:
		if exists {
			return fmt.Errorf("interface %s exists", i.Name)
		}
		switch i.Kind {
		case KindDevice:
			if !slices.Contains(f.Devices, i.Port) {
				return fmt.Errorf("no VPP device %s", i.Port)
			}
		case KindVLAN, KindPPPoE:
			if _, ok := st.Interfaces[i.Parent]; !ok && (i.Kind != KindPPPoE || !isServerSession(i.Name)) {
				return fmt.Errorf("%s parent %s missing", i.Kind, i.Parent)
			}
		case KindBond:
			for _, m := range i.Members {
				if !slices.Contains(f.Devices, m) {
					return fmt.Errorf("bond %s: no VPP device %s", i.Name, m)
				}
				for _, x := range st.Interfaces {
					if x.Port == m || slices.Contains(x.Members, m) {
						return fmt.Errorf("bond %s: device %s is in use by %s", i.Name, m, x.Name)
					}
				}
			}
		}
		if i.Kind == KindWireGuard && len(i.WGPrivate) != 32 {
			return fmt.Errorf("wireguard %s: no private key", i.Name)
		}
		st.Interfaces[i.Name] = Interface{Name: i.Name, Kind: i.Kind, Port: i.Port, Parent: i.Parent, VLAN: i.VLAN, MTU: defaultMTU,
			WGPort: i.WGPort, WGSource: i.WGSource, WGPublic: i.WGPublic, TunSrc: i.TunSrc, TunDst: i.TunDst, P2MP: i.P2MP,
			PPPoEID: i.PPPoEID, PeerMAC: i.PeerMAC, Peer: i.Peer,
			BondMode: i.BondMode, BondFast: i.BondFast, Members: slices.Clone(i.Members)}
		if i.Kind == KindBond { // created with its members' MTU (ADR-0046)
			b := st.Interfaces[i.Name]
			b.MTU = i.MTU
			st.Interfaces[i.Name] = b
		}
	case OpDelInterface:
		if !exists {
			return fmt.Errorf("interface %s missing", i.Name)
		}
		for t, l := range st.WAN.Links {
			if l.Interface == i.Name {
				return fmt.Errorf("interface %s is the interface of wan link %d", i.Name, t)
			}
		}
		if _, ok := st.NPT[i.Name]; ok {
			return fmt.Errorf("interface %s has an npt66 binding", i.Name)
		}
		for _, x := range st.Interfaces {
			if (x.Kind == KindVLAN || x.Kind == KindPPPoE) && x.Parent == i.Name {
				return fmt.Errorf("interface %s has sub-interface %s", i.Name, x.Name)
			}
		}
		if st.PPPoE != nil && st.PPPoE.Source == i.Name {
			return fmt.Errorf("interface %s is the pppoe uplink", i.Name)
		}
		for _, x := range st.Interfaces {
			if x.Punt == i.Name || x.Unnumbered == i.Name {
				return fmt.Errorf("interface %s is still the anchor of %s", i.Name, x.Name)
			}
		}
		// VPP would forget it (patch 0016); the diff unnames it first.
		for r := range st.DHCPRelayItfs {
			if r.Interface == i.Name {
				return fmt.Errorf("interface %s still relays (%s)", i.Name, r)
			}
		}
		if cur.LCP {
			return fmt.Errorf("interface %s still has a linux-cp pair", i.Name)
		}
		if cur.InACL != "" || cur.OutACL != "" {
			return fmt.Errorf("interface %s still has ACLs bound", i.Name)
		}
		for k := range st.Shapers {
			if k.Interface == i.Name {
				return fmt.Errorf("interface %s is still shaped", i.Name)
			}
		}
		if _, ok := st.GfwV2.Zones[i.Name]; ok {
			return fmt.Errorf("interface %s is still in a gfw v2 zone", i.Name)
		}
		if cur.Kind == KindBridge { // deleting a bridge releases its members (as GoVPP does)
			for n, x := range st.Interfaces {
				if x.Bridge == i.Name {
					x.Bridge = ""
					st.Interfaces[n] = x
				}
			}
		}
		if st.NAT.Outputs[i.Name] || st.NAT.Inside[i.Name] || st.NAT.IfAddrs[i.Name] || st.NAT.Det.Inside[i.Name] || st.NAT.Det.Outside[i.Name] {
			return fmt.Errorf("interface %s is still used by NAT", i.Name)
		}
		if st.Flows.Observe[i.Name] {
			return fmt.Errorf("interface %s still has flowprobe", i.Name)
		}
		if st.DPI[i.Name] {
			return fmt.Errorf("interface %s still has gdpi", i.Name)
		}
		if st.IDS.Mirror[i.Name] {
			return fmt.Errorf("interface %s is still mirrored to the IDS", i.Name)
		}
		if st.Zeek.Mirror[i.Name] {
			return fmt.Errorf("interface %s is still mirrored to Zeek", i.Name)
		}
		if st.URPF[i.Name] != "" {
			return fmt.Errorf("interface %s still has uRPF", i.Name)
		}
		for _, p := range st.WGPeers {
			if p.Interface == i.Name {
				return fmt.Errorf("interface %s still has WireGuard peer %s", i.Name, p.PublicKey)
			}
		}
		if st.IPS.Steer[i.Name] != SteerOff {
			return fmt.Errorf("interface %s is still steered by gsteer", i.Name)
		}
		for _, r := range st.Routes {
			if r.Interface == i.Name {
				return fmt.Errorf("interface %s used by route %s", i.Name, r.Prefix)
			}
		}
		delete(st.Interfaces, i.Name)
	case OpSetInterface:
		if !exists {
			return fmt.Errorf("interface %s missing", i.Name)
		}
		if !f.tableKnown(i.Table) {
			return fmt.Errorf("table %d missing", i.Table)
		}
		if cur.Table != i.Table && len(cur.Addresses) > 0 {
			return fmt.Errorf("interface %s has addresses; cannot change table", i.Name)
		}
		if i.Up && cur.Kind == KindVLAN && !st.Interfaces[cur.Parent].Up {
			return fmt.Errorf("super-interface %s must be up", cur.Parent)
		}
		if i.Up && !cur.Up && (i.InACL != "" || i.OutACL != "") && (cur.InACL != i.InACL || cur.OutACL != i.OutACL) {
			return fmt.Errorf("interface %s would come up before its ACLs are bound", i.Name)
		}
		if i.Bridge != "" {
			if b, ok := st.Interfaces[i.Bridge]; !ok || b.Kind != KindBridge {
				return fmt.Errorf("interface %s: bridge %s missing", i.Name, i.Bridge)
			}
			if len(cur.Addresses) > 0 || cur.LCP || cur.InACL != "" || cur.OutACL != "" {
				return fmt.Errorf("interface %s still has L3 state; cannot join bridge %s", i.Name, i.Bridge)
			}
		}
		cur.MTU, cur.Table, cur.DHCP, cur.Bridge = i.MTU, i.Table, i.DHCP, i.Bridge
		if i.Kind != KindIPsec || i.P2MP { // the SA copier owns a site-to-site tunnel's admin state
			cur.Up = i.Up
		}
		if i.MAC != "" {
			cur.MAC = i.MAC
		}
		st.Interfaces[i.Name] = cur
	case OpAddAddress:
		if !exists || slices.Contains(cur.Addresses, op.Address) {
			return fmt.Errorf("add address %s on %s: missing interface or duplicate", op.Address, i.Name)
		}
		cur.Addresses = append(cur.Addresses, op.Address)
		sortPrefixes(cur.Addresses)
		st.Interfaces[i.Name] = cur
	case OpDelAddress:
		k := slices.Index(cur.Addresses, op.Address)
		if !exists || k < 0 {
			return fmt.Errorf("del address %s on %s: not present", op.Address, i.Name)
		}
		cur.Addresses = slices.Delete(cur.Addresses, k, k+1)
		st.Interfaces[i.Name] = cur
	case OpAddLCP:
		if !exists || cur.LCP {
			return fmt.Errorf("add lcp %s: missing interface or already paired", i.Name)
		}
		cur.LCP = true
		st.Interfaces[i.Name] = cur
	case OpDelLCP:
		if !exists || !cur.LCP {
			return fmt.Errorf("del lcp %s: not paired", i.Name)
		}
		cur.LCP = false
		st.Interfaces[i.Name] = cur
	case OpAddRoute:
		r := op.Route
		if !f.tableKnown(r.Table) {
			return fmt.Errorf("route %s: table %d missing", r.Prefix, r.Table)
		}
		if _, ok := st.Interfaces[r.Interface]; r.Interface != "" && !ok {
			return fmt.Errorf("route %s: interface %s missing", r.Prefix, r.Interface)
		}
		if _, ok := st.Routes[r.RouteKey]; ok {
			return fmt.Errorf("route %s exists", r.Prefix)
		}
		st.Routes[r.RouteKey] = r
	case OpDelRoute:
		if _, ok := st.Routes[op.Route.RouteKey]; !ok {
			return fmt.Errorf("route %s missing", op.Route.Prefix)
		}
		delete(st.Routes, op.Route.RouteKey)
	default:
		return fmt.Errorf("fake: unknown op %s", op.Kind)
	}
	f.Ops = append(f.Ops, op)
	return nil
}

func (f *FakeDataplane) natOp(op Op) error {
	n, o, add := &f.st.NAT, op.NAT, op.Kind == OpAddNAT
	det := o.Kind == NATDetInside || o.Kind == NATDetOutside || o.Kind == NATDetMap || o.Kind == NATDetLimit
	n64 := o.Kind == NAT64Prefix || o.Kind == NAT64Pool || o.Kind == NAT64Inside || o.Kind == NAT64Outside
	if add && n64 && !n.N64.Enabled {
		return fmt.Errorf("nat64 is not enabled")
	}
	det = det || n64
	if add && !det && !n.Enabled {
		return fmt.Errorf("nat44-ed is not enabled")
	}
	if add && det && !n64 && !n.Det.Enabled {
		return fmt.Errorf("det44 is not enabled")
	}
	if o.Interface != "" {
		if _, ok := f.st.Interfaces[o.Interface]; !ok {
			return fmt.Errorf("nat %s: interface missing", o)
		}
	}
	set := func(exists bool, put, del func()) error {
		if add == exists {
			return fmt.Errorf("nat %s: add %t but present %t", o, add, exists)
		}
		if add {
			put()
		} else {
			del()
		}
		f.Ops = append(f.Ops, op)
		return nil
	}
	switch o.Kind {
	case NATOutput:
		return set(n.Outputs[o.Interface], func() { n.Outputs[o.Interface] = true }, func() { delete(n.Outputs, o.Interface) })
	case NATInside:
		if n.Outputs[o.Interface] && add {
			return fmt.Errorf("nat %s: interface has the output feature", o)
		}
		return set(n.Inside[o.Interface], func() { n.Inside[o.Interface] = true }, func() { delete(n.Inside, o.Interface) })
	case NATIfAddr:
		return set(n.IfAddrs[o.Interface], func() { n.IfAddrs[o.Interface] = true }, func() { delete(n.IfAddrs, o.Interface) })
	case NATPool:
		return set(n.Pool[o.Address], func() { n.Pool[o.Address] = true }, func() { delete(n.Pool, o.Address) })
	case NATStatic:
		_, ok := n.Statics[o.Tag]
		return set(ok, func() { n.Statics[o.Tag] = o.Static }, func() { delete(n.Statics, o.Tag) })
	case NATDetInside, NATDetOutside:
		// det44 refuses an interface in both roles, as VPP does (det44_interface_add_del).
		mine, other := n.Det.Inside, n.Det.Outside
		if o.Kind == NATDetOutside {
			mine, other = other, mine
		}
		if add && other[o.Interface] {
			return fmt.Errorf("nat %s: interface has the other det44 role", o)
		}
		return set(mine[o.Interface], func() { mine[o.Interface] = true }, func() { delete(mine, o.Interface) })
	case NATDetMap:
		_, ok := n.Det.Maps[o.Prefix]
		if !add && n.Det.Limits[o.Prefix] != 0 {
			return fmt.Errorf("nat %s: the mapping still has a session limit", o)
		}
		return set(ok, func() { n.Det.Maps[o.Prefix] = o.Pool }, func() { delete(n.Det.Maps, o.Prefix) })
	case NATDetLimit:
		// det44_map_set_session_limit needs the mapping (VNET_API_ERROR_NO_SUCH_ENTRY).
		if _, ok := n.Det.Maps[o.Prefix]; !ok {
			return fmt.Errorf("nat %s: no such mapping", o)
		}
		_, ok := n.Det.Limits[o.Prefix]
		return set(ok, func() { n.Det.Limits[o.Prefix] = o.Limit }, func() { delete(n.Det.Limits, o.Prefix) })
	case NAT64Prefix:
		// nat64 holds one prefix per table: a second replaces the first.
		if add && len(n.N64.Prefixes) > 0 {
			return fmt.Errorf("nat %s: the table has a NAT64 prefix", o)
		}
		return set(n.N64.Prefixes[o.Prefix], func() { n.N64.Prefixes[o.Prefix] = true }, func() { delete(n.N64.Prefixes, o.Prefix) })
	case NAT64Pool:
		return set(n.N64.Pool[o.Address], func() { n.N64.Pool[o.Address] = true }, func() { delete(n.N64.Pool, o.Address) })
	case NAT64Inside:
		return set(n.N64.Inside[o.Interface], func() { n.N64.Inside[o.Interface] = true }, func() { delete(n.N64.Inside, o.Interface) })
	case NAT64Outside:
		return set(n.N64.Outside[o.Interface], func() { n.N64.Outside[o.Interface] = true }, func() { delete(n.N64.Outside, o.Interface) })
	}
	return fmt.Errorf("unknown nat object %s", o.Kind)
}
