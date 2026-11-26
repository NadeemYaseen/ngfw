package vpprender

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

const defaultMTU = 1500

func problem(path, code, format string, a ...any) appconfig.Problem {
	return appconfig.Problem{Path: path, Code: code, Message: fmt.Sprintf(format, a...), Severity: appconfig.SeverityError}
}

// FlowOptions configures flow export; a zero value disables it.
type FlowOptions struct {
	Enabled         bool
	Active, Passive uint32
}

// compileFlows observes every data-plane interface except NAT outside interfaces (ADR-0029 §2):
// each forwarded packet is then recorded once, with inside addresses on both sides of NAT.
func compileFlows(st *State, fo FlowOptions) {
	if !fo.Enabled {
		return
	}
	st.Flows = FlowExport{Enabled: true, Active: fo.Active, Passive: fo.Passive, Observe: map[string]bool{}}
	for n := range st.Interfaces {
		if !st.NAT.Outputs[n] {
			st.Flows.Observe[n] = true
		}
	}
}

// Compile turns the configuration into the VPP state the agent should own (ADR-0026 §1–2).
// The appliance validator has already checked names, references and addresses; Compile adds the
// data-plane checks (ports, supported kinds) and reports them as problems.
func Compile(cfg *appconfig.Config, ports map[string]Port) (*State, appconfig.Problems) {
	st := NewState()
	var probs appconfig.Problems
	if cfg == nil {
		return st, nil
	}
	tables := map[string]uint32{}
	for _, v := range cfg.Network.VRFs {
		tables[v.Name] = v.TableID
		st.Tables[v.TableID] = v.Name
	}
	management := map[string]bool{}
	base := func(name string, ip appconfig.IPConfig, path string) Interface {
		i := Interface{Name: name, MTU: defaultMTU, Up: !ip.Disabled, DHCP: ip.DHCPClient, LCP: true}
		if ip.MTU > 0 {
			i.MTU = uint32(ip.MTU)
		}
		if ip.VRF != "" {
			id, ok := tables[ip.VRF]
			if !ok {
				probs = append(probs, problem(path+"/vrf", "dataplane.unknown_vrf", "VRF %q is not defined", ip.VRF))
			}
			i.Table = id
		}
		if !ip.DHCPClient {
			for k, a := range ip.Addresses {
				p, err := netip.ParsePrefix(a)
				if err != nil {
					probs = append(probs, problem(fmt.Sprintf("%s/addresses/%d", path, k), "dataplane.bad_address", "%q is not a CIDR address", a))
					continue
				}
				i.Addresses = append(i.Addresses, p)
			}
			sortPrefixes(i.Addresses)
			i.Addresses = slices.Compact(i.Addresses)
		}
		return i
	}

	for k, ifc := range cfg.Network.Interfaces {
		path := fmt.Sprintf("/network/interfaces/%d", k)
		if ifc.Management {
			management[ifc.Name] = true
			continue
		}
		port, ok := ports[ifc.Name]
		if !ok {
			probs = append(probs, problem(path, "dataplane.no_port", "interface %s has no port in agent.json dataplane.ports, so it cannot be bound to a NIC", ifc.Name))
			continue
		}
		i := base(ifc.Name, ifc.IPConfig, path)
		i.MAC = strings.ToLower(ifc.MAC)
		switch {
		case port.Host != "" && port.Device != "":
			probs = append(probs, problem(path, "dataplane.bad_port", "port for %s sets both device and host", ifc.Name))
			continue
		case port.Host != "":
			i.Kind, i.Port = KindAFPacket, port.Host
		default:
			i.Kind, i.Port = KindDevice, port.Device
			if i.Port == "" {
				i.Port = ifc.Name
			}
		}
		st.Interfaces[i.Name] = i
	}
	for k, b := range cfg.Network.Bonds {
		probs = append(probs, problem(fmt.Sprintf("/network/bonds/%d", k), "dataplane.unsupported", "bond %s: bonds are not yet programmed into the data plane", b.Name))
	}
	for k, b := range cfg.Network.Bridges {
		probs = append(probs, problem(fmt.Sprintf("/network/bridges/%d", k), "dataplane.unsupported", "bridge %s: bridges are not yet programmed into the data plane", b.Name))
	}
	for k, v := range cfg.Network.VLANs {
		path := fmt.Sprintf("/network/vlans/%d", k)
		if management[v.Parent] || v.Management {
			continue // VLANs of the management port stay in the host stack
		}
		parent, ok := st.Interfaces[v.Parent]
		if !ok || parent.Kind == KindVLAN {
			probs = append(probs, problem(path+"/parent", "dataplane.bad_parent", "VLAN %s: parent %s is not a data-plane interface", v.Name, v.Parent))
			continue
		}
		i := base(v.Name, v.IPConfig, path)
		i.Kind, i.Parent, i.VLAN = KindVLAN, v.Parent, uint16(v.ID)
		// VPP refuses admin-up on a sub-interface whose parent is down.
		i.Up = i.Up && parent.Up
		st.Interfaces[i.Name] = i
	}

	for k, r := range cfg.Network.StaticRoutes {
		path := fmt.Sprintf("/network/static_routes/%d", k)
		if r.Interface != "" && management[r.Interface] {
			continue // routes out of the management port belong to the host stack
		}
		p, err := netip.ParsePrefix(r.Prefix)
		if err != nil {
			probs = append(probs, problem(path+"/prefix", "dataplane.bad_route", "%q is not a CIDR prefix", r.Prefix))
			continue
		}
		key := RouteKey{Prefix: p.Masked(), Blackhole: r.Blackhole, Interface: r.Interface}
		if r.VRF != "" {
			id, ok := tables[r.VRF]
			if !ok {
				probs = append(probs, problem(path+"/vrf", "dataplane.unknown_vrf", "VRF %q is not defined", r.VRF))
				continue
			}
			key.Table = id
		}
		if r.NextHop != "" {
			nh, err := netip.ParseAddr(r.NextHop)
			if err != nil {
				probs = append(probs, problem(path+"/next_hop", "dataplane.bad_route", "%q is not an IP address", r.NextHop))
				continue
			}
			key.NextHop = nh
		}
		if r.Interface != "" {
			if _, ok := st.Interfaces[r.Interface]; !ok {
				probs = append(probs, problem(path+"/interface", "dataplane.bad_route", "route egress %s is not a data-plane interface", r.Interface))
				continue
			}
		}
		pref := uint8(1)
		if r.Metric > 0 {
			pref = uint8(r.Metric)
		}
		st.Routes[key] = Route{RouteKey: key, Preference: pref}
	}
	if !probs.HasErrors() {
		probs = append(probs, compileFirewall(cfg, st)...)
	}
	compileDPI(cfg, st)
	compileIDS(cfg, st)
	return st, probs
}

// compileIDS mirrors the interfaces of the zones that enabled rules with an ids-mode IPS
// profile connect (ADR-0033): stage 1 copies whole interfaces, not single rules, and skips NAT
// outside interfaces so Suricata sees each connection once, with inside addresses.
func compileIDS(cfg *appconfig.Config, st *State) {
	if cfg.Policy == nil {
		return
	}
	mode := map[string]string{}
	for _, p := range cfg.Security.IPSProfiles {
		mode[p.Name] = p.Mode
	}
	zones := map[string]bool{}
	for _, r := range cfg.Policy.Rules {
		if !r.Enabled || r.IPSProfile == "" || mode[r.IPSProfile] != "ids" || r.Action != policy.ActionAllow {
			continue
		}
		for _, z := range append(slices.Clone(r.From), r.To...) {
			zones[z] = true
		}
	}
	if len(zones) == 0 {
		return
	}
	for n := range st.Interfaces {
		if st.NAT.Outputs[n] {
			continue
		}
		if zones[policy.AnyZone] || zones[st.Zones[n]] {
			st.IDS.Mirror[n] = true
		}
	}
	st.IDS.Enabled = len(st.IDS.Mirror) > 0
}

// compileDPI enables gdpi where flowprobe observes: every data-plane interface except NAT
// outside interfaces, so both directions are inspected with inside addresses (ADR-0032). gdpi
// skips a packet at egress that it already inspected at ingress.
func compileDPI(cfg *appconfig.Config, st *State) {
	if cfg.Security.DPI.Disabled {
		return
	}
	for n := range st.Interfaces {
		if dpiInterface(cfg, st, n) {
			st.DPI[n] = true
		}
	}
}
