package snmp

import (
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/gencore/ngfw/agent/internal/vppconn"
	"github.com/gencore/ngfw/agent/internal/vpprender"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// physicalDev are VPP device types with a connector, lower-cased (VPP's device class names:
// "af-packet", "AF_XDP interface").
var physicalDev = []string{"dpdk", "af-packet", "vmxnet3", "avf", "rdma", "virtio", "af_xdp interface"}

// DataplaneRows turns VPP's interfaces and counters into IF-MIB rows (ADR-0080 §3): interfaces
// the renderer owns under their configuration names, bond members under their port names.
// Internal interfaces (linux-cp taps, local0, capture and steering interfaces) are left out.
func DataplaneRows(inv []vpprender.InterfaceInfo, ctrs []vppconn.InterfaceCounter, ports map[string]vpprender.Port, cfg *appconfig.Config) []Interface {
	byIndex := make(map[uint32]vppconn.InterfaceCounter, len(ctrs))
	for _, c := range ctrs {
		byIndex[c.Index] = c
	}
	portOf := map[string]string{}
	for name, p := range ports {
		if p.Device != "" {
			portOf[p.Device] = name
		}
		if p.Host != "" {
			portOf["host-"+p.Host] = name
		}
	}
	alias, bridges := map[string]string{}, map[string]bool{}
	if cfg != nil {
		n := &cfg.Network
		for _, i := range n.Interfaces {
			alias[i.Name] = i.Description
		}
		for _, i := range n.VLANs {
			alias[i.Name] = i.Description
		}
		for _, i := range n.Bonds {
			alias[i.Name] = i.Description
		}
		for _, i := range n.Bridges {
			alias[i.Name], bridges[i.Name] = i.Description, true
		}
	}
	var out []Interface
	for _, in := range inv {
		name := in.Name
		if name == "" {
			name = portOf[in.VPPName]
		}
		if name == "" {
			continue
		}
		r := Interface{Name: name, Alias: alias[name], MTU: int(in.MTU), SpeedBps: uint64(in.SpeedMbps) * 1_000_000, MAC: in.MAC,
			AdminUp: in.AdminUp, OperUp: in.LinkUp}
		dev := strings.ToLower(in.DevType)
		switch {
		case in.SubID != 0:
			r.Type = IfTypeL2VLAN
		case dev == "bond":
			r.Type = IfTypeLAG
		case dev == "loopback" && bridges[name]:
			r.Type = IfTypeBridge
		case dev == "loopback":
			r.Type = IfTypeLoopback
		case dev == "pppoe":
			r.Type = IfTypePPP
		case dev == "wireguard" || dev == "ipip" || dev == "ipsec" || dev == "gre":
			r.Type = IfTypeTunnel
		case slices.Contains(physicalDev, dev):
			r.Type, r.Physical = IfTypeEthernet, true
		case in.MAC != nil:
			r.Type = IfTypeEthernet
		default:
			r.Type = IfTypeOther
		}
		if c, ok := byIndex[in.SwIfIndex]; ok {
			// Discards are resource drops (no buffer, missed by the NIC), not policy drops: a
			// firewall's denied packets are not interface discards.
			r.InOctets, r.InUcast, r.InErrors, r.InDiscards = c.RxBytes, c.RxPackets, c.RxErrors, c.RxNoBuf+c.RxMiss
			r.OutOctets, r.OutUcast, r.OutErrors = c.TxBytes, c.TxPackets, c.TxErrors
		}
		out = append(out, r)
	}
	return out
}

// HostRows reads the host's own kernel interfaces from sysfs (root "/sys/class/net"), leaving
// out the names skip reports (ports VPP drives through AF_PACKET, which VPP's rows count).
func HostRows(root string, skip func(name string) bool) []Interface {
	ents, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	var out []Interface
	for _, e := range ents {
		name := e.Name()
		if skip != nil && skip(name) {
			continue
		}
		dir := filepath.Join(root, name)
		read := func(f string) string {
			b, _ := os.ReadFile(filepath.Join(dir, f))
			return strings.TrimSpace(string(b))
		}
		num := func(f string) uint64 {
			n, _ := strconv.ParseUint(read(f), 10, 64)
			return n
		}
		r := Interface{Name: name, Alias: read("ifalias"), MTU: int(num("mtu"))}
		flags, _ := strconv.ParseUint(strings.TrimPrefix(read("flags"), "0x"), 16, 32)
		r.AdminUp = flags&1 != 0                                                                    // IFF_UP
		r.OperUp = read("operstate") == "up" || (read("operstate") == "unknown" && flags&0x40 != 0) // IFF_RUNNING (loopback)
		if sp, err := strconv.ParseInt(read("speed"), 10, 64); err == nil && sp > 0 {
			r.SpeedBps = uint64(sp) * 1_000_000
		}
		if mac, err := net.ParseMAC(read("address")); err == nil && read("type") != "772" {
			r.MAC = mac
		}
		_, errDev := os.Stat(filepath.Join(dir, "device"))
		_, errBr := os.Stat(filepath.Join(dir, "bridge"))
		_, errBond := os.Stat(filepath.Join(dir, "bonding"))
		switch {
		case read("type") == "772":
			r.Type = IfTypeLoopback
		case errBr == nil:
			r.Type = IfTypeBridge
		case errBond == nil:
			r.Type = IfTypeLAG
		case read("type") == "1":
			r.Type, r.Physical = IfTypeEthernet, errDev == nil
		default:
			r.Type = IfTypeOther
		}
		st := "statistics/"
		r.InOctets, r.InUcast, r.InErrors, r.InDiscards = num(st+"rx_bytes"), num(st+"rx_packets"), num(st+"rx_errors"), num(st+"rx_dropped")
		r.OutOctets, r.OutUcast, r.OutErrors, r.OutDiscards = num(st+"tx_bytes"), num(st+"tx_packets"), num(st+"tx_errors"), num(st+"tx_dropped")
		out = append(out, r)
	}
	return out
}
