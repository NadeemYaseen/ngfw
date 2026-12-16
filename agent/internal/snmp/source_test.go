package snmp

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/gencore/ngfw/agent/internal/vppconn"
	"github.com/gencore/ngfw/agent/internal/vpprender"
	"github.com/gencore/ngfw/pkg/appconfig"
)

func TestDataplaneRows(t *testing.T) {
	inv := []vpprender.InterfaceInfo{
		{SwIfIndex: 0, VPPName: "local0"},
		{SwIfIndex: 1, VPPName: "GigabitEthernet0/8/0", DevType: "dpdk", LinkUp: true, AdminUp: true, SpeedMbps: 1000, MAC: []byte{2, 0, 0, 0, 0, 1}, MTU: 1500},
		{SwIfIndex: 2, VPPName: "BondEthernet0", Name: "bond0", DevType: "bond", AdminUp: true, MTU: 1500},
		{SwIfIndex: 3, VPPName: "BondEthernet0.10", Name: "bond0.10", DevType: "bond", SubID: 10, MTU: 1500},
		{SwIfIndex: 4, VPPName: "loop0", Name: "br0", DevType: "Loopback"},
		{SwIfIndex: 5, VPPName: "tap4096", DevType: "virtio"},
		{SwIfIndex: 6, VPPName: "host-ens5", Name: "wan0", DevType: "af_packet"},
		{SwIfIndex: 7, VPPName: "wg0", Name: "wg0", DevType: "wireguard"},
	}
	ctrs := []vppconn.InterfaceCounter{{Index: 1, RxBytes: 100, RxPackets: 2, TxBytes: 50, TxPackets: 1, RxNoBuf: 3, RxMiss: 4, Drops: 99}}
	ports := map[string]vpprender.Port{"eth1": {Device: "GigabitEthernet0/8/0"}, "wan0": {Host: "ens5"}}
	cfg := &appconfig.Config{}
	cfg.Network.Interfaces = []appconfig.Interface{{Name: "eth1", IPConfig: appconfig.IPConfig{Description: "to core switch"}}}
	cfg.Network.Bridges = []appconfig.Bridge{{Name: "br0"}}
	rows := DataplaneRows(inv, ctrs, ports, cfg)
	byName := map[string]Interface{}
	for _, r := range rows {
		byName[r.Name] = r
	}
	if len(rows) != 6 || byName["tap4096"].Name != "" {
		t.Fatalf("rows %+v", rows)
	}
	e := byName["eth1"]
	if e.Type != IfTypeEthernet || !e.Physical || e.Alias != "to core switch" || e.SpeedBps != 1e9 || e.InOctets != 100 || e.InDiscards != 7 || !e.OperUp {
		t.Fatalf("eth1 (a bond member, by its port name): %+v", e)
	}
	for n, want := range map[string]int{"bond0": IfTypeLAG, "bond0.10": IfTypeL2VLAN, "br0": IfTypeBridge, "wan0": IfTypeEthernet, "wg0": IfTypeTunnel} {
		if byName[n].Type != want {
			t.Errorf("%s type %d, want %d", n, byName[n].Type, want)
		}
	}
}

func TestHostRows(t *testing.T) {
	root := t.TempDir()
	write := func(dev, f, v string) {
		p := filepath.Join(root, dev, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(v+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for f, v := range map[string]string{"type": "1", "mtu": "1500", "flags": "0x1003", "operstate": "up", "speed": "1000", "address": "52:54:00:12:34:56",
		"ifalias": "management", "statistics/rx_bytes": "1234", "statistics/rx_packets": "12", "statistics/tx_dropped": "1"} {
		write("mgmt0", f, v)
	}
	write("mgmt0", "device/vendor", "0x1af4")
	for f, v := range map[string]string{"type": "772", "mtu": "65536", "flags": "0x49", "operstate": "unknown", "address": "00:00:00:00:00:00"} {
		write("lo", f, v)
	}
	write("ens5", "type", "1")
	rows := HostRows(root, func(n string) bool { return n == "ens5" })
	if len(rows) != 2 {
		t.Fatalf("rows %+v", rows)
	}
	lo, m := rows[0], rows[1]
	if lo.Name != "lo" || lo.Type != IfTypeLoopback || !lo.OperUp || lo.MAC != nil {
		t.Fatalf("lo %+v", lo)
	}
	if m.Name != "mgmt0" || m.Type != IfTypeEthernet || !m.Physical || !m.AdminUp || !m.OperUp || m.SpeedBps != 1e9 || m.Alias != "management" ||
		m.InOctets != 1234 || m.OutDiscards != 1 || len(m.MAC) != 6 {
		t.Fatalf("mgmt0 %+v", m)
	}
}
