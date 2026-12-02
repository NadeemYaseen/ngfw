package vpprender

import (
	"context"
	"os"
	"testing"
	"time"

	"go.fd.io/govpp/adapter/socketclient"
	"go.fd.io/govpp/core"

	afpacket "github.com/gencore/ngfw/agent/internal/vppapi/af_packet"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// TestLiveBond programs a bond with a VLAN on a real VPP (DP-05, ADR-0046), as TestLiveVPP. The
// members are af_packet interfaces on veth-a and veth-b that the test creates itself (bonds take
// devices, which a disposable VPP has none of). Active-backup needs no LACP partner.
func TestLiveBond(t *testing.T) {
	sock := os.Getenv("GENCORE_VPP_SOCKET")
	if sock == "" {
		t.Skip("GENCORE_VPP_SOCKET not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	conn, err := core.Connect(socketclient.NewVppClient(sock))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Disconnect()
	vpp, err := NewGoVPP(ctx, conn)
	if err != nil {
		t.Fatal(err)
	}
	ports := map[string]Port{"eth1": {Device: "host-veth-a"}, "eth2": {Device: "host-veth-b"}}
	r := New(Options{Ports: ports, Dataplane: func() (Dataplane, error) { return vpp, nil }})
	converge := func(cfg *appconfig.Config) {
		t.Helper()
		if err := r.Apply(ctx, cfg, nil); err != nil {
			t.Fatal(err)
		}
		ops, err := r.Resync(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(ops) != 0 {
			t.Fatalf("VPP drifted right after apply:\n%s", plan(ops))
		}
	}
	// Start clean (a previous TestLiveVPP leaves af_packet ports it owns), then provide the
	// devices.
	converge(&appconfig.Config{})
	ap := afpacket.NewServiceClient(conn)
	for _, h := range []string{"veth-a", "veth-b"} {
		_, _ = ap.AfPacketDelete(ctx, &afpacket.AfPacketDelete{HostIfName: h})
		if _, err := ap.AfPacketCreateV3(ctx, &afpacket.AfPacketCreateV3{Mode: afpacket.AF_PACKET_API_MODE_ETHERNET, HostIfName: h,
			UseRandomHwAddr: true, NumRxQueues: 1, NumTxQueues: 1}); err != nil {
			t.Fatal(err)
		}
	}
	defer func() {
		_ = r.Apply(context.Background(), &appconfig.Config{}, nil)
		for _, h := range []string{"veth-a", "veth-b"} {
			_, _ = ap.AfPacketDelete(context.Background(), &afpacket.AfPacketDelete{HostIfName: h})
		}
	}()

	cfg := func(mtu int, members ...string) *appconfig.Config {
		// Only the members are configured: an af_packet port used on its own reads back as
		// af_packet, not as the device the test pretends it is, and would be re-created.
		c := &appconfig.Config{}
		for _, m := range members {
			c.Network.Interfaces = append(c.Network.Interfaces, appconfig.Interface{Name: m})
		}
		c.Network.Bonds = []appconfig.Bond{{Name: "bond0", Mode: appconfig.BondActiveBackup, Members: members,
			IPConfig: appconfig.IPConfig{MTU: mtu, Addresses: []string{"10.77.0.1/24"}}}}
		c.Network.VLANs = []appconfig.VLAN{{Name: "bond0.30", Parent: "bond0", ID: 30, IPConfig: appconfig.IPConfig{Addresses: []string{"10.77.30.1/24"}}}}
		return c
	}
	converge(cfg(1500, "eth1", "eth2"))
	st, err := vpp.Dump(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if b := st.Interfaces["bond0"]; b.Kind != KindBond || b.BondMode != "active-backup" || len(b.Members) != 2 || len(b.Addresses) != 1 {
		t.Fatalf("bond0 read back: %+v", b)
	}
	if ls, err := vpp.LinkStatus(ctx); err != nil || len(ls) != 2 || ls[0].Name != "bond0" || !ls[0].AdminUp || !ls[0].LinkUp || ls[1].Name != "bond0.30" {
		t.Fatalf("link status: %+v %v", ls, err)
	}
	bs, err := vpp.BondStatus(ctx)
	if err != nil || len(bs) != 1 || bs[0].Name != "bond0" || len(bs[0].Members) != 2 || bs[0].ActiveMembers < 1 || !bs[0].Members[0].LinkUp {
		t.Fatalf("bond status: %+v %v", bs, err)
	}
	converge(cfg(1500, "eth1"))         // member leaves: the bond is re-created
	converge(cfg(1400, "eth1"))         // MTU change: re-created with the members' MTU
	converge(&appconfig.Config{})       // removed: the devices are free again
	converge(cfg(1500, "eth2", "eth1")) // and can join again
	// LACP with the fast rate: programmed and read back (no partner here, so no member is active).
	lacp := cfg(1500, "eth1", "eth2")
	lacp.Network.Bonds[0].Mode, lacp.Network.Bonds[0].LACPFast = appconfig.BondLACP, true
	converge(lacp)
	bs, err = vpp.BondStatus(ctx)
	if err != nil || len(bs) != 1 || bs[0].Mode != "lacp" || !bs[0].Members[0].Defaulted || bs[0].Members[0].InUse {
		t.Fatalf("lacp without a partner: %+v %v", bs, err)
	}
}
