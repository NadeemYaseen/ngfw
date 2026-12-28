package plugintest

import (
	"net"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/vppapi/ethernet_types"
	"github.com/gencore/ngfw/agent/internal/vppapi/gdpi"
	"github.com/gencore/ngfw/agent/internal/vppapi/ip_types"
)

// TestPluginGdpiDevices checks ADR-0170 with frames from on-link devices:
//   - a device's queue entry (its MAC) takes its IPv6 connections from two addresses (a stable
//     and a temporary one) and its IPv4 one, over the network's prefix entries, and they spend
//     one per-client budget;
//   - another device on the network gets the network's queue, with a budget of its own;
//   - a host behind a router on the LAN (an address that is not on-link) is not the router's
//     device: it keeps its address, and no queue covers it;
//   - live rates count the device once, by its MAC, and the off-link host by its address.
func TestPluginGdpiDevices(t *testing.T) {
	ch := vppChannel(t)
	sw := pgInterface(t, ch, "pg9", "10.79.0.1/24", "2001:db8:79::1/64")
	if err := ch.SendRequest(&gdpi.GdpiEnableDisable{SwIfIndex: sw, Enable: true}).ReceiveReply(&gdpi.GdpiEnableDisableReply{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = ch.SendRequest(&gdpi.GdpiEnableDisable{SwIfIndex: sw}).ReceiveReply(&gdpi.GdpiEnableDisableReply{})
	})
	hw := regexp.MustCompile(`Ethernet address ([0-9a-f:]{17})`).FindStringSubmatch(cli(t, ch, "show hardware-interfaces pg9"))
	if hw == nil {
		t.Fatalf("no MAC address on pg9:\n%s", cli(t, ch, "show hardware-interfaces pg9"))
	}
	ifMAC, _ := net.ParseMAC(hw[1])

	// Two per-client classes far above the test's rates: nothing is dropped.
	const devClass, netClass = 1000, 1001
	for i, name := range map[uint32]string{devClass: "plugintest device", netClass: "plugintest network"} {
		if err := ch.SendRequest(&gdpi.GdpiQosClassSet{Index: i, IsAdd: true, Per: 2, Dscp: 255, Priority: 255, Capture: 255,
			UploadKbps: 1000000, DownloadKbps: 1000000, Name: name}).ReceiveReply(&gdpi.GdpiQosClassSetReply{}); err != nil {
			t.Fatalf("class %d: %v", i, err)
		}
	}
	t.Cleanup(func() {
		_ = ch.SendRequest(&gdpi.GdpiQueueTableSet{}).ReceiveReply(&gdpi.GdpiQueueTableSetReply{})
		for _, i := range []uint32{devClass, netClass} {
			_ = ch.SendRequest(&gdpi.GdpiQosClassSet{Index: i}).ReceiveReply(&gdpi.GdpiQosClassSetReply{})
		}
	})
	device := [6]byte{0x02, 0, 0, 0, 0x79, 0x01}
	other := [6]byte{0x02, 0, 0, 0, 0x79, 0x02}
	router := [6]byte{0x02, 0, 0, 0, 0x79, 0x03}
	addr := func(s string) ip_types.Address {
		a := netip.MustParseAddr(s)
		if a.Is4() {
			return ip_types.Address{Af: ip_types.ADDRESS_IP4, Un: ip_types.AddressUnionIP4(a.As4())}
		}
		return ip_types.Address{Af: ip_types.ADDRESS_IP6, Un: ip_types.AddressUnionIP6(a.As16())}
	}
	table := []gdpi.GdpiQueueEntry{
		{IsMac: true, Mac: ethernet_types.MacAddress(device), Rank: 2, ClassIndex: devClass},
		{Prefix: addr("2001:db8:79::"), Len: 64, Rank: 1, ClassIndex: netClass},
		{Prefix: addr("10.79.0.0"), Len: 24, Rank: 1, ClassIndex: netClass},
	}
	if err := ch.SendRequest(&gdpi.GdpiQueueTableSet{NEntries: uint32(len(table)), Entries: table}).ReceiveReply(&gdpi.GdpiQueueTableSetReply{}); err != nil {
		t.Fatal(err)
	}
	var back []string
	reqCtx := ch.SendMultiRequest(&gdpi.GdpiQueueDump{})
	for {
		var d gdpi.GdpiQueueDetails
		last, err := reqCtx.ReceiveReply(&d)
		if err != nil {
			t.Fatal(err)
		}
		if last {
			break
		}
		if d.Entry.IsMac {
			back = append(back, d.Entry.Mac.String())
		} else {
			back = append(back, d.Entry.Prefix.String())
		}
	}
	if len(back) != 3 || !strings.Contains(strings.Join(back, " "), "02:00:00:00:79:01") {
		t.Fatalf("queue table read back: %v", back)
	}

	dst6, dst4 := netip.MustParseAddr("2001:db8:80::80"), netip.MustParseAddr("10.80.0.80")
	to := [6]byte(ifMAC)
	udp6 := func(src string, sport uint16) []byte {
		return IP6{Src: netip.MustParseAddr(src), Dst: dst6, Proto: 17, Payload: UDP(sport, 9999, []byte("x"))}.Bytes()
	}
	frames := [][]byte{
		Eth(to, device, udp6("2001:db8:79::a", 41001)),
		Eth(to, device, udp6("2001:db8:79:0:1234:5678:9abc:def0", 41002)), // a temporary address
		Eth(to, device, IP4{Src: netip.MustParseAddr("10.79.0.10"), Dst: dst4, Proto: 17, Payload: UDP(41003, 9999, []byte("x"))}.Bytes()),
		Eth(to, other, udp6("2001:db8:79::c", 41004)),
		Eth(to, router, udp6("2001:db8:99::5", 41005)), // behind a router on the LAN
	}
	replayEth(t, ch, "pg9", "gdpi-devices", frames...)

	classes := map[uint32]gdpi.GdpiQosClassDetails{}
	reqCtx = ch.SendMultiRequest(&gdpi.GdpiQosClassDump{})
	for {
		var d gdpi.GdpiQosClassDetails
		last, err := reqCtx.ReceiveReply(&d)
		if err != nil {
			t.Fatal(err)
		}
		if last {
			break
		}
		classes[d.Index] = d
	}
	if d := classes[devClass]; d.PassedPackets[0] != 3 || d.Budgets != 1 {
		t.Errorf("device queue: %d packets in %d budgets, want 3 in 1 (its IPv6 addresses and its IPv4 one)", d.PassedPackets[0], d.Budgets)
	}
	if d := classes[netClass]; d.PassedPackets[0] != 1 || d.Budgets != 1 {
		t.Errorf("network queue: %d packets in %d budgets, want 1 in 1 (the other device only)", d.PassedPackets[0], d.Budgets)
	}

	time.Sleep(1500 * time.Millisecond) // the clients process sums the threads once a second
	out := cli(t, ch, "show gdpi clients max 1000")
	if n := strings.Count(out, "02:00:00:00:79:01"); n != 2 {
		t.Errorf("device counted %d times, want twice (one IPv6 client by its MAC, its IPv4 address):\n%s", n, out)
	}
	if !regexp.MustCompile(`2001:db8:99::5\s+-\s`).MatchString(out) {
		t.Errorf("the host behind the router is not counted by its address alone:\n%s", out)
	}
	if strings.Contains(out, "02:00:00:00:79:03") {
		t.Errorf("the router's MAC was taken for the host behind it:\n%s", out)
	}
	var rates []gdpi.GdpiClientDetails
	reqCtx = ch.SendMultiRequest(&gdpi.GdpiClientDump{Max: 1000})
	for {
		var d gdpi.GdpiClientDetails
		last, err := reqCtx.ReceiveReply(&d)
		if err != nil {
			t.Fatal(err)
		}
		if last {
			break
		}
		rates = append(rates, d)
	}
	var six int
	for _, r := range rates {
		if r.HasMac && r.Mac == ethernet_types.MacAddress(device) && r.Addr.Af == ip_types.ADDRESS_IP6 {
			six++
			if r.Flows != 2 {
				t.Errorf("device's IPv6 client: %d flows, want 2", r.Flows)
			}
		}
	}
	if six != 1 {
		t.Errorf("device's IPv6 rows over the API: %d, want 1: %+v", six, rates)
	}
	alive(t, ch, "the gdpi device tests")
}
