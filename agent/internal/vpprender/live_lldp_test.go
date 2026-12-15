package vpprender

import (
	"context"
	"encoding/binary"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/gencore/ngfw/agent/internal/netns"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// lldpFrame builds an LLDP frame from src: chassis ID (MAC), port ID (interface name), TTL.
func lldpFrame(src net.HardwareAddr, port string) []byte {
	b := []byte{0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e}
	b = append(b, src...)
	b = append(b, 0x88, 0xcc)
	tlv := func(typ int, v []byte) {
		b = binary.BigEndian.AppendUint16(b, uint16(typ<<9|len(v)))
		b = append(b, v...)
	}
	tlv(1, append([]byte{4}, src...))
	tlv(2, append([]byte{5}, port...))
	tlv(3, []byte{0, 120})
	tlv(0, nil)
	return b
}

// TestLiveLLDP: with LLDP on eth1 (ENG-06, ADR-0076), VPP announces the appliance to h1 and
// lists what h1 announces.
func TestLiveLLDP(t *testing.T) {
	ctx, vpp, _, _ := liveHosts(t, false)
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}},
		Dataplane: func() (Dataplane, error) { return vpp, nil }})
	c := &appconfig.Config{}
	c.System.Hostname = "lldp-fw"
	c.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Description: "lan port", Addresses: []string{"10.0.1.1/24"}}},
	}
	c.Network.LLDP = &appconfig.LLDP{Interfaces: []string{"eth1"}}
	if err := r.Apply(ctx, &appconfig.Config{}, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(context.Background(), &appconfig.Config{}, nil) })
	// The capture starts before LLDP is enabled: VPP sends its first frame at once.
	cap := exec.CommandContext(ctx, "docker", "exec", ctr, "ip", "netns", "exec", "h1", "timeout", "40",
		"tcpdump", "-c", "1", "-l", "-n", "-v", "-i", "veth-ap", "ether proto 0x88cc")
	var out strings.Builder
	cap.Stdout, cap.Stderr = &out, &out
	if err := cap.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	if err := r.Apply(ctx, c, nil); err != nil {
		t.Fatal(err)
	}
	_ = cap.Wait()
	if s := out.String(); !strings.Contains(s, "lldp-fw") || !strings.Contains(s, "lan port") {
		t.Fatalf("no LLDP from the appliance:\n%s", s)
	}

	// h1 announces itself; the appliance lists it.
	h1 := strings.TrimSuffix(liveNetns(t), "dataplane") + "h1"
	err := netns.Do(h1, func() error {
		ifi, err := net.InterfaceByName("veth-ap")
		if err != nil {
			return err
		}
		fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		return unix.Sendto(fd, lldpFrame(ifi.HardwareAddr, "Gi0/7"), 0, &unix.SockaddrLinklayer{Ifindex: ifi.Index, Halen: 6})
	})
	if err != nil {
		t.Fatal(err)
	}
	var nbs []LLDPNeighbor
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if nbs, err = vpp.LLDPNeighbors(ctx); err == nil && len(nbs) == 1 && nbs[0].Port == "Gi0/7" {
			break
		}
	}
	if len(nbs) != 1 || nbs[0].Interface != "eth1" || nbs[0].Port != "Gi0/7" || len(nbs[0].Chassis) != 17 || nbs[0].TTL != 120 {
		t.Fatalf("neighbours %+v %v", nbs, err)
	}
}
