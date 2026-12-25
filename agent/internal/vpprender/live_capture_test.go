package vpprender

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/capture"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// TestLiveCapture checks capture (CAP-01..04, ADR-0060) with real traffic between the
// tools/vpp-dev hosts:
//   - a rule's profile captures its flows, both directions, into gdpi's ring;
//   - an on-alert profile holds a flow's packets in the window: nothing is captured until an
//     alert names the flow, then the window and the packets after it are;
//   - capd turns the ring into a segment the store lists and exports as pcap.
func TestLiveCapture(t *testing.T) {
	ctx, vpp, _, tcp := liveHosts(t, true)
	st, err := vpp.Dump(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.NoDPI || st.NoCapture {
		t.Skip("this VPP's gdpi cannot capture (ADR-0060)")
	}
	ctr := os.Getenv("GENCORE_VPP_CONTAINER")
	sh := func(script string) string {
		out, _ := exec.CommandContext(ctx, "docker", "exec", ctr, "sh", "-c", script).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil }})
	cfg := &appconfig.Config{}
	cfg.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24"}}},
	}
	cfg.Security.CaptureProfiles = []appconfig.CaptureProfile{{Name: "all"}, {Name: "on-alert", OnAlertOnly: true, Snaplen: 128}}
	cfg.Policy = &policy.Policy{SchemaVersion: 1,
		Zones: []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "wan", Interfaces: []string{"eth2"}}},
		ServiceObjects: []policy.ServiceObject{
			{Name: "web", Protocol: policy.ProtoTCP, Ports: "5000"},
			{Name: "probe", Protocol: policy.ProtoUDP, Ports: "5300"},
		},
		Rules: []policy.Rule{
			{ID: "r-web", Name: "web", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Services: []string{"web"}, Action: policy.ActionAllow, CaptureProfile: "all"},
			{ID: "r-probe", Name: "probe", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Services: []string{"probe"}, Action: policy.ActionAllow, CaptureProfile: "on-alert"},
			{ID: "r-out", Name: "lan out", Enabled: true, From: []string{"lan"}, To: []string{"wan"}, Action: policy.ActionAllow},
		},
		Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(ctx, &appconfig.Config{}, nil) })
	if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
		t.Fatalf("not idempotent: %v %v", ops, err)
	}
	if st, err = vpp.Dump(ctx); err != nil || !st.Capture.Enabled || len(st.Capture.Profiles) != 2 {
		t.Fatalf("capture not read back: %+v %v", st.Capture, err)
	}

	// Policy capture: a TCP exchange on 5000; 5001 (lan out) is not captured.
	if !tcp("h1", "10.0.2.2", "5000") || !tcp("h1", "10.0.2.2", "5001") {
		t.Fatal("allowed ports unreachable")
	}
	// On-alert: five UDP probes from one port, then the alert, then three more; a second
	// flow on the same rule gets no alert.
	probe := func(sport string, n int) {
		_ = sh("for i in $(seq " + strconv.Itoa(n) + "); do echo probe-$i | ip netns exec h1 nc -u -w0 -p " + sport + " 10.0.2.2 5300; done")
	}
	// Ports new to gdpi's flow table on every run (flows outlive a run by the idle timeout).
	port := 20000 + int(time.Now().Unix()%20000)*2
	alertPort, quietPort := strconv.Itoa(port), strconv.Itoa(port+1)
	// The packets gdpi saw of the alerted flow, from its flow table: a probe can be lost before
	// it reaches VPP (seen once on CI: 4 of 5), and the window must hold what gdpi saw.
	flowRe := regexp.MustCompile(`10\.0\.1\.2:` + alertPort + ` -> 10\.0\.2\.2:5300 .*pkts (\d+)/`)
	seen := func() int {
		m := flowRe.FindStringSubmatch(sh("vppctl show gdpi flows verbose max 10000"))
		if m == nil {
			return 0
		}
		n, _ := strconv.Atoi(m[1])
		return n
	}
	probe(alertPort, 5)
	probe(quietPort, 4)
	before := seen()
	if before < 3 {
		t.Fatalf("gdpi saw %d of the 5 probes", before)
	} else if before != 5 {
		t.Logf("gdpi saw %d of the 5 probes before the alert", before)
	}
	found, captured, window, session, err := vpp.CaptureFlow(ctx, 17, netip.MustParseAddr("10.0.1.2"), netip.MustParseAddr("10.0.2.2"), uint16(port), 5300)
	if err != nil || !found || !captured || int(window) != before || session == 0 {
		t.Fatalf("capture flow: found %v captured %v window %d (gdpi saw %d) session %d err %v", found, captured, window, before, session, err)
	}
	probe(alertPort, 3)
	total := seen()
	// The lan-out flow is tracked but has no profile.
	if found, captured, _, _, err := vpp.CaptureFlow(ctx, 6, netip.MustParseAddr("10.0.2.2"), netip.MustParseAddr("10.0.1.2"), 5001, 0); err != nil || captured {
		t.Fatalf("lan out: found %v captured %v %v", found, captured, err)
	}
	cs, err := vpp.CaptureStats(ctx)
	if err != nil || !cs.Available || cs.Alerts != 1 || int(cs.WindowPackets) != before || cs.Records < uint64(6+total) || cs.Dropped != 0 {
		t.Fatalf("stats %+v %v", cs, err)
	}
	t.Logf("gdpi capture: %+v", cs)

	// capd drains a copy of the rings (they live in the container's /dev/shm).
	dir := t.TempDir()
	shm := filepath.Join(dir, "shm")
	out, err := exec.CommandContext(ctx, "docker", "exec", ctr, "cat", capture.ShmPath).Output()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(shm, out, 0o600); err != nil {
		t.Fatal(err)
	}
	names := map[string]string{}
	for _, i := range vpp.Indexes() {
		names[strconv.Itoa(int(i))] = vpp.Name(i)
	}
	if _, err := capture.WriteConfig(filepath.Join(dir, "captures"), capture.Config{Interfaces: names}); err != nil {
		t.Fatal(err)
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := (&capture.Capd{Dir: filepath.Join(dir, "captures"), ShmPath: shm}).Run(cctx); err != nil {
		t.Fatal(err)
	}
	store := capture.NewStore(filepath.Join(dir, "captures"))
	list, err := store.Sessions(capture.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	var web, alerted *capture.CapturedSession
	for i, s := range list {
		t.Logf("session %d: %s %s → %s, %d packets, %s", s.SessionID, protoName(s.Proto), s.Src, s.Dst, s.Packets, s.Trigger)
		switch {
		case s.Dst == "10.0.2.2:5000":
			web = &list[i]
		case s.Src == "10.0.1.2:"+alertPort:
			alerted = &list[i]
		case s.Src == "10.0.1.2:"+quietPort || s.Dst == "10.0.2.2:5001":
			t.Errorf("captured without cause: %+v", s)
		}
	}
	if web == nil || web.Trigger != "policy" || web.Packets < 6 {
		t.Fatalf("policy capture: %+v", web)
	}
	if alerted == nil || alerted.Trigger != "alert" || alerted.Packets != uint64(total) || alerted.SessionID != session {
		t.Fatalf("alert capture: %+v (session %d, gdpi saw %d packets)", alerted, session, total)
	}
	var pcap bytes.Buffer
	n, err := store.WritePcap(&pcap, web.SessionID)
	if err != nil || uint64(n) != web.Packets {
		t.Fatalf("pcap: %d packets, %v", n, err)
	}
	// Both directions are in it: the reply carries "hi".
	if !bytes.Contains(pcap.Bytes(), []byte("hi\n")) || binary.LittleEndian.Uint32(pcap.Bytes()) != 0xa1b23c4d {
		t.Fatal("the pcap does not hold the server's answer")
	}
	// The pcapng segment names VPP's interfaces.
	if seg, _ := filepath.Glob(filepath.Join(dir, "captures", "*", "*.pcapng")); len(seg) != 1 {
		t.Fatalf("segments %v", seg)
	} else if b, _ := os.ReadFile(seg[0]); !bytes.Contains(b, []byte("eth1")) {
		t.Fatal("pcapng without interface names")
	}
}

func protoName(p uint8) string {
	switch p {
	case 6:
		return "tcp"
	case 17:
		return "udp"
	}
	return strconv.Itoa(int(p))
}
