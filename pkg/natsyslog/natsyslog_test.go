package natsyslog

import (
	"fmt"
	"testing"
)

func show(e Event) string {
	switch e.Kind {
	case Ignored:
		return "ignored"
	case Unreadable:
		return "unreadable"
	case Start, End:
		return fmt.Sprintf("%s %d %s:%d %s:%d %s:%d %q", map[Kind]string{Start: "start", End: "end"}[e.Kind], e.Proto, e.Inside, e.InsidePort, e.Public, e.PublicPort, e.Dst, e.DstPort, e.User)
	case Mapping:
		return fmt.Sprintf("map %s %s-%s %v %d-%d/%d", e.Map.Pool, e.Map.HostFirst, e.Map.HostLast, e.Map.Public, e.Map.PortFirst, e.Map.PortLast, e.Map.BlockSize)
	}
	return fmt.Sprintf("block%d %s %s %d-%d %d", e.Kind-BlockStart, e.Inside, e.Public, e.First, e.Last, max(e.Since.Unix(), 0))
}

func TestParse(t *testing.T) {
	const ses = ` 100.64.1.2/5000->198.51.100.7/443 0x0 junos-https 203.0.113.9/6000->198.51.100.7/443 0x0 `
	for _, c := range []struct{ vendor, line, want string }{
		{MikroTik, `<134>Jul  8 14:19:18 NAS-01 forward: in:<pppoe-alice> out:1sfp-WAN, connection-state:new,snat proto TCP (SYN), 100.64.1.2:54124->198.51.100.7:443, NAT (100.64.1.2:54124->203.0.113.9:54124)->198.51.100.7:443, len 60`,
			`start 6 100.64.1.2:54124 203.0.113.9:54124 198.51.100.7:443 "alice"`},
		{MikroTik, `firewall,info forward: in:bridge1 out:wan, connection-state:new,snat src-mac 02:00:5e:10:00:01, proto UDP, 192.168.1.9:5353->198.51.100.7:53, NAT (192.168.1.9:5353->203.0.113.9:1024)->198.51.100.7:53, prio 0->0, len 60`,
			`start 17 192.168.1.9:5353 203.0.113.9:1024 198.51.100.7:53 ""`},
		{MikroTik, `forward: in:<pppoe-bob> out:wan, connection-state:new,snat proto ICMP (type 8, code 0), 100.64.1.2->198.51.100.7, NAT (100.64.1.2->203.0.113.9)->198.51.100.7, len 84`,
			`start 1 100.64.1.2:0 203.0.113.9:0 198.51.100.7:0 "bob"`},
		{MikroTik, `forward: in:lan out:wan, connection-state:new,snat proto TCP (SYN), 10.0.0.2:1->10.1.1.1:80, NAT (10.0.0.2:1->10.9.9.9:1)->10.1.1.1:80, len 60`, "ignored"},
		{MikroTik, `forward: in:wan out:lan, connection-state:new,dnat proto TCP (SYN), 198.51.100.7:5->203.0.113.9:80, NAT 198.51.100.7:5->(203.0.113.9:80->10.0.0.2:80), len 60`, "ignored"},
		{MikroTik, `system,info,account user admin logged in from 10.0.0.1 via winbox`, "ignored"},
		{MikroTik, `forward: in:lan out:wan, connection-state:new,snat proto TCP (SYN), 1.2.3->4, NAT (x->y)->z, len 60`, "unreadable"},

		{Juniper, `<14>Oct 30 23:16:30 mx1 RT_FLOW: RT_FLOW_SESSION_CREATE_USF: Tag svc-set-name CGN: session created` + ses + `source rule 5 N/A N/A 6 p1 CGN-ZoneIn CGN-ZoneOut 117 N/A(N/A) ae0.1`,
			`start 6 100.64.1.2:5000 203.0.113.9:6000 198.51.100.7:443 ""`},
		{Juniper, `RT_FLOW: RT_FLOW_SESSION_CLOSE: session closed idle Timeout:` + ses + `source rule R1 N/A N/A 17 p1 trust untrust 117 3(180) 4(900) 61 UNKNOWN UNKNOWN N/A(N/A) ae0.1`,
			`end 17 100.64.1.2:5000 203.0.113.9:6000 198.51.100.7:443 ""`},
		{Juniper, `RT_FLOW_SESSION_CREATE: session created 198.51.100.7/5->203.0.113.9/80 0x0 None 198.51.100.7/5->203.0.113.9/80 0x0 N/A N/A N/A N/A 6 p1 CGN-ZoneOut CGN-ZoneIn 9`, "ignored"},
		{Juniper, `1 2027-01-01T00:00:00Z srx RT_FLOW - RT_FLOW_SESSION_CLOSE [junos@2636.1.1.1.2.129 reason="TCP FIN" source-address="192.168.0.2" source-port="5000" destination-address="198.51.100.7" destination-port="443" service-name="junos-https" nat-source-address="203.0.113.9" nat-source-port="6000" nat-destination-address="198.51.100.7" nat-destination-port="443" protocol-id="6"]`,
			`end 6 192.168.0.2:5000 203.0.113.9:6000 198.51.100.7:443 ""`},
		{Juniper, `RT_FLOW_SESSION_CREATE: session created something new`, "unreadable"},
		{Juniper, `mx2{SET-1}JSERVICES_SESSION_OPEN: application:none, demux0.322199 100.64.0.1:42686 [203.0.113.3:57446] ->  192.0.2.50:443 (TCP)`,
			`start 6 100.64.0.1:42686 203.0.113.3:57446 192.0.2.50:443 ""`},
		{Juniper, `mx2{SET-1}JSERVICES_SESSION_OPEN: application:none, demux0.322199 100.64.0.1:42686 ->  192.0.2.50:443 (TCP)`, "ignored"},
		{Juniper, `JSERVICES_DROP_FLOW_DELETE: application:none, ae0.540 203.0.113.9:45322  -> 198.51.100.196:48096 (UDP)`, "ignored"},
		{Juniper, `RT_NAT: RT_SRC_NAT_PBA_ALLOC: Subscriber 100.64.0.74 used/maximum [10/15] blocks, allocates port block [24064-24191] from 203.0.113.20 in source pool P lsys_id: 0 epoch 0x6a44007a`,
			"block0 100.64.0.74 203.0.113.20 24064-24191 1782841466"},
		{Juniper, `RT_SRC_NAT_PBA_INTERIM: Subscriber 100.64.0.74 used/maximum [1/15] blocks, port block [24064-24191] from 203.0.113.20 in source pool P`, "block1 100.64.0.74 203.0.113.20 24064-24191 0"},
		{Juniper, `RT_SRC_NAT_PBA_RELEASE: Subscriber 100.64.0.74 used/maximum [0/15] blocks, releases port block [24064-24191] from 203.0.113.20 in source pool P`, "block2 100.64.0.74 203.0.113.20 24064-24191 0"},
		{Juniper, `RT_SRC_NAT_PBA_ALLOC: something else`, "unreadable"},
		{Juniper, `Aug  9 00:48:31 mx1 RT_NAT: RT_SRC_NAT_DETERM_INTERIM: Service-set <S> with detnat source pool <P1> host ip range [[100.64.0.0-100.64.31.255]] pool ip range=[[203.0.113.0-203.0.113.63],[198.51.100.0-198.51.100.127]] port range=[[1024-65535],[0-0]] block size [1344] interim log cycle= [86400] N/A`,
			"map P1 100.64.0.0-100.64.31.255 [{203.0.113.0 203.0.113.63} {198.51.100.0 198.51.100.127}] 1024-65535/1344"},
	} {
		if got := show(Parse(c.vendor, c.line)); got != c.want {
			t.Errorf("%.90s…\n got %s\nwant %s", c.line, got, c.want)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add("in:<pppoe-a> out:b, proto TCP, 1.1.1.1:1->2.2.2.2:2, NAT (1.1.1.1:1->3.3.3.3:3)->2.2.2.2:2")
	f.Add("RT_FLOW_SESSION_CREATE: a/1->b/2 0x0 x c/1->b/2 rule 6 p z z 1")
	f.Add("JSERVICES_SESSION_OPEN: [ -> x y")
	f.Fuzz(func(_ *testing.T, s string) { Parse(MikroTik, s); Parse(Juniper, s) })
}

func BenchmarkJunosSession(b *testing.B) {
	l := `<14>Oct 30 23:16:30 mx1 RT_FLOW: RT_FLOW_SESSION_CREATE_USF: Tag svc-set-name CGN: session created 100.64.1.2/5000->198.51.100.7/443 0x0 junos-https 203.0.113.9/6000->198.51.100.7/443 0x0 source rule R5 N/A N/A 6 p1 CGN-ZoneIn CGN-ZoneOut 117 N/A(N/A) ae0.1`
	for b.Loop() {
		if Parse(Juniper, l).Kind != Start {
			b.Fatal()
		}
	}
}
