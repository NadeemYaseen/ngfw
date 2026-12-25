package ipfix

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

// The templates gdpi sends for its DHCP and DNS records (dataplane/plugins/gdpi/export.c,
// ADR-0129).
var (
	gdpiDHCPTemplate = []tfield{
		{ieSourceIPv4, 4, 0}, {ieDestinationIPv4, 4, 0}, {ieSourcePort, 2, 0}, {ieDestinationPort, 2, 0}, {ieProtocolIdentifier, 1, 0},
		{geSessionID, 8, pen}, {geDHCPMsgType, 1, pen}, {geDHCPHwAddr, 6, pen}, {geDHCPHostname, 0xffff, pen},
		{geDHCPVendor, 0xffff, pen}, {geDHCPParams, 0xffff, pen}, {geDHCPRequested, 4, pen}, {geDHCPCiaddr, 4, pen}, {geDHCPYiaddr, 4, pen},
	}
	gdpiDNS6Template = []tfield{
		{ieSourceIPv6, 16, 0}, {ieDestinationIPv6, 16, 0}, {ieSourcePort, 2, 0}, {ieDestinationPort, 2, 0}, {ieProtocolIdentifier, 1, 0},
		{geSessionID, 8, pen}, {geDNSQName, 0xffff, pen}, {geDNSQType, 2, pen}, {geDNSRcode, 1, pen}, {geDNSTTL, 4, pen},
		{geDNSAnswers, 0xffff, pen}, {geDNSCname, 0xffff, pen},
	}
)

// vbytes is a variable-length field as gdpi writes it: a length byte, or 255 and two bytes.
func (r rec) vbytes(b []byte) rec {
	if len(b) < 255 {
		r = append(r, byte(len(b)))
	} else {
		r = append(r, 255, byte(len(b)>>8), byte(len(b)))
	}
	return append(r, b...)
}

func mapped(s string) []byte {
	a := netip.MustParseAddr(s).As16()
	return a[:]
}

func TestGdpiDHCPAndDNSRecords(t *testing.T) {
	c, p, tbl, sink := setup(t)
	var err error
	if c.dhcpTable, err = p.Table("dhcp_events", c.opts.Policy); err != nil {
		t.Fatal(err)
	}
	if c.dnsTable, err = p.Table("dns_answers", c.opts.Policy); err != nil {
		t.Fatal(err)
	}
	var b msgBuilder
	b.template(260, gdpiDHCPTemplate)
	b.template(261, gdpiDNS6Template)
	mac := []byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}
	windows := []byte{1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252}
	b.data(260,
		// A discover from 0.0.0.0, with the client's fingerprint.
		rec(nil).ip("0.0.0.0").ip("255.255.255.255").u16(68).u16(67).u8(17).u64(5).u8(1).append(mac).
			vstr("DESKTOP-4F7QK2M").vstr("MSFT 5.0").vbytes(windows).ip("10.0.1.50").ip("0.0.0.0").ip("0.0.0.0"),
		// The server's ack: the address it gave.
		rec(nil).ip("10.0.1.1").ip("10.0.1.99").u16(67).u16(68).u8(17).u64(6).u8(5).append(mac).
			vstr("").vstr("").vbytes(nil).ip("0.0.0.0").ip("0.0.0.0").ip("10.0.1.99"),
	)
	long := strings.Repeat("a", 62) + "." + strings.Repeat("b", 62) + "." + strings.Repeat("c", 62) + "." + strings.Repeat("d", 62) + ".example"
	long = long[:255] // the longest name: a 3-byte length
	b.data(261, rec(nil).ip("2001:db8::10").ip("2001:db8::53").u16(40000).u16(53).u8(17).u64(7).
		vbytes([]byte("www.example.com")).u16(28).u8(0).u32(300).vbytes(append(mapped("2001:db8::80"), mapped("192.0.2.80")...)).vbytes([]byte(long)))
	c.Handle(b.bytes(uint32(t0.Unix()), 1), "127.0.0.1", p.DeviceID(), tbl)
	for _, table := range []string{"dhcp_events", "dns_answers"} {
		p.Flush(context.Background(), table)
	}
	var dhcp []DHCPRow
	var dns []DNSAnswerRow
	for _, r := range sink.rows {
		table, js, _ := strings.Cut(r, "|")
		switch table {
		case "dhcp_events":
			var d DHCPRow
			if err := json.Unmarshal([]byte(js), &d); err != nil {
				t.Fatal(err)
			}
			dhcp = append(dhcp, d)
		case "dns_answers":
			var d DNSAnswerRow
			if err := json.Unmarshal([]byte(js), &d); err != nil {
				t.Fatal(err)
			}
			dns = append(dns, d)
		}
	}
	if len(dhcp) != 2 || len(dns) != 1 {
		t.Fatalf("rows: dhcp %+v, dns %+v", dhcp, dns)
	}
	d := dhcp[0]
	if d.MsgType != "discover" || d.MAC != "02:11:22:33:44:55" || d.Hostname != "DESKTOP-4F7QK2M" || d.VendorClass != "MSFT 5.0" ||
		d.Fingerprint != "1,3,6,15,31,33,43,44,46,47,119,121,249,252" || d.RequestedAddr != "::ffff:10.0.1.50" || d.Addr != "::" ||
		d.SrcAddr != "::ffff:0.0.0.0" || d.SessionID != 5 || d.OSFamily != "Windows" || d.DeviceType != "computer" || d.DeviceID != "dev-1" ||
		d.TS != "2026-11-16T09:00:00.000Z" || d.Exporter != "vpp" {
		t.Fatalf("discover = %+v", d)
	}
	if a := dhcp[1]; a.MsgType != "ack" || a.Addr != "::ffff:10.0.1.99" || a.Fingerprint != "" || a.OSFamily != "" || a.MAC != d.MAC {
		t.Fatalf("ack = %+v", a)
	}
	n := dns[0]
	if n.ClientAddr != "2001:db8::10" || n.ClientPort != 40000 || n.ServerAddr != "2001:db8::53" || n.Query != "www.example.com" ||
		n.QType != "AAAA" || n.Rcode != "NOERROR" || n.TTL != 300 || len(n.Answers) != 2 || n.Answers[0] != "2001:db8::80" ||
		n.Answers[1] != "::ffff:192.0.2.80" || n.CNAME != long || n.SessionID != 7 {
		t.Fatalf("dns = %+v", n)
	}
	if got := testutil.ToFloat64(c.mRecords.WithLabelValues("dhcp")); got != 2 {
		t.Fatalf("dhcp records = %v", got)
	}
	if got := testutil.ToFloat64(c.mRecords.WithLabelValues("dns")); got != 1 {
		t.Fatalf("dns records = %v", got)
	}
	// Neither became a session context.
	if c.ctxs.len() != 0 {
		t.Fatalf("contexts = %d", c.ctxs.len())
	}
}

func TestFingerprint(t *testing.T) {
	if got := Fingerprint([]byte{1, 121, 3, 6, 15, 119, 252}); got != "1,121,3,6,15,119,252" {
		t.Fatal(got)
	}
	if Fingerprint(nil) != "" {
		t.Fatal("empty")
	}
}

func (r rec) append(b []byte) rec { return append(r, b...) }
