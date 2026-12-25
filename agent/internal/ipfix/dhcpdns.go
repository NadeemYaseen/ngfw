package ipfix

import (
	"strconv"
	"strings"

	"github.com/gencore/ngfw/agent/internal/devclass"
)

// DHCPRow mirrors gencore.dhcp_events (migration 013, ADR-0129): one DHCP message gdpi saw.
type DHCPRow struct {
	TS            string `json:"ts"`
	DeviceID      string `json:"device_id"`
	SessionID     uint64 `json:"session_id"`
	MAC           string `json:"mac"`
	MsgType       string `json:"msg_type"`
	Hostname      string `json:"hostname"`
	VendorClass   string `json:"vendor_class"`
	Fingerprint   string `json:"fingerprint"`
	Addr          string `json:"addr"`
	RequestedAddr string `json:"requested_addr"`
	SrcAddr       string `json:"src_addr"`
	DstAddr       string `json:"dst_addr"`
	OSFamily      string `json:"os_family"`
	DeviceType    string `json:"device_type"`
	Exporter      string `json:"exporter"`
}

// DNSAnswerRow mirrors gencore.dns_answers (migration 013, ADR-0129): one DNS response to an A
// or AAAA question.
type DNSAnswerRow struct {
	TS         string   `json:"ts"`
	DeviceID   string   `json:"device_id"`
	SessionID  uint64   `json:"session_id"`
	ClientAddr string   `json:"client_addr"`
	ClientPort uint16   `json:"client_port"`
	ServerAddr string   `json:"server_addr"`
	Query      string   `json:"query"`
	QType      string   `json:"qtype"`
	Rcode      string   `json:"rcode"`
	Answers    []string `json:"answers"`
	CNAME      string   `json:"cname"`
	TTL        uint32   `json:"ttl"`
	Exporter   string   `json:"exporter"`
}

// DHCPMessageTypes names the option 53 values gdpi exports.
var DHCPMessageTypes = map[uint8]string{1: "discover", 3: "request", 5: "ack", 8: "inform"}

// Fingerprint renders a parameter request list in the common notation, "1,3,6,15".
func Fingerprint(params []byte) string {
	var b strings.Builder
	for i, p := range params {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.Itoa(int(p)))
	}
	return b.String()
}

func (c *Collector) dhcpRow(r *Record, exporter, deviceID string) DHCPRow {
	m := r.DHCP
	at := r.ExportTime
	if at.IsZero() {
		at = c.opts.Now()
	}
	typ := DHCPMessageTypes[m.MsgType]
	if typ == "" {
		typ = strconv.Itoa(int(m.MsgType))
	}
	addr := m.Ciaddr
	if typ == "ack" && m.Yiaddr.IsValid() {
		addr = m.Yiaddr
	}
	row := DHCPRow{
		TS: stamp(at), DeviceID: deviceID, SessionID: r.SessionID, MsgType: typ,
		Hostname: m.Hostname, VendorClass: m.Vendor, Fingerprint: Fingerprint(m.Params),
		Addr: ip6(addr), RequestedAddr: ip6(m.Requested), SrcAddr: ip6(r.Src), DstAddr: ip6(r.Dst), Exporter: exporter,
	}
	if len(m.MAC) == 6 {
		row.MAC = m.MAC.String()
	}
	if typ != "ack" {
		// Stored for lists and SQL; the client page classifies again with all its evidence.
		d := devclass.Classify(devclass.Evidence{Hostname: m.Hostname, MAC: row.MAC, DHCPVendor: m.Vendor, DHCPParams: row.Fingerprint})
		row.OSFamily, row.DeviceType = d.OS, d.Type
	}
	return row
}

// dnsTypes and dnsRcodes name the values of the questions gdpi exports.
var (
	dnsTypes  = map[uint16]string{1: "A", 28: "AAAA"}
	dnsRcodes = []string{"NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED"}
)

func (c *Collector) dnsRow(r *Record, exporter, deviceID string) DNSAnswerRow {
	d := r.DNS
	at := r.ExportTime
	if at.IsZero() {
		at = c.opts.Now()
	}
	qt := dnsTypes[d.QType]
	if qt == "" {
		qt = "TYPE" + strconv.Itoa(int(d.QType))
	}
	rc := "RCODE" + strconv.Itoa(int(d.Rcode))
	if int(d.Rcode) < len(dnsRcodes) {
		rc = dnsRcodes[d.Rcode]
	}
	answers := make([]string, 0, len(d.Answers))
	for _, a := range d.Answers {
		answers = append(answers, ip6(a))
	}
	return DNSAnswerRow{
		TS: stamp(at), DeviceID: deviceID, SessionID: r.SessionID, ClientAddr: ip6(r.Src), ClientPort: r.SrcPort, ServerAddr: ip6(r.Dst),
		Query: d.Query, QType: qt, Rcode: rc, Answers: answers, CNAME: d.CNAME, TTL: d.TTL, Exporter: exporter,
	}
}
