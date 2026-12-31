// Package eve consumes Suricata EVE JSON (IDS-05) and writes ids_alerts, dns_events, tls_events
// and http_events through the telemetry pipeline (AGT-05).
//
// Suricata is configured with `eve-log: filetype: unix_stream, filename: <socket>`; it connects
// to the socket this package listens on and writes one JSON object per line. The consumer never
// blocks Suricata: rows are pushed to non-blocking batchers whose memory/disk policies decide
// what is dropped under pressure (ADR-0010). Session ids and zones are filled later by the
// correlation engine (TEL-06), which joins on Suricata's flow_id and the 5-tuple.
package eve

import (
	"encoding/json"
	"net/netip"
	"sort"
	"strings"
	"time"
)

// Event is the subset of an EVE record the mapper reads.
type Event struct {
	Timestamp        string          `json:"timestamp"`
	FlowID           uint64          `json:"flow_id"`
	EventType        string          `json:"event_type"`
	SrcIP            string          `json:"src_ip"`
	SrcPort          uint16          `json:"src_port"`
	DestIP           string          `json:"dest_ip"`
	DestPort         uint16          `json:"dest_port"`
	Proto            string          `json:"proto"`
	AppProto         string          `json:"app_proto"`
	PayloadPrintable string          `json:"payload_printable"`
	Alert            *Alert          `json:"alert"`
	DNS              *DNS            `json:"dns"`
	TLS              *TLS            `json:"tls"`
	HTTP             *HTTP           `json:"http"`
	SMTP             *SMTP           `json:"smtp"`
	Email            *Email          `json:"email"`
	FileInfo         *FileInfo       `json:"fileinfo"`
	Metadata         json.RawMessage `json:"metadata"`
	// InIface is the capture interface; TLSCopyIf for TLS inspection's decrypted copy.
	InIface string `json:"in_iface"`
	// Decrypted is set by the consumer on an event of the decrypted copy (ADR-0182).
	Decrypted bool `json:"-"`
}

// FileInfo is eve.fileinfo, one file Suricata tracked (field names as Suricata 8.0.8 writes them,
// checked on captured HTTP and SMTP transfers 2026-12-27). The record's source is the sender.
type FileInfo struct {
	Filename string `json:"filename"`
	Magic    string `json:"magic"`
	Gaps     bool   `json:"gaps"`
	State    string `json:"state"`
	SHA256   string `json:"sha256"`
	Size     uint64 `json:"size"`
}

// SMTP is eve.smtp: the envelope (field names as Suricata 8.0.8 writes them, checked on a
// captured session 2026-12-26).
type SMTP struct {
	Helo     string   `json:"helo"`
	MailFrom string   `json:"mail_from"`
	RcptTo   []string `json:"rcpt_to"`
}

// Email is eve.email: the message headers Suricata's MIME parser read. Subject and
// Message-ID need the smtp output's custom list (render.Suricata).
type Email struct {
	From       string   `json:"from"`
	To         []string `json:"to"`
	Cc         []string `json:"cc"`
	Subject    string   `json:"subject"`
	MessageID  string   `json:"message_id"`
	Status     string   `json:"status"`
	Attachment []string `json:"attachment"`
}

// Alert is eve.alert.
type Alert struct {
	Action      string              `json:"action"` // allowed | blocked
	GID         uint32              `json:"gid"`
	SignatureID uint32              `json:"signature_id"`
	Rev         uint32              `json:"rev"`
	Signature   string              `json:"signature"`
	Category    string              `json:"category"`
	Severity    uint8               `json:"severity"`
	Metadata    map[string][]string `json:"metadata"`
	Source      string              `json:"ruleset"` // set by Gencore rule packaging (IDS-06), optional
}

// DNS covers EVE DNS v2 (rrname at top level) and v3 (queries[] / answers[]) records.
type DNS struct {
	Version int         `json:"version"`
	Type    string      `json:"type"` // query/answer (v2), request/response (v3)
	RRName  string      `json:"rrname"`
	RRType  string      `json:"rrtype"`
	RCode   string      `json:"rcode"`
	TTL     uint32      `json:"ttl"`
	RData   string      `json:"rdata"`
	Queries []DNSRecord `json:"queries"`
	Answers []DNSRecord `json:"answers"`
}

// DNSRecord is one query or answer.
type DNSRecord struct {
	RRName string `json:"rrname"`
	RRType string `json:"rrtype"`
	TTL    uint32 `json:"ttl"`
	RData  string `json:"rdata"`
}

// TLS is eve.tls.
type TLS struct {
	Subject     string   `json:"subject"`
	IssuerDN    string   `json:"issuerdn"`
	Fingerprint string   `json:"fingerprint"` // sha1, colon separated
	SNI         string   `json:"sni"`
	Version     string   `json:"version"`
	NotBefore   string   `json:"notbefore"`
	NotAfter    string   `json:"notafter"`
	JA3         *JAHash  `json:"ja3"`
	JA3S        *JAHash  `json:"ja3s"`
	JA4         string   `json:"ja4"`
	JA4S        string   `json:"ja4s"`
	Cipher      string   `json:"cipher_suite"`
	Risks       []string `json:"risks"`
}

// JAHash is eve.tls.ja3 / ja3s.
type JAHash struct {
	Hash string `json:"hash"`
}

// HTTP is eve.http.
type HTTP struct {
	Hostname    string `json:"hostname"`
	URL         string `json:"url"`
	UserAgent   string `json:"http_user_agent"`
	ContentType string `json:"http_content_type"`
	Method      string `json:"http_method"`
	Status      uint16 `json:"status"`
	Length      uint64 `json:"length"`
}

// AlertRow mirrors gencore.ids_alerts.
type AlertRow struct {
	TS               string            `json:"ts"`
	DeviceID         string            `json:"device_id"`
	SessionID        uint64            `json:"session_id"`
	FlowID           uint64            `json:"flow_id"`
	InZone           string            `json:"in_zone"`
	OutZone          string            `json:"out_zone"`
	SrcAddr          string            `json:"src_addr"`
	DstAddr          string            `json:"dst_addr"`
	SrcPort          uint16            `json:"src_port"`
	DstPort          uint16            `json:"dst_port"`
	Proto            string            `json:"proto"`
	AppProto         string            `json:"app_proto"`
	SID              uint32            `json:"sid"`
	GID              uint32            `json:"gid"`
	Rev              uint32            `json:"rev"`
	Signature        string            `json:"signature"`
	Category         string            `json:"category"`
	Severity         uint8             `json:"severity"`
	Action           string            `json:"action"`
	Ruleset          string            `json:"ruleset"`
	Metadata         map[string]string `json:"metadata"`
	PayloadPrintable string            `json:"payload_printable"`
	Raw              string            `json:"raw"`
}

// DNSRow mirrors gencore.dns_events.
type DNSRow struct {
	TS         string   `json:"ts"`
	DeviceID   string   `json:"device_id"`
	SessionID  uint64   `json:"session_id"`
	SrcAddr    string   `json:"src_addr"`
	DstAddr    string   `json:"dst_addr"`
	ClientUser string   `json:"client_user"`
	Query      string   `json:"query"`
	QType      string   `json:"qtype"`
	RCode      string   `json:"rcode"`
	Answers    []string `json:"answers"`
	TTL        uint32   `json:"ttl"`
	Blocked    uint8    `json:"blocked"`
	BlockList  string   `json:"block_list"`
}

// TLSRow mirrors gencore.tls_events.
type TLSRow struct {
	TS              string   `json:"ts"`
	DeviceID        string   `json:"device_id"`
	SessionID       uint64   `json:"session_id"`
	SrcAddr         string   `json:"src_addr"`
	DstAddr         string   `json:"dst_addr"`
	DstPort         uint16   `json:"dst_port"`
	SNI             string   `json:"sni"`
	Version         string   `json:"version"`
	Cipher          string   `json:"cipher"`
	JA4             string   `json:"ja4"`
	JA4S            string   `json:"ja4s"`
	JA3             string   `json:"ja3"`
	CertSubject     string   `json:"cert_subject"`
	CertIssuer      string   `json:"cert_issuer"`
	CertFingerprint string   `json:"cert_fingerprint"`
	CertNotBefore   string   `json:"cert_not_before"`
	CertNotAfter    string   `json:"cert_not_after"`
	Risks           []string `json:"risks"`
}

// HTTPRow mirrors gencore.http_events.
type HTTPRow struct {
	TS          string `json:"ts"`
	DeviceID    string `json:"device_id"`
	SessionID   uint64 `json:"session_id"`
	SrcAddr     string `json:"src_addr"`
	DstAddr     string `json:"dst_addr"`
	DstPort     uint16 `json:"dst_port"`
	Host        string `json:"host"`
	URL         string `json:"url"`
	Method      string `json:"method"`
	Status      uint16 `json:"status"`
	UserAgent   string `json:"user_agent"`
	ContentType string `json:"content_type"`
	BytesReq    uint64 `json:"bytes_req"`
	BytesResp   uint64 `json:"bytes_resp"`
	Category    string `json:"category"`
	Blocked     uint8  `json:"blocked"`
}

// EmailRow mirrors gencore.email_events (migration 017, ADR-0149).
type EmailRow struct {
	TS          string   `json:"ts"`
	DeviceID    string   `json:"device_id"`
	SessionID   uint64   `json:"session_id"`
	FlowID      uint64   `json:"flow_id"`
	SrcAddr     string   `json:"src_addr"`
	SrcPort     uint16   `json:"src_port"`
	DstAddr     string   `json:"dst_addr"`
	DstPort     uint16   `json:"dst_port"`
	Helo        string   `json:"helo"`
	MailFrom    string   `json:"mail_from"`
	RcptTo      []string `json:"rcpt_to"`
	HdrFrom     string   `json:"hdr_from"`
	HdrTo       []string `json:"hdr_to"`
	HdrCc       []string `json:"hdr_cc"`
	Subject     string   `json:"subject"`
	MessageID   string   `json:"message_id"`
	Attachments []string `json:"attachments"`
	Status      string   `json:"status"`
}

// maxAddrs bounds the recipients and attachments kept per message.
const maxAddrs = 100

func emailRow(ev *Event, device string, now time.Time) EmailRow {
	r := EmailRow{
		TS: ts(ev.Timestamp, now), DeviceID: device, FlowID: ev.FlowID, SrcAddr: ip6(ev.SrcIP), SrcPort: ev.SrcPort, DstAddr: ip6(ev.DestIP), DstPort: ev.DestPort,
		RcptTo: []string{}, HdrTo: []string{}, HdrCc: []string{}, Attachments: []string{},
	}
	if s := ev.SMTP; s != nil {
		r.Helo, r.MailFrom = clip(s.Helo, 255), clip(envelope(s.MailFrom), 320)
		r.RcptTo = clipList(s.RcptTo, envelope)
	}
	if e := ev.Email; e != nil {
		r.HdrFrom, r.Subject, r.MessageID, r.Status = clip(e.From, maxString), clip(e.Subject, maxString), clip(e.MessageID, 255), clip(e.Status, 32)
		r.HdrTo, r.HdrCc, r.Attachments = clipList(e.To, nil), clipList(e.Cc, nil), clipList(e.Attachment, nil)
	}
	return r
}

// FileRow mirrors gencore.file_events (migration 018, ADR-0150).
type FileRow struct {
	TS          string `json:"ts"`
	DeviceID    string `json:"device_id"`
	SessionID   uint64 `json:"session_id"`
	FlowID      uint64 `json:"flow_id"`
	SrcAddr     string `json:"src_addr"`
	SrcPort     uint16 `json:"src_port"`
	DstAddr     string `json:"dst_addr"`
	DstPort     uint16 `json:"dst_port"`
	Proto       string `json:"proto"`
	AppProto    string `json:"app_proto"`
	Filename    string `json:"filename"`
	Magic       string `json:"magic"`
	Size        uint64 `json:"size"`
	State       string `json:"state"`
	Gaps        uint8  `json:"gaps"`
	SHA256      string `json:"sha256"`
	Host        string `json:"host"`
	URL         string `json:"url"`
	ContentType string `json:"content_type"`
	MailFrom    string `json:"mail_from"`
}

func fileRow(ev *Event, device string, now time.Time) FileRow {
	f := ev.FileInfo
	r := FileRow{
		TS: ts(ev.Timestamp, now), DeviceID: device, FlowID: ev.FlowID, SrcAddr: ip6(ev.SrcIP), SrcPort: ev.SrcPort, DstAddr: ip6(ev.DestIP), DstPort: ev.DestPort,
		Proto: clip(ev.Proto, 16), AppProto: clip(ev.AppProto, 32),
		Filename: clip(f.Filename, maxString), Magic: clip(f.Magic, 255), Size: f.Size, State: clip(f.State, 32), SHA256: sha256Hex(f.SHA256),
	}
	if f.Gaps {
		r.Gaps = 1
	}
	if h := ev.HTTP; h != nil {
		r.Host, r.URL, r.ContentType = clip(h.Hostname, 255), clip(h.URL, maxString), clip(h.ContentType, 255)
	}
	if s := ev.SMTP; s != nil {
		r.MailFrom = clip(envelope(s.MailFrom), 320)
	}
	return r
}

// sha256Hex keeps a hash only when it is one: 64 hex digits, lower case (the column is a
// FixedString(64)).
func sha256Hex(s string) string {
	s = strings.ToLower(s)
	if len(s) != 64 || strings.Trim(s, "0123456789abcdef") != "" {
		return ""
	}
	return s
}

// envelope strips the angle brackets of an SMTP path ("<a@b>").
func envelope(s string) string {
	return strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(s), "<"), ">")
}

func clipList(in []string, fn func(string) string) []string {
	out := make([]string, 0, min(len(in), maxAddrs))
	for _, s := range in {
		if len(out) == maxAddrs {
			break
		}
		if fn != nil {
			s = fn(s)
		}
		out = append(out, clip(s, 320))
	}
	return out
}

// Limits applied while mapping, so a hostile payload cannot inflate rows.
const (
	maxRaw       = 64 << 10
	maxPayload   = 16 << 10
	maxURL       = 8 << 10
	maxString    = 1024
	maxAnswers   = 32
	maxMetaPairs = 64
)

// suricataTime is EVE's timestamp layout ("2026-11-16T09:00:00.123456+0000").
const suricataTime = "2006-01-02T15:04:05.999999-0700"

// ts converts an EVE timestamp to the RFC 3339 millisecond form used by the other tables; an
// unparsable value falls back to now so the row is not lost.
func ts(s string, now time.Time) string {
	t, err := time.Parse(suricataTime, s)
	if err != nil {
		if t, err = time.Parse(time.RFC3339Nano, s); err != nil {
			t = now
		}
	}
	return t.UTC().Format("2006-01-02T15:04:05.000Z07:00")
}

// certTime converts EVE notbefore/notafter ("2024-01-01T00:00:00") to DateTime text.
func certTime(s string) string {
	if s == "" {
		return "1970-01-01T00:00:00Z"
	}
	for _, layout := range []string{"2006-01-02T15:04:05", time.RFC3339} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC().Format(time.RFC3339)
		}
	}
	return "1970-01-01T00:00:00Z"
}

// ip6 renders an address for an IPv6 column (IPv4 mapped); invalid → "::".
func ip6(s string) string {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return "::"
	}
	if a.Is4() {
		return netip.AddrFrom16(a.As16()).String()
	}
	return a.Unmap().String()
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	// keep valid UTF-8 by cutting at a rune boundary
	for n > 0 && n < len(s) && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}

// fingerprint normalises a colon-separated SHA-1 into 40 lowercase hex characters, or "".
func fingerprint(s string) string {
	h := strings.ToLower(strings.ReplaceAll(s, ":", ""))
	if len(h) != 40 {
		return strings.Repeat("0", 40)
	}
	for _, c := range h {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return strings.Repeat("0", 40)
		}
	}
	return h
}

func flattenMetadata(m map[string][]string) map[string]string {
	out := map[string]string{}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for i, k := range keys {
		if i >= maxMetaPairs {
			break
		}
		out[clip(k, 64)] = clip(strings.Join(m[k], ","), maxString)
	}
	return out
}

func alertRow(ev *Event, raw []byte, device string, now time.Time) AlertRow {
	a := ev.Alert
	action := "allowed"
	if a.Action == "blocked" && !ev.Decrypted {
		action = "blocked" // a drop rule on the decrypted copy dropped only the copy (ADR-0182)
	}
	r := AlertRow{
		TS: ts(ev.Timestamp, now), DeviceID: device, FlowID: ev.FlowID,
		SrcAddr: ip6(ev.SrcIP), DstAddr: ip6(ev.DestIP), SrcPort: ev.SrcPort, DstPort: ev.DestPort,
		Proto: clip(ev.Proto, 16), AppProto: clip(ev.AppProto, 32),
		SID: a.SignatureID, GID: a.GID, Rev: a.Rev, Signature: clip(a.Signature, maxString), Category: clip(a.Category, 128),
		Severity: a.Severity, Action: action, Ruleset: clip(a.Source, 64), Metadata: flattenMetadata(a.Metadata),
		PayloadPrintable: clip(ev.PayloadPrintable, maxPayload), Raw: clip(string(raw), maxRaw),
	}
	if r.Ruleset == "" {
		r.Ruleset = rulesetFromMetadata(a.Metadata)
	}
	if ev.Decrypted && len(r.Metadata) < maxMetaPairs {
		r.Metadata["gencore_source"] = "tls-inspection"
	}
	return r
}

// rulesetFromMetadata guesses the ruleset from conventional metadata keys (ET rules carry none,
// Gencore packaging adds gencore_ruleset).
func rulesetFromMetadata(m map[string][]string) string {
	if v := m["gencore_ruleset"]; len(v) > 0 {
		return clip(v[0], 64)
	}
	return ""
}

// dnsRows emits one row per query for v3 records and one per record for v2 records. Requests
// without answers are recorded too (blocked/NXDOMAIN analysis needs them).
func dnsRows(ev *Event, device string, now time.Time) []DNSRow {
	d := ev.DNS
	base := DNSRow{TS: ts(ev.Timestamp, now), DeviceID: device, SrcAddr: ip6(ev.SrcIP), DstAddr: ip6(ev.DestIP), RCode: clip(d.RCode, 16), Answers: []string{}}
	var answers []string
	var minTTL uint32
	for _, a := range d.Answers {
		if len(answers) >= maxAnswers {
			break
		}
		if a.RData != "" {
			answers = append(answers, clip(a.RData, 255))
		}
		if a.TTL > 0 && (minTTL == 0 || a.TTL < minTTL) {
			minTTL = a.TTL
		}
	}
	if d.RData != "" && len(answers) < maxAnswers {
		answers = append(answers, clip(d.RData, 255))
	}
	if minTTL == 0 {
		minTTL = d.TTL
	}
	if answers != nil {
		base.Answers = answers
	}
	base.TTL = minTTL
	if len(d.Queries) > 0 {
		out := make([]DNSRow, 0, len(d.Queries))
		for _, q := range d.Queries {
			r := base
			r.Query, r.QType = clip(q.RRName, 255), clip(q.RRType, 16)
			out = append(out, r)
		}
		return out
	}
	if d.RRName == "" {
		return nil
	}
	base.Query, base.QType = clip(d.RRName, 255), clip(d.RRType, 16)
	return []DNSRow{base}
}

func tlsRow(ev *Event, device string, now time.Time) TLSRow {
	t := ev.TLS
	r := TLSRow{
		TS: ts(ev.Timestamp, now), DeviceID: device, SrcAddr: ip6(ev.SrcIP), DstAddr: ip6(ev.DestIP), DstPort: ev.DestPort,
		SNI: clip(t.SNI, 255), Version: clip(t.Version, 16), Cipher: clip(t.Cipher, 64), JA4: clip(t.JA4, 64), JA4S: clip(t.JA4S, 64),
		CertSubject: clip(t.Subject, maxString), CertIssuer: clip(t.IssuerDN, maxString), CertFingerprint: fingerprint(t.Fingerprint),
		CertNotBefore: certTime(t.NotBefore), CertNotAfter: certTime(t.NotAfter), Risks: []string{},
	}
	if t.JA3 != nil {
		r.JA3 = clip(t.JA3.Hash, 32)
	}
	if len(t.Risks) > 0 {
		r.Risks = t.Risks
	}
	return r
}

func httpRow(ev *Event, device string, now time.Time) HTTPRow {
	h := ev.HTTP
	return HTTPRow{
		TS: ts(ev.Timestamp, now), DeviceID: device, SrcAddr: ip6(ev.SrcIP), DstAddr: ip6(ev.DestIP), DstPort: ev.DestPort,
		Host: clip(h.Hostname, 255), URL: clip(h.URL, maxURL), Method: clip(h.Method, 16), Status: h.Status,
		UserAgent: clip(h.UserAgent, maxString), ContentType: clip(h.ContentType, 128), BytesResp: h.Length,
	}
}
