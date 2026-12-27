package eve

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/gencore/ngfw/agent/internal/telemetry"
)

const alertJSON = `{"timestamp":"2026-11-16T09:00:00.123456+0000","flow_id":1234567890,"in_iface":"memif0/0","event_type":"alert","src_ip":"192.168.1.10","src_port":51000,"dest_ip":"203.0.113.9","dest_port":80,"proto":"TCP","app_proto":"http","alert":{"action":"blocked","gid":1,"signature_id":2019401,"rev":3,"signature":"ET POLICY curl User-Agent Outbound","category":"Attempted Information Leak","severity":2,"metadata":{"created_at":["2014_10_15"],"signature_severity":["Minor"],"gencore_ruleset":["et-open"]}},"payload_printable":"GET / HTTP/1.1\r\nUser-Agent: curl/8.0\r\n"}`

const dnsV3JSON = `{"timestamp":"2026-11-16T09:00:01.000000+0000","flow_id":42,"event_type":"dns","src_ip":"192.168.1.10","src_port":5353,"dest_ip":"9.9.9.9","dest_port":53,"proto":"UDP","dns":{"version":3,"type":"response","rcode":"NOERROR","queries":[{"rrname":"example.com","rrtype":"A"}],"answers":[{"rrname":"example.com","rrtype":"A","ttl":300,"rdata":"93.184.216.34"},{"rrname":"example.com","rrtype":"A","ttl":120,"rdata":"93.184.216.35"}]}}`

const dnsV2JSON = `{"timestamp":"2026-11-16T09:00:02.000000+0000","event_type":"dns","src_ip":"2001:db8::10","dest_ip":"2001:db8::53","dns":{"type":"query","rrname":"gencore.io","rrtype":"AAAA"}}`

const tlsJSON = `{"timestamp":"2026-11-16T09:00:03.000000+0000","event_type":"tls","src_ip":"192.168.1.10","src_port":51001,"dest_ip":"1.1.1.1","dest_port":443,"proto":"TCP","tls":{"subject":"CN=one.one.one.one","issuerdn":"C=US, O=DigiCert Inc, CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1","serial":"0F:..","fingerprint":"a1:b2:c3:d4:e5:f6:a7:b8:c9:d0:e1:f2:a3:b4:c5:d6:e7:f8:a9:b0","sni":"one.one.one.one","version":"TLS 1.3","notbefore":"2026-01-01T00:00:00","notafter":"2027-01-01T23:59:59","ja3":{"hash":"771aa51b2d02c06d3a7a4b5cfa0b6c16","string":"..."},"ja4":"t13d1516h2_8daaf6152771_e5627efa2ab1"}}`

const httpJSON = `{"timestamp":"2026-11-16T09:00:04.000000+0000","event_type":"http","src_ip":"192.168.1.10","dest_ip":"203.0.113.9","dest_port":80,"http":{"hostname":"example.org","url":"/index.html?q=1","http_user_agent":"curl/8.0","http_content_type":"text/html","http_method":"GET","status":200,"length":1256}}`

type captureSink struct {
	mu   sync.Mutex
	rows map[string][]string
}

func (s *captureSink) Write(_ context.Context, table string, rows []byte, _ int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rows == nil {
		s.rows = map[string][]string{}
	}
	s.rows[table] = append(s.rows[table], strings.Split(strings.TrimRight(string(rows), "\n"), "\n")...)
	return nil
}
func (s *captureSink) Ping(context.Context) error { return nil }
func (s *captureSink) get(table string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.rows[table]...)
}

func setup(t *testing.T) (*Consumer, *telemetry.Pipeline, *tables, *captureSink) {
	t.Helper()
	sink := &captureSink{}
	p, err := telemetry.New(telemetry.Options{Sink: sink, DeviceID: "dev-1", Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	c := New(Options{Logger: slog.New(slog.DiscardHandler), Registerer: prometheus.NewRegistry(), MaxLine: 4096,
		Now: func() time.Time { return time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC) }})
	tb, err := c.tables(p)
	if err != nil {
		t.Fatal(err)
	}
	return c, p, tb, sink
}

func flushAll(p *telemetry.Pipeline) {
	for _, tbl := range []string{TableAlerts, TableDNS, TableTLS, TableHTTP, TableEmail, TableFiles} {
		p.Flush(context.Background(), tbl)
	}
}

func decode[T any](t *testing.T, s string) T {
	t.Helper()
	var v T
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		t.Fatalf("%v: %s", err, s)
	}
	return v
}

// smtpJSON is a record Suricata 8.0.8 wrote for a captured SMTP session (2026-12-26), with the
// smtp output's custom list (subject, message-id) and addresses changed to documentation ones.
const smtpJSON = `{"timestamp":"2026-12-26T23:52:34.865915+0000","flow_id":616894627151746,"pcap_cnt":21,"event_type":"smtp","src_ip":"192.168.1.20","src_port":40556,"dest_ip":"203.0.113.25","dest_port":25,"proto":"TCP","ip_v":4,"pkt_src":"wire/pcap","tx_id":0,"smtp":{"helo":"ws12.corp.example","mail_from":"<alice@corp.example>","rcpt_to":["<bob@partner.example>","<carol@partner.example>","<dave@corp.example>"]},"email":{"from":"Alice <alice@corp.example>","to":["bob@partner.example","carol@partner.example"],"cc":["dave@corp.example"],"status":"PARSE_DONE","attachment":["q4.pdf"],"subject":"Quarterly figures"}}`

// TestEmailMapping (ADR-0149): the envelope without angle brackets, the headers as written.
func TestEmailMapping(t *testing.T) {
	c, p, tb, sink := setup(t)
	if err := c.Consume(strings.NewReader(smtpJSON+"\n"+`{"event_type":"smtp"}`+"\n"), tb, "dev-1"); err != nil {
		t.Fatal(err)
	}
	flushAll(p)
	rows := sink.get(TableEmail)
	if len(rows) != 1 {
		t.Fatalf("email rows = %d (a record without smtp or email is not one)", len(rows))
	}
	e := decode[EmailRow](t, rows[0])
	if e.TS != "2026-12-26T23:52:34.865Z" || e.FlowID != 616894627151746 || e.SrcAddr != "::ffff:192.168.1.20" || e.DstAddr != "::ffff:203.0.113.25" || e.DstPort != 25 {
		t.Errorf("addressing = %+v", e)
	}
	if e.Helo != "ws12.corp.example" || e.MailFrom != "alice@corp.example" || !slices.Equal(e.RcptTo, []string{"bob@partner.example", "carol@partner.example", "dave@corp.example"}) {
		t.Errorf("envelope = %+v", e)
	}
	if e.HdrFrom != "Alice <alice@corp.example>" || len(e.HdrTo) != 2 || !slices.Equal(e.HdrCc, []string{"dave@corp.example"}) ||
		e.Subject != "Quarterly figures" || !slices.Equal(e.Attachments, []string{"q4.pdf"}) || e.Status != "PARSE_DONE" || e.MessageID != "" {
		t.Errorf("headers = %+v", e)
	}
	if got := testutil.ToFloat64(c.mLines.WithLabelValues("smtp")); got != 1 {
		t.Errorf("events{smtp} = %v", got)
	}
}

func TestMapping(t *testing.T) {
	c, p, tb, sink := setup(t)
	long := `{"event_type":"alert","x":"` + strings.Repeat("a", 5000) + `"}`
	input := strings.Join([]string{alertJSON, dnsV3JSON, dnsV2JSON, tlsJSON, httpJSON,
		`{"event_type":"flow","flow_id":1}`, `{"event_type":"stats"}`, `not json`, long, alertJSON}, "\n") + "\n"
	if err := c.Consume(strings.NewReader(input), tb, "dev-1"); err != nil {
		t.Fatal(err)
	}
	flushAll(p)

	alerts := sink.get(TableAlerts)
	if len(alerts) != 2 {
		t.Fatalf("alerts = %d", len(alerts))
	}
	a := decode[AlertRow](t, alerts[0])
	if a.TS != "2026-11-16T09:00:00.123Z" || a.FlowID != 1234567890 || a.SID != 2019401 || a.GID != 1 || a.Rev != 3 || a.Severity != 2 || a.Action != "blocked" {
		t.Fatalf("alert = %+v", a)
	}
	if a.SrcAddr != "::ffff:192.168.1.10" || a.DstPort != 80 || a.Proto != "TCP" || a.AppProto != "http" || a.Ruleset != "et-open" || a.DeviceID != "dev-1" {
		t.Fatalf("alert addressing = %+v", a)
	}
	if a.Metadata["signature_severity"] != "Minor" || !strings.Contains(a.PayloadPrintable, "curl/8.0") || !strings.Contains(a.Raw, `"signature_id":2019401`) {
		t.Fatalf("alert detail = %+v", a)
	}

	dns := sink.get(TableDNS)
	if len(dns) != 2 {
		t.Fatalf("dns rows = %d", len(dns))
	}
	d3 := decode[DNSRow](t, dns[0])
	if d3.Query != "example.com" || d3.QType != "A" || d3.RCode != "NOERROR" || len(d3.Answers) != 2 || d3.TTL != 120 {
		t.Fatalf("dns v3 = %+v", d3)
	}
	d2 := decode[DNSRow](t, dns[1])
	if d2.Query != "gencore.io" || d2.QType != "AAAA" || d2.SrcAddr != "2001:db8::10" || d2.Answers == nil {
		t.Fatalf("dns v2 = %+v", d2)
	}

	tl := decode[TLSRow](t, sink.get(TableTLS)[0])
	if tl.SNI != "one.one.one.one" || tl.Version != "TLS 1.3" || tl.JA3 != "771aa51b2d02c06d3a7a4b5cfa0b6c16" || !strings.HasPrefix(tl.JA4, "t13d") {
		t.Fatalf("tls = %+v", tl)
	}
	if tl.CertFingerprint != "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0" || tl.CertNotAfter != "2027-01-01T23:59:59Z" || tl.CertIssuer == "" || tl.Risks == nil {
		t.Fatalf("tls cert = %+v", tl)
	}

	h := decode[HTTPRow](t, sink.get(TableHTTP)[0])
	if h.Host != "example.org" || h.URL != "/index.html?q=1" || h.Method != "GET" || h.Status != 200 || h.BytesResp != 1256 || h.UserAgent != "curl/8.0" {
		t.Fatalf("http = %+v", h)
	}

	for typ, want := range map[string]float64{"alert": 2, "dns": 2, "tls": 1, "http": 1, "other": 2} {
		if got := testutil.ToFloat64(c.mLines.WithLabelValues(typ)); got != want {
			t.Errorf("events{%s} = %v, want %v", typ, got, want)
		}
	}
	if testutil.ToFloat64(c.mErrors.WithLabelValues("parse")) != 1 || testutil.ToFloat64(c.mErrors.WithLabelValues("too_long")) != 1 {
		t.Fatal("error counters")
	}
	// The alert hook sees every alert record.
	var sids []uint32
	c.opts.OnAlert = func(ev *Event) { sids = append(sids, ev.Alert.SignatureID) }
	if err := c.Consume(strings.NewReader(alertJSON+"\n"+dnsV3JSON+"\n"), tb, "dev-1"); err != nil {
		t.Fatal(err)
	}
	if len(sids) != 1 || sids[0] != 2019401 {
		t.Fatalf("alert hook = %v", sids)
	}
}

func TestHelpers(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if got := ts("garbage", now); got != "2026-01-01T00:00:00.000Z" {
		t.Fatalf("fallback ts = %s", got)
	}
	if got := ts("2026-11-16T09:00:00.5+0100", now); got != "2026-11-16T08:00:00.500Z" {
		t.Fatalf("offset ts = %s", got)
	}
	if ip6("bogus") != "::" || ip6("10.0.0.1") != "::ffff:10.0.0.1" {
		t.Fatal("ip6")
	}
	if fingerprint("zz") != strings.Repeat("0", 40) {
		t.Fatal("fingerprint fallback")
	}
	if certTime("") != "1970-01-01T00:00:00Z" {
		t.Fatal("certTime empty")
	}
	if got := clip("héllo", 2); got != "h" {
		t.Fatalf("clip must not split runes: %q", got)
	}
	big := map[string][]string{}
	for i := 0; i < 100; i++ {
		big[strings.Repeat("k", i+1)] = []string{"v"}
	}
	if len(flattenMetadata(big)) != maxMetaPairs {
		t.Fatal("metadata cap")
	}
}

func TestUnixSocketConsumer(t *testing.T) {
	sink := &captureSink{}
	p, err := telemetry.New(telemetry.Options{Sink: sink, DeviceID: "dev-1", Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("", "eve") // short path: unix socket names are limited to ~108 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "eve.sock")
	// A stale socket file from a crashed run must not prevent startup.
	if l, err := net.Listen("unix", sock); err == nil {
		l.(*net.UnixListener).SetUnlinkOnClose(false)
		_ = l.Close()
	}
	c := New(Options{Socket: sock, Logger: slog.New(slog.DiscardHandler), Registerer: prometheus.NewRegistry(), MaxConns: 1,
		AlertPolicy: telemetry.Policy{MaxRows: 1, FlushEvery: 20 * time.Millisecond}})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = c.Run(ctx, p); close(done) }()
	go func() { _ = p.Run(ctx) }()

	var conn net.Conn
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if conn, err = net.Dial("unix", sock); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if conn == nil {
		t.Fatalf("dial: %v", err)
	}
	if fi, err := os.Stat(sock); err != nil || fi.Mode().Perm() != 0o660 {
		t.Fatalf("socket mode = %v %v", fi.Mode(), err)
	}
	// Second connection exceeds MaxConns and is closed.
	time.Sleep(50 * time.Millisecond)
	if c2, err := net.Dial("unix", sock); err == nil {
		buf := make([]byte, 1)
		_ = c2.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := c2.Read(buf); err == nil {
			t.Fatal("over-limit connection not closed")
		}
		_ = c2.Close()
	}
	// Write a record split across two writes.
	_, _ = conn.Write([]byte(alertJSON[:100]))
	time.Sleep(10 * time.Millisecond)
	_, _ = conn.Write([]byte(alertJSON[100:] + "\n"))
	for len(sink.get(TableAlerts)) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if len(sink.get(TableAlerts)) != 1 {
		t.Fatalf("alerts over socket = %d", len(sink.get(TableAlerts)))
	}
	if testutil.ToFloat64(c.mErrors.WithLabelValues("conn_limit")) != 1 {
		t.Fatal("conn_limit not counted")
	}
	_ = conn.Close()
	cancel()
	<-done
	if _, err := os.Stat(sock); !os.IsNotExist(err) {
		t.Fatalf("socket not removed on shutdown: %v", err)
	}
}

func FuzzHandle(f *testing.F) {
	for _, s := range []string{alertJSON, dnsV3JSON, dnsV2JSON, tlsJSON, httpJSON, smtpJSON, `{}`, `{"event_type":"dns","dns":{}}`} {
		f.Add([]byte(s))
	}
	c := New(Options{Logger: slog.New(slog.DiscardHandler)})
	sink := &captureSink{}
	p, _ := telemetry.New(telemetry.Options{Sink: sink, Logger: slog.New(slog.DiscardHandler)})
	tb, _ := c.tables(p)
	f.Fuzz(func(t *testing.T, data []byte) {
		c.handle(data, tb, "dev") // must never panic
	})
}

// Suricata 8.0.8's fileinfo records of an HTTP download and an SMTP attachment (captured
// 2026-12-27, addresses changed): the source is the sender.
const (
	fileHTTPJSON = `{"timestamp":"2026-12-27T00:49:05.823890+0000","flow_id":424669263331375,"pcap_cnt":11,"event_type":"fileinfo","src_ip":"203.0.113.80","src_port":80,"dest_ip":"192.168.1.20","dest_port":48002,"proto":"TCP","ip_v":4,"pkt_src":"wire/pcap","http":{"hostname":"files.example","url":"/report.pdf","http_user_agent":"test","http_content_type":"application/pdf","http_method":"GET","protocol":"HTTP/1.1","status":200,"length":31},"app_proto":"http","fileinfo":{"filename":"/report.pdf","magic":"PDF document, version 1.4","gaps":false,"state":"CLOSED","sha256":"360f7d69ec96e0d588db7c9d877dbdb6dd71b7f922ada0027a8eabf19476b285","stored":false,"size":31,"tx_id":0}}`
	fileSMTPJSON = `{"timestamp":"2026-12-26T23:52:34.865915+0000","flow_id":616893023095572,"pcap_cnt":21,"event_type":"fileinfo","src_ip":"192.168.1.20","src_port":40556,"dest_ip":"203.0.113.25","dest_port":25,"proto":"TCP","ip_v":4,"pkt_src":"wire/pcap","smtp":{"helo":"ws12.corp.example","mail_from":"<alice@corp.example>","rcpt_to":["<bob@partner.example>"]},"email":{"from":"Alice <alice@corp.example>","status":"PARSE_DONE","attachment":["q4.pdf"]},"app_proto":"smtp","fileinfo":{"filename":"q4.pdf","magic":"PDF document, version 1.4","gaps":true,"state":"TRUNCATED","sha256":"D663640088750CF16276D623C2588D7233F2B84B45F4B2E20832F47B16AA5618","stored":false,"size":13,"tx_id":0}}`
)

func TestFileMapping(t *testing.T) {
	c, p, tb, sink := setup(t)
	bad := `{"event_type":"fileinfo","src_ip":"192.168.1.20","dest_ip":"203.0.113.25","fileinfo":{"filename":"x","sha256":"not-a-hash"}}`
	in := strings.Join([]string{fileHTTPJSON, fileSMTPJSON, bad, `{"event_type":"fileinfo"}`}, "\n") + "\n"
	if err := c.Consume(strings.NewReader(in), tb, "dev-1"); err != nil {
		t.Fatal(err)
	}
	flushAll(p)
	rows := sink.get(TableFiles)
	if len(rows) != 3 {
		t.Fatalf("file rows = %d (a record without fileinfo is not one)", len(rows))
	}
	h := decode[FileRow](t, rows[0])
	if h.TS != "2026-12-27T00:49:05.823Z" || h.SrcAddr != "::ffff:203.0.113.80" || h.SrcPort != 80 || h.DstAddr != "::ffff:192.168.1.20" || h.Proto != "TCP" || h.AppProto != "http" {
		t.Errorf("addressing = %+v", h)
	}
	if h.Filename != "/report.pdf" || h.Magic != "PDF document, version 1.4" || h.Size != 31 || h.State != "CLOSED" || h.Gaps != 0 ||
		h.SHA256 != "360f7d69ec96e0d588db7c9d877dbdb6dd71b7f922ada0027a8eabf19476b285" ||
		h.Host != "files.example" || h.URL != "/report.pdf" || h.ContentType != "application/pdf" || h.MailFrom != "" {
		t.Errorf("HTTP file = %+v", h)
	}
	m := decode[FileRow](t, rows[1])
	if m.AppProto != "smtp" || m.MailFrom != "alice@corp.example" || m.Filename != "q4.pdf" || m.State != "TRUNCATED" || m.Gaps != 1 ||
		m.SHA256 != "d663640088750cf16276d623c2588d7233f2b84b45f4b2e20832f47b16aa5618" || m.Host != "" {
		t.Errorf("SMTP file = %+v", m)
	}
	if b := decode[FileRow](t, rows[2]); b.SHA256 != "" || b.Filename != "x" {
		t.Errorf("a malformed hash is dropped: %+v", b)
	}
	if got := testutil.ToFloat64(c.mLines.WithLabelValues("fileinfo")); got != 3 {
		t.Errorf("events{fileinfo} = %v", got)
	}
}
