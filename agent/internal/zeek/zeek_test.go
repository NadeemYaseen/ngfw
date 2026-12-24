package zeek

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/gencore/ngfw/agent/internal/telemetry"
)

// The testdata logs are real Zeek 9.0.2 output (upstream's zeek-9.0-core package on Debian 13):
// a capture of curl to plain HTTP, HTTPS and two badssl.com servers, read with
// validate-certs and hash-all-files loaded; weird.log from the same capture with checksums
// checked.

type captureSink struct {
	mu   sync.Mutex
	rows map[string][]string
}

func (s *captureSink) Write(_ context.Context, table string, data []byte, _ int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rows == nil {
		s.rows = map[string][]string{}
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		s.rows[table] = append(s.rows[table], sc.Text())
	}
	return nil
}

func (s *captureSink) Ping(context.Context) error { return nil }

func (s *captureSink) get(table string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.rows[table]...)
}

func setup(t *testing.T, dir string) (*Collector, *telemetry.Pipeline, tables, *captureSink) {
	t.Helper()
	sink := &captureSink{}
	p, err := telemetry.New(telemetry.Options{Sink: sink, DeviceID: "dev-1", Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	c := New(Options{Dir: dir, Logger: slog.New(slog.DiscardHandler), Registerer: prometheus.NewRegistry(), MaxLine: 8192, Poll: 5 * time.Millisecond})
	tb, err := c.tables(p)
	if err != nil {
		t.Fatal(err)
	}
	return c, p, tb, sink
}

func flush(p *telemetry.Pipeline) {
	for _, t := range Tables() {
		p.Flush(context.Background(), t)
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

// rotate copies a testdata log into dir as Zeek names a rotated file, with a modification time.
func rotate(t *testing.T, dir, log, stamp string, mod time.Time) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", log+".log"))
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, log+"."+stamp+".log")
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(p, mod, mod); err != nil {
		t.Fatal(err)
	}
	return p
}

func lines(t *testing.T, log string) int {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", log+".log"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Count(string(b), "\n")
}

func TestCollectRealLogs(t *testing.T) {
	dir := t.TempDir()
	mod := time.Date(2026, 12, 24, 22, 31, 0, 0, time.UTC)
	var paths []string
	for i, l := range Logs {
		paths = append(paths, rotate(t, dir, l.Name, "2026-12-24-22-30-00", mod.Add(time.Duration(i)*time.Second)))
	}
	c, p, tb, sink := setup(t, dir)
	c.scan(tb, "dev-1")
	flush(p)
	for _, l := range Logs {
		if got, want := len(sink.get(l.Table)), lines(t, l.Name); got != want || want == 0 {
			t.Errorf("%s: %d rows, want %d", l.Table, got, want)
		}
	}
	for _, f := range paths {
		if _, err := os.Stat(f); !os.IsNotExist(err) {
			t.Errorf("%s not deleted after reading", f)
		}
	}
	st := c.Status()
	if st.Records["conn"] != uint64(lines(t, "conn")) || len(st.Errors) != 0 || st.LastRecord.IsZero() {
		t.Fatalf("status %+v", st)
	}

	// The mapping, on real lines.
	conn := decode[ConnRow](t, sink.get(TableConn)[0])
	if conn.TS != "2026-12-24T22:29:59.107Z" || conn.UID != "CRJm6Dpgm4mxsXwIg" || conn.SrcAddr != "::ffff:172.17.0.6" || conn.DstAddr != "::ffff:8.8.8.8" ||
		conn.DstPort != 53 || conn.Proto != "udp" || conn.Service != "dns" || conn.ConnState != "SF" || conn.LocalOrig != 1 ||
		conn.OrigPkts != 2 || conn.RespIPBytes != 160 || conn.History != "Dd" || conn.DeviceID != "dev-1" {
		t.Errorf("conn: %+v", conn)
	}
	dns := decode[DNSRow](t, sink.get(TableDNS)[0])
	if dns.Query != "neverssl.com" || dns.QType != "AAAA" || dns.RCode != "NOERROR" || dns.RD != 1 || dns.RA != 1 ||
		len(dns.Answers) != 1 || dns.Answers[0] != "2600:1f14:1b8:2701:bd36:3146:837f:6f81" || len(dns.TTLs) != 1 || dns.TTLs[0] != 266 {
		t.Errorf("dns: %+v", dns)
	}
	http := decode[HTTPRow](t, sink.get(TableHTTP)[1])
	if http.Method != "GET" || http.Host != "example.com" || http.URI != "/nope" || http.StatusCode != 404 || http.StatusMsg != "Not Found" ||
		http.UserAgent != "curl/8.14.1" || http.ResponseBodyLen != 577 || len(http.RespMimeTypes) != 1 || http.RespMimeTypes[0] != "text/html" || http.DstPort != 80 {
		t.Errorf("http: %+v", http)
	}
	var expired SSLRow
	for _, s := range sink.get(TableSSL) {
		if r := decode[SSLRow](t, s); r.ServerName == "expired.badssl.com" {
			expired = r
		}
	}
	if expired.Version != "TLSv12" || expired.ValidationStatus != "certificate has expired" || expired.Established != 1 ||
		expired.NextProtocol != "http/1.1" || len(expired.CertChainFPs) != 3 || expired.DstPort != 443 {
		t.Errorf("ssl: %+v", expired)
	}
	file := decode[FilesRow](t, sink.get(TableFiles)[0])
	if file.FUID != "FmNOnMELHm1k1xMTl" || file.Source != "HTTP" || file.MimeType != "text/html" || file.SeenBytes != 6365 || file.TotalBytes != 6365 ||
		file.SHA256 != "355d228d750694aefa0b52c45a68c7269e6fe9689b0f7d59d8f65c6f742ba252" || len(file.Analyzers) != 3 || file.UID != "ChTrKz2L1E3ljoHtWd" {
		t.Errorf("files: %+v", file)
	}
	note := decode[NoticeRow](t, sink.get(TableNotice)[0])
	if note.Note != "SSL::Invalid_Server_Cert" || !strings.Contains(note.Msg, "certificate has expired") || note.DstAddr != "::ffff:104.154.89.105" ||
		note.DstPort != 443 || note.SuppressFor != 3600 || len(note.Actions) != 1 {
		t.Errorf("notice: %+v", note)
	}
	w := decode[WeirdRow](t, sink.get(TableWeird)[0])
	if w.Name != "bad_UDP_checksum" || w.Source != "UDP" || w.Peer != "zeek" || w.Notice != 0 || w.DstPort != 53 {
		t.Errorf("weird: %+v", w)
	}
}

// A restart in the middle of a file goes on from the cursor; files are read oldest first.
func TestCollectCursorAndOrder(t *testing.T) {
	dir := t.TempDir()
	mod := time.Date(2026, 12, 24, 22, 31, 0, 0, time.UTC)
	older := rotate(t, dir, "conn", "2026-12-24-22-31-00", mod)
	newer := rotate(t, dir, "conn", "2026-12-24-22-30-00", mod.Add(time.Minute)) // name sorts first, written later
	c, p, tb, sink := setup(t, dir)
	// The first file was read to its fifth line when the agent stopped.
	b, _ := os.ReadFile(older)
	off := 0
	for range 5 {
		off += strings.IndexByte(string(b[off:]), '\n') + 1
	}
	c.saveCursor(cursor{File: filepath.Base(older), Offset: int64(off)})
	c.scan(tb, "dev-1")
	flush(p)
	n := lines(t, "conn")
	if got := len(sink.get(TableConn)); got != 2*n-5 {
		t.Fatalf("%d rows, want %d", got, 2*n-5)
	}
	if c.Status().LastFile != filepath.Base(newer) {
		t.Errorf("last file %s, want the newer %s", c.Status().LastFile, filepath.Base(newer))
	}
	// Nothing new: nothing read again.
	c.scan(tb, "dev-1")
	flush(p)
	if got := len(sink.get(TableConn)); got != 2*n-5 {
		t.Fatalf("rescan read again: %d rows", got)
	}
}

// Logs the collector does not keep, broken lines and an over-long line are counted, not stored.
func TestCollectBadInput(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "x509.2026-12-24-22-30-00.log"), []byte(`{"ts":1798151401.0}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	good, _ := os.ReadFile(filepath.Join("testdata", "weird.log"))
	body := `{"ts":"oops"` + "\n" + `{"ts":1798151399.1,"name":"` + strings.Repeat("x", 9000) + `"}` + "\n" + string(good) + strings.TrimSuffix(string(good[:bytes.IndexByte(good, '\n')+1]), "\n")
	if err := os.WriteFile(filepath.Join(dir, "weird.2026-12-24-22-30-00.log"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	c, p, tb, sink := setup(t, dir)
	c.scan(tb, "dev-1")
	flush(p)
	st := c.Status()
	if st.Errors["unknown_log"] != 1 || st.Errors["parse"] != 1 || st.Errors["too_long"] != 1 {
		t.Fatalf("errors %+v", st.Errors)
	}
	// Every real line, and the last one without its newline (rotated files are complete).
	if got, want := len(sink.get(TableWeird)), lines(t, "weird")+1; got != want {
		t.Fatalf("%d weird rows, want %d", got, want)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 || ents[0].Name() != ".cursor" {
		t.Fatalf("left in the directory: %v", ents)
	}
}

// Beyond the backlog bound the oldest files go first, counted.
func TestCollectBacklog(t *testing.T) {
	dir := t.TempDir()
	mod := time.Date(2026, 12, 24, 22, 31, 0, 0, time.UTC)
	for i := range 4 {
		rotate(t, dir, "conn", "2026-12-24-22-3"+string(rune('0'+i))+"-00", mod.Add(time.Duration(i)*time.Minute))
	}
	fi, _ := os.Stat(filepath.Join("testdata", "conn.log"))
	sink := &captureSink{}
	p, _ := telemetry.New(telemetry.Options{Sink: sink, DeviceID: "dev-1", Logger: slog.New(slog.DiscardHandler)})
	c := New(Options{Dir: dir, Logger: slog.New(slog.DiscardHandler), MaxBacklog: 2*fi.Size() + 1})
	tb, _ := c.tables(p)
	c.scan(tb, "dev-1")
	flush(p)
	if st := c.Status(); st.Errors["backlog_dropped"] != 2 || st.LastFile != "conn.2026-12-24-22-33-00.log" {
		t.Fatalf("status %+v", st)
	}
	if got := len(sink.get(TableConn)); got != 2*lines(t, "conn") {
		t.Fatalf("%d rows, want the two newest files", got)
	}
}

// While the store is behind, the collector leaves the files on disk.
func TestCollectBackpressure(t *testing.T) {
	dir := t.TempDir()
	f := rotate(t, dir, "conn", "2026-12-24-22-30-00", time.Now())
	c, _, tb, _ := setup(t, dir)
	n, done := c.read(filepath.Base(f), 0, tb, "dev-1", 0) // every table is "full"
	if n != 0 || done {
		t.Fatalf("read %d bytes, done %t while busy", n, done)
	}
	c.opts.Policy.MemoryLimitRows = 0
	c.scan(tb, "dev-1")
	if _, err := os.Stat(f); !os.IsNotExist(err) {
		t.Fatal("not read once the tables have room")
	}
}

func TestRowAddresses(t *testing.T) {
	r, err := Row("conn", []byte(`{"ts":"2026-12-24T22:29:59.107043Z","uid":"C1","id.orig_h":"2001:db8::5","id.orig_p":5353,"id.resp_h":"ff02::fb","id.resp_p":5353,"proto":"udp"}`), "d", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if c := r.(ConnRow); c.SrcAddr != "2001:db8::5" || c.DstAddr != "ff02::fb" || c.TS != "2026-12-24T22:29:59.107Z" {
		t.Fatalf("%+v", c)
	}
	// A notice without a connection uses src, dst and p.
	r, _ = Row("notice", []byte(`{"ts":1798151401.5,"note":"Scan::Port_Scan","src":"10.0.0.9","dst":"10.0.0.1","p":22}`), "d", time.Now())
	if n := r.(NoticeRow); n.SrcAddr != "::ffff:10.0.0.9" || n.DstAddr != "::ffff:10.0.0.1" || n.DstPort != 22 {
		t.Fatalf("%+v", n)
	}
	if _, err := Row("x509", []byte(`{}`), "d", time.Now()); err == nil {
		t.Fatal("x509 is not stored")
	}
}
