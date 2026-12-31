package eve

import (
	"strings"
	"testing"
)

// Records of the decrypted copy as Suricata 8.0.8 wrote them in TestLiveTLSCopySuricata
// (ADR-0182), shortened: an IPS drop alert with its http object, the http record, and the file.
const (
	copyAlertJSON = `{"timestamp":"2026-12-31T17:12:13.259569+0000","flow_id":1677572593763020,"in_iface":"gc-tlscopy","event_type":"alert","src_ip":"10.0.1.10","src_port":40001,"dest_ip":"203.0.113.7","dest_port":80,"proto":"TCP","ip_v":4,"pkt_src":"wire/pcap","tx_id":1,"alert":{"action":"blocked","gid":1,"signature_id":9018203,"rev":1,"signature":"gencore copy drop","category":"","severity":3},"http":{"hostname":"shop.example","url":"/gencore-copy-drop?token=secret","http_user_agent":"gencore-live","http_method":"GET","status":200,"length":7},"payload_printable":"GET /gencore-copy-drop?token=secret HTTP/1.1","app_proto":"http"}`
	copyHTTPJSON  = `{"timestamp":"2026-12-31T17:12:13.259557+0000","flow_id":1677572593763020,"in_iface":"gc-tlscopy","event_type":"http","src_ip":"10.0.1.10","src_port":40001,"dest_ip":"203.0.113.7","dest_port":80,"proto":"TCP","tx_id":0,"http":{"hostname":"shop.example","url":"/gencore-copy-test?q=1","http_method":"GET","status":200,"length":32}}`
	copyFileJSON  = `{"timestamp":"2026-12-31T17:12:13.259557+0000","flow_id":1677572593763020,"in_iface":"gc-tlscopy","event_type":"fileinfo","src_ip":"203.0.113.7","src_port":80,"dest_ip":"10.0.1.10","dest_port":40001,"proto":"TCP","http":{"hostname":"shop.example","url":"/private/report.pdf?user=jane","http_content_type":"application/pdf"},"app_proto":"http","fileinfo":{"filename":"/private/report.pdf","magic":"PDF document","gaps":false,"state":"CLOSED","sha256":"360f7d69ec96e0d588db7c9d877dbdb6dd71b7f922ada0027a8eabf19476b285","size":31}}`
)

// TestTLSCopyRecords (ADR-0182 §4): the copy's records carry the real server port; alerts are
// allowed and tagged, and still reach OnAlert marked; HTTP records are not stored; without URL
// logging, URLs, file names and payloads are gone and the host stays.
func TestTLSCopyRecords(t *testing.T) {
	for _, urls := range []bool{false, true} {
		c, p, tb, sink := setup(t)
		var got []*Event
		c.opts.OnAlert = func(ev *Event) { got = append(got, ev) }
		c.opts.LogURLs = func() bool { return urls }
		for _, l := range []string{copyAlertJSON, copyHTTPJSON, copyFileJSON, alertJSON} {
			c.handle([]byte(l), tb, "dev-1")
		}
		flushAll(p)
		alerts := sink.get(TableAlerts)
		if len(alerts) != 2 || len(sink.get(TableHTTP)) != 0 || len(sink.get(TableFiles)) != 1 {
			t.Fatalf("urls=%v: %d alerts, %d http, %d files", urls, len(alerts), len(sink.get(TableHTTP)), len(sink.get(TableFiles)))
		}
		a := decode[AlertRow](t, alerts[0])
		if a.DstPort != 443 || a.SrcPort != 40001 || a.Action != "allowed" || a.Metadata["gencore_source"] != "tls-inspection" ||
			!strings.Contains(a.Raw, `"dest_port":443`) || !strings.Contains(a.Raw, `"gencore_source":"tls-inspection"`) {
			t.Fatalf("urls=%v: alert %+v", urls, a)
		}
		if strings.Contains(a.Raw, "token=secret") == !urls || !strings.Contains(a.Raw, "shop.example") || (a.PayloadPrintable != "") == !urls {
			t.Fatalf("urls=%v: alert raw %s payload %q", urls, a.Raw, a.PayloadPrintable)
		}
		// The ordinary alert is untouched.
		if o := decode[AlertRow](t, alerts[1]); o.Action != "blocked" || o.Metadata["gencore_source"] != "" || o.DstPort != 80 {
			t.Fatalf("ordinary alert %+v", o)
		}
		f := decode[FileRow](t, sink.get(TableFiles)[0])
		if f.SrcPort != 443 || f.SHA256 == "" || f.Host != "shop.example" || (f.Filename == "") == urls || (f.URL == "") == urls {
			t.Fatalf("urls=%v: file %+v", urls, f)
		}
		if len(got) != 2 || !got[0].Decrypted || got[0].DestPort != 443 || got[0].Alert.Action != "blocked" || got[1].Decrypted {
			t.Fatalf("urls=%v: OnAlert %+v", urls, got)
		}
	}
}
