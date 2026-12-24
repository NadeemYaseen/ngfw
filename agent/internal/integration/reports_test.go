package integration

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/analytics"
	"github.com/gencore/ngfw/agent/internal/reports"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// Reports over real summaries (TEL-15, ADR-0111): every section's figures, the client, user
// and zone filters, and (with GENCORE_MAILPIT) the mail as it arrives.
func TestReportsEndToEnd(t *testing.T) {
	base := strings.TrimRight(chURL(t), "/")
	applySchema(t, base)
	kar, _ := time.LoadLocation("Asia/Karachi")
	now := time.Now()
	p, err := reports.Previous("weekly", now, kar)
	if err != nil {
		t.Fatal(err)
	}
	// Tuesday 10:00 local in last week, and a flow just outside it (Sunday 23:30 before).
	at := p.From.AddDate(0, 0, 1).Add(10 * time.Hour).UTC().Format("2006-01-02 15:04:05")
	before := p.From.Add(-30 * time.Minute).UTC().Format("2006-01-02 15:04:05")
	flow := func(ts, inZone, outZone, dir, src, dst, user, app, sni, cats, verdict string, bytes int) string {
		return fmt.Sprintf("(toDateTime64('%s', 3, 'UTC'), now64(3), now64(3), 'dev-r', '%s', '%s', '%s', 4, 6, toIPv6('%s'), toIPv6('%s'), 1, 443, 1, %d, '%s', '%s', 'Web', '%s', %s, '%s', 'vpp')",
			ts, inZone, outZone, dir, src, dst, bytes, verdict, app, sni, cats, user)
	}
	rows := []string{
		// alice (lan): 9000 down + 1000 up of YouTube, 200 to a blocked site.
		flow(at, "lan", "wan", "fwd", "10.0.0.5", "142.250.1.1", "alice", "TLS.YouTube", "www.youtube.com", "['video']", "allow", 1000),
		flow(at, "wan", "lan", "rev", "142.250.1.1", "10.0.0.5", "alice", "TLS.YouTube", "www.youtube.com", "['video']", "allow", 9000),
		flow(at, "lan", "wan", "fwd", "10.0.0.5", "6.6.6.6", "alice", "TLS", "casino.example", "['gambling']", "deny", 200),
		// bob over the VPN: 3000 down.
		flow(at, "wan", "vpn", "rev", "1.1.1.1", "10.8.0.2", "bob", "TLS.Cloudflare", "one.one.one.one", "[]", "allow", 3000),
		// outside the week.
		flow(before, "lan", "wan", "fwd", "10.0.0.5", "142.250.1.1", "alice", "TLS.YouTube", "www.youtube.com", "['video']", "allow", 777777),
	}
	exec(t, base, "INSERT INTO gencore.flows (ts, flow_start, flow_end, device_id, in_zone, out_zone, direction, ip_version, proto, src_addr, dst_addr, src_port, dst_port, packets, bytes, verdict, app, app_category, sni, web_categories, client_user, exporter) VALUES "+strings.Join(rows, ", "))
	exec(t, base, fmt.Sprintf(`INSERT INTO gencore.ids_alerts (ts, device_id, in_zone, out_zone, src_addr, dst_addr, sid, signature, category, severity, action) VALUES
		(toDateTime64('%[1]s', 3, 'UTC'), 'dev-r', 'wan', 'lan', toIPv6('203.0.113.9'), toIPv6('10.0.0.5'), 1, 'ET SCAN probe', 'Attempted Recon', 2, 'blocked'),
		(toDateTime64('%[1]s', 3, 'UTC'), 'dev-r', 'wan', 'lan', toIPv6('203.0.113.9'), toIPv6('10.0.0.5'), 1, 'ET SCAN probe', 'Attempted Recon', 2, 'allowed'),
		(toDateTime64('%[1]s', 3, 'UTC'), 'dev-r', 'wan', 'vpn', toIPv6('198.51.100.1'), toIPv6('10.8.0.2'), 2, 'ET MALWARE beacon', 'Trojan', 1, 'allowed')`, at))
	exec(t, base, `INSERT INTO gencore.client_identity (device_id, ip, updated_at, hostname) VALUES ('dev-r', toIPv6('10.0.0.5'), now64(3), 'alice-laptop')`)

	q, err := analytics.New(analytics.Config{URL: base, DeviceID: "dev-r", Timeout: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	cfg := &appconfig.Config{System: appconfig.System{Hostname: "fw1", Timezone: "Asia/Karachi"},
		Policy: &policy.Policy{Zones: []policy.Zone{{Name: "lan", Interfaces: []string{"eth1"}}, {Name: "vpn", Interfaces: []string{"wg0"}}, {Name: "wan", Interfaces: []string{"eth0"}}}},
		VPN:    appconfig.VPN{WireGuard: []appconfig.WireGuardInterface{{Name: "wg0"}}}}
	ctx := context.Background()
	gen := func(r appconfig.Report) map[string]reports.Section {
		t.Helper()
		rep, err := reports.Generate(ctx, q, cfg, r, p, now)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]reports.Section{"summary": {Rows: func() (rs [][]string) {
			for _, kv := range rep.Summary {
				rs = append(rs, []string{kv[0], kv[1]})
			}
			return rs
		}()}}
		for _, s := range rep.Sections {
			out[s.ID] = s
		}
		return out
	}
	rowsOf := func(s reports.Section) string {
		var b strings.Builder
		for _, r := range s.Rows {
			b.WriteString(strings.Join(r, "|") + "\n")
		}
		return b.String()
	}
	all := gen(appconfig.Report{Name: "all"})
	want := map[string]string{
		"summary":      "Download|11.7 KB\nUpload|1.17 KB\nClients|2\nUsers|2\nBlocked connections|1\n",
		"clients":      "10.0.0.5|alice-laptop|alice|9000|1200|3\n10.8.0.2||bob|3000|0|1\n",
		"users":        "alice|1|9000|1200|",
		"applications": "TLS.YouTube|Web|1|9000|1000\nTLS.Cloudflare|Web|1|3000|0\nTLS|Web|1|0|200\n",
		"categories":   "video|1|1|10000|0\ngambling|1|1|200|1\n",
		"sites":        "youtube.com|video|1|10000|2\none.one||1|3000|1\ncasino.example|gambling|1|200|1\n",
		"blocked":      "Application|TLS|1|1\nSite|casino.example|1|1\n",
		"threats":      "ET MALWARE beacon|1|Trojan|1|0|1\nET SCAN probe|2|Attempted Recon|2|1|1\n",
		"vpn_users":    "bob|1|3000|0|",
	}
	for id, w := range want {
		if got := rowsOf(all[id]); !strings.HasPrefix(got, w) {
			t.Errorf("%s:\n got %q\nwant %q", id, got, w)
		}
	}
	// Bandwidth: Tuesday's bar holds the week's traffic; the flow before the week is not in it.
	bw := all["bandwidth"]
	if len(bw.Rows) != 7 || bw.Rows[1][1] != "12000" || bw.Rows[1][2] != "1200" || bw.Rows[0][3] != "0" {
		t.Errorf("bandwidth %q", bw.Rows)
	}

	// Filters: the LAN client network leaves bob out, alerts included only when they touch it.
	lan := gen(appconfig.Report{Name: "lan", Clients: []string{"10.0.0.0/24"}, Sections: []string{"clients", "threats"}})
	if got := rowsOf(lan["clients"]); got != "10.0.0.5|alice-laptop|alice|9000|1200|3\n" {
		t.Errorf("client filter: %q", got)
	}
	if got := rowsOf(lan["threats"]); got != "ET SCAN probe|2|Attempted Recon|2|1|1\n" {
		t.Errorf("client filter on threats: %q", got)
	}
	if _, ok := lan["sites"]; ok {
		t.Error("a section not chosen was generated")
	}
	if got := rowsOf(gen(appconfig.Report{Name: "u", Users: []string{"bob"}, Sections: []string{"clients"}})["clients"]); got != "10.8.0.2||bob|3000|0|1\n" {
		t.Errorf("user filter: %q", got)
	}
	if got := rowsOf(gen(appconfig.Report{Name: "z", Zones: []string{"vpn"}, Sections: []string{"applications"}})["applications"]); got != "TLS.Cloudflare|Web|1|3000|0\n" {
		t.Errorf("zone filter: %q", got)
	}

	// The mail as it arrives (Mailpit: docker run -p 127.0.0.1:1025:1025 -p 127.0.0.1:8025:8025 axllent/mailpit).
	mp := os.Getenv("GENCORE_MAILPIT")
	if mp == "" {
		return
	}
	if resp, err := http.DefaultClient.Do(must(http.NewRequest(http.MethodDelete, mp+"/api/v1/messages", nil))); err == nil {
		resp.Body.Close()
	}
	cfg.System.Notifications.Email = &appconfig.EmailNotifications{Host: "127.0.0.1", Port: 1025, TLS: "none", From: "fw1@example.com", To: []string{"ops@example.com"}}
	cfg.Telemetry.Reports = []appconfig.Report{{Name: "weekly", Title: "Weekly overview", Schedule: "weekly", Formats: []string{"pdf", "csv"}}}
	s := reports.NewScheduler(reports.Options{Query: q, Running: func() *appconfig.Config { return cfg }, StateFile: t.TempDir() + "/state.json"})
	if _, to, err := s.SendNow(ctx, "weekly"); err != nil || to[0] != "ops@example.com" {
		t.Fatalf("send: %v %v", to, err)
	}
	var list struct {
		Messages []struct {
			ID      string `json:"ID"`
			Subject string `json:"Subject"`
		} `json:"messages"`
	}
	getJSON(t, mp+"/api/v1/messages", &list)
	if len(list.Messages) != 1 || !strings.HasPrefix(list.Messages[0].Subject, "[fw1] Weekly report: Weekly overview, Week ") {
		t.Fatalf("mailbox %+v", list)
	}
	var msg struct {
		Text        string `json:"Text"`
		Attachments []struct {
			PartID      string `json:"PartID"`
			FileName    string `json:"FileName"`
			ContentType string `json:"ContentType"`
		} `json:"Attachments"`
	}
	getJSON(t, mp+"/api/v1/message/"+list.Messages[0].ID, &msg)
	if len(msg.Attachments) != 10 || !strings.Contains(msg.Text, "Download:") {
		t.Fatalf("message %+v", msg)
	}
	for _, a := range msg.Attachments {
		body := getBytes(t, mp+"/api/v1/message/"+list.Messages[0].ID+"/part/"+a.PartID)
		switch {
		case strings.HasSuffix(a.FileName, ".pdf"):
			if !bytes.HasPrefix(body, []byte("%PDF-1.4")) || !bytes.HasSuffix(body, []byte("%%EOF\n")) {
				t.Errorf("pdf attachment damaged (%d bytes)", len(body))
			}
			if p := os.Getenv("REPORT_PDF_OUT"); p != "" {
				_ = os.WriteFile(p, body, 0o644)
			}
		case strings.HasSuffix(a.FileName, "-clients.csv"):
			if want := "Client,Name,User,Download (bytes),Upload (bytes),Connections\n10.0.0.5,alice-laptop,alice,9000,1200,3\n10.8.0.2,,bob,3000,0,1\n"; string(body) != want {
				t.Errorf("clients csv %q", body)
			}
		}
	}
	// The CSV download is the same files in a zip.
	rep, _ := reports.Generate(ctx, q, cfg, cfg.Telemetry.Reports[0], p, now)
	z, err := zip.NewReader(bytes.NewReader(reports.Zip(rep.CSVFiles())), int64(len(reports.Zip(rep.CSVFiles()))))
	if err != nil || len(z.File) != 9 {
		t.Fatalf("zip %v", err)
	}
}

func must(r *http.Request, err error) *http.Request {
	if err != nil {
		panic(err)
	}
	return r
}

func getJSON(t *testing.T, u string, dst any) {
	t.Helper()
	if err := json.Unmarshal(getBytes(t, u), dst); err != nil {
		t.Fatal(err)
	}
}

func getBytes(t *testing.T, u string) []byte {
	t.Helper()
	resp, err := http.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("%s: %d %s", u, resp.StatusCode, b)
	}
	return b
}
