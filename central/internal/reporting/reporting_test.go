package reporting

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/central/internal/chmigrate"
	"github.com/gencore/ngfw/central/internal/pgtest"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/internal/tenancy"
	"github.com/gencore/ngfw/central/migrations"
	"github.com/gencore/ngfw/pkg/chtest"
	"github.com/gencore/ngfw/pkg/mailer"
	"github.com/gencore/ngfw/pkg/reports"
)

func chExec(t *testing.T, base, sql string) {
	t.Helper()
	resp, err := http.Post(base+"/?"+url.Values{"query": {sql}}.Encode(), "text/plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if b, _ := io.ReadAll(resp.Body); resp.StatusCode != 200 {
		t.Fatalf("%s\n-> %s", sql, b)
	}
}

func rowsOf(s reports.Section) string {
	var b strings.Builder
	for _, r := range s.Rows {
		b.WriteString(strings.Join(r, "|") + "\n")
	}
	return b.String()
}

// TestFleetReport needs GENCORE_PG_URL and GENCORE_CH_URL (it recreates the gencore database):
// a fleet report over two appliances with traffic and one without, a group scope, a device
// list, and scheduled delivery through an email channel.
func TestFleetReport(t *testing.T) {
	base := strings.TrimRight(os.Getenv("GENCORE_CH_URL"), "/")
	if base == "" {
		t.Skip("GENCORE_CH_URL not set")
	}
	chtest.Lock(t, base)
	ctx := tenancy.Default(context.Background())
	st := store.New(pgtest.Migrated(t))
	chExec(t, base, "DROP DATABASE IF EXISTS gencore SYNC")
	if _, err := chmigrate.Migrate(ctx, chmigrate.Config{URL: base}, migrations.ClickHouse, "clickhouse", nil); err != nil {
		t.Fatal(err)
	}
	east, err := st.CreateGroup(ctx, "east", "")
	if err != nil {
		t.Fatal(err)
	}
	active := "active"
	dev := func(id, name string, group *string, status string) {
		if _, err := st.CreateDevice(ctx, store.DeviceInput{ID: id, Name: name}); err != nil {
			t.Fatal(err)
		}
		p := store.DevicePatch{GroupID: group}
		if status != "" {
			p.Status = &status
		}
		if _, err := st.UpdateDevice(ctx, id, p); err != nil {
			t.Fatal(err)
		}
	}
	a, b, c, d := "6f1c2a3e-1b2c-4d5e-8f90-00000000000a", "6f1c2a3e-1b2c-4d5e-8f90-00000000000b", "6f1c2a3e-1b2c-4d5e-8f90-00000000000c", "6f1c2a3e-1b2c-4d5e-8f90-00000000000d"
	dev(a, "edge-a", &east.ID, active)
	dev(b, "edge-b", nil, active)
	dev(c, "edge-c", &east.ID, active) // in the group, no traffic
	dev(d, "edge-d", &east.ID, "")     // pending: never in a report

	p, err := reports.Previous("weekly", time.Now(), time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	at := p.From.AddDate(0, 0, 1).Add(10 * time.Hour).Format("2006-01-02 15:04:05")
	flow := func(device, dir, src, dst, user, app string, bytes int) string {
		return fmt.Sprintf("(toDateTime64('%s', 3, 'UTC'), now64(3), now64(3), '%s', 'lan', 'wan', '%s', 4, 6, toIPv6('%s'), toIPv6('%s'), 1, 443, 1, %d, 'allow', '%s', 'Web', '', [], '%s', 'vpp')",
			at, device, dir, src, dst, bytes, app, user)
	}
	// The same private address behind two appliances is two clients.
	chExec(t, base, "INSERT INTO gencore.flows (ts, flow_start, flow_end, device_id, in_zone, out_zone, direction, ip_version, proto, src_addr, dst_addr, src_port, dst_port, packets, bytes, verdict, app, app_category, sni, web_categories, client_user, exporter) VALUES "+strings.Join([]string{
		flow(a, "fwd", "10.0.0.5", "142.250.1.1", "alice", "TLS.YouTube", 1000),
		flow(a, "rev", "142.250.1.1", "10.0.0.5", "alice", "TLS.YouTube", 9000),
		flow(b, "rev", "1.1.1.1", "10.0.0.5", "bob", "TLS.Cloudflare", 3000),
		flow(d, "rev", "1.1.1.1", "10.0.0.9", "eve", "TLS", 50000),
	}, ", "))
	chExec(t, base, fmt.Sprintf(`INSERT INTO gencore.client_identity (device_id, ip, updated_at, hostname) VALUES ('%s', toIPv6('10.0.0.5'), now64(3), 'alice-laptop')`, a))

	svc := &Service{St: st, CH: &ClickHouse{URL: base}}
	gen := func(in store.ReportTemplateInput) (*reports.Report, map[string]reports.Section) {
		t.Helper()
		rep, err := svc.Generate(ctx, in, p)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]reports.Section{}
		for _, s := range rep.Sections {
			out[s.ID] = s
		}
		return rep, out
	}
	rep, all := gen(store.ReportTemplateInput{Name: "fleet", Sections: []string{"appliances", "clients", "applications"}})
	if rep.Hostname != "3 appliances in the fleet" {
		t.Errorf("hostname %q", rep.Hostname)
	}
	if got, want := rowsOf(all["appliances"]), "edge-a|9000|1000|1|2|0\nedge-b|3000|0|1|1|0\nedge-c|0|0|0|0|0\n"; got != want {
		t.Errorf("appliances:\n got %q\nwant %q", got, want)
	}
	if got, want := rowsOf(all["clients"]), "edge-a|10.0.0.5|alice-laptop|alice|9000|1000|2\nedge-b|10.0.0.5||bob|3000|0|1\n"; got != want {
		t.Errorf("clients:\n got %q\nwant %q", got, want)
	}
	if got := rowsOf(all["applications"]); !strings.HasPrefix(got, "TLS.YouTube|Web|1|9000|1000\nTLS.Cloudflare|Web|1|3000|0\n") || strings.Contains(got, "50000") {
		t.Errorf("applications: %q", got)
	}

	rep, grp := gen(store.ReportTemplateInput{Name: "east", GroupID: &east.ID, Sections: []string{"appliances", "clients"}})
	if rep.Hostname != "2 appliances in group east" || rowsOf(grp["appliances"]) != "edge-a|9000|1000|1|2|0\nedge-c|0|0|0|0|0\n" ||
		rowsOf(grp["clients"]) != "edge-a|10.0.0.5|alice-laptop|alice|9000|1000|2\n" {
		t.Errorf("group scope %q: %q %q", rep.Hostname, rowsOf(grp["appliances"]), rowsOf(grp["clients"]))
	}
	rep, one := gen(store.ReportTemplateInput{Name: "b", DeviceIDs: []string{b}, Sections: []string{"clients"}})
	if rep.Hostname != "edge-b (the fleet)" || rowsOf(one["clients"]) != "edge-b|10.0.0.5||bob|3000|0|1\n" {
		t.Errorf("one device %q: %q", rep.Hostname, rowsOf(one["clients"]))
	}
	if _, err := svc.Generate(ctx, store.ReportTemplateInput{Name: "none", DeviceIDs: []string{d}}, p); !errors.Is(err, ErrNoDevices) {
		t.Errorf("only a pending device: %v", err)
	}

	// Scheduled delivery: once per period through every channel, retried after a failure.
	ch, err := st.SaveChannel(ctx, "", store.AlertChannel{Name: "ops-mail", Kind: "email", Enabled: true,
		Config: []byte(`{"host":"mail.example.com","port":25,"from":"central@example.com","to":["ops@example.com"]}`)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	tpl, err := st.CreateReportTemplate(ctx, store.ReportTemplateInput{Name: "weekly", Title: "Weekly fleet", Top: 10, Formats: []string{"pdf", "csv"},
		Schedule: "weekly", Timezone: "UTC", ChannelIDs: []string{ch.ID}}, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	clock := p.To.Add(30 * time.Minute)
	var sent []mailer.Message
	fail := errors.New("smtp down")
	svc.Now = func() time.Time { return clock }
	svc.Send = func(_ context.Context, cfg mailer.Config, _ string, m mailer.Message) error {
		if fail != nil {
			return fail
		}
		if cfg.Host != "mail.example.com" {
			t.Errorf("channel config %+v", cfg)
		}
		sent = append(sent, m)
		return nil
	}
	tick := func() store.ReportTemplate {
		t.Helper()
		if err := svc.Tick(ctx); err != nil {
			t.Fatal(err)
		}
		got, err := st.GetReportTemplate(ctx, tpl.ID)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := tick(); got.LastAttemptAt != nil {
		t.Fatal("mailed within the hour after the period")
	}
	clock = p.To.Add(2 * time.Hour)
	if got := tick(); !strings.Contains(got.LastError, "smtp down") || got.LastPeriod != "" {
		t.Fatalf("failure not recorded: %+v", got)
	}
	fail = nil
	clock = clock.Add(5 * time.Minute)
	if tick(); len(sent) != 0 {
		t.Fatal("retried before 15 minutes")
	}
	clock = clock.Add(15 * time.Minute)
	got := tick()
	if len(sent) != 1 || got.LastPeriod != p.Slug() || got.LastError != "" || got.LastSentAt == nil {
		t.Fatalf("after retry: %d sent, %+v", len(sent), got)
	}
	m := sent[0]
	if !strings.Contains(m.Subject, "Weekly fleet") || len(m.Attachments) < 3 || m.Attachments[0].ContentType != "application/pdf" {
		t.Errorf("mail %q with %d attachments", m.Subject, len(m.Attachments))
	}
	if tick(); len(sent) != 1 {
		t.Error("the same period was mailed twice")
	}
	// A new schedule starts with the next period.
	if FirstPeriod(tpl.ReportTemplateInput, clock) != p.Slug() {
		t.Errorf("first period %q", FirstPeriod(tpl.ReportTemplateInput, clock))
	}
	// Deleting the channel removes it from the template; the template is then not due.
	if err := st.DeleteChannel(ctx, ch.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.GetReportTemplate(ctx, tpl.ID); len(got.ChannelIDs) != 0 {
		t.Errorf("channel kept: %v", got.ChannelIDs)
	}
}

func TestDue(t *testing.T) {
	now := time.Date(2026, 12, 24, 1, 30, 0, 0, time.UTC) // Thursday
	base := store.ReportTemplate{ReportTemplateInput: store.ReportTemplateInput{Schedule: "daily", Timezone: "UTC", ChannelIDs: []string{"x"}}}
	if p, ok := Due(base, now); !ok || p.Slug() != "2026-12-23" {
		t.Fatalf("daily: %v %v", p.Slug(), ok)
	}
	if _, ok := Due(base, now.Add(-time.Hour)); ok {
		t.Error("due within the hour after the period")
	}
	sent := base
	sent.LastPeriod = "2026-12-23"
	if _, ok := Due(sent, now); ok {
		t.Error("sent period due again")
	}
	paused := base
	paused.Paused = true
	if _, ok := Due(paused, now); ok {
		t.Error("paused report due")
	}
	// Karachi is UTC+5: at 01:30 UTC it is 06:30 on the 24th, so the 23rd ended at 19:00 UTC.
	kar := base
	kar.Timezone = "Asia/Karachi"
	if p, ok := Due(kar, now); !ok || p.Slug() != "2026-12-23" || !p.To.Equal(time.Date(2026, 12, 23, 19, 0, 0, 0, time.UTC)) {
		t.Errorf("time zone: %v %v %v", p.Slug(), p.To, ok)
	}
	weekly := base
	weekly.Schedule = "weekly"
	if p, ok := Due(weekly, now); !ok || p.Slug() != "2026-W51" {
		t.Errorf("weekly: %v %v", p.Slug(), ok)
	}
	if FirstPeriod(weekly.ReportTemplateInput, now) != "2026-W51" {
		t.Error("first period of a new weekly schedule")
	}
}
