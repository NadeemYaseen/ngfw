package api

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/gencore/ngfw/agent/internal/analytics"
	"github.com/gencore/ngfw/agent/internal/livestats"
	"github.com/gencore/ngfw/agent/internal/retention"
	"github.com/gencore/ngfw/pkg/appconfig"
)

type fakeAnalytics struct {
	err     error
	window  string
	filter  analytics.Filter
	nat     analytics.NATFilter
	session uint64
}

func (f *fakeAnalytics) Applications(_ context.Context, window string) (*analytics.Applications, error) {
	f.window = window
	return &analytics.Applications{Window: window, Applications: []analytics.AppStat{{App: "TLS.YouTube", Bytes: 9000, Clients: 3}}}, f.err
}

func (f *fakeAnalytics) RuleHits(_ context.Context, window string) (*analytics.RuleHistory, error) {
	f.window = window
	if window == "nope" {
		return nil, analytics.ErrBadWindow
	}
	return &analytics.RuleHistory{Window: window, Rules: []analytics.RuleHitHistory{{RuleID: "r-out", Connections: 7}}}, f.err
}

func (f *fakeAnalytics) NATLog(_ context.Context, nf analytics.NATFilter) ([]analytics.NATTranslation, error) {
	f.nat = nf
	if f.err != nil {
		return nil, f.err
	}
	return []analytics.NATTranslation{{Inside: "192.168.1.20", Public: nf.Public, PublicPort: nf.PublicPort}}, nil
}

func (f *fakeAnalytics) Sessions(_ context.Context, fl analytics.Filter) ([]analytics.Session, error) {
	f.filter = fl
	if fl.IP == "bad" {
		return nil, analytics.ErrBadFilter
	}
	out := make([]analytics.Session, max(fl.Limit, 1))
	for i := range out {
		out[i] = analytics.Session{SessionID: uint64(i + 1), Start: int64(1000 - i)}
	}
	return out, f.err
}

func (f *fakeAnalytics) Alerts(_ context.Context, fl analytics.Filter) ([]analytics.AlertDetail, error) {
	f.filter = fl
	return []analytics.AlertDetail{{Alert: analytics.Alert{TS: 5, Signature: "x"}}}, f.err
}

func (f *fakeAnalytics) Clients(_ context.Context, fl analytics.Filter) ([]analytics.ClientStat, error) {
	f.filter = fl
	return []analytics.ClientStat{{IP: "10.0.0.1", Bytes: 1}}, f.err
}

func (f *fakeAnalytics) Users(_ context.Context, fl analytics.Filter) ([]analytics.UserStat, error) {
	f.filter = fl
	return []analytics.UserStat{{User: "alice", Bytes: 5, Addresses: []string{"10.0.0.1"}}}, f.err
}

func (f *fakeAnalytics) Flows(_ context.Context, fl analytics.Filter, session uint64) ([]analytics.FlowRecord, error) {
	f.filter = fl
	f.session = session
	return []analytics.FlowRecord{{TS: 5, SessionID: session, RuleID: "r-1", Risks: []string{}}}, f.err
}

func (f *fakeAnalytics) L2Events(_ context.Context, fl analytics.Filter, severity string) ([]analytics.L2Event, error) {
	f.filter = fl
	f.window = severity
	if severity == "bogus" {
		return nil, analytics.ErrBadFilter
	}
	return []analytics.L2Event{{TS: 9, Kind: "flip_flop", Severity: "critical"}}, f.err
}

func (f *fakeAnalytics) DHCPDevices(_ context.Context, fl analytics.Filter) ([]analytics.DHCPDevice, error) {
	f.filter = fl
	return []analytics.DHCPDevice{{MAC: "02:11:22:33:44:55", LastSeen: 11, OSFamily: "Windows"}}, f.err
}

func (f *fakeAnalytics) DNSAnswers(_ context.Context, fl analytics.Filter) ([]analytics.DNSAnswer, error) {
	f.filter = fl
	if fl.IP == "bad" {
		return nil, analytics.ErrBadFilter
	}
	return []analytics.DNSAnswer{{TS: 12, Query: "www.example.com", Answers: []string{"192.0.2.1"}}}, f.err
}

func (f *fakeAnalytics) ZeekLogs(_ context.Context, fl analytics.Filter, log, uid string) ([]analytics.ZeekRecord, error) {
	f.filter = fl
	f.window = log + "/" + uid
	if log == "x509" {
		return nil, analytics.ErrBadFilter
	}
	return []analytics.ZeekRecord{{TS: 7, UID: "C1", Src: "10.0.0.1", Fields: map[string]string{"query": "example.com"}}}, f.err
}

func (f *fakeAnalytics) Signatures(_ context.Context, window string, limit int) ([]analytics.SignatureStat, error) {
	f.window = window
	return []analytics.SignatureStat{{SID: 2013028, Alerts: 40, TopSource: "10.0.0.5"}}, f.err
}

func (f *fakeAnalytics) UserDetail(_ context.Context, user, window string) (*analytics.UserDetail, error) {
	return &analytics.UserDetail{User: user, Window: window, Timeline: []analytics.UserPoint{}, Apps: []analytics.ClientApp{}, Addresses: []analytics.UserAddress{}, Monthly: []analytics.UserPoint{}}, nil
}

func (f *fakeAnalytics) ClientDetail(_ context.Context, ip, window string) (*analytics.ClientDetail, error) {
	f.window = window
	if ip == "bad" {
		return nil, analytics.ErrBadFilter
	}
	return &analytics.ClientDetail{IP: ip, Window: window, BytesUp: 10}, f.err
}

func (f *fakeAnalytics) ClientEmail(_ context.Context, ip, window, text string, limit int) (*analytics.EmailActivity, error) {
	return &analytics.EmailActivity{IP: ip, Window: window, Messages: []analytics.Email{}}, nil
}

func (f *fakeAnalytics) ClientFiles(_ context.Context, ip, window, text string, limit int) (*analytics.FileActivity, error) {
	return &analytics.FileActivity{IP: ip, Window: window, Files: []analytics.File{}}, nil
}

func (f *fakeAnalytics) WebReport(_ context.Context, w analytics.WebReportFilter) (*analytics.WebReport, error) {
	out := &analytics.WebReport{Window: w.Window, Totals: analytics.WebReportTotals{Sites: 1, Clients: 2, Bytes: 3000},
		Sites:      []analytics.WebReportSite{{Site: "example.com", Categories: []string{"news"}, Clients: 2, Bytes: 3000}},
		Categories: []analytics.WebReportCategory{{Category: "news", Sites: 1, Clients: 2, Bytes: 3000}}}
	if w.Site != "" {
		out.Clients = []analytics.WebReportClient{{IP: "10.0.1.20", User: w.User, Bytes: 3000}}
	}
	return out, nil
}

func (f *fakeAnalytics) WebRequests(_ context.Context, ip, window, _ string, _ int) (*analytics.WebRequests, error) {
	return &analytics.WebRequests{Window: window, IP: ip, Recent: []analytics.WebRequest{{Client: "10.0.1.20", SNI: "test.example", Action: "decrypt", Method: "GET", URL: "https://test.example/", Status: 200}}}, nil
}

func (f *fakeAnalytics) DNSBlocks(_ context.Context, ip, window, text string, limit int) (*analytics.DNSBlocks, error) {
	return &analytics.DNSBlocks{IP: ip, Window: window, Total: 1, Names: []analytics.DNSBlockCount{{Key: "x.bad.example", Blocks: 1, Clients: 1}},
		Clients: []analytics.DNSBlockCount{}, Lists: []analytics.DNSBlockCount{}, Recent: []analytics.DNSBlock{}}, nil
}

func (f *fakeAnalytics) ClientWeb(_ context.Context, ip, window, text, category string, limit int) (*analytics.WebActivity, error) {
	f.window = window
	if category == "Bad" {
		return nil, analytics.ErrBadFilter
	}
	return &analytics.WebActivity{IP: ip, Window: window, Sites: []analytics.WebSite{{Site: text, Categories: []string{category}}}}, f.err
}

func (f *fakeAnalytics) Dashboard(_ context.Context, window string) (*analytics.Dashboard, error) {
	f.window = window
	if f.err != nil {
		return nil, f.err
	}
	return &analytics.Dashboard{Window: window, TopApps: []analytics.TopItem{{Label: "TLS.YouTube", Value: 9000}}}, nil
}

func TestAnalyticsDashboardEndpoint(t *testing.T) {
	env := newEnv(t, true)
	aud := env.login("aud", audPW)
	if body := aud.expect(http.MethodGet, "/api/v1/analytics/dashboard", nil, 503); errCode(t, body) != "analytics.unavailable" {
		t.Fatalf("unconfigured: %s", body)
	}
	fa := &fakeAnalytics{}
	env.srv.opts.Analytics = fa
	if body := aud.expect(http.MethodGet, "/api/v1/analytics/dashboard?window=1y", nil, 400); errCode(t, body) != "request.bad_query" {
		t.Fatalf("bad window: %s", body)
	}
	d := decode[analytics.Dashboard](t, aud.expect(http.MethodGet, "/api/v1/analytics/dashboard?window=24h", nil, 200))
	if d.Window != "24h" || fa.window != "24h" || d.TopApps[0].Label != "TLS.YouTube" {
		t.Fatalf("dashboard = %+v", d)
	}
	aud.expect(http.MethodGet, "/api/v1/analytics/dashboard", nil, 200)
	if fa.window != "1h" {
		t.Fatalf("default window = %s", fa.window)
	}
	fa.err = errors.New("connection refused")
	if body := aud.expect(http.MethodGet, "/api/v1/analytics/dashboard", nil, 503); errCode(t, body) != "analytics.unavailable" {
		t.Fatalf("store down: %s", body)
	}
}

func TestExplorerEndpoints(t *testing.T) {
	env := newEnv(t, true)
	aud := env.login("aud", audPW)
	aud.expect(http.MethodGet, "/api/v1/analytics/sessions", nil, 503)
	fa := &fakeAnalytics{}
	env.srv.opts.Analytics = fa
	page := decode[SessionPage](t, aud.expect(http.MethodGet, "/api/v1/analytics/sessions?ip=10.0.0.5&port=443&app=TLS.YouTube&zone=lan&verdict=allow&q=you&limit=2&window=6h", nil, 200))
	want := analytics.Filter{Window: "6h", IP: "10.0.0.5", Port: 443, App: "TLS.YouTube", Zone: "lan", Verdict: "allow", Text: "you", Limit: 2, Long: true}
	if fa.filter != want || len(page.Sessions) != 2 || page.NextBefore != 999 {
		t.Fatalf("filter = %+v page = %+v", fa.filter, page)
	}
	if body := aud.expect(http.MethodGet, "/api/v1/analytics/sessions?port=99999", nil, 400); errCode(t, body) != "request.bad_query" {
		t.Fatalf("bad port: %s", body)
	}
	if body := aud.expect(http.MethodGet, "/api/v1/analytics/sessions?ip=bad", nil, 400); errCode(t, body) != "request.bad_query" {
		t.Fatalf("bad filter: %s", body)
	}
	ap := decode[AlertPage](t, aud.expect(http.MethodGet, "/api/v1/analytics/alerts?severity=2&before=99", nil, 200))
	if fa.filter.Severity != 2 || fa.filter.Before != 99 || len(ap.Alerts) != 1 || ap.NextBefore != 0 {
		t.Fatalf("alerts = %+v filter %+v", ap, fa.filter)
	}
	cp := decode[ClientPage](t, aud.expect(http.MethodGet, "/api/v1/analytics/clients?q=laptop", nil, 200))
	if fa.filter.Text != "laptop" || len(cp.Clients) != 1 {
		t.Fatalf("clients = %+v", cp)
	}
	up := decode[UserPage](t, aud.expect(http.MethodGet, "/api/v1/analytics/users?user=alice%40corp&window=7d", nil, 200))
	if fa.filter.User != "alice@corp" || fa.filter.Window != "7d" || len(up.Users) != 1 || up.Users[0].User != "alice" {
		t.Fatalf("users = %+v filter %+v", up, fa.filter)
	}
	fa.err = errors.New("down")
	if body := aud.expect(http.MethodGet, "/api/v1/analytics/clients", nil, 503); errCode(t, body) != "analytics.unavailable" {
		t.Fatalf("store down: %s", body)
	}
}

func TestClientDetailEndpoint(t *testing.T) {
	env := newEnv(t, true)
	aud := env.login("aud", audPW)
	fa := &fakeAnalytics{}
	env.srv.opts.Analytics = fa
	d := decode[analytics.ClientDetail](t, aud.expect(http.MethodGet, "/api/v1/analytics/clients/10.0.0.5?window=6h", nil, 200))
	if d.IP != "10.0.0.5" || d.BytesUp != 10 || fa.window != "6h" {
		t.Fatalf("detail = %+v (window %s)", d, fa.window)
	}
	if body := aud.expect(http.MethodGet, "/api/v1/analytics/clients/bad", nil, 400); errCode(t, body) != "request.bad_query" {
		t.Fatalf("bad ip: %s", body)
	}
}

func TestFlowsEndpoint(t *testing.T) {
	env := newEnv(t, true)
	aud := env.login("aud", audPW)
	fa := &fakeAnalytics{}
	env.srv.opts.Analytics = fa
	p := decode[FlowPage](t, aud.expect(http.MethodGet, "/api/v1/analytics/flows?session=72057594037927945&app=TLS.YouTube&limit=1", nil, 200))
	if len(p.Flows) != 1 || fa.session != 72057594037927945 || fa.filter.App != "TLS.YouTube" || p.NextBefore != 5 {
		t.Fatalf("page = %+v, session %d, filter %+v", p, fa.session, fa.filter)
	}
	if body := aud.expect(http.MethodGet, "/api/v1/analytics/flows?session=x", nil, 400); errCode(t, body) != "request.bad_query" {
		t.Fatalf("bad session: %s", body)
	}
}

func TestL2EventsEndpoint(t *testing.T) {
	env := newEnv(t, true)
	aud := env.login("aud", audPW)
	fa := &fakeAnalytics{}
	env.srv.opts.Analytics = fa
	p := decode[L2EventPage](t, aud.expect(http.MethodGet, "/api/v1/analytics/l2-events?level=critical&ip=192.168.1.20&window=7d", nil, 200))
	if len(p.Events) != 1 || fa.window != "critical" || fa.filter.IP != "192.168.1.20" || fa.filter.Window != "7d" {
		t.Fatalf("page = %+v, filter %+v", p, fa.filter)
	}
	if body := aud.expect(http.MethodGet, "/api/v1/analytics/l2-events?level=bogus", nil, 400); errCode(t, body) != "request.bad_query" {
		t.Fatalf("bad level: %s", body)
	}
}

func TestDHCPAndDNSEndpoints(t *testing.T) {
	env := newEnv(t, true)
	aud := env.login("aud", audPW)
	fa := &fakeAnalytics{}
	env.srv.opts.Analytics = fa
	p := decode[DHCPDevicePage](t, aud.expect(http.MethodGet, "/api/v1/analytics/dhcp-devices?q=desktop&window=365d&limit=1", nil, 200))
	if len(p.Devices) != 1 || p.Devices[0].OSFamily != "Windows" || fa.filter.Text != "desktop" || fa.filter.Window != "365d" || p.NextBefore != 11 {
		t.Fatalf("dhcp page = %+v, filter %+v", p, fa.filter)
	}
	d := decode[DNSAnswerPage](t, aud.expect(http.MethodGet, "/api/v1/analytics/dns-answers?ip=192.0.2.1&q=example", nil, 200))
	if len(d.Answers) != 1 || d.Answers[0].Query != "www.example.com" || fa.filter.IP != "192.0.2.1" || fa.filter.Text != "example" || d.NextBefore != 0 {
		t.Fatalf("dns page = %+v, filter %+v", d, fa.filter)
	}
	if body := aud.expect(http.MethodGet, "/api/v1/analytics/dns-answers?ip=bad", nil, 400); errCode(t, body) != "request.bad_query" {
		t.Fatalf("bad ip: %s", body)
	}
	b := decode[analytics.DNSBlocks](t, aud.expect(http.MethodGet, "/api/v1/analytics/dns/blocks?ip=10.0.1.20&window=7d", nil, 200))
	if b.Total != 1 || b.IP != "10.0.1.20" || b.Window != "7d" || len(b.Names) != 1 {
		t.Fatalf("dns blocks = %+v", b)
	}
	wr := decode[analytics.WebReport](t, aud.expect(http.MethodGet, "/api/v1/analytics/web?window=90d&site=example.com&user=alice", nil, 200))
	if wr.Window != "90d" || len(wr.Sites) != 1 || len(wr.Clients) != 1 || wr.Clients[0].User != "alice" {
		t.Fatalf("web report = %+v", wr)
	}
}

func TestSignaturesEndpoint(t *testing.T) {
	env := newEnv(t, true)
	aud := env.login("aud", audPW)
	fa := &fakeAnalytics{}
	env.srv.opts.Analytics = fa
	p := decode[SignaturePage](t, aud.expect(http.MethodGet, "/api/v1/analytics/signatures", nil, 200))
	if len(p.Signatures) != 1 || fa.window != "24h" || p.Signatures[0].TopSource != "10.0.0.5" {
		t.Fatalf("page = %+v, window %q", p, fa.window)
	}
}

func TestUserDetailEndpoint(t *testing.T) {
	env := newEnv(t, true)
	aud := env.login("aud", audPW)
	env.srv.opts.Analytics = &fakeAnalytics{}
	d := decode[analytics.UserDetail](t, aud.expect(http.MethodGet, "/api/v1/analytics/users/jane%20doe?window=365d", nil, 200))
	if d.User != "jane doe" || d.Window != "365d" {
		t.Fatalf("detail = %+v", d)
	}
}

func TestClientWebEndpoint(t *testing.T) {
	env := newEnv(t, true)
	aud := env.login("aud", audPW)
	fa := &fakeAnalytics{}
	env.srv.opts.Analytics = fa
	w := decode[analytics.WebActivity](t, aud.expect(http.MethodGet, "/api/v1/analytics/clients/10.0.0.5/web?window=30d&q=casino&category=gambling", nil, 200))
	if w.IP != "10.0.0.5" || fa.window != "30d" || w.Sites[0].Site != "casino" || w.Sites[0].Categories[0] != "gambling" {
		t.Fatalf("web = %+v", w)
	}
	if body := aud.expect(http.MethodGet, "/api/v1/analytics/clients/10.0.0.5/web?category=Bad", nil, 400); errCode(t, body) != "request.bad_query" {
		t.Fatalf("bad category: %s", body)
	}
}

func TestNATLogEndpoint(t *testing.T) {
	env := newEnv(t, true)
	env.login("op", opPW).expect(http.MethodGet, "/api/v1/analytics/nat-log", nil, 403) // personal data (ADR-0183)
	aud := env.login("ipdr", ipdrPW)
	fa := &fakeAnalytics{}
	env.srv.opts.Analytics = fa
	p := decode[NATLogPage](t, aud.expect(http.MethodGet, "/api/v1/analytics/nat-log?public=203.0.113.5&public_port=1024&at=2026-11-26T10:00:00Z", nil, 200))
	at := int64(1795687200000)
	if len(p.Translations) != 1 || p.Translations[0].Inside != "192.168.1.20" || fa.nat.Public != "203.0.113.5" || fa.nat.PublicPort != 1024 ||
		fa.nat.From != at-120_000 || fa.nat.To != at+120_000 || p.From != fa.nat.From {
		t.Fatalf("page %+v filter %+v", p, fa.nat)
	}
	aud.expect(http.MethodGet, "/api/v1/analytics/nat-log?from=1000&to=2000&inside=10.0.0.5&port=5", nil, 200)
	if fa.nat.From != 1000 || fa.nat.To != 2000 || fa.nat.Inside != "10.0.0.5" || fa.nat.Port != 5 {
		t.Fatalf("range filter %+v", fa.nat)
	}
	if body := aud.expect(http.MethodGet, "/api/v1/analytics/nat-log?at=yesterday", nil, 400); errCode(t, body) != "request.bad_query" {
		t.Fatalf("bad time: %s", body)
	}
	if body := aud.expect(http.MethodGet, "/api/v1/analytics/nat-log?public_port=x", nil, 400); errCode(t, body) != "request.bad_query" {
		t.Fatalf("bad port: %s", body)
	}
}

type fakeLiveApps struct{}

func (fakeLiveApps) Apps() livestats.AppsLive {
	return livestats.AppsLive{Available: true, Applications: []livestats.AppRate{{Name: "YouTube", Bps: 8000}}}
}

func TestAppsLiveEndpoint(t *testing.T) {
	env := newEnv(t, true)
	aud := env.login("aud", audPW)
	if p := decode[livestats.AppsLive](t, aud.expect(http.MethodGet, "/api/v1/firewall/applications/live", nil, 200)); p.Available || p.Applications == nil {
		t.Fatalf("without a sampler = %+v", p)
	}
	env.srv.opts.LiveApps = fakeLiveApps{}
	if p := decode[livestats.AppsLive](t, aud.expect(http.MethodGet, "/api/v1/firewall/applications/live", nil, 200)); !p.Available || p.Applications[0].Name != "YouTube" {
		t.Fatalf("live = %+v", p)
	}
}

type fakeRetention struct{ got appconfig.Retention }

func (f *fakeRetention) Status(_ context.Context, r appconfig.Retention) (retention.Status, error) {
	f.got = r
	return retention.Status{Datasets: []retention.DatasetStatus{{ID: "flows", ConfiguredDays: r.FlowsDays, EffectiveDays: 30}}, DiskFree: 1}, nil
}

func TestRetentionEndpoint(t *testing.T) {
	env := newEnv(t, true)
	aud := env.login("aud", audPW)
	if body := aud.expect(http.MethodGet, "/api/v1/analytics/retention", nil, 503); errCode(t, body) != "analytics.unavailable" {
		t.Fatalf("no store: %s", body)
	}
	fr := &fakeRetention{}
	env.srv.opts.Retention = fr
	st := decode[retention.Status](t, aud.expect(http.MethodGet, "/api/v1/analytics/retention", nil, 200))
	if len(st.Datasets) != 1 || st.Datasets[0].EffectiveDays != 30 {
		t.Fatalf("status = %+v", st)
	}
}

func TestZeekEndpoints(t *testing.T) {
	env := newEnv(t, true)
	aud := env.login("aud", audPW)
	fa := &fakeAnalytics{}
	env.srv.opts.Analytics = fa
	p := decode[ZeekPage](t, aud.expect(http.MethodGet, "/api/v1/analytics/zeek?log=dns&uid=C1&ip=10.0.0.1&q=example&window=1h", nil, 200))
	if p.Log != "dns" || len(p.Records) != 1 || fa.window != "dns/C1" || fa.filter.IP != "10.0.0.1" || fa.filter.Text != "example" {
		t.Fatalf("page = %+v, filter %+v (%s)", p, fa.filter, fa.window)
	}
	if p := decode[ZeekPage](t, aud.expect(http.MethodGet, "/api/v1/analytics/zeek", nil, 200)); p.Log != "conn" || fa.window != "conn/" {
		t.Fatalf("default log: %+v %s", p, fa.window)
	}
	if body := aud.expect(http.MethodGet, "/api/v1/analytics/zeek?log=x509", nil, 400); errCode(t, body) != "request.bad_query" {
		t.Fatalf("x509: %s", body)
	}
	// Status: not managed, then managed.
	st := decode[ZeekStatus](t, aud.expect(http.MethodGet, "/api/v1/security/zeek", nil, 200))
	if st.Enabled || st.Zones == nil || st.Interfaces == nil {
		t.Fatalf("unmanaged: %+v", st)
	}
	env.srv.opts.Zeek = func() ZeekStatus {
		return ZeekStatus{Enabled: true, Unit: "active", Interfaces: []string{"lan0"}, Collecting: true, Records: map[string]uint64{"conn": 3}}
	}
	if st = decode[ZeekStatus](t, aud.expect(http.MethodGet, "/api/v1/security/zeek", nil, 200)); !st.Enabled || st.Unit != "active" || st.Records["conn"] != 3 {
		t.Fatalf("managed: %+v", st)
	}
}

func TestRuleHitHistoryEndpoint(t *testing.T) {
	env := newEnv(t, true)
	aud := env.login("aud", audPW)
	fa := &fakeAnalytics{}
	env.srv.opts.Analytics = fa
	h := decode[analytics.RuleHistory](t, aud.expect(http.MethodGet, "/api/v1/analytics/rule-hits?window=90d", nil, 200))
	if len(h.Rules) != 1 || h.Rules[0].Connections != 7 || fa.window != "90d" {
		t.Fatalf("history = %+v (window %s)", h, fa.window)
	}
	if body := aud.expect(http.MethodGet, "/api/v1/analytics/rule-hits?window=nope", nil, 400); errCode(t, body) != "request.bad_query" {
		t.Fatalf("bad window: %s", body)
	}
	env.anon().expect(http.MethodGet, "/api/v1/analytics/rule-hits", nil, 401)
}
