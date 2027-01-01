// Package alerting evaluates Central's alert rules and delivers notifications (ADR-0021).
package alerting

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gencore/ngfw/central/internal/seal"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/mailer"
	"github.com/gencore/ngfw/pkg/syslogfwd"
)

// Params are the typed rule parameters; Normalize fills defaults and bounds them.
type Params struct {
	Minutes       int `json:"minutes,omitempty"`
	Days          int `json:"days,omitempty"`
	Count         int `json:"count,omitempty"`
	Severity      int `json:"severity,omitempty"`
	WindowMinutes int `json:"window_minutes,omitempty"`
	// Query is the condition of a telemetry_query rule (ADR-0117) and the measure of a
	// telemetry_anomaly rule (ADR-0123), whose Baseline says what it is compared with.
	Query    *Query    `json:"query,omitempty"`
	Baseline *Baseline `json:"baseline,omitempty"`
}

// Kinds lists the supported rule kinds.
var Kinds = []string{"device_offline", "config_failed", "config_drift", "cert_expiring", "license_expiring", "ipdr_case_due", "ids_alerts", "audit_denied", "local_override", "telemetry_query", "telemetry_anomaly"}

// ParseParams decodes and validates params for kind.
func ParseParams(kind string, raw json.RawMessage) (Params, error) {
	var p Params
	if len(raw) > 0 && string(raw) != "null" {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&p); err != nil {
			return p, fmt.Errorf("params: %w", err)
		}
	}
	def := func(v *int, d, lo, hi int, name string) error {
		if *v == 0 {
			*v = d
		}
		if *v < lo || *v > hi {
			return fmt.Errorf("params.%s must be %d-%d", name, lo, hi)
		}
		return nil
	}
	if p.Query != nil && kind != "telemetry_query" && kind != "telemetry_anomaly" {
		return p, errors.New("params.query belongs to telemetry_query and telemetry_anomaly rules")
	}
	if p.Baseline != nil && kind != "telemetry_anomaly" {
		return p, errors.New("params.baseline belongs to telemetry_anomaly rules")
	}
	switch kind {
	case "telemetry_anomaly":
		if p.Query == nil {
			return p, errors.New("params.query is required")
		}
		if p.Minutes != 0 || p.Days != 0 || p.Count != 0 || p.Severity != 0 {
			return p, errors.New("params: a telemetry_anomaly rule takes query, baseline and window_minutes")
		}
		if err := p.Query.normalise(); err != nil {
			return p, err
		}
		if p.Baseline == nil {
			p.Baseline = &Baseline{}
		}
		if err := p.Baseline.normalise(); err != nil {
			return p, err
		}
		return p, def(&p.WindowMinutes, 15, 5, 360, "window_minutes")
	case "telemetry_query":
		if p.Query == nil {
			return p, errors.New("params.query is required")
		}
		if p.Minutes != 0 || p.Days != 0 || p.Count != 0 || p.Severity != 0 {
			return p, errors.New("params: a telemetry_query rule takes query and window_minutes")
		}
		if err := p.Query.normalise(); err != nil {
			return p, err
		}
		return p, def(&p.WindowMinutes, 15, 1, 1440, "window_minutes")
	case "device_offline":
		return p, def(&p.Minutes, 10, 2, 10080, "minutes")
	case "cert_expiring":
		return p, def(&p.Days, 14, 1, 90, "days")
	case "license_expiring":
		// Days before the assigned licence expires (DOC-04, ADR-0173); an expired one fires too.
		return p, def(&p.Days, 30, 1, 365, "days")
	case "ipdr_case_due":
		// Days before an IPDR case is due (ADR-0183); an overdue one fires too.
		return p, def(&p.Days, 1, 1, 90, "days")
	case "local_override":
		// Minutes the override has been on before the rule fires (default one day, max 30 days).
		return p, def(&p.Minutes, 1440, 1, 43200, "minutes")
	case "ids_alerts":
		if err := def(&p.Count, 10, 1, 1000000, "count"); err != nil {
			return p, err
		}
		if err := def(&p.Severity, 2, 1, 4, "severity"); err != nil {
			return p, err
		}
		return p, def(&p.WindowMinutes, 15, 1, 1440, "window_minutes")
	case "audit_denied":
		if err := def(&p.Count, 20, 1, 1000000, "count"); err != nil {
			return p, err
		}
		return p, def(&p.WindowMinutes, 15, 1, 1440, "window_minutes")
	case "config_failed", "config_drift":
		return p, nil
	}
	return p, fmt.Errorf("unknown rule kind %q", kind)
}

// Notification is the webhook payload (and the content of emails and syslog messages).
type Notification struct {
	Transition string    `json:"transition" jsonschema:"enum=firing,enum=resolved,enum=test"`
	Time       time.Time `json:"ts"`
	Rule       struct {
		ID, Name, Kind, Severity string
	} `json:"rule"`
	Subject struct {
		ID, Name string
	} `json:"subject"`
	Value   float64 `json:"value"`
	Message string  `json:"message"`
	Link    string  `json:"link,omitempty"`
}

// ClickHouse locates the telemetry store for ids_alerts (optional).
type ClickHouse struct {
	URL, Username, Password string
}

// Engine evaluates rules and notifies channels.
type Engine struct {
	St        *store.Store
	CH        *ClickHouse
	Box       *seal.Box
	HTTP      *http.Client
	Log       *slog.Logger
	PublicURL string
	// Retry is the delay between delivery attempts (default 1 s; tests shorten it).
	Retry time.Duration

	mu        sync.Mutex
	forwarder map[string]*syslogfwd.Forwarder
}

func (e *Engine) log() *slog.Logger {
	if e.Log == nil {
		return slog.Default()
	}
	return e.Log
}

func message(r store.AlertRule, p Params, sub store.Subject, transition string) string {
	if r.Kind == "telemetry_anomaly" && p.Query != nil && p.Baseline != nil {
		return anomalyMessage(p.Query, p.Baseline, sub, p.WindowMinutes, transition)
	}
	if r.Kind == "telemetry_query" && p.Query != nil {
		what := p.Query.message(sub, p.WindowMinutes)
		if transition == "resolved" {
			return "resolved: " + what
		}
		return what
	}
	what := map[string]string{
		"device_offline":   fmt.Sprintf("device %s has not sent a heartbeat for %d minutes", sub.Name, p.Minutes),
		"config_failed":    fmt.Sprintf("device %s failed to apply its configuration", sub.Name),
		"config_drift":     fmt.Sprintf("device %s runs a configuration that differs from Central's", sub.Name),
		"cert_expiring":    fmt.Sprintf("device %s certificate expires within %d days", sub.Name, p.Days),
		"license_expiring": licenseMessage(sub, p.Days),
		"ipdr_case_due":    caseMessage(sub),
		"ids_alerts":       fmt.Sprintf("device %s raised %.0f IDS alerts of severity %d or worse in %d minutes", sub.Name, sub.Value, p.Severity, p.WindowMinutes),
		"audit_denied":     fmt.Sprintf("%.0f denied requests to Central in %d minutes", sub.Value, p.WindowMinutes),
		"local_override":   fmt.Sprintf("device %s has refused Central changes (local override) for more than %d minutes", sub.Name, p.Minutes),
	}[r.Kind]
	if transition == "resolved" {
		return "resolved: " + what
	}
	return what
}

// match returns the subjects for which rule r currently holds.
func (e *Engine) match(ctx context.Context, r store.AlertRule, p Params) ([]store.Subject, error) {
	switch r.Kind {
	case "device_offline":
		return e.St.OfflineDevices(ctx, r.GroupID, p.Minutes)
	case "config_failed":
		return e.St.ConfigFailedDevices(ctx, r.GroupID)
	case "config_drift":
		return e.St.DriftDevices(ctx, r.GroupID)
	case "cert_expiring":
		return e.St.CertExpiringDevices(ctx, r.GroupID, p.Days)
	case "license_expiring":
		return e.St.LicenseExpiringDevices(ctx, r.GroupID, p.Days)
	case "ipdr_case_due":
		return e.St.IPDRCasesDue(ctx, p.Days)
	case "local_override":
		return e.St.OverrideDevices(ctx, r.GroupID, p.Minutes)
	case "telemetry_query":
		return e.matchQuery(ctx, r, p)
	case "telemetry_anomaly":
		return e.matchAnomaly(ctx, r, p)
	case "audit_denied":
		n, err := e.St.DeniedRequests(ctx, p.WindowMinutes)
		if err != nil || n < p.Count {
			return nil, err
		}
		return []store.Subject{{ID: "fleet", Name: "fleet", Value: float64(n)}}, nil
	case "ids_alerts":
		if e.CH == nil {
			return nil, errors.New("ids_alerts needs the ClickHouse telemetry store")
		}
		// The rule's tenant's devices only (ADR-0136 §7): ClickHouse rows carry no tenant.
		devices, err := e.St.DevicesIn(ctx, r.GroupID)
		if err != nil {
			return nil, err
		}
		ids := make([]string, 0, len(devices))
		for id := range devices {
			ids = append(ids, id)
		}
		counts, err := e.idsCounts(ctx, p, ids)
		if err != nil {
			return nil, err
		}
		var out []store.Subject
		for id, n := range counts {
			if name, ok := devices[id]; ok && n >= p.Count {
				out = append(out, store.Subject{ID: id, Name: name, Value: float64(n)})
			}
		}
		return out, nil
	}
	return nil, fmt.Errorf("unknown kind %q", r.Kind)
}

func (e *Engine) idsCounts(ctx context.Context, p Params, devices []string) (map[string]int, error) {
	if len(devices) == 0 {
		return map[string]int{}, nil
	}
	q := url.Values{}
	q.Set("query", "SELECT device_id, count() FROM gencore.ids_alerts WHERE ts > now() - toIntervalMinute({w:UInt32}) AND severity <= {s:UInt8} AND has({devs:Array(String)}, device_id) GROUP BY device_id FORMAT TSV")
	q.Set("param_devs", chArray(devices))
	q.Set("param_w", strconv.Itoa(p.WindowMinutes))
	q.Set("param_s", strconv.Itoa(p.Severity))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(e.CH.URL, "/")+"/?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	if e.CH.Username != "" {
		req.Header.Set("X-ClickHouse-User", e.CH.Username)
		req.Header.Set("X-ClickHouse-Key", e.CH.Password)
	}
	resp, err := e.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("clickhouse %s: %s", resp.Status, strings.TrimSpace(string(b)))
	}
	out := map[string]int{}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if f := strings.Split(line, "\t"); len(f) == 2 {
			n, _ := strconv.Atoi(f[1])
			out[f[0]] = n
		}
	}
	return out, nil
}

func (e *Engine) client() *http.Client {
	if e.HTTP != nil {
		return e.HTTP
	}
	return &http.Client{Timeout: 15 * time.Second}
}

// Evaluate runs every enabled rule once and notifies on transitions.
func (e *Engine) Evaluate(ctx context.Context) error {
	rules, err := e.St.ListRules(ctx)
	if err != nil {
		return err
	}
	channels, err := e.St.ListChannels(ctx)
	if err != nil {
		return err
	}
	byID := map[string]store.AlertChannel{}
	for _, c := range channels {
		byID[c.ID] = c
	}
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		p, err := ParseParams(r.Kind, r.Params)
		if err != nil {
			e.log().Warn("alert rule has invalid params", "rule", r.Name, "err", err)
			continue
		}
		subs, err := e.match(ctx, r, p)
		if err != nil {
			e.log().Warn("alert rule evaluation failed", "rule", r.Name, "err", err)
			continue // keep the current state rather than resolving on an error
		}
		firing, err := e.St.FiringFor(ctx, r.ID)
		if err != nil {
			return err
		}
		now := map[string]bool{}
		for _, sub := range subs {
			now[sub.ID] = true
			_, was := firing[sub.ID]
			if err := e.St.SetFiring(ctx, r.ID, sub.ID, sub.Name, sub.Value); err != nil {
				return err
			}
			if !was {
				e.notify(ctx, r, p, sub, "firing", byID)
			}
		}
		for id, f := range firing {
			if now[id] {
				continue
			}
			if err := e.St.Resolve(ctx, r.ID, id); err != nil {
				return err
			}
			e.notify(ctx, r, p, store.Subject{ID: id, Name: f.SubjectName, Value: f.Value}, "resolved", byID)
		}
	}
	return nil
}

func (e *Engine) notification(r store.AlertRule, p Params, sub store.Subject, transition string) Notification {
	n := Notification{Transition: transition, Time: time.Now().UTC(), Value: sub.Value, Message: message(r, p, sub, transition)}
	n.Rule.ID, n.Rule.Name, n.Rule.Kind, n.Rule.Severity = r.ID, r.Name, r.Kind, r.Severity
	n.Subject.ID, n.Subject.Name = sub.ID, sub.Name
	if e.PublicURL != "" && sub.ID != "fleet" {
		dev, _, _ := strings.Cut(sub.ID, "/") // client subjects are <device>/<address>
		n.Link = strings.TrimRight(e.PublicURL, "/") + "/devices/" + dev
		if r.Kind == "ipdr_case_due" {
			n.Link = strings.TrimRight(e.PublicURL, "/") + "/ipdr/cases/" + sub.ID
		}
	}
	return n
}

func (e *Engine) notify(ctx context.Context, r store.AlertRule, p Params, sub store.Subject, transition string, channels map[string]store.AlertChannel) {
	n := e.notification(r, p, sub, transition)
	for _, id := range r.ChannelIDs {
		c, ok := channels[id]
		if !ok || !c.Enabled {
			continue
		}
		err := e.deliverWithRetry(ctx, c, n)
		ruleID, chID := r.ID, c.ID
		ev := store.AlertEvent{RuleID: &ruleID, RuleName: r.Name, Subject: sub.ID, SubjectName: sub.Name, Transition: transition, Severity: r.Severity,
			Message: n.Message, ChannelID: &chID, ChannelName: c.Name, Delivered: err == nil}
		if err != nil {
			ev.Error = err.Error()
			e.log().Warn("alert delivery failed", "channel", c.Name, "rule", r.Name, "err", err)
		}
		if err := e.St.RecordAlertEvent(ctx, ev); err != nil {
			e.log().Warn("record alert event", "err", err)
		}
	}
}

// Test sends a test notification through a channel and records the outcome.
func (e *Engine) Test(ctx context.Context, c store.AlertChannel) error {
	n := Notification{Transition: "test", Time: time.Now().UTC(), Message: "test notification from Gencore Central"}
	n.Rule.Name, n.Rule.Severity, n.Subject.ID, n.Subject.Name = "test", "info", "fleet", "fleet"
	err := e.deliverWithRetry(ctx, c, n)
	chID := c.ID
	ev := store.AlertEvent{RuleName: "test", Subject: "fleet", Transition: "test", Severity: "info", Message: n.Message, ChannelID: &chID, ChannelName: c.Name, Delivered: err == nil}
	if err != nil {
		ev.Error = err.Error()
	}
	_ = e.St.RecordAlertEvent(ctx, ev)
	return err
}

func (e *Engine) deliverWithRetry(ctx context.Context, c store.AlertChannel, n Notification) error {
	wait := e.Retry
	if wait <= 0 {
		wait = time.Second
	}
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		if err = e.deliver(ctx, c, n); err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait << attempt):
		}
	}
	return err
}

func (e *Engine) secret(c store.AlertChannel) (string, error) {
	if c.SealedSecret() == "" {
		return "", nil
	}
	if e.Box == nil {
		return "", errors.New("the secrets key is not configured")
	}
	return e.Box.Open(c.SealedSecret(), c.ID)
}

// WebhookConfig, EmailConfig and SyslogConfig are the channel configurations.
type WebhookConfig struct {
	URL string `json:"url"`
}

// EmailConfig configures SMTP delivery.
type EmailConfig = mailer.Config

// ValidateChannel checks a channel's configuration.
func ValidateChannel(kind string, raw json.RawMessage) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	switch kind {
	case "webhook":
		var c WebhookConfig
		if err := dec.Decode(&c); err != nil {
			return err
		}
		u, err := url.Parse(c.URL)
		localHTTP := u != nil && u.Scheme == "http" && isLocal(u.Hostname())
		if err != nil || u.Host == "" || (u.Scheme != "https" && !localHTTP) {
			return errors.New("webhook url must be https (http only to localhost)")
		}
	case "email":
		var c EmailConfig
		if err := dec.Decode(&c); err != nil {
			return err
		}
		if c.Host == "" || c.Port <= 0 || c.Port > 65535 || c.From == "" || len(c.To) == 0 || len(c.To) > 20 {
			return errors.New("email needs host, port, from and 1-20 recipients")
		}
		for _, a := range append([]string{c.From}, c.To...) {
			if strings.ContainsAny(a, "\r\n<>") || !strings.Contains(a, "@") {
				return fmt.Errorf("invalid address %q", a)
			}
		}
		if c.TLS == "none" && !isLocal(c.Host) {
			return errors.New("tls none is only allowed towards localhost")
		}
		if c.TLS != "" && c.TLS != "starttls" && c.TLS != "implicit" && c.TLS != "none" {
			return errors.New("tls must be starttls, implicit or none")
		}
	case "syslog":
		var c appconfig.SyslogTarget
		if err := dec.Decode(&c); err != nil {
			return err
		}
		if h, p, err := net.SplitHostPort(c.Address); err != nil || h == "" || p == "" {
			return errors.New("syslog address must be host:port")
		}
	default:
		return fmt.Errorf("unknown channel kind %q", kind)
	}
	return nil
}

func isLocal(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (e *Engine) deliver(ctx context.Context, c store.AlertChannel, n Notification) error {
	body, _ := json.Marshal(n)
	switch c.Kind {
	case "webhook":
		var cfg WebhookConfig
		if err := json.Unmarshal(c.Config, &cfg); err != nil {
			return err
		}
		secret, err := e.secret(c)
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.URL, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "gencore-central")
		if secret != "" {
			ts := strconv.FormatInt(time.Now().Unix(), 10)
			req.Header.Set("X-Gencore-Timestamp", ts)
			req.Header.Set("X-Gencore-Signature", "sha256="+Sign(secret, ts, body))
		}
		resp, err := e.client().Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		if resp.StatusCode/100 != 2 {
			return fmt.Errorf("webhook answered %s", resp.Status)
		}
		return nil
	case "email":
		var cfg EmailConfig
		if err := json.Unmarshal(c.Config, &cfg); err != nil {
			return err
		}
		password, err := e.secret(c)
		if err != nil {
			return err
		}
		return sendMail(ctx, cfg, password, n)
	case "syslog":
		var t appconfig.SyslogTarget
		if err := json.Unmarshal(c.Config, &t); err != nil {
			return err
		}
		e.syslog(c.ID, t).Send(syslogfwd.Message{
			Time: n.Time, Severity: syslogSeverity(n.Rule.Severity),
			Kind: "alert", ID: n.Rule.Kind, Text: n.Message,
			Fields: map[string]string{"rule": n.Rule.Name, "transition": n.Transition, "subject": n.Subject.Name, "subject_id": n.Subject.ID},
		})
		return nil // queued; the forwarder retries and counts drops
	}
	return fmt.Errorf("unknown channel kind %q", c.Kind)
}

func (e *Engine) syslog(id string, t appconfig.SyslogTarget) *syslogfwd.Forwarder {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.forwarder == nil {
		e.forwarder = map[string]*syslogfwd.Forwarder{}
	}
	f, ok := e.forwarder[id]
	if !ok {
		f = syslogfwd.New(syslogfwd.Options{AppName: "gencore-central", Product: "Central", Logger: e.log()})
		e.forwarder[id] = f
	}
	f.Configure("", []appconfig.SyslogTarget{t})
	return f
}

func syslogSeverity(s string) syslogfwd.Severity {
	switch s {
	case "critical":
		return syslogfwd.SevCritical
	case "warning":
		return syslogfwd.SevWarning
	}
	return syslogfwd.SevInfo
}

const leaderKey = 0x616c657274 // "alert"

// Run evaluates every tenant's rules every interval on the replica that holds the alerting lock.
func (e *Engine) Run(ctx context.Context, interval time.Duration) error {
	if interval <= 0 {
		interval = time.Minute
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		release, leader, err := e.St.TryLeader(ctx, leaderKey)
		if err != nil {
			e.log().Warn("alerting leader election", "err", err)
		}
		for leader {
			// Every tenant's rules see only that tenant's devices and telemetry (ADR-0136 §10).
			if err := e.St.ForEachTenant(ctx, func(ctx context.Context, _ string) error { return e.Evaluate(ctx) }); err != nil {
				e.log().Warn("alert evaluation", "err", err)
				break
			}
			_ = e.St.PurgeAlertEvents(ctx)
			select {
			case <-ctx.Done():
				release()
				return nil
			case <-t.C:
			}
		}
		if release != nil {
			release()
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// Sign is the webhook signature: hex HMAC-SHA256 over "<timestamp>.<body>".
func Sign(secret, timestamp string, body []byte) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(timestamp + "."))
	m.Write(body)
	return hex.EncodeToString(m.Sum(nil))
}

func sendMail(ctx context.Context, cfg EmailConfig, password string, n Notification) error {
	var body strings.Builder
	fmt.Fprintf(&body, "%s\n\nRule: %s (%s)\nSubject: %s\nTime: %s\n", n.Message, n.Rule.Name, n.Rule.Kind, n.Subject.Name, n.Time.Format(time.RFC3339))
	if n.Link != "" {
		fmt.Fprintf(&body, "Open: %s\n", n.Link)
	}
	return mailer.Send(ctx, cfg, password, mailer.Message{
		Subject: fmt.Sprintf("[Gencore %s] %s: %s", strings.ToUpper(n.Rule.Severity), n.Transition, n.Message),
		Body:    body.String(), Time: n.Time})
}

// Close stops syslog forwarders.
func (e *Engine) Close() {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, f := range e.forwarder {
		f.Close()
	}
}

// licenseMessage names the device and its licence's days left (sub.Value; negative once expired).
func licenseMessage(sub store.Subject, days int) string {
	if left := int(sub.Value); left < 0 {
		return fmt.Sprintf("device %s licence expired %d days ago (subscription updates stop when its grace period ends)", sub.Name, -left)
	} else if left == 0 {
		return fmt.Sprintf("device %s licence expires today", sub.Name)
	} else if left <= days {
		return fmt.Sprintf("device %s licence expires in %d days", sub.Name, left)
	}
	return fmt.Sprintf("device %s licence expires within %d days", sub.Name, days)
}

// caseMessage names the case by its number only: a mail is not the place for its details.
func caseMessage(sub store.Subject) string {
	due := time.UnixMilli(int64(sub.Value)).UTC()
	if due.Before(time.Now()) {
		return fmt.Sprintf("IPDR case %s was due at %s UTC", sub.Name, due.Format("2006-01-02 15:04"))
	}
	return fmt.Sprintf("IPDR case %s is due at %s UTC", sub.Name, due.Format("2006-01-02 15:04"))
}
