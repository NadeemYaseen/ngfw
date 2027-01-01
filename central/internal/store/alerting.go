package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// AlertChannel delivers notifications (the secret is write-only).
type AlertChannel struct {
	ID        string          `json:"id"`
	Name      string          `json:"name" jsonschema:"required"`
	Kind      string          `json:"kind" jsonschema:"required,enum=webhook,enum=email,enum=syslog"`
	Config    json.RawMessage `json:"config" jsonschema:"description=webhook: {url}; email: {host, port, from, to[], username, tls: starttls|implicit}; syslog: {address, protocol, format}"`
	HasSecret bool            `json:"has_secret"`
	Enabled   bool            `json:"enabled"`
	CreatedAt time.Time       `json:"created_at"`
	sealed    string
}

// SealedSecret returns the sealed secret (webhook HMAC key or SMTP password).
func (c AlertChannel) SealedSecret() string { return c.sealed }

// AlertRule is an alerting rule.
type AlertRule struct {
	ID         string          `json:"id"`
	Name       string          `json:"name" jsonschema:"required"`
	Kind       string          `json:"kind" jsonschema:"required,enum=device_offline,enum=config_failed,enum=config_drift,enum=cert_expiring,enum=license_expiring,enum=ipdr_case_due,enum=ids_alerts,enum=audit_denied,enum=local_override,enum=telemetry_query,enum=telemetry_anomaly"`
	Params     json.RawMessage `json:"params" jsonschema:"description=device_offline and local_override: {minutes}; cert_expiring\\, license_expiring and ipdr_case_due: {days}; ids_alerts: {count\\, severity\\, window_minutes}; audit_denied: {count\\, window_minutes}; telemetry_query: {query\\, window_minutes} (ADR-0117); telemetry_anomaly: {query\\, baseline\\, window_minutes} (ADR-0123)"`
	GroupID    *string         `json:"group_id"`
	Severity   string          `json:"severity" jsonschema:"enum=critical,enum=warning,enum=info"`
	ChannelIDs []string        `json:"channel_ids"`
	Enabled    bool            `json:"enabled"`
	CreatedAt  time.Time       `json:"created_at"`
	UpdatedAt  time.Time       `json:"updated_at"`
}

const channelCols = `id::text, name, kind, config, secret_sealed, enabled, created_at`

func scanChannel(r pgx.Row) (AlertChannel, error) {
	var c AlertChannel
	var cfg []byte
	var sealed *string
	if err := r.Scan(&c.ID, &c.Name, &c.Kind, &cfg, &sealed, &c.Enabled, &c.CreatedAt); err != nil {
		return c, mapErr(err)
	}
	c.Config = cfg
	if sealed != nil {
		c.sealed, c.HasSecret = *sealed, true
	}
	return c, nil
}

// ListChannels returns all channels.
func (s *Store) ListChannels(ctx context.Context) ([]AlertChannel, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT `+channelCols+` FROM alert_channels WHERE `+tenantCond("tenant_id", 1)+` ORDER BY name`, ta)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AlertChannel{}
	for rows.Next() {
		c, err := scanChannel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// GetChannel returns one channel.
func (s *Store) GetChannel(ctx context.Context, id string) (AlertChannel, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return AlertChannel{}, err
	}
	return scanChannel(s.pool.QueryRow(ctx, `SELECT `+channelCols+` FROM alert_channels WHERE id = $1 AND `+tenantCond("tenant_id", 2), id, ta))
}

// SaveChannel creates (id == "") or replaces a channel; sealedSecret nil keeps the stored one,
// a pointer to "" removes it.
func (s *Store) SaveChannel(ctx context.Context, id string, c AlertChannel, sealedSecret *string) (AlertChannel, error) {
	cfg := string(c.Config)
	if cfg == "" {
		cfg = "{}"
	}
	ta, err := tenantArg(ctx)
	if err != nil {
		return AlertChannel{}, err
	}
	if id == "" {
		var tid string
		if tid, err = writeTenant(ctx); err != nil {
			return AlertChannel{}, err
		}
		err = s.pool.QueryRow(ctx, `INSERT INTO alert_channels (name, kind, config, enabled, tenant_id) VALUES ($1, $2, $3::jsonb, $4, $5) RETURNING id::text`,
			c.Name, c.Kind, cfg, c.Enabled, tid).Scan(&id)
	} else {
		var tag interface{ RowsAffected() int64 }
		tag, err = s.pool.Exec(ctx, `UPDATE alert_channels SET name = $2, kind = $3, config = $4::jsonb, enabled = $5 WHERE id = $1 AND `+tenantCond("tenant_id", 6),
			id, c.Name, c.Kind, cfg, c.Enabled, ta)
		if err == nil && tag.RowsAffected() == 0 {
			return AlertChannel{}, ErrNotFound
		}
	}
	if err != nil {
		return AlertChannel{}, mapErr(err)
	}
	if sealedSecret != nil {
		var v any
		if *sealedSecret != "" {
			v = *sealedSecret
		}
		if _, err := s.pool.Exec(ctx, `UPDATE alert_channels SET secret_sealed = $2 WHERE id = $1 AND `+tenantCond("tenant_id", 3), id, v, ta); err != nil {
			return AlertChannel{}, err
		}
	}
	return s.GetChannel(ctx, id)
}

// DeleteChannel removes a channel and drops it from rules.
func (s *Store) DeleteChannel(ctx context.Context, id string) error {
	ta, err := tenantArg(ctx)
	if err != nil {
		return err
	}
	return mapErr(pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var tid string
		if err := tx.QueryRow(ctx, `SELECT tenant_id::text FROM alert_channels WHERE id = $1 AND `+tenantCond("tenant_id", 2)+` FOR UPDATE`, id, ta).Scan(&tid); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE alert_rules SET channel_ids = array_remove(channel_ids, $1::uuid) WHERE tenant_id = $2`, id, tid); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE report_templates SET channel_ids = array_remove(channel_ids, $1::uuid) WHERE tenant_id = $2`, id, tid); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM alert_channels WHERE id = $1 AND tenant_id = $2`, id, tid)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return err
	}))
}

const ruleCols = `id::text, name, kind, params, group_id::text, severity, channel_ids::text[], enabled, created_at, updated_at`

func scanRule(r pgx.Row) (AlertRule, error) {
	var a AlertRule
	var params []byte
	if err := r.Scan(&a.ID, &a.Name, &a.Kind, &params, &a.GroupID, &a.Severity, &a.ChannelIDs, &a.Enabled, &a.CreatedAt, &a.UpdatedAt); err != nil {
		return a, mapErr(err)
	}
	a.Params = params
	if a.ChannelIDs == nil {
		a.ChannelIDs = []string{}
	}
	return a, nil
}

// ListRules returns all rules.
func (s *Store) ListRules(ctx context.Context) ([]AlertRule, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT `+ruleCols+` FROM alert_rules WHERE `+tenantCond("tenant_id", 1)+` ORDER BY name`, ta)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AlertRule{}
	for rows.Next() {
		a, err := scanRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// SaveRule creates (id == "") or replaces a rule; disabling clears its firing state.
func (s *Store) SaveRule(ctx context.Context, id string, a AlertRule) (AlertRule, error) {
	params := string(a.Params)
	if params == "" {
		params = "{}"
	}
	if a.ChannelIDs == nil {
		a.ChannelIDs = []string{}
	}
	ta, err := tenantArg(ctx)
	if err != nil {
		return AlertRule{}, err
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tid := ""
		if id == "" {
			var err error
			if tid, err = writeTenant(ctx); err != nil {
				return err
			}
		} else if err := tx.QueryRow(ctx, `SELECT tenant_id::text FROM alert_rules WHERE id = $1 AND `+tenantCond("tenant_id", 2), id, ta).Scan(&tid); err != nil {
			return err
		}
		if err := sameTenantChannels(ctx, tx, tid, a.ChannelIDs); err != nil {
			return err
		}
		if id == "" {
			return tx.QueryRow(ctx, `INSERT INTO alert_rules (name, kind, params, group_id, severity, channel_ids, enabled, tenant_id)
				VALUES ($1, $2, $3::jsonb, $4, $5, $6::uuid[], $7, $8) RETURNING id::text`,
				a.Name, a.Kind, params, a.GroupID, a.Severity, a.ChannelIDs, a.Enabled, tid).Scan(&id)
		}
		tag, err := tx.Exec(ctx, `UPDATE alert_rules SET name = $2, kind = $3, params = $4::jsonb, group_id = $5, severity = $6,
			channel_ids = $7::uuid[], enabled = $8, updated_at = now() WHERE id = $1 AND tenant_id = $9`, id, a.Name, a.Kind, params, a.GroupID, a.Severity, a.ChannelIDs, a.Enabled, tid)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		if !a.Enabled {
			_, err = tx.Exec(ctx, `DELETE FROM alert_state WHERE rule_id = $1`, id)
		}
		return err
	})
	if err != nil {
		return AlertRule{}, mapErr(err)
	}
	return scanRule(s.pool.QueryRow(ctx, `SELECT `+ruleCols+` FROM alert_rules WHERE id = $1`, id))
}

// sameTenantChannels refuses channel ids that are not channels of tenant tid (rules and report
// templates hold them in an array, which no foreign key covers).
func sameTenantChannels(ctx context.Context, tx pgx.Tx, tid string, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	var missing int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM unnest($1::uuid[]) x(id) WHERE NOT EXISTS (SELECT 1 FROM alert_channels c WHERE c.id = x.id AND c.tenant_id = $2)`,
		ids, tid).Scan(&missing); err != nil {
		return err
	}
	if missing > 0 {
		return fmt.Errorf("%w: unknown alert channel", ErrInvalid)
	}
	return nil
}

// DeleteRule removes a rule (its state cascades).
func (s *Store) DeleteRule(ctx context.Context, id string) error {
	ta, err := tenantArg(ctx)
	if err != nil {
		return err
	}
	tag, err := s.pool.Exec(ctx, `DELETE FROM alert_rules WHERE id = $1 AND `+tenantCond("tenant_id", 2), id, ta)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// Firing is one firing (rule, subject).
type Firing struct {
	RuleID      string    `json:"rule_id"`
	RuleName    string    `json:"rule_name"`
	Kind        string    `json:"kind"`
	Severity    string    `json:"severity"`
	Subject     string    `json:"subject"`
	SubjectName string    `json:"subject_name"`
	Value       float64   `json:"value"`
	Since       time.Time `json:"firing_since"`
}

// FiringFor returns a rule's firing subjects.
func (s *Store) FiringFor(ctx context.Context, ruleID string) (map[string]Firing, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT subject, subject_name, value, firing_since FROM alert_state WHERE rule_id = $1 AND `+ruleInScope("rule_id", 2), ruleID, ta)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]Firing{}
	for rows.Next() {
		f := Firing{RuleID: ruleID}
		if err := rows.Scan(&f.Subject, &f.SubjectName, &f.Value, &f.Since); err != nil {
			return nil, err
		}
		out[f.Subject] = f
	}
	return out, rows.Err()
}

// SetFiring records a subject as firing (insert or refresh value).
func (s *Store) SetFiring(ctx context.Context, ruleID, subject, name string, value float64) error {
	ta, err := tenantArg(ctx)
	if err != nil {
		return err
	}
	tag, err := s.pool.Exec(ctx, `INSERT INTO alert_state (rule_id, subject, subject_name, value) SELECT $1, $2, $3, $4 WHERE `+ruleInScope("$1::uuid", 5)+`
		ON CONFLICT (rule_id, subject) DO UPDATE SET value = excluded.value, subject_name = excluded.subject_name`, ruleID, subject, name, value, ta)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return mapErr(err)
}

// ruleInScope is a condition that col names a rule of the tenant bound at $n.
func ruleInScope(col string, n int) string {
	return fmt.Sprintf("EXISTS (SELECT 1 FROM alert_rules sr WHERE sr.id = %s AND %s)", col, tenantCond("sr.tenant_id", n))
}

// Resolve removes a firing subject.
func (s *Store) Resolve(ctx context.Context, ruleID, subject string) error {
	ta, err := tenantArg(ctx)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `DELETE FROM alert_state WHERE rule_id = $1 AND subject = $2 AND `+ruleInScope("rule_id", 3), ruleID, subject, ta)
	return err
}

// ActiveAlerts lists everything firing.
func (s *Store) ActiveAlerts(ctx context.Context) ([]Firing, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT st.rule_id::text, r.name, r.kind, r.severity, st.subject, st.subject_name, st.value, st.firing_since
		FROM alert_state st JOIN alert_rules r ON r.id = st.rule_id WHERE `+tenantCond("r.tenant_id", 1)+` ORDER BY st.firing_since DESC`, ta)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Firing{}
	for rows.Next() {
		var f Firing
		if err := rows.Scan(&f.RuleID, &f.RuleName, &f.Kind, &f.Severity, &f.Subject, &f.SubjectName, &f.Value, &f.Since); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// AlertEvent is one delivery attempt record.
type AlertEvent struct {
	ID          int64     `json:"id"`
	Time        time.Time `json:"ts"`
	RuleID      *string   `json:"rule_id"`
	RuleName    string    `json:"rule_name"`
	Subject     string    `json:"subject"`
	SubjectName string    `json:"subject_name"`
	Transition  string    `json:"transition" jsonschema:"enum=firing,enum=resolved,enum=test"`
	Severity    string    `json:"severity"`
	Message     string    `json:"message"`
	ChannelID   *string   `json:"channel_id"`
	ChannelName string    `json:"channel_name"`
	Delivered   bool      `json:"delivered"`
	Error       string    `json:"error"`
}

// RecordAlertEvent stores a delivery outcome.
func (s *Store) RecordAlertEvent(ctx context.Context, e AlertEvent) error {
	tid, err := writeTenant(ctx)
	if err != nil {
		return err
	}
	if len(e.Error) > 1024 {
		e.Error = e.Error[:1024]
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO alert_events (rule_id, rule_name, subject, subject_name, transition, severity, message, channel_id, channel_name, delivered, error, tenant_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
		e.RuleID, e.RuleName, e.Subject, e.SubjectName, e.Transition, e.Severity, e.Message, e.ChannelID, e.ChannelName, e.Delivered, e.Error, tid)
	return err
}

// ListAlertEvents returns recent events, newest first.
func (s *Store) ListAlertEvents(ctx context.Context, limit int) ([]AlertEvent, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	ta, err := tenantArg(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT id, ts, rule_id::text, rule_name, subject, subject_name, transition, severity, message, channel_id::text, channel_name, delivered, error
		FROM alert_events WHERE `+tenantCond("tenant_id", 2)+` ORDER BY id DESC LIMIT $1`, limit, ta)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AlertEvent{}
	for rows.Next() {
		var e AlertEvent
		if err := rows.Scan(&e.ID, &e.Time, &e.RuleID, &e.RuleName, &e.Subject, &e.SubjectName, &e.Transition, &e.Severity, &e.Message, &e.ChannelID, &e.ChannelName, &e.Delivered, &e.Error); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// PurgeAlertEvents deletes events of every tenant older than 90 days (housekeeping; no scope).
func (s *Store) PurgeAlertEvents(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM alert_events WHERE ts < now() - interval '90 days'`)
	return err
}

// Subject is a device that matches an alert condition.
type Subject struct {
	ID, Name string
	Value    float64
	// Baseline is what is usual for the subject (telemetry_anomaly rules, ADR-0123); it is
	// used in messages and not stored.
	Baseline float64
}

func groupCond(groupID *string, args *[]any) string {
	if groupID == nil {
		return "true"
	}
	*args = append(*args, *groupID)
	return fmt.Sprintf("group_id = $%d", len(*args))
}

func (s *Store) subjects(ctx context.Context, cond string, args []any) ([]Subject, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return nil, err
	}
	args = append(args, ta)
	rows, err := s.pool.Query(ctx, `SELECT id::text, name, 0 FROM devices WHERE `+cond+` AND `+tenantCond("tenant_id", len(args))+` ORDER BY name`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Subject
	for rows.Next() {
		var sub Subject
		if err := rows.Scan(&sub.ID, &sub.Name, &sub.Value); err != nil {
			return nil, err
		}
		out = append(out, sub)
	}
	return out, rows.Err()
}

// OfflineDevices are enrolled active devices without a heartbeat for minutes.
func (s *Store) OfflineDevices(ctx context.Context, groupID *string, minutes int) ([]Subject, error) {
	args := []any{fmt.Sprintf("%d minutes", minutes)}
	return s.subjects(ctx, `status = 'active' AND cert_serial IS NOT NULL AND (last_seen IS NULL OR last_seen < now() - $1::interval) AND `+groupCond(groupID, &args), args)
}

// ConfigFailedDevices are devices whose latest deploy failed.
func (s *Store) ConfigFailedDevices(ctx context.Context, groupID *string) ([]Subject, error) {
	args := []any{}
	return s.subjects(ctx, `apply_status = 'failed' AND `+groupCond(groupID, &args), args)
}

// DriftDevices are devices whose running config differs from the applied version.
func (s *Store) DriftDevices(ctx context.Context, groupID *string) ([]Subject, error) {
	args := []any{}
	return s.subjects(ctx, `applied_version > 0 AND running_hash <> '' AND running_hash <> applied_hash AND `+groupCond(groupID, &args), args)
}

// CertExpiringDevices are devices whose certificate expires within days.
func (s *Store) CertExpiringDevices(ctx context.Context, groupID *string, days int) ([]Subject, error) {
	args := []any{fmt.Sprintf("%d days", days)}
	return s.subjects(ctx, `status = 'active' AND cert_not_after < now() + $1::interval AND `+groupCond(groupID, &args), args)
}

// LicenseExpiringDevices are active devices whose assigned licence expires within days or has
// expired (DOC-04, ADR-0173); Value is the whole days left (negative once expired).
func (s *Store) LicenseExpiringDevices(ctx context.Context, groupID *string, days int) ([]Subject, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return nil, err
	}
	args := []any{fmt.Sprintf("%d days", days)}
	cond := groupCond(groupID, &args)
	args = append(args, ta)
	rows, err := s.pool.Query(ctx, `SELECT d.id::text, d.name, floor(extract(epoch FROM l.expires_at - now()) / 86400)
		FROM devices d JOIN license_assignments a ON a.device_id = d.id JOIN licenses l ON l.id = a.license_id
		WHERE d.status = 'active' AND l.expires_at < now() + $1::interval AND `+strings.ReplaceAll(cond, "group_id", "d.group_id")+`
		AND `+tenantCond("d.tenant_id", len(args))+` ORDER BY d.name`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Subject
	for rows.Next() {
		var sub Subject
		if err := rows.Scan(&sub.ID, &sub.Name, &sub.Value); err != nil {
			return nil, err
		}
		out = append(out, sub)
	}
	return out, rows.Err()
}

// OverrideDevices are active devices whose local override (ADR-0023) has been on for longer than
// minutes, by the appliance's own start time.
func (s *Store) OverrideDevices(ctx context.Context, groupID *string, minutes int) ([]Subject, error) {
	args := []any{fmt.Sprintf("%d minutes", minutes)}
	return s.subjects(ctx, `status = 'active' AND local_override IS NOT NULL AND (local_override->>'since')::timestamptz < now() - $1::interval AND `+groupCond(groupID, &args), args)
}

// DevicesIn returns device ids and names of a group (nil = all).
func (s *Store) DevicesIn(ctx context.Context, groupID *string) (map[string]string, error) {
	args := []any{}
	subs, err := s.subjects(ctx, groupCond(groupID, &args), args)
	out := map[string]string{}
	for _, sub := range subs {
		out[sub.ID] = sub.Name
	}
	return out, err
}

// ActiveDevicesIn are the active devices of a group (nil: all), as subjects.
func (s *Store) ActiveDevicesIn(ctx context.Context, groupID *string) ([]Subject, error) {
	args := []any{}
	return s.subjects(ctx, `status = 'active' AND `+groupCond(groupID, &args), args)
}

// DeniedRequests counts denied entries of the scope's audit chain within minutes.
func (s *Store) DeniedRequests(ctx context.Context, minutes int) (int, error) {
	owner, err := ownerArg(ctx)
	if err != nil {
		return 0, err
	}
	var n int
	err = s.pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE result = 'denied' AND ts > now() - $1::interval AND `+ownerCond("tenant_id", 2),
		fmt.Sprintf("%d minutes", minutes), owner).Scan(&n)
	return n, err
}
