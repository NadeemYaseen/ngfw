package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

// RouterSettings say what a flow source sends for IPDR besides flow records (ADR-0183 §10). The
// *Sealed fields are sealed with Central's secrets key and never leave the API.
type RouterSettings struct {
	// Syslog is the maker whose NAT log messages the source sends; "" none.
	Syslog string `json:"syslog,omitempty" jsonschema:"enum=,enum=mikrotik,enum=juniper"`
	// NATRouter is the source that translates for this one's users, when it is another.
	NATRouter string `json:"nat_router,omitempty" jsonschema:"description=Id of the router that translates this one's users\\, when it is not itself"`
	// RADIUS tells that accounting is taken from the source's addresses.
	RADIUS       bool       `json:"radius"`
	RADIUSSealed string     `json:"radius_sealed,omitempty"`
	API          *RouterAPI `json:"api,omitempty"`
}

// RouterAPI is how a MikroTik's users and leases are read.
type RouterAPI struct {
	// Address is the router's when it is not the source's first one.
	Address string `json:"address,omitempty"`
	Port    int    `json:"port,omitempty" jsonschema:"description=Default 8729 with TLS\\, 8728 without"`
	TLS     bool   `json:"tls"`
	User    string `json:"user"`
	// Pin is the SHA-256 of the certificate the router showed first.
	Pin            string `json:"pin,omitempty"`
	PasswordSealed string `json:"password_sealed,omitempty"`
}

// Router is a flow source with its IPDR settings and state.
type Router struct {
	ID          string         `json:"id"`
	TenantID    string         `json:"tenant_id"`
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Addresses   []string       `json:"addresses"`
	Enabled     bool           `json:"enabled"`
	Settings    RouterSettings `json:"settings"`
	Status      RouterStatus   `json:"status"`
	// LastFlow is the last flow or NAT event packet.
	LastFlow *time.Time `json:"last_flow,omitempty"`
}

// RouterStatus is what came from a router.
type RouterStatus struct {
	LastNAT      *time.Time `json:"last_nat,omitempty"`
	LastLogin    *time.Time `json:"last_login,omitempty"`
	Records      int64      `json:"records"`
	Ignored      int64      `json:"ignored" jsonschema:"description=Messages that are not about a translation"`
	Unreadable   int64      `json:"unreadable" jsonschema:"description=Messages about translations in a form that is not known"`
	UnreadableAt *time.Time `json:"unreadable_at,omitempty"`
	LastUnread   string     `json:"last_unread,omitempty"`
	PolledAt     *time.Time `json:"polled_at,omitempty"`
	PollError    string     `json:"poll_error,omitempty"`
	Sessions     int        `json:"sessions"`
	Leases       int        `json:"leases"`
}

// Redacted is the router without its sealed secrets.
func (r Router) Redacted() Router {
	r.Settings.RADIUSSealed = ""
	if r.Settings.API != nil {
		c := *r.Settings.API
		c.PasswordSealed = ""
		r.Settings.API = &c
	}
	return r
}

const routerCols = `s.id::text, s.tenant_id::text, s.name, s.description,
	COALESCE((SELECT array_agg(host(a.address) ORDER BY a.address) FROM flow_source_addresses a WHERE a.source_id = s.id), '{}'), s.enabled, s.ipdr, s.last_seen,
	t.last_nat, t.last_login, COALESCE(t.records, 0), COALESCE(t.ignored, 0), COALESCE(t.unreadable, 0), t.unreadable_at, COALESCE(t.last_unread, ''),
	t.polled_at, COALESCE(t.poll_error, ''), COALESCE(t.sessions, 0), COALESCE(t.leases, 0)`

// Routers lists the flow sources of the scope with their IPDR settings, secrets still sealed.
func (s *Store) Routers(ctx context.Context) ([]Router, error) { return s.routers(ctx, "") }

// Router returns one.
func (s *Store) Router(ctx context.Context, id string) (Router, error) {
	rs, err := s.routers(ctx, id)
	if err == nil && len(rs) == 0 {
		err = ErrNotFound
	}
	if err != nil {
		return Router{}, err
	}
	return rs[0], nil
}

func (s *Store) routers(ctx context.Context, id string) ([]Router, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT `+routerCols+` FROM flow_sources s LEFT JOIN router_status t ON t.source_id = s.id
		WHERE `+tenantCond("s.tenant_id", 1)+` AND ($2 = '' OR s.id::text = $2) ORDER BY s.name`, ta, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Router{}
	for rows.Next() {
		var r Router
		var set []byte
		if err := rows.Scan(&r.ID, &r.TenantID, &r.Name, &r.Description, &r.Addresses, &r.Enabled, &set, &r.LastFlow, &r.Status.LastNAT, &r.Status.LastLogin, &r.Status.Records, &r.Status.Ignored,
			&r.Status.Unreadable, &r.Status.UnreadableAt, &r.Status.LastUnread, &r.Status.PolledAt, &r.Status.PollError, &r.Status.Sessions, &r.Status.Leases); err != nil {
			return nil, err
		}
		if len(set) > 0 {
			if err := json.Unmarshal(set, &r.Settings); err != nil {
				return nil, err
			}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// SetRouterSettings stores a router's IPDR settings.
func (s *Store) SetRouterSettings(ctx context.Context, id string, set RouterSettings) error {
	raw, err := json.Marshal(set)
	if err != nil {
		return err
	}
	ta, err := tenantArg(ctx)
	if err != nil {
		return err
	}
	tag, err := s.pool.Exec(ctx, `UPDATE flow_sources SET ipdr = $2, updated_at = now() WHERE id::text = $1 AND `+tenantCond("tenant_id", 3), id, string(raw), ta)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// PinRouter remembers the certificate a router's API showed first.
func (s *Store) PinRouter(ctx context.Context, id, pin string) error {
	ta, err := tenantArg(ctx)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `UPDATE flow_sources SET ipdr = jsonb_set(ipdr, '{api,pin}', to_jsonb($2::text))
		WHERE id::text = $1 AND ipdr -> 'api' IS NOT NULL AND COALESCE(ipdr #>> '{api,pin}', '') = '' AND `+tenantCond("tenant_id", 3), id, pin, ta)
	return mapErr(err)
}

// RouterSeen is what came from a router since the last report.
type RouterSeen struct {
	LastNAT, LastLogin           time.Time
	Records, Ignored, Unreadable int64
	LastUnread                   string
	// Polled tells that its API was asked.
	Polled           bool
	PollError        string
	Sessions, Leases int
}

// RecordRouters adds to the routers' status; the key is the source's id. Sources that were
// removed meanwhile are skipped.
func (s *Store) RecordRouters(ctx context.Context, seen map[string]RouterSeen) error {
	ids := make([]string, 0, len(seen))
	for id := range seen {
		ids = append(ids, id)
	}
	slices.Sort(ids) // the same order in every replica: no deadlock
	ta, err := tenantArg(ctx)
	if err != nil {
		return err
	}
	at := func(t time.Time) *time.Time {
		if t.IsZero() {
			return nil
		}
		return &t
	}
	b := &pgx.Batch{}
	for _, id := range ids {
		v := seen[id]
		b.Queue(`INSERT INTO router_status AS t (source_id, tenant_id, last_nat, last_login, records, ignored, unreadable, unreadable_at, last_unread, polled_at, poll_error, sessions, leases)
			SELECT id, tenant_id, $2, $3, $4, $5, $6::bigint, CASE WHEN $6::bigint > 0 THEN now() END, $7, CASE WHEN $8::bool THEN now() END, $9, $10, $11 FROM flow_sources WHERE id::text = $1 AND `+tenantCond("tenant_id", 12)+`
			ON CONFLICT (source_id) DO UPDATE SET last_nat = GREATEST(t.last_nat, excluded.last_nat), last_login = GREATEST(t.last_login, excluded.last_login),
				records = t.records + excluded.records, ignored = t.ignored + excluded.ignored, unreadable = t.unreadable + excluded.unreadable,
				unreadable_at = COALESCE(excluded.unreadable_at, t.unreadable_at), last_unread = CASE WHEN excluded.last_unread <> '' THEN excluded.last_unread ELSE t.last_unread END,
				polled_at = COALESCE(excluded.polled_at, t.polled_at), poll_error = CASE WHEN $8 THEN excluded.poll_error ELSE t.poll_error END,
				sessions = CASE WHEN $8 AND excluded.poll_error = '' THEN excluded.sessions ELSE t.sessions END,
				leases = CASE WHEN $8 AND excluded.poll_error = '' THEN excluded.leases ELSE t.leases END`,
			id, at(v.LastNAT), at(v.LastLogin), v.Records, v.Ignored, v.Unreadable, v.LastUnread, v.Polled, v.PollError, v.Sessions, v.Leases, ta)
	}
	return s.pool.SendBatch(ctx, b).Close()
}

// RouterCollectorAlive records that a collector runs and returns when one last did (zero: never).
func (s *Store) RouterCollectorAlive(ctx context.Context, now time.Time) (time.Time, error) {
	const key = "ipdr_collector_alive"
	var last time.Time
	if _, err := s.SettingJSON(ctx, key, &last); err != nil && !errors.Is(err, ErrNotFound) {
		return last, err
	}
	return last, s.SetSettingJSON(ctx, key, now.UTC())
}
