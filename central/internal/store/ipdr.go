package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/gencore/ngfw/pkg/ipdr"
)

// IPDR is the tenant's cases, searches, customers and portal settings (ADR-0183). It implements
// ipdr.Store; the tenant is the context's.
type IPDR struct{ s *Store }

// IPDR returns the IPDR part of the store.
func (s *Store) IPDR() *IPDR { return &IPDR{s} }

// searchStale is when a search still marked running has lost its process: the service ends one
// after 25 minutes.
const searchStale = 30 * time.Minute

func ipdrErr(err error) error {
	switch err = mapErr(err); {
	case errors.Is(err, ErrNotFound):
		return ipdr.ErrNotFound
	case errors.Is(err, ErrConflict):
		return ipdr.ErrConflict
	}
	return err
}

type caseRow struct {
	doc, search string
	people      []string
}

func rowOf(c *ipdr.Case) (caseRow, error) {
	b, err := json.Marshal(c)
	return caseRow{string(b), strings.ToLower(strings.Join([]string{c.Number, c.Title, c.Agency, c.Reference, c.Officer, c.Owner}, "\n")), append([]string{c.Owner}, c.Assignees...)}, err
}

func insertCase(ctx context.Context, tx pgx.Tx, tenant string, c *ipdr.Case) error {
	r, err := rowOf(c)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO ipdr_cases (tenant_id, id, number, status, people, due, created, revision, search, doc)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb)`, tenant, c.ID, c.Number, c.Status, r.people, c.Due, c.Created, c.Revision, r.search, r.doc)
	return err
}

// CreateCase implements ipdr.Store.
func (d *IPDR) CreateCase(ctx context.Context, c *ipdr.Case) error {
	tenant, err := writeTenant(ctx)
	if err != nil {
		return err
	}
	year := time.UnixMilli(c.Created).UTC().Year()
	return ipdrErr(pgx.BeginFunc(ctx, d.s.pool, func(tx pgx.Tx) error {
		// One numbering at a time per tenant.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('ipdr_cases/' || $1, 0))`, tenant); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT coalesce(max(split_part(number, '-', 2)::int), 0) FROM ipdr_cases
			WHERE tenant_id = $1 AND number ~ ('^' || $2::text || '-[0-9]{1,8}$')`, tenant, fmt.Sprint(year)).Scan(&n); err != nil {
			return err
		}
		c.Number, c.Revision = fmt.Sprintf("%d-%04d", year, n+1), 1
		return insertCase(ctx, tx, tenant, c)
	}))
}

// AddCase implements ipdr.Store.
func (d *IPDR) AddCase(ctx context.Context, c *ipdr.Case) error {
	tenant, err := writeTenant(ctx)
	if err != nil {
		return err
	}
	return ipdrErr(pgx.BeginFunc(ctx, d.s.pool, func(tx pgx.Tx) error { return insertCase(ctx, tx, tenant, c) }))
}

// UpdateCase implements ipdr.Store.
func (d *IPDR) UpdateCase(ctx context.Context, c *ipdr.Case, rev int) error {
	tenant, err := writeTenant(ctx)
	if err != nil {
		return err
	}
	return ipdrErr(pgx.BeginFunc(ctx, d.s.pool, func(tx pgx.Tx) error {
		var have int
		if err := tx.QueryRow(ctx, `SELECT number, revision FROM ipdr_cases WHERE tenant_id = $1 AND id = $2 FOR UPDATE`, tenant, c.ID).Scan(&c.Number, &have); err != nil {
			return err
		}
		if have != rev {
			return ErrConflict
		}
		c.Revision = rev + 1
		r, err := rowOf(c)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE ipdr_cases SET status = $3, people = $4, due = $5, revision = $6, search = $7, doc = $8::jsonb WHERE tenant_id = $1 AND id = $2`,
			tenant, c.ID, c.Status, r.people, c.Due, c.Revision, r.search, r.doc)
		return err
	}))
}

// Case implements ipdr.Store.
func (d *IPDR) Case(ctx context.Context, id string) (*ipdr.Case, error) {
	tenant, err := writeTenant(ctx)
	if err != nil {
		return nil, err
	}
	var c ipdr.Case
	return &c, d.one(ctx, &c, `SELECT doc FROM ipdr_cases WHERE tenant_id = $1 AND id = $2`, tenant, id)
}

func (d *IPDR) one(ctx context.Context, v any, sql string, args ...any) error {
	var doc []byte
	if err := d.s.pool.QueryRow(ctx, sql, args...).Scan(&doc); err != nil {
		return ipdrErr(err)
	}
	return json.Unmarshal(doc, v)
}

func list[T any](ctx context.Context, s *Store, sql string, args ...any) ([]T, error) {
	rows, err := s.pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []T{}
	for rows.Next() {
		var doc []byte
		var v T
		if err := rows.Scan(&doc); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(doc, &v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// maxList bounds a list without a limit of its own.
const maxList = 100000

func limitOr(n int) int {
	if n <= 0 || n > maxList {
		return maxList
	}
	return n
}

// Cases implements ipdr.Store.
func (d *IPDR) Cases(ctx context.Context, f ipdr.CaseFilter) ([]ipdr.Case, error) {
	tenant, err := writeTenant(ctx)
	if err != nil {
		return nil, err
	}
	return list[ipdr.Case](ctx, d.s, `SELECT doc - 'events' FROM ipdr_cases
		WHERE tenant_id = $1 AND ($2 = '' OR $2 = ANY (people)) AND ($3 = '' OR status = $3) AND position($4 IN search) > 0
		ORDER BY created DESC, number DESC LIMIT $5`, tenant, f.User, f.Status, strings.ToLower(strings.TrimSpace(f.Q)), limitOr(f.Limit))
}

// PutSearch implements ipdr.Store.
func (d *IPDR) PutSearch(ctx context.Context, x *ipdr.Search) error {
	tenant, err := writeTenant(ctx)
	if err != nil {
		return err
	}
	c := *x
	c.Evidence = nil
	doc, err := json.Marshal(c)
	if err != nil {
		return err
	}
	_, err = d.s.pool.Exec(ctx, `INSERT INTO ipdr_searches (tenant_id, id, by_name, case_id, created, doc, evidence) VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7)
		ON CONFLICT (tenant_id, id) DO UPDATE SET doc = excluded.doc, evidence = excluded.evidence`, tenant, x.ID, x.By, x.CaseID, x.Created, string(doc), []byte(x.Evidence))
	return ipdrErr(err)
}

// lost marks a search whose process ended while it ran.
func lost(x *ipdr.Search) {
	if x.Status == ipdr.SearchRunning && time.Since(time.UnixMilli(x.Created)) > searchStale {
		x.Status, x.Error = ipdr.SearchFailed, "The service was restarted while this search ran. Start it again."
	}
}

// Search implements ipdr.Store.
func (d *IPDR) Search(ctx context.Context, id string) (*ipdr.Search, error) {
	tenant, err := writeTenant(ctx)
	if err != nil {
		return nil, err
	}
	var doc, evidence []byte
	if err := d.s.pool.QueryRow(ctx, `SELECT doc, evidence FROM ipdr_searches WHERE tenant_id = $1 AND id = $2`, tenant, id).Scan(&doc, &evidence); err != nil {
		return nil, ipdrErr(err)
	}
	var x ipdr.Search
	if err := json.Unmarshal(doc, &x); err != nil {
		return nil, err
	}
	x.Evidence = evidence
	lost(&x)
	return &x, nil
}

// Searches implements ipdr.Store.
func (d *IPDR) Searches(ctx context.Context, f ipdr.SearchFilter) ([]ipdr.Search, error) {
	tenant, err := writeTenant(ctx)
	if err != nil {
		return nil, err
	}
	out, err := list[ipdr.Search](ctx, d.s, `SELECT doc FROM ipdr_searches
		WHERE tenant_id = $1 AND ($2 = '' OR by_name = $2) AND ($3 = '' OR case_id = $3) AND ($4::bigint = 0 OR created < $4)
		ORDER BY created DESC, id LIMIT $5`, tenant, f.By, f.CaseID, f.Before, limitOr(f.Limit))
	for i := range out {
		lost(&out[i])
	}
	return out, err
}

// Contacts implements ipdr.Store.
func (d *IPDR) Contacts(ctx context.Context) (map[string]ipdr.Contact, error) {
	tenant, err := writeTenant(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := d.s.pool.Query(ctx, `SELECT username, doc FROM ipdr_contacts WHERE tenant_id = $1`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]ipdr.Contact{}
	for rows.Next() {
		var name string
		var doc []byte
		var c ipdr.Contact
		if err := rows.Scan(&name, &doc); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(doc, &c); err != nil {
			return nil, err
		}
		out[name] = c
	}
	return out, rows.Err()
}

// Contact implements ipdr.Store.
func (d *IPDR) Contact(ctx context.Context, user string) (*ipdr.Contact, error) {
	tenant, err := writeTenant(ctx)
	if err != nil {
		return nil, err
	}
	var c ipdr.Contact
	return &c, d.one(ctx, &c, `SELECT doc FROM ipdr_contacts WHERE tenant_id = $1 AND username = $2`, tenant, user)
}

// FindContacts implements ipdr.Store.
func (d *IPDR) FindContacts(ctx context.Context, q string) ([]string, error) {
	tenant, err := writeTenant(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := d.s.pool.Query(ctx, `SELECT username FROM ipdr_contacts WHERE tenant_id = $1 AND position($2 IN search) > 0 ORDER BY username LIMIT 200`, tenant, strings.ToLower(q))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// PutContacts implements ipdr.Store.
func (d *IPDR) PutContacts(ctx context.Context, cs map[string]*ipdr.Contact) error {
	tenant, err := writeTenant(ctx)
	if err != nil {
		return err
	}
	return ipdrErr(pgx.BeginFunc(ctx, d.s.pool, func(tx pgx.Tx) error {
		b := &pgx.Batch{}
		for name, c := range cs {
			if c == nil {
				b.Queue(`DELETE FROM ipdr_contacts WHERE tenant_id = $1 AND username = $2`, tenant, name)
				continue
			}
			doc, err := json.Marshal(c)
			if err != nil {
				return err
			}
			b.Queue(`INSERT INTO ipdr_contacts (tenant_id, username, search, doc) VALUES ($1, $2, $3, $4::jsonb)
				ON CONFLICT (tenant_id, username) DO UPDATE SET search = excluded.search, doc = excluded.doc`,
				tenant, name, strings.ToLower(strings.Join([]string{c.Name, c.Phone, c.Email, c.ID, c.Address}, "\n")), string(doc))
		}
		return tx.SendBatch(ctx, b).Close()
	}))
}

// Settings implements ipdr.Store.
func (d *IPDR) Settings(ctx context.Context) (ipdr.Settings, error) {
	var v ipdr.Settings
	tenant, err := writeTenant(ctx)
	if err != nil {
		return v, err
	}
	err = d.one(ctx, &v, `SELECT doc FROM ipdr_settings WHERE tenant_id = $1`, tenant)
	if errors.Is(err, ipdr.ErrNotFound) {
		err = nil
	}
	return v, err
}

// PutSettings implements ipdr.Store.
func (d *IPDR) PutSettings(ctx context.Context, v ipdr.Settings) error {
	tenant, err := writeTenant(ctx)
	if err != nil {
		return err
	}
	doc, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = d.s.pool.Exec(ctx, `INSERT INTO ipdr_settings (tenant_id, doc) VALUES ($1, $2::jsonb) ON CONFLICT (tenant_id) DO UPDATE SET doc = excluded.doc`, tenant, string(doc))
	return ipdrErr(err)
}

// Users are the names a case can be assigned to: the tenant's enabled users with the ipdr or
// admin role, and the provider's in a provider scope.
func (d *IPDR) Users(ctx context.Context) ([]string, error) {
	ta, prov, err := visibleArgs(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := d.s.pool.Query(ctx, `SELECT DISTINCT u.username FROM users u JOIN role_bindings b ON b.user_id = u.id
		WHERE b.group_id IS NULL AND b.role IN ('ipdr', 'admin') AND NOT u.disabled AND `+visibleCond("u.tenant_id", 1, 2)+` ORDER BY u.username`, ta, prov)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// IPDRSources names everything in the tenant that writes or wrote IPDR records, by device id: its
// appliances, its routers, and those that were removed, which former tells.
func (s *Store) IPDRSources(ctx context.Context) (names map[string]string, former map[string]bool, err error) {
	tenant, err := writeTenant(ctx)
	if err != nil {
		return nil, nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT id::text, name || ' (removed)', true FROM ipdr_former WHERE tenant_id = $1
		UNION ALL SELECT id::text, name, false FROM devices WHERE tenant_id = $1 UNION ALL SELECT id::text, name, false FROM flow_sources WHERE tenant_id = $1`, tenant)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	names, former = map[string]string{}, map[string]bool{}
	for rows.Next() {
		var id, name string
		var gone bool
		if err := rows.Scan(&id, &name, &gone); err != nil {
			return nil, nil, err
		}
		if _, have := names[id]; have && gone {
			continue // registered again
		}
		names[id] = name
		if gone {
			former[id] = true
		} else {
			delete(former, id)
		}
	}
	return names, former, rows.Err()
}

// IPDRSigningKey returns the sealed key that signs evidence; the first caller stores the one it
// makes, and every replica uses that.
func (s *Store) IPDRSigningKey(ctx context.Context, make func() (sealed string, err error)) (string, error) {
	const key = "ipdr_signing_key"
	var v struct {
		Sealed string `json:"sealed"`
	}
	if ok, err := s.SettingJSON(ctx, key, &v); err != nil || ok {
		return v.Sealed, err
	}
	sealed, err := make()
	if err != nil {
		return "", err
	}
	if _, err := s.pool.Exec(ctx, `INSERT INTO settings (key, value) VALUES ($1, jsonb_build_object('sealed', $2::text)) ON CONFLICT (key) DO NOTHING`, key, sealed); err != nil {
		return "", err
	}
	_, err = s.SettingJSON(ctx, key, &v)
	return v.Sealed, err
}

// IPDRCasesDue are the open cases due within days, or overdue.
func (s *Store) IPDRCasesDue(ctx context.Context, days int) ([]Subject, error) {
	tenant, err := writeTenant(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT id, number, due FROM ipdr_cases WHERE tenant_id = $1 AND status = 'open' AND due > 0 AND due < $2 ORDER BY due`,
		tenant, time.Now().AddDate(0, 0, days).UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Subject
	for rows.Next() {
		var x Subject
		var due int64
		if err := rows.Scan(&x.ID, &x.Name, &due); err != nil {
			return nil, err
		}
		x.Value = float64(due)
		out = append(out, x)
	}
	return out, rows.Err()
}
