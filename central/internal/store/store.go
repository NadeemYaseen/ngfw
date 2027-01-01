// Package store is Central's PostgreSQL data access layer (CEN-01): device groups, devices,
// API tokens and the hash-chained audit log. All SQL uses bound parameters.
package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/gencore/ngfw/central/internal/tenancy"
	"github.com/gencore/ngfw/pkg/enroll"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrNotFound = errors.New("store: not found")
	ErrConflict = errors.New("store: conflict")
	ErrInvalid  = errors.New("store: invalid")
)

// Store wraps the pool.
type Store struct{ pool *pgxpool.Pool }

// New returns a store on pool.
func New(pool *pgxpool.Pool) *Store { return &Store{pool: pool} }

// Pool returns the connection pool, for the device wake listener (ADR-0157).
func (s *Store) Pool() *pgxpool.Pool { return s.pool }

// querier is what a read needs: the pool, or a transaction.
type querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

type txKey struct{}

// inTx returns ctx carrying tx, for a callback the store runs inside a transaction (the Signer's
// licence check). A store read that the callback makes on that ctx runs on tx, rather than
// taking a second connection from the pool while tx holds one: with every connection held by
// a transaction waiting for another, Central would stall (CI, 2026-12-25: the device enrolment
// timed out on a 2-CPU runner, where pgxpool's default is 4 connections).
func inTx(ctx context.Context, tx pgx.Tx) context.Context { return context.WithValue(ctx, txKey{}, tx) }

// q returns the transaction ctx carries, or the pool.
func (s *Store) q(ctx context.Context) querier {
	if tx, ok := ctx.Value(txKey{}).(pgx.Tx); ok {
		return tx
	}
	return s.pool
}

// Ping checks the database (readiness).
func (s *Store) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }

// mapErr turns constraint violations into store errors.
func mapErr(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		switch pe.Code {
		case "23505":
			return fmt.Errorf("%w: %s", ErrConflict, pe.ConstraintName)
		// 23001: a RESTRICT foreign key, which PostgreSQL 18 reports apart from 23503.
		case "23514", "22P02", "23503", "23001":
			if pe.Code == "22P02" {
				return fmt.Errorf("%w: malformed value", ErrInvalid)
			}
			return fmt.Errorf("%w: %s", ErrInvalid, firstNonEmpty(pe.ConstraintName, pe.Message))
		}
	}
	return err
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// Group is a device group.
type Group struct {
	ID          string    `json:"id"`
	Name        string    `json:"name" jsonschema:"required"`
	Description string    `json:"description"`
	CreatedAt   time.Time `json:"created_at"`
	Devices     int       `json:"devices"`
	TenantID    string    `json:"tenant_id"`
}

// ListGroups returns the scope's groups with their device counts.
func (s *Store) ListGroups(ctx context.Context) ([]Group, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT g.id::text, g.name, g.description, g.created_at, count(d.id), g.tenant_id::text
		FROM device_groups g LEFT JOIN devices d ON d.group_id = g.id AND d.tenant_id = g.tenant_id WHERE `+tenantCond("g.tenant_id", 1)+`
		GROUP BY g.id ORDER BY g.name`, ta)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Group, error) {
		var g Group
		return g, r.Scan(&g.ID, &g.Name, &g.Description, &g.CreatedAt, &g.Devices, &g.TenantID)
	})
	if out == nil {
		out = []Group{}
	}
	return out, err
}

// CreateGroup inserts a group into the scope's tenant.
func (s *Store) CreateGroup(ctx context.Context, name, description string) (Group, error) {
	tid, err := writeTenant(ctx)
	if err != nil {
		return Group{}, err
	}
	g := Group{Name: name, Description: description, TenantID: tid}
	err = s.pool.QueryRow(ctx, `INSERT INTO device_groups (tenant_id, name, description) VALUES ($1, $2, $3) RETURNING id::text, created_at`,
		tid, name, description).Scan(&g.ID, &g.CreatedAt)
	return g, mapErr(err)
}

// DeleteGroup removes a group; its devices become ungrouped.
func (s *Store) DeleteGroup(ctx context.Context, id string) error {
	ta, err := tenantArg(ctx)
	if err != nil {
		return err
	}
	tag, err := s.pool.Exec(ctx, `DELETE FROM device_groups WHERE id = $1 AND `+tenantCond("tenant_id", 2), id, ta)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// Device is one managed appliance.
type Device struct {
	ID             string            `json:"id" jsonschema:"required"`
	Name           string            `json:"name" jsonschema:"required"`
	Serial         string            `json:"serial"`
	GroupID        *string           `json:"group_id"`
	Labels         map[string]string `json:"labels"`
	Status         string            `json:"status" jsonschema:"enum=pending,enum=active,enum=disabled"`
	AgentVersion   string            `json:"agent_version"`
	RunningVersion int64             `json:"running_version"`
	LastSeen       *time.Time        `json:"last_seen"`
	CreatedAt      time.Time         `json:"created_at"`
	UpdatedAt      time.Time         `json:"updated_at"`
	Hostname       string            `json:"hostname"`
	// Enrolment state (CEN-02).
	AwaitingApproval bool       `json:"awaiting_approval"`
	CertSerial       *string    `json:"cert_serial"`
	CertNotAfter     *time.Time `json:"cert_not_after"`
	EnrolledAt       *time.Time `json:"enrolled_at"`
	Health           Health     `json:"health"`
	// Configuration state (CEN-04).
	Config DeviceConfigState `json:"config"`
	// Installed is the installed artefact version per class, as last reported (CEN-05).
	Installed map[string]string `json:"installed"`
	// LocalOverride is set while the appliance's operator refuses Central changes (ADR-0023).
	LocalOverride *enroll.LocalOverride `json:"local_override"`
	// HA is the device's part in an HA pair as last reported (ADR-0122); null standalone.
	HA *enroll.HAState `json:"ha"`
	// TenantID is the tenant the device belongs to (CEN-09).
	TenantID string `json:"tenant_id"`
}

// DeviceConfigState is where a device stands against its Central configuration.
type DeviceConfigState struct {
	DesiredVersion int    `json:"desired_version"`
	AppliedVersion int    `json:"applied_version"`
	Status         string `json:"status" jsonschema:"enum=none,enum=pending,enum=applied,enum=failed"`
	Error          string `json:"error,omitempty"`
	// Drift is true when the running configuration differs from the last applied Central version.
	Drift bool `json:"drift"`
}

// Health is the last reported device health.
type Health struct {
	Healthy bool              `json:"healthy"`
	Checks  map[string]string `json:"checks,omitempty"`
}

const deviceCols = `id::text, name, serial, group_id::text, labels, status, agent_version, running_version, last_seen, created_at, updated_at,
	hostname, pending_csr IS NOT NULL, cert_serial, cert_not_after, enrolled_at, health,
	desired_version, applied_version, apply_status, apply_error, (applied_version > 0 AND running_hash <> '' AND running_hash <> applied_hash), installed, local_override, ha, tenant_id::text`

func scanDevice(r pgx.Row) (Device, error) {
	var d Device
	var labels, health, installed, override, ha []byte
	err := r.Scan(&d.ID, &d.Name, &d.Serial, &d.GroupID, &labels, &d.Status, &d.AgentVersion, &d.RunningVersion, &d.LastSeen, &d.CreatedAt, &d.UpdatedAt,
		&d.Hostname, &d.AwaitingApproval, &d.CertSerial, &d.CertNotAfter, &d.EnrolledAt, &health,
		&d.Config.DesiredVersion, &d.Config.AppliedVersion, &d.Config.Status, &d.Config.Error, &d.Config.Drift, &installed, &override, &ha, &d.TenantID)
	if err != nil {
		return d, mapErr(err)
	}
	if len(override) > 0 {
		if err := json.Unmarshal(override, &d.LocalOverride); err != nil {
			return d, err
		}
	}
	if len(ha) > 0 {
		if err := json.Unmarshal(ha, &d.HA); err != nil {
			return d, err
		}
	}
	d.Labels = map[string]string{}
	if err := json.Unmarshal(labels, &d.Labels); err != nil {
		return d, err
	}
	if err := json.Unmarshal(health, &d.Health); err != nil {
		return d, err
	}
	d.Installed = map[string]string{}
	if err := json.Unmarshal(installed, &d.Installed); err != nil {
		return d, err
	}
	return d, nil
}

// DeviceFilter narrows ListDevices.
type DeviceFilter struct {
	GroupID string
	// GroupIDs restricts results to these groups (nil = no restriction; empty = nothing).
	GroupIDs []string
	Status   string
	Label    string // key=value
	Limit    int
}

// ListDevices returns devices ordered by name.
func (s *Store) ListDevices(ctx context.Context, f DeviceFilter) ([]Device, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return nil, err
	}
	where := []string{tenantCond("tenant_id", 1)}
	args := []any{ta}
	add := func(cond string, v any) {
		args = append(args, v)
		where = append(where, fmt.Sprintf(cond, len(args)))
	}
	if f.GroupID != "" {
		add("group_id = $%d", f.GroupID)
	}
	if f.Status != "" {
		add("status = $%d", f.Status)
	}
	if f.GroupIDs != nil {
		add("group_id = ANY($%d::uuid[])", f.GroupIDs)
	}
	if f.Label != "" {
		k, v, ok := strings.Cut(f.Label, "=")
		if !ok || k == "" {
			return nil, fmt.Errorf("%w: label filter must be key=value", ErrInvalid)
		}
		b, _ := json.Marshal(map[string]string{k: v})
		add("labels @> $%d::jsonb", string(b))
	}
	limit := f.Limit
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}
	args = append(args, limit)
	rows, err := s.pool.Query(ctx, fmt.Sprintf(`SELECT %s FROM devices WHERE %s ORDER BY name LIMIT $%d`, deviceCols, strings.Join(where, " AND "), len(args)), args...)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	out := []Device{}
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, mapErr(rows.Err())
}

// GetDevice returns one device in scope.
func (s *Store) GetDevice(ctx context.Context, id string) (Device, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return Device{}, err
	}
	return scanDevice(s.pool.QueryRow(ctx, `SELECT `+deviceCols+` FROM devices WHERE id = $1 AND `+tenantCond("tenant_id", 2), id, ta))
}

// DeviceInput is the writable part of a device.
type DeviceInput struct {
	ID      string            `json:"id" jsonschema:"required,description=Agent device id (UUID)"`
	Name    string            `json:"name" jsonschema:"required"`
	Serial  string            `json:"serial,omitempty"`
	GroupID *string           `json:"group_id,omitempty"`
	Labels  map[string]string `json:"labels,omitempty"`
}

func labelsJSON(l map[string]string) (string, error) {
	if l == nil {
		l = map[string]string{}
	}
	if len(l) > 64 {
		return "", fmt.Errorf("%w: at most 64 labels", ErrInvalid)
	}
	for k, v := range l {
		if k == "" || len(k) > 63 || len(v) > 256 {
			return "", fmt.Errorf("%w: label %q", ErrInvalid, k)
		}
	}
	b, err := json.Marshal(l)
	return string(b), err
}

// CreateDevice pre-registers a device (status pending until it enrolls, CEN-02).
func (s *Store) CreateDevice(ctx context.Context, in DeviceInput) (Device, error) {
	tid, err := writeTenant(ctx)
	if err != nil {
		return Device{}, err
	}
	labels, err := labelsJSON(in.Labels)
	if err != nil {
		return Device{}, err
	}
	return scanDevice(s.pool.QueryRow(ctx, `INSERT INTO devices (id, name, serial, group_id, labels, tenant_id) VALUES ($1, $2, $3, $4, $5::jsonb, $6)
		RETURNING `+deviceCols, in.ID, in.Name, in.Serial, in.GroupID, labels, tid))
}

// DevicePatch changes selected fields (nil = unchanged).
type DevicePatch struct {
	Name    *string            `json:"name,omitempty"`
	GroupID *string            `json:"group_id,omitempty" jsonschema:"description=Group id; empty string removes the device from its group"`
	Labels  *map[string]string `json:"labels,omitempty"`
	Status  *string            `json:"status,omitempty" jsonschema:"enum=active,enum=disabled"`
}

// UpdateDevice applies p.
func (s *Store) UpdateDevice(ctx context.Context, id string, p DevicePatch) (Device, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return Device{}, err
	}
	var labels *string
	if p.Labels != nil {
		l, err := labelsJSON(*p.Labels)
		if err != nil {
			return Device{}, err
		}
		labels = &l
	}
	if p.Status != nil && *p.Status != "active" && *p.Status != "disabled" {
		return Device{}, fmt.Errorf("%w: status must be active or disabled", ErrInvalid)
	}
	clearGroup := p.GroupID != nil && *p.GroupID == ""
	var group *string
	if p.GroupID != nil && *p.GroupID != "" {
		group = p.GroupID
	}
	return scanDevice(s.pool.QueryRow(ctx, `UPDATE devices SET
		name = coalesce($2, name),
		group_id = CASE WHEN $3 THEN NULL ELSE coalesce($4::uuid, group_id) END,
		labels = coalesce($5::jsonb, labels),
		status = coalesce($6, status),
		updated_at = now()
		WHERE id = $1 AND `+tenantCond("tenant_id", 7)+` RETURNING `+deviceCols, id, p.Name, clearGroup, group, labels, p.Status, ta))
}

// DeleteDevice removes a device.
func (s *Store) DeleteDevice(ctx context.Context, id string) error {
	ta, err := tenantArg(ctx)
	if err != nil {
		return err
	}
	tag, err := s.pool.Exec(ctx, `DELETE FROM devices WHERE id = $1 AND `+tenantCond("tenant_id", 2), id, ta)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// Roles in order of privilege.
var Roles = []string{"auditor", "operator", "admin"}

// RoleIPDR gives the IPDR operations only (ADR-0183); it is not in the order of Roles.
const RoleIPDR = "ipdr"

// Token is an API token (the secret is only returned by CreateToken).
type Token struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Role       string     `json:"role"`
	CreatedBy  string     `json:"created_by"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  *time.Time `json:"expires_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
	// TenantID is the tenant whose token this is; null for provider tokens (CEN-09).
	TenantID *string `json:"tenant_id"`
}

// TokenPrefix marks Central API tokens.
const TokenPrefix = "gct_"

func subtleEq(a, b []byte) bool { return subtle.ConstantTimeCompare(a, b) == 1 }

func hashToken(tok string) []byte {
	h := sha256.Sum256([]byte(tok))
	return h[:]
}

// CreateToken issues a token and returns it with its secret (shown once): a tenant token in a
// tenant scope, a provider token in the all-tenant scope.
func (s *Store) CreateToken(ctx context.Context, name, role, createdBy string, ttl time.Duration) (Token, string, error) {
	owner, err := ownerArg(ctx)
	if err != nil {
		return Token{}, "", err
	}
	ok := role == RoleIPDR
	for _, r := range Roles {
		ok = ok || r == role
	}
	if !ok {
		return Token{}, "", fmt.Errorf("%w: role %q", ErrInvalid, role)
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return Token{}, "", err
	}
	secret := TokenPrefix + hex.EncodeToString(raw)
	var exp *time.Time
	if ttl > 0 {
		e := time.Now().Add(ttl)
		exp = &e
	}
	t := Token{Name: name, Role: role, CreatedBy: createdBy, TenantID: owner}
	err = s.pool.QueryRow(ctx, `INSERT INTO api_tokens (name, role, token_hash, created_by, expires_at, tenant_id) VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING id::text, created_at, expires_at`, name, role, hashToken(secret), createdBy, exp, owner).Scan(&t.ID, &t.CreatedAt, &t.ExpiresAt)
	if err != nil {
		return Token{}, "", mapErr(err)
	}
	return t, secret, nil
}

// Authenticate resolves a token secret to a live token of any tenant and records its use (no
// scope: it is what determines the scope).
func (s *Store) Authenticate(ctx context.Context, secret string) (Token, error) {
	if !strings.HasPrefix(secret, TokenPrefix) || len(secret) != len(TokenPrefix)+64 {
		return Token{}, ErrNotFound
	}
	var t Token
	err := s.pool.QueryRow(ctx, `UPDATE api_tokens SET last_used_at = now()
		WHERE token_hash = $1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now())
		  AND NOT coalesce((SELECT t.disabled FROM tenants t WHERE t.id = api_tokens.tenant_id), false)
		RETURNING id::text, name, role, created_by, created_at, expires_at, last_used_at, tenant_id::text`, hashToken(secret)).
		Scan(&t.ID, &t.Name, &t.Role, &t.CreatedBy, &t.CreatedAt, &t.ExpiresAt, &t.LastUsedAt, &t.TenantID)
	return t, mapErr(err)
}

// ListTokens returns the live tokens of the scope's owner: the tenant's, or the provider's for
// the all-tenant scope.
func (s *Store) ListTokens(ctx context.Context) ([]Token, error) {
	owner, err := ownerArg(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT id::text, name, role, created_by, created_at, expires_at, last_used_at, tenant_id::text
		FROM api_tokens WHERE revoked_at IS NULL AND `+ownerCond("tenant_id", 1)+` ORDER BY created_at`, owner)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Token, error) {
		var t Token
		return t, r.Scan(&t.ID, &t.Name, &t.Role, &t.CreatedBy, &t.CreatedAt, &t.ExpiresAt, &t.LastUsedAt, &t.TenantID)
	})
	if out == nil {
		out = []Token{}
	}
	return out, err
}

// RevokeToken revokes a token of the scope's owner (ListTokens).
func (s *Store) RevokeToken(ctx context.Context, id string) error {
	owner, err := ownerArg(ctx)
	if err != nil {
		return err
	}
	tag, err := s.pool.Exec(ctx, `UPDATE api_tokens SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL AND `+ownerCond("tenant_id", 2), id, owner)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// CountTokens counts live tokens of every tenant (bootstrap check; no scope).
func (s *Store) CountTokens(ctx context.Context) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `SELECT count(*) FROM api_tokens WHERE revoked_at IS NULL`).Scan(&n)
	return n, err
}

// AuditEntry is one audit record.
type AuditEntry struct {
	Seq      int64           `json:"seq"`
	Time     time.Time       `json:"ts"`
	Actor    string          `json:"actor"`
	Method   string          `json:"method"`
	Action   string          `json:"action"`
	Target   string          `json:"target"`
	Result   string          `json:"result" jsonschema:"enum=success,enum=failure,enum=denied"`
	Status   int             `json:"status"`
	SourceIP string          `json:"src_ip"`
	Detail   json.RawMessage `json:"detail,omitempty"`
	PrevHash string          `json:"prev_hash"`
	Hash     string          `json:"hash"`
	// TenantID names the entry's chain: a tenant, or null for the provider (CEN-09).
	TenantID *string `json:"tenant_id"`
}

// auditLock serialises appends so the chain stays linear across replicas.
const auditLock = 0x61756469 // "audi"

// chainHash is an entry's hash. The default tenant's chain hashes as before multi-tenancy, so
// it continues the chain written then; every other chain (tenants, the provider) hashes its
// owner too, so an entry cannot be moved between chains (ADR-0136).
func chainHash(prev string, e AuditEntry) string {
	fields := []any{prev, e.Time.UTC().Format(time.RFC3339Nano), e.Actor, e.Method, e.Action, e.Target, e.Result, e.Status, e.SourceIP, string(e.Detail)}
	switch {
	case e.TenantID == nil:
		fields = append(fields, "provider")
	case *e.TenantID != tenancy.DefaultID:
		fields = append(fields, *e.TenantID)
	}
	b, _ := json.Marshal(fields)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// AppendAudit links e to the previous entry of the scope's chain and stores it: the tenant's
// chain in a tenant scope, the provider's in the all-tenant scope.
func (s *Store) AppendAudit(ctx context.Context, e AuditEntry) (AuditEntry, error) {
	owner, err := ownerArg(ctx)
	if err != nil {
		return e, err
	}
	e.TenantID = owner
	if len(e.Detail) == 0 {
		e.Detail = json.RawMessage(`{}`)
	}
	e.Time = time.Now().UTC().Truncate(time.Microsecond)
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, int64(auditLock)); err != nil {
			return err
		}
		prev := ""
		last := `SELECT hash FROM audit_log WHERE tenant_id IS NULL ORDER BY seq DESC LIMIT 1`
		args := []any{}
		if owner != nil {
			last = `SELECT hash FROM audit_log WHERE tenant_id = $1 ORDER BY seq DESC LIMIT 1`
			args = append(args, *owner)
		}
		if err := tx.QueryRow(ctx, last, args...).Scan(&prev); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		// Hash the detail in jsonb's canonical text form so verification sees the same bytes.
		var norm string
		if err := tx.QueryRow(ctx, `SELECT $1::jsonb::text`, string(e.Detail)).Scan(&norm); err != nil {
			return err
		}
		e.Detail = json.RawMessage(norm)
		e.PrevHash = prev
		e.Hash = chainHash(prev, e)
		return tx.QueryRow(ctx, `INSERT INTO audit_log (ts, actor, method, action, target, result, status, src_ip, detail, prev_hash, hash, tenant_id)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10, $11, $12) RETURNING seq`,
			e.Time, e.Actor, e.Method, e.Action, e.Target, e.Result, e.Status, e.SourceIP, string(e.Detail), e.PrevHash, e.Hash, owner).Scan(&e.Seq)
	})
	return e, mapErr(err)
}

// AuditFilter narrows audit queries; zero fields match everything.
type AuditFilter struct {
	Before       int64 // seq cursor (exclusive)
	Limit        int
	From, To     time.Time
	Actor        string
	ActionPrefix string
	Result       string
}

// where is the filter's condition on the chain of owner (ownerArg).
func (f AuditFilter) where(owner *string) (string, []any) {
	conds := []string{ownerCond("tenant_id", 1)}
	args := []any{owner}
	add := func(cond string, v any) {
		args = append(args, v)
		conds = append(conds, fmt.Sprintf(cond, len(args)))
	}
	if f.Before > 0 {
		add("seq < $%d", f.Before)
	}
	if !f.From.IsZero() {
		add("ts >= $%d", f.From)
	}
	if !f.To.IsZero() {
		add("ts < $%d", f.To)
	}
	if f.Actor != "" {
		add("actor = $%d", f.Actor)
	}
	if f.ActionPrefix != "" {
		add("starts_with(action, $%d)", f.ActionPrefix)
	}
	if f.Result != "" {
		add("result = $%d", f.Result)
	}
	return strings.Join(conds, " AND "), args
}

const auditCols = `seq, ts, actor, method, action, target, result, status, src_ip, detail::text, prev_hash, hash, tenant_id::text`

// ListAudit returns entries newest first, older than before (0 = latest).
func (s *Store) ListAudit(ctx context.Context, before int64, limit int) ([]AuditEntry, error) {
	return s.QueryAudit(ctx, AuditFilter{Before: before, Limit: limit})
}

// QueryAudit returns filtered entries of the scope's chain newest first (at most 1000).
func (s *Store) QueryAudit(ctx context.Context, f AuditFilter) ([]AuditEntry, error) {
	owner, err := ownerArg(ctx)
	if err != nil {
		return nil, err
	}
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 100
	}
	where, args := f.where(owner)
	args = append(args, f.Limit)
	rows, err := s.pool.Query(ctx, fmt.Sprintf(`SELECT %s FROM audit_log WHERE %s ORDER BY seq DESC LIMIT $%d`, auditCols, where, len(args)), args...)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, scanAudit)
	if out == nil {
		out = []AuditEntry{}
	}
	return out, err
}

// EachAudit streams filtered entries of the scope's chain oldest first (exports); fn stops the
// walk by returning an error.
func (s *Store) EachAudit(ctx context.Context, f AuditFilter, fn func(AuditEntry) error) error {
	owner, err := ownerArg(ctx)
	if err != nil {
		return err
	}
	where, args := f.where(owner)
	rows, err := s.pool.Query(ctx, fmt.Sprintf(`SELECT %s FROM audit_log WHERE %s ORDER BY seq`, auditCols, where), args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		e, err := scanAudit(rows)
		if err != nil {
			return err
		}
		if err := fn(e); err != nil {
			return err
		}
	}
	return rows.Err()
}

func scanAudit(r pgx.CollectableRow) (AuditEntry, error) {
	var e AuditEntry
	var detail string
	err := r.Scan(&e.Seq, &e.Time, &e.Actor, &e.Method, &e.Action, &e.Target, &e.Result, &e.Status, &e.SourceIP, &detail, &e.PrevHash, &e.Hash, &e.TenantID)
	e.Detail = json.RawMessage(detail)
	return e, err
}

// VerifyAudit walks the scope's whole chain and returns the number of entries checked, or an
// error naming the first broken sequence number.
func (s *Store) VerifyAudit(ctx context.Context) (int64, error) {
	owner, err := ownerArg(ctx)
	if err != nil {
		return 0, err
	}
	rows, err := s.pool.Query(ctx, `SELECT `+auditCols+` FROM audit_log WHERE `+ownerCond("tenant_id", 1)+` ORDER BY seq`, owner)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	prev := ""
	var n int64
	for rows.Next() {
		e, err := scanAudit(rows)
		if err != nil {
			return n, err
		}
		if e.PrevHash != prev || chainHash(prev, e) != e.Hash {
			return n, fmt.Errorf("store: audit chain broken at seq %d", e.Seq)
		}
		prev = e.Hash
		n++
	}
	return n, rows.Err()
}
