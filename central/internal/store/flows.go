package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
)

// FlowSource is a router or switch whose flows Central accepts (TEL-09, ADR-0125).
type FlowSource struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Addresses   []string `json:"addresses" jsonschema:"description=Export addresses (1 to 16): flows from other addresses are dropped"`
	GroupID     *string  `json:"group_id,omitempty"`
	// SamplingRate overrides the rate the exporter announces (0: as exported, 1: unsampled).
	SamplingRate int  `json:"sampling_rate"`
	Enabled      bool `json:"enabled"`
	// Interfaces are manual names by ifIndex; they win over SNMP.
	Interfaces map[string]string `json:"interfaces"`
	// SNMP is the polling setting without its secrets (nil: no polling).
	SNMP           *SNMPSettings            `json:"snmp,omitempty"`
	SNMPInterfaces map[string]SNMPInterface `json:"snmp_interfaces"`
	SNMPPolledAt   *time.Time               `json:"snmp_polled_at,omitempty"`
	SNMPError      string                   `json:"snmp_error,omitempty"`
	LastSeen       *time.Time               `json:"last_seen,omitempty"`
	LastFlowTypes  []string                 `json:"last_flow_types"`
	LastSampling   int                      `json:"last_sampling" jsonschema:"description=The sampling rate last applied"`
	CreatedAt      time.Time                `json:"created_at"`
	UpdatedAt      time.Time                `json:"updated_at"`
	// TenantID is the tenant the source belongs to (CEN-09).
	TenantID string `json:"tenant_id"`
}

// Redacted is the source without its sealed SNMP secrets, as the API shows it.
func (f FlowSource) Redacted() FlowSource {
	if f.SNMP != nil {
		c := *f.SNMP
		c.CommunitySealed, c.AuthSealed, c.PrivSealed = "", "", ""
		f.SNMP = &c
	}
	return f
}

// SNMPSettings are a source's SNMP polling settings. The *Sealed fields hold the community or
// passwords sealed with Central's secrets key; they never leave the API.
type SNMPSettings struct {
	Version string `json:"version" jsonschema:"enum=2c,enum=3"`
	// Address is the agent to poll when it is not the first export address.
	Address   string `json:"address,omitempty"`
	Port      int    `json:"port,omitempty"`
	User      string `json:"user,omitempty"`
	AuthProto string `json:"auth_proto,omitempty" jsonschema:"enum=SHA,enum=SHA256,enum=SHA512"`
	PrivProto string `json:"priv_proto,omitempty" jsonschema:"enum=AES,enum=AES256"`
	// Set tells which secrets are stored (community, auth, priv).
	Set             []string `json:"set,omitempty"`
	CommunitySealed string   `json:"community_sealed,omitempty"`
	AuthSealed      string   `json:"auth_sealed,omitempty"`
	PrivSealed      string   `json:"priv_sealed,omitempty"`
}

// SNMPInterface is what IF-MIB says about an interface.
type SNMPInterface struct {
	Name  string `json:"name"`
	Alias string `json:"alias,omitempty"`
	Mbps  uint64 `json:"mbps,omitempty"`
}

// FlowSourceInput creates or replaces a source's settings (not its SNMP secrets, see
// SetFlowSourceSNMP).
type FlowSourceInput struct {
	Name         string
	Description  string
	Addresses    []netip.Addr
	GroupID      *string
	SamplingRate int
	Enabled      bool
	Interfaces   map[string]string
}

const flowSourceCols = `s.id::text, s.name, s.description,
	COALESCE((SELECT array_agg(host(a.address) ORDER BY a.address) FROM flow_source_addresses a WHERE a.source_id = s.id), '{}'),
	s.group_id::text, s.sampling_rate, s.enabled, s.interfaces, s.snmp, s.snmp_interfaces, s.snmp_polled_at, s.snmp_error,
	s.last_seen, s.last_flow_types, s.last_sampling, s.created_at, s.updated_at, s.tenant_id::text`

func scanFlowSource(row pgx.Row) (FlowSource, error) {
	var f FlowSource
	var ifs, snmp, snmpIfs []byte
	err := row.Scan(&f.ID, &f.Name, &f.Description, &f.Addresses, &f.GroupID, &f.SamplingRate, &f.Enabled, &ifs, &snmp, &snmpIfs,
		&f.SNMPPolledAt, &f.SNMPError, &f.LastSeen, &f.LastFlowTypes, &f.LastSampling, &f.CreatedAt, &f.UpdatedAt, &f.TenantID)
	if err != nil {
		return f, mapErr(err)
	}
	if err := json.Unmarshal(ifs, &f.Interfaces); err != nil {
		return f, err
	}
	if err := json.Unmarshal(snmpIfs, &f.SNMPInterfaces); err != nil {
		return f, err
	}
	if len(snmp) > 0 {
		f.SNMP = &SNMPSettings{}
		if err := json.Unmarshal(snmp, f.SNMP); err != nil {
			return f, err
		}
	}
	return f, nil
}

// FlowSources lists the sources by name, with their SNMP secrets still sealed.
func (s *Store) FlowSources(ctx context.Context) ([]FlowSource, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT `+flowSourceCols+` FROM flow_sources s WHERE `+tenantCond("s.tenant_id", 1)+` ORDER BY s.name`, ta)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FlowSource
	for rows.Next() {
		f, err := scanFlowSource(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// FlowSource returns one source.
func (s *Store) FlowSource(ctx context.Context, id string) (FlowSource, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return FlowSource{}, err
	}
	return scanFlowSource(s.pool.QueryRow(ctx, `SELECT `+flowSourceCols+` FROM flow_sources s WHERE s.id::text = $1 AND `+tenantCond("s.tenant_id", 2), id, ta))
}

// ErrAddressTaken is returned when an export address belongs to another source.
var ErrAddressTaken = errors.New("store: address belongs to another flow source")

// PutFlowSource creates a source (id empty) or replaces its settings, keeping its SNMP
// settings and state.
func (s *Store) PutFlowSource(ctx context.Context, id string, in FlowSourceInput) (FlowSource, error) {
	if len(in.Addresses) == 0 || len(in.Addresses) > 16 {
		return FlowSource{}, fmt.Errorf("%w: 1 to 16 addresses", ErrConflict)
	}
	ifs, err := json.Marshal(nonNil(in.Interfaces))
	if err != nil {
		return FlowSource{}, err
	}
	ta, err := tenantArg(ctx)
	if err != nil {
		return FlowSource{}, err
	}
	tid := ""
	if id == "" {
		if tid, err = writeTenant(ctx); err != nil {
			return FlowSource{}, err
		}
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return FlowSource{}, err
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if id == "" {
		err = tx.QueryRow(ctx, `INSERT INTO flow_sources (name, description, group_id, sampling_rate, enabled, interfaces, tenant_id)
			VALUES ($1, $2, $3::uuid, $4, $5, $6, $7) RETURNING id::text`,
			in.Name, in.Description, in.GroupID, in.SamplingRate, in.Enabled, ifs, tid).Scan(&id)
	} else {
		var tag interface{ RowsAffected() int64 }
		tag, err = tx.Exec(ctx, `UPDATE flow_sources SET name = $2, description = $3, group_id = $4::uuid, sampling_rate = $5,
			enabled = $6, interfaces = $7, updated_at = now() WHERE id::text = $1 AND `+tenantCond("tenant_id", 8),
			id, in.Name, in.Description, in.GroupID, in.SamplingRate, in.Enabled, ifs, ta)
		if err == nil && tag.RowsAffected() == 0 {
			err = ErrNotFound
		}
		if err == nil {
			_, err = tx.Exec(ctx, `DELETE FROM flow_source_addresses WHERE source_id::text = $1`, id)
		}
	}
	if err != nil {
		return FlowSource{}, mapErr(err)
	}
	for _, a := range in.Addresses {
		if _, err := tx.Exec(ctx, `INSERT INTO flow_source_addresses (address, source_id) VALUES ($1::inet, $2::uuid)`, a.Unmap().String(), id); err != nil {
			if errors.Is(mapErr(err), ErrConflict) {
				return FlowSource{}, fmt.Errorf("%w: %s", ErrAddressTaken, a.Unmap())
			}
			return FlowSource{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return FlowSource{}, mapErr(err)
	}
	return s.FlowSource(ctx, id)
}

func nonNil(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}

// SetFlowSourceSNMP stores a source's SNMP settings with sealed secrets (nil: no polling, which
// also forgets what was polled).
func (s *Store) SetFlowSourceSNMP(ctx context.Context, id string, set *SNMPSettings) error {
	var raw []byte
	if set != nil {
		var err error
		if raw, err = json.Marshal(set); err != nil {
			return err
		}
	}
	ta, err := tenantArg(ctx)
	if err != nil {
		return err
	}
	tag, err := s.pool.Exec(ctx, `UPDATE flow_sources SET snmp = $2,
		snmp_interfaces = CASE WHEN $2::jsonb IS NULL THEN '{}' ELSE snmp_interfaces END,
		snmp_polled_at = CASE WHEN $2::jsonb IS NULL THEN NULL ELSE snmp_polled_at END,
		snmp_error = '', updated_at = now() WHERE id::text = $1 AND `+tenantCond("tenant_id", 3), id, raw, ta)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// RecordSNMPPoll stores the interfaces a poll found, or its error (keeping the last good
// interfaces).
func (s *Store) RecordSNMPPoll(ctx context.Context, id string, ifs map[string]SNMPInterface, pollErr string) error {
	ta, err := tenantArg(ctx)
	if err != nil {
		return err
	}
	if pollErr != "" {
		_, err := s.pool.Exec(ctx, `UPDATE flow_sources SET snmp_error = $2, snmp_polled_at = now() WHERE id::text = $1 AND `+tenantCond("tenant_id", 3), id, pollErr, ta)
		return mapErr(err)
	}
	raw, err := json.Marshal(ifs)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `UPDATE flow_sources SET snmp_interfaces = $2, snmp_error = '', snmp_polled_at = now() WHERE id::text = $1 AND `+tenantCond("tenant_id", 3), id, raw, ta)
	return mapErr(err)
}

// FlowSourceSeen is what the collector saw of a source since its last report.
type FlowSourceSeen struct {
	At        time.Time
	FlowTypes []string
	Sampling  int
}

// RecordFlowSourcesSeen updates when sources were last seen.
func (s *Store) RecordFlowSourcesSeen(ctx context.Context, seen map[string]FlowSourceSeen) error {
	ta, err := tenantArg(ctx)
	if err != nil {
		return err
	}
	b := &pgx.Batch{}
	for id, v := range seen {
		b.Queue(`UPDATE flow_sources SET last_seen = $2, last_flow_types = $3, last_sampling = $4 WHERE id::text = $1 AND `+tenantCond("tenant_id", 5),
			id, v.At, v.FlowTypes, v.Sampling, ta)
	}
	return s.pool.SendBatch(ctx, b).Close()
}

// DeleteFlowSource removes a source; its stored flows age out.
func (s *Store) DeleteFlowSource(ctx context.Context, id string) error {
	ta, err := tenantArg(ctx)
	if err != nil {
		return err
	}
	tag, err := s.pool.Exec(ctx, `DELETE FROM flow_sources WHERE id::text = $1 AND `+tenantCond("tenant_id", 2), id, ta)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}
