package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// TouchTelemetry records that a device sent telemetry through the gateway (at most once a minute).
func (s *Store) TouchTelemetry(ctx context.Context, deviceID string) error {
	ta, err := tenantArg(ctx)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `UPDATE devices SET telemetry_at = now()
		WHERE id = $1 AND (telemetry_at IS NULL OR telemetry_at < now() - interval '1 minute') AND `+tenantCond("tenant_id", 2), deviceID, ta)
	return err
}

// GatewayDevice is a device Central correlates for.
type GatewayDevice struct {
	ID string
	// Rules maps policy rule ids to names from the device's applied (else desired) config.
	Rules map[string]string
}

// GatewayDevices lists active devices in scope that sent telemetry through the gateway within
// window (the correlator works per device, so it runs in the all-tenant scope).
func (s *Store) GatewayDevices(ctx context.Context, window time.Duration) ([]GatewayDevice, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT d.id::text, c.document -> 'policy' -> 'rules'
		FROM devices d
		LEFT JOIN device_configs c ON c.device_id = d.id
		  AND c.version = CASE WHEN d.applied_version > 0 THEN d.applied_version ELSE d.desired_version END
		WHERE d.status = 'active' AND d.telemetry_at > now() - $1::interval AND `+tenantCond("d.tenant_id", 2)+`
		ORDER BY d.id`, fmt.Sprintf("%d seconds", int(window/time.Second)), ta)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []GatewayDevice
	for rows.Next() {
		var g GatewayDevice
		var rules []byte
		if err := rows.Scan(&g.ID, &rules); err != nil {
			return nil, err
		}
		g.Rules = map[string]string{}
		var list []struct{ ID, Name string }
		if len(rules) > 0 {
			_ = json.Unmarshal(rules, &list)
		}
		for _, r := range list {
			g.Rules[r.ID] = r.Name
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// Watermark is a correlate.WatermarkStore for one device, kept in PostgreSQL.
type Watermark struct {
	s        *Store
	deviceID string
}

// CorrelationWatermark returns the watermark store of a device.
func (s *Store) CorrelationWatermark(deviceID string) Watermark { return Watermark{s, deviceID} }

// LoadWatermark returns the stored watermark or the zero time.
func (w Watermark) LoadWatermark() (time.Time, error) {
	var t time.Time
	err := w.s.pool.QueryRow(context.Background(), `SELECT watermark FROM correlation_state WHERE device_id = $1`, w.deviceID).Scan(&t)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, nil
	}
	return t, err
}

// SaveWatermark stores the watermark.
func (w Watermark) SaveWatermark(t time.Time) error {
	_, err := w.s.pool.Exec(context.Background(), `INSERT INTO correlation_state (device_id, watermark) VALUES ($1, $2)
		ON CONFLICT (device_id) DO UPDATE SET watermark = excluded.watermark, updated_at = now()`, w.deviceID, t)
	return err
}

// TryLeader takes a session-level advisory lock on a connection of its own, outside the pool;
// the returned release function unlocks and closes it. ok is false when another replica holds
// the lock. A leader holds its connection for as long as it leads, so taking it from the pool
// would shrink the pool for requests by one per background service (correlator, alerting,
// reporting, rollouts): on a 2-CPU host, pgxpool's default of 4 connections left too few, and
// device enrolment stalled (CI, 2026-12-25).
func (s *Store) TryLeader(ctx context.Context, key int64) (release func(), ok bool, err error) {
	conn, err := pgx.ConnectConfig(ctx, s.pool.Config().ConnConfig.Copy())
	if err != nil {
		return nil, false, err
	}
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, key).Scan(&ok); err != nil || !ok {
		_ = conn.Close(context.Background())
		return nil, false, err
	}
	return func() {
		_, _ = conn.Exec(context.Background(), `SELECT pg_advisory_unlock($1)`, key)
		_ = conn.Close(context.Background())
	}, true, nil
}
