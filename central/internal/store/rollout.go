package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/gencore/ngfw/pkg/enroll"
)

// RolloutStage is one step of a staged rollout.
type RolloutStage struct {
	Percent     int `json:"percent" jsonschema:"minimum=1,maximum=100"`
	SoakMinutes int `json:"soak_minutes" jsonschema:"minimum=0,maximum=10080,description=Wait after every device in the stage finished"`
}

// MaintenanceWindow limits when devices are offered an update.
type MaintenanceWindow struct {
	// Days are weekdays, 0 = Sunday.
	Days            []int  `json:"days" jsonschema:"minItems=1,maxItems=7"`
	Start           string `json:"start" jsonschema:"pattern=^([01][0-9]|2[0-3]):[0-5][0-9]$,description=Local start time HH:MM"`
	DurationMinutes int    `json:"duration_minutes" jsonschema:"minimum=15,maximum=1440"`
	TimeZone        string `json:"time_zone" jsonschema:"description=IANA time zone, e.g. Europe/Berlin"`
}

// Rollout states.
const (
	RolloutRunning   = "running"
	RolloutPaused    = "paused"
	RolloutCompleted = "completed"
	RolloutCancelled = "cancelled"
)

// Rollout delivers one TUF target to devices in stages.
type Rollout struct {
	ID                string             `json:"id"`
	Name              string             `json:"name"`
	Target            string             `json:"target"`
	Class             string             `json:"class"`
	Version           string             `json:"version"`
	GroupID           *string            `json:"group_id"`
	Stages            []RolloutStage     `json:"stages"`
	MaxFailures       int                `json:"max_failures"`
	MaxFailurePercent int                `json:"max_failure_percent"`
	Window            *MaintenanceWindow `json:"maintenance_window"`
	AllowDowngrade    bool               `json:"allow_downgrade"`
	Reboot            bool               `json:"reboot"`
	Status            string             `json:"status" jsonschema:"enum=running,enum=paused,enum=completed,enum=cancelled"`
	Stage             int                `json:"stage" jsonschema:"description=Index of the current stage"`
	StageStartedAt    time.Time          `json:"stage_started_at"`
	StatusReason      string             `json:"status_reason"`
	CreatedBy         string             `json:"created_by"`
	CreatedAt         time.Time          `json:"created_at"`
	UpdatedAt         time.Time          `json:"updated_at"`
	TenantID          string             `json:"tenant_id"`
}

// RolloutDevice is the last status a device reported for a rollout.
type RolloutDevice struct {
	DeviceID      string    `json:"device_id"`
	DeviceName    string    `json:"device_name"`
	State         string    `json:"state"`
	Detail        string    `json:"detail"`
	Version       string    `json:"version"`
	RebootPending bool      `json:"reboot_pending"`
	UpdatedAt     time.Time `json:"updated_at"`
}

const rolloutCols = `id::text, name, target, class, version, group_id::text, stages, max_failures, max_failure_percent, maintenance_window,
	allow_downgrade, reboot, status, stage, stage_started_at, status_reason, created_by, created_at, updated_at, tenant_id::text`

func scanRollout(r pgx.Row) (Rollout, error) {
	var ro Rollout
	var stages, window []byte
	err := r.Scan(&ro.ID, &ro.Name, &ro.Target, &ro.Class, &ro.Version, &ro.GroupID, &stages, &ro.MaxFailures, &ro.MaxFailurePercent, &window,
		&ro.AllowDowngrade, &ro.Reboot, &ro.Status, &ro.Stage, &ro.StageStartedAt, &ro.StatusReason, &ro.CreatedBy, &ro.CreatedAt, &ro.UpdatedAt, &ro.TenantID)
	if err != nil {
		return ro, mapErr(err)
	}
	if err := json.Unmarshal(stages, &ro.Stages); err != nil {
		return ro, err
	}
	if len(window) > 0 {
		if err := json.Unmarshal(window, &ro.Window); err != nil {
			return ro, err
		}
	}
	return ro, nil
}

func collectRollouts(rows pgx.Rows, err error) ([]Rollout, error) {
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	out := []Rollout{}
	for rows.Next() {
		r, err := scanRollout(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// CreateRollout stores a new running rollout in the scope's tenant; ErrConflict if the class
// already has an active one there.
func (s *Store) CreateRollout(ctx context.Context, r Rollout) (Rollout, error) {
	tid, err := writeTenant(ctx)
	if err != nil {
		return Rollout{}, err
	}
	stages, _ := json.Marshal(r.Stages)
	var window []byte
	if r.Window != nil {
		window, _ = json.Marshal(r.Window)
	}
	return scanRollout(s.pool.QueryRow(ctx, `INSERT INTO rollouts (name, target, class, version, group_id, stages, max_failures, max_failure_percent,
		maintenance_window, allow_downgrade, reboot, created_by, tenant_id) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) RETURNING `+rolloutCols,
		r.Name, r.Target, r.Class, r.Version, r.GroupID, stages, r.MaxFailures, r.MaxFailurePercent, window, r.AllowDowngrade, r.Reboot, r.CreatedBy, tid))
}

// GetRollout returns one rollout.
func (s *Store) GetRollout(ctx context.Context, id string) (Rollout, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return Rollout{}, err
	}
	return scanRollout(s.pool.QueryRow(ctx, `SELECT `+rolloutCols+` FROM rollouts WHERE id = $1 AND `+tenantCond("tenant_id", 2), id, ta))
}

// ListRollouts returns the newest rollouts in scope first.
func (s *Store) ListRollouts(ctx context.Context, limit int) ([]Rollout, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return nil, err
	}
	return collectRollouts(s.pool.Query(ctx, `SELECT `+rolloutCols+` FROM rollouts WHERE `+tenantCond("tenant_id", 2)+` ORDER BY created_at DESC LIMIT $1`, limit, ta))
}

// RunningRollouts returns every running rollout in scope.
func (s *Store) RunningRollouts(ctx context.Context) ([]Rollout, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return nil, err
	}
	return collectRollouts(s.pool.Query(ctx, `SELECT `+rolloutCols+` FROM rollouts WHERE status = 'running' AND `+tenantCond("tenant_id", 1)+` ORDER BY created_at`, ta))
}

// RunningRolloutsFor returns running rollouts that cover an active device (group match) and
// that the device has not finished (installed or rejected).
// Only rollouts of the device's own tenant cover it.
func (s *Store) RunningRolloutsFor(ctx context.Context, deviceID string) ([]Rollout, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return nil, err
	}
	return collectRollouts(s.pool.Query(ctx, `SELECT `+prefixed("r.", rolloutCols)+` FROM rollouts r JOIN devices d ON d.id = $1 AND d.tenant_id = r.tenant_id
		WHERE r.status = 'running' AND d.status = 'active' AND (r.group_id IS NULL OR r.group_id = d.group_id) AND `+tenantCond("d.tenant_id", 2)+`
		AND NOT EXISTS (SELECT 1 FROM rollout_devices rd WHERE rd.rollout_id = r.id AND rd.device_id = d.id AND rd.state IN ('installed', 'rejected'))
		ORDER BY r.created_at`, deviceID, ta))
}

func prefixed(p, cols string) string {
	out := []byte{}
	start := true
	for i := 0; i < len(cols); i++ {
		c := cols[i]
		if start && c != ' ' && c != '\t' && c != '\n' {
			out = append(out, p...)
			start = false
		}
		out = append(out, c)
		if c == ',' {
			start = true
		}
	}
	return string(out)
}

// UpdateRolloutState changes status, stage and reason when the rollout is still in one of the
// from states (optimistic transition); ErrNotFound otherwise.
func (s *Store) UpdateRolloutState(ctx context.Context, id string, from []string, status string, stage int, newStage bool, reason string) (Rollout, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return Rollout{}, err
	}
	r, err := scanRollout(s.pool.QueryRow(ctx, `UPDATE rollouts SET status = $3, stage = $4, status_reason = $5, updated_at = now(),
		stage_started_at = CASE WHEN $6 THEN now() ELSE stage_started_at END
		WHERE id = $1 AND status = ANY($2) AND `+tenantCond("tenant_id", 7)+` RETURNING `+rolloutCols, id, from, status, stage, reason, newStage, ta))
	if errors.Is(err, ErrNotFound) {
		return r, ErrNotFound
	}
	return r, err
}

// EligibleDevices lists the active devices in scope a rollout covers (run it in the rollout's
// tenant).
func (s *Store) EligibleDevices(ctx context.Context, groupID *string) ([]string, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT id::text FROM devices WHERE status = 'active' AND ($1::uuid IS NULL OR group_id = $1) AND `+tenantCond("tenant_id", 2)+` ORDER BY id`, groupID, ta)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// RolloutDevices returns every device's last status for a rollout.
func (s *Store) RolloutDevices(ctx context.Context, rolloutID string) ([]RolloutDevice, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT rd.device_id::text, d.name, rd.state, rd.detail, rd.version, rd.reboot_pending, rd.updated_at
		FROM rollout_devices rd JOIN devices d ON d.id = rd.device_id WHERE rd.rollout_id = $1 AND `+tenantCond("d.tenant_id", 2)+` ORDER BY d.name`, rolloutID, ta)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RolloutDevice{}
	for rows.Next() {
		var d RolloutDevice
		if err := rows.Scan(&d.DeviceID, &d.DeviceName, &d.State, &d.Detail, &d.Version, &d.RebootPending, &d.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// RecordRolloutStatus stores a device's report for a rollout it is covered by. Reports for
// unknown, completed or cancelled rollouts, or from devices outside the rollout's group, are
// ErrNotFound. A final state (installed, rejected) is never replaced by a progress state.
func (s *Store) RecordRolloutStatus(ctx context.Context, deviceID string, st enroll.UpdateStatus) error {
	ta, err := tenantArg(ctx)
	if err != nil {
		return err
	}
	tag, err := s.pool.Exec(ctx, `INSERT INTO rollout_devices (rollout_id, device_id, state, detail, version, reboot_pending)
		SELECT r.id, d.id, $3, $4, $5, $6 FROM rollouts r JOIN devices d ON d.id = $2 AND d.tenant_id = r.tenant_id
		WHERE r.id = $1 AND r.target = $7 AND r.status IN ('running', 'paused') AND (r.group_id IS NULL OR r.group_id = d.group_id) AND `+tenantCond("d.tenant_id", 8)+`
		ON CONFLICT (rollout_id, device_id) DO UPDATE SET state = EXCLUDED.state, detail = EXCLUDED.detail, version = EXCLUDED.version,
			reboot_pending = EXCLUDED.reboot_pending, updated_at = now()
		WHERE rollout_devices.state NOT IN ('installed', 'rejected') OR EXCLUDED.state IN ('installed', 'rejected')`,
		st.RolloutID, deviceID, st.State, st.Detail, st.Version, st.RebootPending, st.Target, ta)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		// Either not covered (ErrNotFound) or a progress report after a final one (ignored).
		var covered bool
		if err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM rollouts r JOIN devices d ON d.id = $2 AND d.tenant_id = r.tenant_id
			WHERE r.id = $1 AND r.target = $3 AND r.status IN ('running', 'paused') AND (r.group_id IS NULL OR r.group_id = d.group_id) AND `+tenantCond("d.tenant_id", 4)+`)`,
			st.RolloutID, deviceID, st.Target, ta).Scan(&covered); err != nil {
			return err
		}
		if !covered {
			return ErrNotFound
		}
	}
	return nil
}
