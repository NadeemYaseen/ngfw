package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
)

// ConfigRollout deploys a group's configuration stage by stage (CEN-04, ADR-0160).
type ConfigRollout struct {
	ID                string             `json:"id"`
	GroupID           string             `json:"group_id"`
	Name              string             `json:"name"`
	Message           string             `json:"message"`
	Stages            []RolloutStage     `json:"stages"`
	MaxFailures       int                `json:"max_failures"`
	MaxFailurePercent int                `json:"max_failure_percent"`
	Window            *MaintenanceWindow `json:"maintenance_window"`
	Status            string             `json:"status" jsonschema:"enum=running,enum=paused,enum=completed,enum=cancelled"`
	Stage             int                `json:"stage" jsonschema:"description=Index of the current stage"`
	StageStartedAt    time.Time          `json:"stage_started_at"`
	StatusReason      string             `json:"status_reason"`
	CreatedBy         string             `json:"created_by"`
	CreatedAt         time.Time          `json:"created_at"`
	UpdatedAt         time.Time          `json:"updated_at"`
	TenantID          string             `json:"tenant_id"`
}

// States of a device in a configuration rollout.
const (
	// CRDeployed: the device has the version as desired and has not reported it yet.
	CRDeployed = "deployed"
	// CRApplied: the device applied the version (or a later one).
	CRApplied = "applied"
	// CRFailed: the device reported that applying the version failed (or rolled it back).
	CRFailed = "failed"
	// CRInvalid: the device's configuration did not compile or validate; nothing was deployed.
	CRInvalid = "invalid"
	// CRSuperseded: a later deploy replaced the version before the device reported it.
	CRSuperseded = "superseded"
)

// ConfigRolloutDevice is one device's part in a rollout.
type ConfigRolloutDevice struct {
	DeviceID   string    `json:"device_id"`
	Name       string    `json:"name"`
	Stage      int       `json:"stage"`
	Version    int       `json:"version"`
	State      string    `json:"state" jsonschema:"enum=deployed,enum=applied,enum=failed,enum=invalid,enum=superseded"`
	Detail     string    `json:"detail"`
	DeployedAt time.Time `json:"deployed_at"`
	// FinishedAt is when the device reported the outcome (zero while deployed).
	FinishedAt time.Time `json:"finished_at,omitzero"`
}

const configRolloutCols = `id::text, group_id::text, name, message, stages, max_failures, max_failure_percent, maintenance_window,
	status, stage, stage_started_at, status_reason, created_by, created_at, updated_at, tenant_id::text`

func scanConfigRollout(r pgx.Row) (ConfigRollout, error) {
	var ro ConfigRollout
	var stages, window []byte
	err := r.Scan(&ro.ID, &ro.GroupID, &ro.Name, &ro.Message, &stages, &ro.MaxFailures, &ro.MaxFailurePercent, &window,
		&ro.Status, &ro.Stage, &ro.StageStartedAt, &ro.StatusReason, &ro.CreatedBy, &ro.CreatedAt, &ro.UpdatedAt, &ro.TenantID)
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

func collectConfigRollouts(rows pgx.Rows, err error) ([]ConfigRollout, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ConfigRollout{}
	for rows.Next() {
		r, err := scanConfigRollout(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// CreateConfigRollout stores a running rollout for a group of the scope's tenant (the caller
// checks the group); ErrConflict when the group already has an active one.
func (s *Store) CreateConfigRollout(ctx context.Context, r ConfigRollout) (ConfigRollout, error) {
	tid, err := writeTenant(ctx)
	if err != nil {
		return ConfigRollout{}, err
	}
	stages, _ := json.Marshal(r.Stages)
	var window []byte
	if r.Window != nil {
		window, _ = json.Marshal(r.Window)
	}
	return scanConfigRollout(s.pool.QueryRow(ctx, `INSERT INTO config_rollouts (tenant_id, group_id, name, message, stages, max_failures,
		max_failure_percent, maintenance_window, created_by) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING `+configRolloutCols,
		tid, r.GroupID, r.Name, r.Message, stages, r.MaxFailures, r.MaxFailurePercent, window, r.CreatedBy))
}

// GetConfigRollout returns one rollout in scope.
func (s *Store) GetConfigRollout(ctx context.Context, id string) (ConfigRollout, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return ConfigRollout{}, err
	}
	return scanConfigRollout(s.pool.QueryRow(ctx, `SELECT `+configRolloutCols+` FROM config_rollouts WHERE id = $1 AND `+tenantCond("tenant_id", 2), id, ta))
}

// ListConfigRollouts returns a group's rollouts, newest first.
func (s *Store) ListConfigRollouts(ctx context.Context, groupID string, limit int) ([]ConfigRollout, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return nil, err
	}
	return collectConfigRollouts(s.pool.Query(ctx, `SELECT `+configRolloutCols+` FROM config_rollouts WHERE group_id = $1 AND `+tenantCond("tenant_id", 3)+`
		ORDER BY created_at DESC LIMIT $2`, groupID, limit, ta))
}

// ActiveConfigRollout returns the group's running or paused rollout, or ErrNotFound.
func (s *Store) ActiveConfigRollout(ctx context.Context, groupID string) (ConfigRollout, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return ConfigRollout{}, err
	}
	return scanConfigRollout(s.pool.QueryRow(ctx, `SELECT `+configRolloutCols+` FROM config_rollouts
		WHERE group_id = $1 AND status IN ('running', 'paused') AND `+tenantCond("tenant_id", 2), groupID, ta))
}

// RunningConfigRollouts returns every running rollout in scope.
func (s *Store) RunningConfigRollouts(ctx context.Context) ([]ConfigRollout, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return nil, err
	}
	return collectConfigRollouts(s.pool.Query(ctx, `SELECT `+configRolloutCols+` FROM config_rollouts WHERE status = 'running' AND `+tenantCond("tenant_id", 1)+`
		ORDER BY created_at`, ta))
}

// UpdateConfigRolloutState moves a rollout from one of the from states; newStage restarts the
// stage clock. ErrNotFound when it is not in a from state.
func (s *Store) UpdateConfigRolloutState(ctx context.Context, id string, from []string, status string, stage int, newStage bool, reason string) (ConfigRollout, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return ConfigRollout{}, err
	}
	if len(reason) > 512 {
		reason = reason[:512]
	}
	return scanConfigRollout(s.pool.QueryRow(ctx, `UPDATE config_rollouts SET status = $3, stage = $4, status_reason = $5, updated_at = now(),
		stage_started_at = CASE WHEN $6 THEN now() ELSE stage_started_at END
		WHERE id = $1 AND status = ANY($2) AND `+tenantCond("tenant_id", 7)+` RETURNING `+configRolloutCols, id, from, status, stage, reason, newStage, ta))
}

// RecordConfigRolloutDevice records what a rollout gave a device: a version (CRDeployed) or
// nothing because its configuration is invalid (CRInvalid). A device is recorded once.
func (s *Store) RecordConfigRolloutDevice(ctx context.Context, rolloutID, deviceID string, stage, version int, state, detail string) error {
	if len(detail) > 1024 {
		detail = detail[:1024]
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO config_rollout_devices (rollout_id, device_id, stage, version, state, detail)
		VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (rollout_id, device_id) DO NOTHING`, rolloutID, deviceID, stage, version, state, detail)
	return err
}

// ConfigRolloutDevices lists the devices a rollout reached, with their outcome read from the
// device's apply reports.
func (s *Store) ConfigRolloutDevices(ctx context.Context, rolloutID string) ([]ConfigRolloutDevice, error) {
	ta, err := tenantArg(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT c.device_id::text, d.name, c.stage, c.version,
		CASE WHEN c.state = 'invalid' THEN 'invalid'
		     WHEN d.applied_version >= c.version THEN 'applied'
		     WHEN d.desired_version = c.version AND d.apply_status = 'failed' THEN 'failed'
		     WHEN d.desired_version > c.version THEN 'superseded'
		     ELSE 'deployed' END,
		CASE WHEN c.state = 'invalid' THEN c.detail
		     WHEN d.applied_version < c.version AND d.desired_version = c.version AND d.apply_status = 'failed' THEN left(d.apply_error, 1024)
		     ELSE '' END,
		c.deployed_at,
		CASE WHEN c.state = 'invalid' THEN c.deployed_at
		     WHEN d.applied_version >= c.version OR (d.desired_version = c.version AND d.apply_status = 'failed') THEN coalesce(d.apply_reported_at, c.deployed_at)
		     ELSE NULL END
		FROM config_rollout_devices c JOIN devices d ON d.id = c.device_id
		WHERE c.rollout_id = $1 AND `+tenantCond("d.tenant_id", 2)+` ORDER BY d.name`, rolloutID, ta)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (ConfigRolloutDevice, error) {
		var d ConfigRolloutDevice
		var fin *time.Time
		err := r.Scan(&d.DeviceID, &d.Name, &d.Stage, &d.Version, &d.State, &d.Detail, &d.DeployedAt, &fin)
		if fin != nil {
			d.FinishedAt = *fin
		}
		return d, err
	})
}
