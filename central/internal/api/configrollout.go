package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/gencore/ngfw/central/internal/release"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/pkg/openapi"
)

// Staged configuration rollouts to a device group (CEN-04, ADR-0160). A group deploy reaches
// every device at once; a rollout reaches a stable share of the group per stage, waits until
// those devices applied the version or failed, soaks, and only then goes on. Too many failures
// pause it. Compiling and storing each device's version is the same as a deploy.

const configRolloutLeaderKey = 0x636f6e66726f6c6c // "confroll"

// ConfigRolloutBackend is the store's part for configuration rollouts.
type ConfigRolloutBackend interface {
	CreateConfigRollout(ctx context.Context, r store.ConfigRollout) (store.ConfigRollout, error)
	GetConfigRollout(ctx context.Context, id string) (store.ConfigRollout, error)
	ListConfigRollouts(ctx context.Context, groupID string, limit int) ([]store.ConfigRollout, error)
	ActiveConfigRollout(ctx context.Context, groupID string) (store.ConfigRollout, error)
	RunningConfigRollouts(ctx context.Context) ([]store.ConfigRollout, error)
	UpdateConfigRolloutState(ctx context.Context, id string, from []string, status string, stage int, newStage bool, reason string) (store.ConfigRollout, error)
	RecordConfigRolloutDevice(ctx context.Context, rolloutID, deviceID string, stage, version int, state, detail string) error
	ConfigRolloutDevices(ctx context.Context, rolloutID string) ([]store.ConfigRolloutDevice, error)
}

// ConfigRolloutInput starts a rollout of the group's configuration.
type ConfigRolloutInput struct {
	Name              string                   `json:"name" jsonschema:"required,pattern=^[A-Za-z0-9][A-Za-z0-9 ._-]{0\\,63}$"`
	Message           string                   `json:"message" jsonschema:"required,minLength=1,maxLength=512,description=Commit message of each device's version"`
	Stages            []store.RolloutStage     `json:"stages" jsonschema:"required,minItems=1,maxItems=10,description=Percentages strictly increasing; the last is 100"`
	MaxFailures       int                      `json:"max_failures,omitempty" jsonschema:"minimum=0,description=Pause when more devices than this failed"`
	MaxFailurePercent int                      `json:"max_failure_percent,omitempty" jsonschema:"minimum=0,maximum=100,description=Pause when more than this share of the finished devices failed (0: off)"`
	Window            *store.MaintenanceWindow `json:"maintenance_window,omitempty" jsonschema:"description=Deploy only inside this window"`
}

// ConfigRolloutSummary counts the group's devices by their part in the rollout.
type ConfigRolloutSummary struct {
	// Devices are the group's active devices; InStage those the current stage covers.
	Devices int `json:"devices"`
	InStage int `json:"in_stage"`
	// Waiting are in the stage and not deployed yet (outside the window, or the next tick).
	Waiting    int `json:"waiting"`
	Deployed   int `json:"deployed"`
	Applied    int `json:"applied"`
	Failed     int `json:"failed"`
	Invalid    int `json:"invalid"`
	Superseded int `json:"superseded"`
}

// ConfigRolloutDetail is a rollout with its counts and devices.
type ConfigRolloutDetail struct {
	store.ConfigRollout
	Summary ConfigRolloutSummary        `json:"summary"`
	Devices []store.ConfigRolloutDevice `json:"devices"`
}

func (s *Server) configRolloutBackend() (ConfigRolloutBackend, error) {
	b, ok := s.b.(ConfigRolloutBackend)
	if !ok {
		return nil, errf(http.StatusServiceUnavailable, "config_rollouts.unavailable", "configuration rollouts need the PostgreSQL store")
	}
	return b, nil
}

// inConfigStage reports whether the current stage covers a device (the release rollouts'
// stable buckets, ADR-0022 §5).
func inConfigStage(r store.ConfigRollout, deviceID string) bool {
	return r.Stage < len(r.Stages) && release.Bucket(r.ID, deviceID) < r.Stages[r.Stage].Percent
}

// configRolloutDetail counts the group's devices and the stage's progress. lastFinish is the
// newest outcome a device of the rollout reported.
func (s *Server) configRolloutDetail(ctx context.Context, b ConfigRolloutBackend, r store.ConfigRollout) (ConfigRolloutDetail, []store.Device, time.Time, error) {
	out := ConfigRolloutDetail{ConfigRollout: r, Devices: []store.ConfigRolloutDevice{}}
	var lastFinish time.Time
	devices, err := s.b.ListDevices(ctx, store.DeviceFilter{GroupID: r.GroupID, Status: "active"})
	if err != nil {
		return out, nil, lastFinish, err
	}
	recs, err := b.ConfigRolloutDevices(ctx, r.ID)
	if err != nil {
		return out, nil, lastFinish, err
	}
	out.Devices = recs
	byID := map[string]store.ConfigRolloutDevice{}
	for _, d := range recs {
		byID[d.DeviceID] = d
		if d.FinishedAt.After(lastFinish) {
			lastFinish = d.FinishedAt
		}
	}
	sum := &out.Summary
	sum.Devices = len(devices)
	for _, d := range devices {
		rec, ok := byID[d.ID]
		if !ok {
			if inConfigStage(r, d.ID) {
				sum.InStage++
				sum.Waiting++
			}
			continue
		}
		sum.InStage++
		switch rec.State {
		case store.CRDeployed:
			sum.Deployed++
		case store.CRApplied:
			sum.Applied++
		case store.CRFailed:
			sum.Failed++
		case store.CRInvalid:
			sum.Invalid++
		case store.CRSuperseded:
			sum.Superseded++
		}
	}
	return out, devices, lastFinish, nil
}

// EvaluateConfigRollouts deploys, advances, pauses or completes the running rollouts in ctx's
// tenant.
func (s *Server) EvaluateConfigRollouts(ctx context.Context) error {
	b, err := s.configRolloutBackend()
	if err != nil {
		return err
	}
	rs, err := b.RunningConfigRollouts(ctx)
	if err != nil {
		return err
	}
	now := time.Now()
	for _, r := range rs {
		if err := s.evaluateConfigRollout(ctx, b, r, now); err != nil {
			return fmt.Errorf("config rollout %s: %w", r.Name, err)
		}
	}
	return nil
}

func (s *Server) evaluateConfigRollout(ctx context.Context, b ConfigRolloutBackend, r store.ConfigRollout, now time.Time) error {
	det, devices, lastFinish, err := s.configRolloutDetail(ctx, b, r)
	if err != nil {
		return err
	}
	sum := det.Summary
	// Deploy to the stage's devices that have nothing yet, inside the window.
	if open, _ := release.WindowOpen(r.Window, now); open && sum.Waiting > 0 {
		recorded := map[string]bool{}
		for _, d := range det.Devices {
			recorded[d.DeviceID] = true
		}
		for _, d := range devices {
			if recorded[d.ID] || !inConfigStage(r, d.ID) {
				continue
			}
			v, _, err := s.deployAs(ctx, "rollout:"+r.Name, d, DeployRequest{Message: r.Message})
			state, version, detail := store.CRDeployed, v.Version, ""
			if err != nil {
				var he *httpError
				if !errors.As(err, &he) {
					return err
				}
				state, version, detail = store.CRInvalid, 0, he.detail
			}
			if err := b.RecordConfigRolloutDevice(ctx, r.ID, d.ID, r.Stage, version, state, detail); err != nil {
				return err
			}
		}
		if det, _, lastFinish, err = s.configRolloutDetail(ctx, b, r); err != nil {
			return err
		}
		sum = det.Summary
	}
	failures := sum.Failed + sum.Invalid
	finished := sum.Applied + sum.Superseded + failures
	if failures > r.MaxFailures || (r.MaxFailurePercent > 0 && finished > 0 && failures*100 > r.MaxFailurePercent*finished) {
		reason := fmt.Sprintf("paused automatically: %d of %d finished devices failed in stage %d", failures, finished, r.Stage+1)
		if _, err := b.UpdateConfigRolloutState(ctx, r.ID, []string{store.RolloutRunning}, store.RolloutPaused, r.Stage, false, reason); err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		s.log.Warn("config rollout paused", "rollout", r.Name, "group", r.GroupID, "failures", failures, "finished", finished)
		return nil
	}
	if sum.Waiting > 0 || sum.Deployed > 0 {
		return nil
	}
	soakFrom := r.StageStartedAt
	if lastFinish.After(soakFrom) {
		soakFrom = lastFinish
	}
	if now.Sub(soakFrom) < time.Duration(r.Stages[r.Stage].SoakMinutes)*time.Minute {
		return nil
	}
	status, stage, reason := store.RolloutRunning, r.Stage+1, fmt.Sprintf("stage %d of %d", r.Stage+2, len(r.Stages))
	if stage >= len(r.Stages) {
		status, stage, reason = store.RolloutCompleted, r.Stage, fmt.Sprintf("completed: %d applied, %d failed", sum.Applied, failures)
	}
	if _, err := b.UpdateConfigRolloutState(ctx, r.ID, []string{store.RolloutRunning}, status, stage, status == store.RolloutRunning, reason); err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	s.log.Info("config rollout advanced", "rollout", r.Name, "group", r.GroupID, "status", status, "stage", stage+1)
	return nil
}

// leaderStore is what the background loop needs to run on one replica, once per tenant.
type leaderStore interface {
	TryLeader(ctx context.Context, key int64) (func(), bool, error)
	ForEachTenant(ctx context.Context, fn func(ctx context.Context, tenantID string) error) error
}

// RunConfigRollouts evaluates the rollouts every interval on the replica holding the leader lock.
func (s *Server) RunConfigRollouts(ctx context.Context, every time.Duration) {
	ls, ok := s.b.(leaderStore)
	if !ok {
		return
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if rel, leader, err := ls.TryLeader(ctx, configRolloutLeaderKey); err == nil && leader {
			if err := ls.ForEachTenant(ctx, func(ctx context.Context, _ string) error { return s.EvaluateConfigRollouts(ctx) }); err != nil && ctx.Err() == nil {
				s.log.Warn("config rollout evaluation failed", "err", err)
			}
			rel()
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

var rolloutIDParam = openapi.Param{Name: "rid", In: "path", Required: true, Description: "Rollout id", Schema: map[string]any{"type": "string", "format": "uuid"}}

// configRolloutFor returns the group's rollout named by {rid}.
func (s *Server) configRolloutFor(r *http.Request, min string) (ConfigRolloutBackend, store.ConfigRollout, error) {
	gid, err := s.groupFor(r, min)
	if err != nil {
		return nil, store.ConfigRollout{}, err
	}
	b, err := s.configRolloutBackend()
	if err != nil {
		return nil, store.ConfigRollout{}, err
	}
	rid := r.PathValue("rid")
	if !reUUID.MatchString(rid) {
		return nil, store.ConfigRollout{}, store.ErrNotFound
	}
	ro, err := b.GetConfigRollout(r.Context(), rid)
	if err != nil {
		return nil, ro, err
	}
	if ro.GroupID != gid {
		return nil, ro, store.ErrNotFound
	}
	return b, ro, nil
}

func (s *Server) configRolloutRoutes() []Route {
	return []Route{
		{Method: "POST", Path: "/api/v1/groups/{id}/config/rollouts", ID: "groups.config_rollout_create", Tag: "config", MinRole: RoleOperator, Scoped: true, Audit: true,
			Summary:     "Deploy the group's configuration in stages (a canary first)",
			Description: "Each stage covers a stable share of the group's active devices. A stage waits until its devices applied the new version or failed, then soaks; more failures than allowed pause the rollout. Devices whose configuration does not compile or validate count as failed. One rollout per group is active at a time; a group deploy is refused meanwhile.",
			Params:      []openapi.Param{idParam}, Request: ConfigRolloutInput{}, Response: store.ConfigRollout{}, Status: http.StatusCreated,
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				gid, err := s.groupFor(r, RoleOperator)
				if err != nil {
					return nil, err
				}
				b, err := s.configRolloutBackend()
				if err != nil {
					return nil, err
				}
				var in ConfigRolloutInput
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				if !release.ValidName(in.Name) {
					return nil, errf(http.StatusUnprocessableEntity, "resource.invalid", "name: 1-64 letters, digits, space, '.', '_' or '-'")
				}
				if in.Message == "" || len(in.Message) > 512 {
					return nil, errf(http.StatusUnprocessableEntity, "resource.invalid", "message: 1-512 characters")
				}
				if err := release.ValidateStages(in.Stages, in.MaxFailures, in.MaxFailurePercent, in.Window); err != nil {
					return nil, errf(http.StatusUnprocessableEntity, "resource.invalid", "%v", err)
				}
				groups, err := s.b.ListGroups(r.Context())
				if err != nil {
					return nil, err
				}
				if !slices.ContainsFunc(groups, func(g store.Group) bool { return g.ID == gid }) {
					return nil, store.ErrNotFound
				}
				ro, err := b.CreateConfigRollout(r.Context(), store.ConfigRollout{GroupID: gid, Name: in.Name, Message: in.Message, Stages: in.Stages,
					MaxFailures: in.MaxFailures, MaxFailurePercent: in.MaxFailurePercent, Window: in.Window, CreatedBy: principal(r.Context()).Name})
				if errors.Is(err, store.ErrConflict) {
					return nil, errf(http.StatusConflict, "config_rollouts.active", "the group already has an active rollout; finish, pause or cancel it first")
				}
				if err != nil {
					return nil, err
				}
				// The first stage starts now rather than at the next tick.
				if err := s.evaluateConfigRollout(r.Context(), b, ro, time.Now()); err != nil {
					s.log.Warn("config rollout: first stage", "rollout", ro.Name, "err", err)
				}
				return ro, nil
			}},
		{Method: "GET", Path: "/api/v1/groups/{id}/config/rollouts", ID: "groups.config_rollouts", Tag: "config", MinRole: RoleAuditor, Scoped: true,
			Summary: "The group's configuration rollouts, newest first",
			Params:  []openapi.Param{idParam}, Response: []store.ConfigRollout{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				gid, err := s.groupFor(r, RoleAuditor)
				if err != nil {
					return nil, err
				}
				b, err := s.configRolloutBackend()
				if err != nil {
					return nil, err
				}
				return b.ListConfigRollouts(r.Context(), gid, 100)
			}},
		{Method: "GET", Path: "/api/v1/groups/{id}/config/rollouts/{rid}", ID: "groups.config_rollout", Tag: "config", MinRole: RoleAuditor, Scoped: true,
			Summary: "A configuration rollout with its counts and each device's outcome",
			Params:  []openapi.Param{idParam, rolloutIDParam}, Response: ConfigRolloutDetail{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				b, ro, err := s.configRolloutFor(r, RoleAuditor)
				if err != nil {
					return nil, err
				}
				det, _, _, err := s.configRolloutDetail(r.Context(), b, ro)
				return det, err
			}},
		{Method: "POST", Path: "/api/v1/groups/{id}/config/rollouts/{rid}/{action}", ID: "groups.config_rollout_action", Tag: "config", MinRole: RoleOperator, Scoped: true, Audit: true,
			Summary: "Pause, resume or cancel a configuration rollout (versions already deployed stay)",
			Params: []openapi.Param{idParam, rolloutIDParam, {Name: "action", In: "path", Required: true,
				Schema: map[string]any{"type": "string", "enum": []string{"pause", "resume", "cancel"}}}},
			Response: store.ConfigRollout{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				b, ro, err := s.configRolloutFor(r, RoleOperator)
				if err != nil {
					return nil, err
				}
				var from []string
				to := ""
				switch action := r.PathValue("action"); action {
				case "pause":
					from, to = []string{store.RolloutRunning}, store.RolloutPaused
				case "resume":
					from, to = []string{store.RolloutPaused}, store.RolloutRunning
				case "cancel":
					from, to = []string{store.RolloutRunning, store.RolloutPaused}, store.RolloutCancelled
				default:
					return nil, store.ErrNotFound
				}
				reason := r.PathValue("action") + "d by " + principal(r.Context()).Name
				out, err := b.UpdateConfigRolloutState(r.Context(), ro.ID, from, to, ro.Stage, false, reason)
				if errors.Is(err, store.ErrNotFound) {
					return nil, errf(http.StatusConflict, "config_rollouts.state", "cannot %s a %s rollout", r.PathValue("action"), ro.Status)
				}
				return out, err
			}},
	}
}
