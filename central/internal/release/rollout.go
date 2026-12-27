package release

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/pkg/enroll"
)

const rolloutLeaderKey = 0x726f6c6c6f7574 // "rollout"

// ErrInvalidRollout is a rollout definition that breaks the rules.
var ErrInvalidRollout = errors.New("release: invalid rollout")

var (
	reRolloutName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$`)
	reHHMM        = regexp.MustCompile(`^([01][0-9]|2[0-3]):([0-5][0-9])$`)
)

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidRollout, fmt.Sprintf(format, a...))
}

// Bucket places a device in 0..99 for a rollout. It is stable, so growing a stage's percentage
// only ever adds devices, and independent between rollouts, so the same devices are not always
// first.
func Bucket(rolloutID, deviceID string) int {
	sum := sha256.Sum256([]byte(rolloutID + "|" + deviceID))
	return int(binary.BigEndian.Uint64(sum[:8]) % 100)
}

// inStage reports whether a device is covered by the rollout's current stage.
func inStage(r store.Rollout, deviceID string) bool {
	if r.Stage >= len(r.Stages) {
		return false
	}
	return Bucket(r.ID, deviceID) < r.Stages[r.Stage].Percent
}

// WindowOpen reports whether now falls in the window and, if so, when the window closes. A nil
// window is always open (zero end).
func WindowOpen(w *store.MaintenanceWindow, now time.Time) (bool, time.Time) {
	if w == nil {
		return true, time.Time{}
	}
	loc, err := time.LoadLocation(w.TimeZone)
	if err != nil {
		return false, time.Time{}
	}
	m := reHHMM.FindStringSubmatch(w.Start)
	if m == nil {
		return false, time.Time{}
	}
	hh, _ := strconv.Atoi(m[1]) // both matched [0-9]{2} above
	mm, _ := strconv.Atoi(m[2])
	local := now.In(loc)
	// A window may cross midnight: check windows that started today and yesterday.
	for _, back := range []int{0, 1} {
		d := local.AddDate(0, 0, -back)
		if !slices.Contains(w.Days, int(d.Weekday())) {
			continue
		}
		start := time.Date(d.Year(), d.Month(), d.Day(), hh, mm, 0, 0, loc)
		end := start.Add(time.Duration(w.DurationMinutes) * time.Minute)
		if !now.Before(start) && now.Before(end) {
			return true, end
		}
	}
	return false, time.Time{}
}

// ValidateRollout checks a definition; target, class and version are filled by CreateRollout.
func ValidateRollout(r store.Rollout) error {
	if !reRolloutName.MatchString(r.Name) {
		return invalid("name: 1-64 letters, digits, space, '.', '_' or '-'")
	}
	return ValidateStages(r.Stages, r.MaxFailures, r.MaxFailurePercent, r.Window)
}

// ValidName reports whether a rollout name is valid (release and configuration rollouts).
func ValidName(name string) bool { return reRolloutName.MatchString(name) }

// ValidateStages checks the stages, failure thresholds and window of a staged rollout, of a
// release (ADR-0022 §5) or of a configuration (ADR-0160).
func ValidateStages(stages []store.RolloutStage, maxFailures, maxFailurePercent int, w *store.MaintenanceWindow) error {
	if len(stages) == 0 || len(stages) > 10 {
		return invalid("1-10 stages")
	}
	prev := 0
	for i, st := range stages {
		if st.Percent <= prev || st.Percent > 100 {
			return invalid("stage %d: percentages must increase strictly within 1-100", i+1)
		}
		if st.SoakMinutes < 0 || st.SoakMinutes > 7*24*60 {
			return invalid("stage %d: soak_minutes 0-10080", i+1)
		}
		prev = st.Percent
	}
	if prev != 100 {
		return invalid("the last stage must cover 100%% of the devices")
	}
	if maxFailures < 0 || maxFailurePercent < 0 || maxFailurePercent > 100 {
		return invalid("max_failures >= 0, max_failure_percent 0-100")
	}
	if w != nil {
		if len(w.Days) == 0 || len(w.Days) > 7 {
			return invalid("maintenance_window.days: 1-7 weekdays")
		}
		seen := map[int]bool{}
		for _, d := range w.Days {
			if d < 0 || d > 6 || seen[d] {
				return invalid("maintenance_window.days: distinct values 0 (Sunday) to 6")
			}
			seen[d] = true
		}
		if !reHHMM.MatchString(w.Start) {
			return invalid("maintenance_window.start must be HH:MM")
		}
		if w.DurationMinutes < 15 || w.DurationMinutes > 1440 {
			return invalid("maintenance_window.duration_minutes 15-1440")
		}
		if _, err := time.LoadLocation(w.TimeZone); err != nil || w.TimeZone == "" || w.TimeZone == "Local" {
			return invalid("maintenance_window.time_zone %q is not an IANA time zone", w.TimeZone)
		}
	}
	return nil
}

// CreateRollout validates and stores a rollout for a published, uploaded target.
func (s *Service) CreateRollout(ctx context.Context, r store.Rollout) (store.Rollout, error) {
	if err := ValidateRollout(r); err != nil {
		return store.Rollout{}, err
	}
	t, err := s.Target(ctx, r.Target)
	if errors.Is(err, ErrNotFound) {
		return store.Rollout{}, invalid("target %q is not published", r.Target)
	}
	if err != nil {
		return store.Rollout{}, err
	}
	if !t.Available {
		return store.Rollout{}, invalid("the artefact for %q has not been uploaded", r.Target)
	}
	r.Class, r.Version = t.Custom.Class, t.Custom.Version
	out, err := s.St.CreateRollout(ctx, r)
	if errors.Is(err, store.ErrConflict) {
		return out, invalid("a %s rollout is already running or paused; finish or cancel it first", r.Class)
	}
	return out, err
}

// Offers returns what a device should install now: running rollouts covering it whose current
// stage includes it and whose maintenance window is open.
func (s *Service) Offers(ctx context.Context, deviceID string) ([]enroll.UpdateOffer, error) {
	rs, err := s.St.RunningRolloutsFor(ctx, deviceID)
	if err != nil {
		return nil, err
	}
	var out []enroll.UpdateOffer
	now := s.now()
	for _, r := range rs {
		if !inStage(r, deviceID) {
			continue
		}
		open, end := WindowOpen(r.Window, now)
		if !open {
			continue
		}
		o := enroll.UpdateOffer{RolloutID: r.ID, Target: r.Target, AllowDowngrade: r.AllowDowngrade, Reboot: r.Reboot}
		if !end.IsZero() {
			o.WindowEnd = end.UTC().Format(time.RFC3339)
		}
		out = append(out, o)
	}
	return out, nil
}

// Report stores a device's status for an offer.
func (s *Service) Report(ctx context.Context, deviceID string, st enroll.UpdateStatus) error {
	return s.St.RecordRolloutStatus(ctx, deviceID, st)
}

// RolloutSummary counts devices of a rollout.
type RolloutSummary struct {
	Eligible   int `json:"eligible" jsonschema:"description=Active devices the rollout covers"`
	InStage    int `json:"in_stage" jsonschema:"description=Devices offered the update so far (current stage)"`
	Installed  int `json:"installed"`
	Failed     int `json:"failed"`
	Rejected   int `json:"rejected"`
	InProgress int `json:"in_progress"`
	Pending    int `json:"pending" jsonschema:"description=In the stage but not reported yet (offline, outside the window)"`
}

// RolloutDetail is a rollout with its device states.
type RolloutDetail struct {
	store.Rollout
	Summary RolloutSummary        `json:"summary"`
	Devices []store.RolloutDevice `json:"devices"`
}

func (s *Service) summarise(ctx context.Context, r store.Rollout) (RolloutSummary, []store.RolloutDevice, time.Time, error) {
	var sum RolloutSummary
	var lastFinish time.Time
	eligible, err := s.St.EligibleDevices(ctx, r.GroupID)
	if err != nil {
		return sum, nil, lastFinish, err
	}
	devs, err := s.St.RolloutDevices(ctx, r.ID)
	if err != nil {
		return sum, nil, lastFinish, err
	}
	byID := map[string]store.RolloutDevice{}
	for _, d := range devs {
		byID[d.DeviceID] = d
	}
	sum.Eligible = len(eligible)
	for _, id := range eligible {
		d, reported := byID[id]
		if !inStage(r, id) && !reported {
			continue
		}
		sum.InStage++
		switch {
		case !reported:
			sum.Pending++
		case d.State == enroll.UpdateInstalled:
			sum.Installed++
		case d.State == enroll.UpdateFailed:
			sum.Failed++
		case d.State == enroll.UpdateRejected:
			sum.Rejected++
		default:
			sum.InProgress++
		}
		if reported && d.UpdatedAt.After(lastFinish) {
			lastFinish = d.UpdatedAt
		}
	}
	return sum, devs, lastFinish, nil
}

// Rollout returns a rollout with counts and device states.
func (s *Service) Rollout(ctx context.Context, id string) (RolloutDetail, error) {
	r, err := s.St.GetRollout(ctx, id)
	if err != nil {
		return RolloutDetail{}, err
	}
	sum, devs, _, err := s.summarise(ctx, r)
	return RolloutDetail{Rollout: r, Summary: sum, Devices: devs}, err
}

// Evaluate advances, pauses or completes every running rollout (ADR-0022 §5).
func (s *Service) Evaluate(ctx context.Context) error {
	rs, err := s.St.RunningRollouts(ctx)
	if err != nil {
		return err
	}
	now := s.now()
	for _, r := range rs {
		sum, _, lastReport, err := s.summarise(ctx, r)
		if err != nil {
			return err
		}
		failures := sum.Failed + sum.Rejected
		finished := sum.Installed + failures
		if failures > r.MaxFailures || (r.MaxFailurePercent > 0 && finished > 0 && failures*100 > r.MaxFailurePercent*finished) {
			reason := fmt.Sprintf("paused automatically: %d of %d finished devices failed in stage %d", failures, finished, r.Stage+1)
			if _, err := s.St.UpdateRolloutState(ctx, r.ID, []string{store.RolloutRunning}, store.RolloutPaused, r.Stage, false, reason); err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
			s.log().Warn("rollout paused", "rollout", r.Name, "target", r.Target, "failures", failures, "finished", finished)
			continue
		}
		if finished < sum.InStage {
			continue
		}
		soakFrom := r.StageStartedAt
		if lastReport.After(soakFrom) {
			soakFrom = lastReport
		}
		if now.Sub(soakFrom) < time.Duration(r.Stages[r.Stage].SoakMinutes)*time.Minute {
			continue
		}
		status, stage, reason := store.RolloutRunning, r.Stage+1, fmt.Sprintf("stage %d of %d", r.Stage+2, len(r.Stages))
		if stage >= len(r.Stages) {
			status, stage, reason = store.RolloutCompleted, r.Stage, fmt.Sprintf("completed: %d installed, %d failed", sum.Installed, failures)
		}
		if _, err := s.St.UpdateRolloutState(ctx, r.ID, []string{store.RolloutRunning}, status, stage, status == store.RolloutRunning, reason); err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		s.log().Info("rollout advanced", "rollout", r.Name, "target", r.Target, "status", status, "stage", stage+1)
	}
	return nil
}

// Transition is an operator action on a rollout.
func (s *Service) Transition(ctx context.Context, id, action, actor string) (store.Rollout, error) {
	r, err := s.St.GetRollout(ctx, id)
	if err != nil {
		return r, err
	}
	var from []string
	to := ""
	switch action {
	case "pause":
		from, to = []string{store.RolloutRunning}, store.RolloutPaused
	case "resume":
		from, to = []string{store.RolloutPaused}, store.RolloutRunning
	case "cancel":
		from, to = []string{store.RolloutRunning, store.RolloutPaused}, store.RolloutCancelled
	default:
		return r, invalid("unknown action %q", action)
	}
	out, err := s.St.UpdateRolloutState(ctx, id, from, to, r.Stage, false, action+"d by "+actor)
	if errors.Is(err, store.ErrNotFound) {
		return r, invalid("cannot %s a %s rollout", action, r.Status)
	}
	return out, err
}

// RunRollouts evaluates rollouts every interval on the replica holding the leader lock.
func (s *Service) RunRollouts(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if release, leader, err := s.St.TryLeader(ctx, rolloutLeaderKey); err == nil && leader {
			// Each tenant's rollouts cover that tenant's devices only (ADR-0136 §10).
			if err := s.St.ForEachTenant(ctx, func(ctx context.Context, _ string) error { return s.Evaluate(ctx) }); err != nil && ctx.Err() == nil {
				s.log().Warn("rollout evaluation failed", "err", err)
			}
			release()
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
