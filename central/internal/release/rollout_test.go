package release

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/internal/tenancy"
	"github.com/gencore/ngfw/pkg/enroll"
	"github.com/gencore/ngfw/pkg/tufrepo"
)

func TestBucketAndWindow(t *testing.T) {
	counts := make([]int, 100)
	for i := range 10000 {
		b := Bucket("r1", fmt.Sprintf("dev-%d", i))
		if b != Bucket("r1", fmt.Sprintf("dev-%d", i)) {
			t.Fatal("bucket not stable")
		}
		counts[b]++
	}
	for b, n := range counts {
		if n < 50 || n > 160 { // ~100 each
			t.Fatalf("bucket %d has %d devices: not uniform", b, n)
		}
	}
	if Bucket("r1", "dev-1") == Bucket("r2", "dev-1") && Bucket("r1", "dev-2") == Bucket("r2", "dev-2") && Bucket("r1", "dev-3") == Bucket("r2", "dev-3") {
		t.Fatal("buckets do not depend on the rollout")
	}

	// Saturday 23:00–02:00 Berlin, crossing midnight (Berlin is UTC+1 in November).
	w := &store.MaintenanceWindow{Days: []int{6}, Start: "23:00", DurationMinutes: 180, TimeZone: "Europe/Berlin"}
	sat := time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC) // a Saturday
	for _, tc := range []struct {
		at   time.Time
		open bool
	}{
		{sat.Add(21*time.Hour + 59*time.Minute), false}, // 22:59 Berlin
		{sat.Add(22 * time.Hour), true},                 // 23:00 Berlin
		{sat.Add(24*time.Hour + 30*time.Minute), true},  // Sunday 01:30 Berlin, window started Saturday
		{sat.Add(25 * time.Hour), false},                // Sunday 02:00 Berlin, closed
		{sat.Add(-24*time.Hour + 22*time.Hour), false},  // Friday 23:00 Berlin
	} {
		open, end := WindowOpen(w, tc.at)
		if open != tc.open {
			t.Errorf("%s: open = %v", tc.at, open)
		}
		if open && !end.Equal(sat.Add(25*time.Hour)) {
			t.Errorf("%s: end = %s", tc.at, end)
		}
	}
	if open, end := WindowOpen(nil, sat); !open || !end.IsZero() {
		t.Error("nil window must be always open")
	}
}

func TestValidateRollout(t *testing.T) {
	ok := store.Rollout{Name: "os 2026.12", Stages: []store.RolloutStage{{Percent: 5, SoakMinutes: 60}, {Percent: 100}}}
	if err := ValidateRollout(ok); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*store.Rollout){
		"no stages":      func(r *store.Rollout) { r.Stages = nil },
		"not increasing": func(r *store.Rollout) { r.Stages = []store.RolloutStage{{Percent: 50}, {Percent: 50}, {Percent: 100}} },
		"not ending 100": func(r *store.Rollout) { r.Stages = []store.RolloutStage{{Percent: 50}} },
		"bad name":       func(r *store.Rollout) { r.Name = "" },
		"bad zone": func(r *store.Rollout) {
			r.Window = &store.MaintenanceWindow{Days: []int{1}, Start: "02:00", DurationMinutes: 60, TimeZone: "Mars/Olympus"}
		},
		"local zone": func(r *store.Rollout) {
			r.Window = &store.MaintenanceWindow{Days: []int{1}, Start: "02:00", DurationMinutes: 60, TimeZone: "Local"}
		},
		"bad start": func(r *store.Rollout) {
			r.Window = &store.MaintenanceWindow{Days: []int{1}, Start: "24:00", DurationMinutes: 60, TimeZone: "UTC"}
		},
		"duplicate day": func(r *store.Rollout) {
			r.Window = &store.MaintenanceWindow{Days: []int{1, 1}, Start: "02:00", DurationMinutes: 60, TimeZone: "UTC"}
		},
		"short window": func(r *store.Rollout) {
			r.Window = &store.MaintenanceWindow{Days: []int{1}, Start: "02:00", DurationMinutes: 5, TimeZone: "UTC"}
		},
		"failure percent": func(r *store.Rollout) { r.MaxFailurePercent = 101 },
	} {
		r := ok
		mut(&r)
		if err := ValidateRollout(r); !errors.Is(err, ErrInvalidRollout) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// rolloutEnv: a release fixture with an uploaded OS target and n active devices.
func rolloutEnv(t *testing.T, n int) (*Fixture, []string, string) {
	t.Helper()
	f := newFixture(t)
	ctx := tenancy.Default(context.Background())
	art := []byte("bundle")
	path := "os/edge/gencoreos-2026.12.0.raucb"
	if _, err := f.Repo.AddTarget(path, art, tufrepo.Custom{Class: "os", Version: "2026.12.0", Compatible: []string{"gencore-edge"}, Channel: "stable"}); err != nil {
		t.Fatal(err)
	}
	f.publish(t)
	var devices []string
	for i := range n {
		id := fmt.Sprintf("00000000-0000-4000-8000-%012d", i)
		if _, err := f.Svc.St.CreateDevice(ctx, store.DeviceInput{ID: id, Name: fmt.Sprintf("fw-%03d", i)}); err != nil {
			t.Fatal(err)
		}
		active := "active"
		if _, err := f.Svc.St.UpdateDevice(ctx, id, store.DevicePatch{Status: &active}); err != nil {
			t.Fatal(err)
		}
		devices = append(devices, id)
	}
	// The target is not offered before its artefact exists.
	if _, err := f.Svc.CreateRollout(ctx, store.Rollout{Name: "early", Target: path, Stages: []store.RolloutStage{{Percent: 100}}, CreatedBy: "t"}); !errors.Is(err, ErrInvalidRollout) {
		t.Fatalf("rollout before upload: %v", err)
	}
	sum := sha256.Sum256(art)
	if _, err := f.Svc.PutBlob(context.Background(), hex.EncodeToString(sum[:]), bytes.NewReader(art)); err != nil {
		t.Fatal(err)
	}
	return f, devices, path
}

func offered(t *testing.T, f *Fixture, devices []string) []string {
	t.Helper()
	var out []string
	for _, d := range devices {
		o, err := f.Svc.Offers(tenancy.Default(context.Background()), d)
		if err != nil {
			t.Fatal(err)
		}
		if len(o) > 0 {
			out = append(out, d)
		}
	}
	return out
}

func TestRolloutLifecycle(t *testing.T) {
	f, devices, path := rolloutEnv(t, 40)
	ctx := tenancy.Default(context.Background())
	r, err := f.Svc.CreateRollout(ctx, store.Rollout{Name: "os 2026.12", Target: path, MaxFailures: 0,
		Stages: []store.RolloutStage{{Percent: 25, SoakMinutes: 30}, {Percent: 100}}, Reboot: true, CreatedBy: "t"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Class != "os" || r.Version != "2026.12.0" || r.Status != store.RolloutRunning {
		t.Fatalf("rollout = %+v", r)
	}
	if _, err := f.Svc.CreateRollout(ctx, store.Rollout{Name: "second", Target: path, Stages: []store.RolloutStage{{Percent: 100}}, CreatedBy: "t"}); !errors.Is(err, ErrInvalidRollout) {
		t.Fatalf("second active os rollout: %v", err)
	}

	stage1 := offered(t, f, devices)
	if len(stage1) == 0 || len(stage1) >= len(devices) {
		t.Fatalf("stage 1 offered to %d of %d devices", len(stage1), len(devices))
	}
	for _, d := range stage1 {
		if Bucket(r.ID, d) >= 25 {
			t.Fatalf("device %s outside 25%% offered", d)
		}
	}
	o, _ := f.Svc.Offers(ctx, stage1[0])
	if o[0].RolloutID != r.ID || o[0].Target != path || !o[0].Reboot || o[0].WindowEnd != "" {
		t.Fatalf("offer = %+v", o[0])
	}

	// Progress, then installed everywhere in stage 1; a late progress report cannot undo it.
	for _, d := range stage1 {
		for _, state := range []string{enroll.UpdateDownloading, enroll.UpdateInstalled, enroll.UpdateInstalling} {
			if err := f.Svc.Report(ctx, d, enroll.UpdateStatus{RolloutID: r.ID, Target: path, State: state, Version: "2026.12.0"}); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Reports naming another target, or from devices outside the rollout, are refused.
	if err := f.Svc.Report(ctx, stage1[0], enroll.UpdateStatus{RolloutID: r.ID, Target: "os/edge/other.raucb", State: "installed"}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("wrong target report: %v", err)
	}
	if got := offered(t, f, stage1); len(got) != 0 {
		t.Fatalf("installed devices still offered: %v", got)
	}
	d, _ := f.Svc.Rollout(ctx, r.ID)
	if d.Summary.Installed != len(stage1) || d.Summary.InStage != len(stage1) || d.Summary.Pending != 0 || d.Summary.Eligible != 40 {
		t.Fatalf("summary = %+v", d.Summary)
	}
	for _, dev := range d.Devices {
		if dev.State != enroll.UpdateInstalled {
			t.Fatalf("device %s state %s", dev.DeviceName, dev.State)
		}
	}

	// Soak: no advance before 30 minutes after the last report.
	if err := f.Svc.Evaluate(ctx); err != nil {
		t.Fatal(err)
	}
	if ro, _ := f.Svc.St.GetRollout(ctx, r.ID); ro.Stage != 0 {
		t.Fatal("advanced before the soak time")
	}
	f.Now = f.Now.Add(31 * time.Minute)
	realNow := time.Now()
	f.Svc.Now = func() time.Time { return realNow.Add(31 * time.Minute) } // reports carry database time
	if err := f.Svc.Evaluate(ctx); err != nil {
		t.Fatal(err)
	}
	ro, _ := f.Svc.St.GetRollout(ctx, r.ID)
	if ro.Stage != 1 || ro.Status != store.RolloutRunning {
		t.Fatalf("after soak: %+v", ro)
	}
	stage2 := offered(t, f, devices)
	if len(stage2) != len(devices)-len(stage1) {
		t.Fatalf("stage 2 offered to %d, want %d", len(stage2), len(devices)-len(stage1))
	}

	// One failure pauses (max_failures 0); offers stop; resume restarts them.
	if err := f.Svc.Report(ctx, stage2[0], enroll.UpdateStatus{RolloutID: r.ID, Target: path, State: enroll.UpdateFailed, Detail: "rauc: signature"}); err != nil {
		t.Fatal(err)
	}
	if err := f.Svc.Evaluate(ctx); err != nil {
		t.Fatal(err)
	}
	ro, _ = f.Svc.St.GetRollout(ctx, r.ID)
	if ro.Status != store.RolloutPaused || ro.StatusReason == "" {
		t.Fatalf("after failure: %+v", ro)
	}
	if got := offered(t, f, devices); len(got) != 0 {
		t.Fatalf("paused rollout still offered to %d devices", len(got))
	}
	if _, err := f.Svc.Transition(ctx, r.ID, "pause", "admin"); !errors.Is(err, ErrInvalidRollout) {
		t.Fatalf("pause a paused rollout: %v", err)
	}
	if _, err := f.Svc.Transition(ctx, r.ID, "resume", "admin"); err != nil {
		t.Fatal(err)
	}

	// The failed device recovers; everyone installs; the rollout completes (no soak on the last stage).
	for _, d := range stage2 {
		if err := f.Svc.Report(ctx, d, enroll.UpdateStatus{RolloutID: r.ID, Target: path, State: enroll.UpdateInstalled}); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Svc.Evaluate(ctx); err != nil {
		t.Fatal(err)
	}
	ro, _ = f.Svc.St.GetRollout(ctx, r.ID)
	if ro.Status != store.RolloutCompleted {
		t.Fatalf("final = %+v", ro)
	}
	// A new os rollout is possible once the previous one completed.
	if _, err := f.Svc.CreateRollout(ctx, store.Rollout{Name: "next", Target: path, Stages: []store.RolloutStage{{Percent: 100}}, CreatedBy: "t"}); err != nil {
		t.Fatalf("rollout after completion: %v", err)
	}
}

func TestRolloutWindowAndGroup(t *testing.T) {
	f, devices, path := rolloutEnv(t, 4)
	ctx := tenancy.Default(context.Background())
	g, err := f.Svc.St.CreateGroup(ctx, "branch", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Svc.St.UpdateDevice(ctx, devices[0], store.DevicePatch{GroupID: &g.ID}); err != nil {
		t.Fatal(err)
	}
	now := f.Now // Monday 2026-11-23 12:00 UTC
	w := &store.MaintenanceWindow{Days: []int{int(now.Weekday())}, Start: now.Add(time.Hour).Format("15:04"), DurationMinutes: 60, TimeZone: "UTC"}
	r, err := f.Svc.CreateRollout(ctx, store.Rollout{Name: "branch", Target: path, GroupID: &g.ID, Window: w, Stages: []store.RolloutStage{{Percent: 100}}, CreatedBy: "t"})
	if err != nil {
		t.Fatal(err)
	}
	if got := offered(t, f, devices); len(got) != 0 {
		t.Fatalf("offered outside the window: %v", got)
	}
	f.Now = now.Add(90 * time.Minute)
	got := offered(t, f, devices)
	if len(got) != 1 || got[0] != devices[0] {
		t.Fatalf("offered in window to %v, want only the group member", got)
	}
	o, _ := f.Svc.Offers(ctx, devices[0])
	if o[0].WindowEnd != now.Add(2*time.Hour).Format(time.RFC3339) {
		t.Fatalf("window end %q", o[0].WindowEnd)
	}
	if err := f.Svc.Report(ctx, devices[1], enroll.UpdateStatus{RolloutID: r.ID, Target: path, State: "installed"}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("report from a device outside the group: %v", err)
	}
	if _, err := f.Svc.Transition(ctx, r.ID, "cancel", "admin"); err != nil {
		t.Fatal(err)
	}
	if got := offered(t, f, devices); len(got) != 0 {
		t.Fatalf("cancelled rollout offered: %v", got)
	}
}
