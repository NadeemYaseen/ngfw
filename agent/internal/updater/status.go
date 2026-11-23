package updater

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gencore/ngfw/pkg/enroll"
	"github.com/gencore/ngfw/pkg/tufrepo"
)

// Progress is the offer being applied right now.
type Progress struct {
	RolloutID string    `json:"rollout_id"`
	Target    string    `json:"target"`
	Class     string    `json:"class"`
	Version   string    `json:"version"`
	State     string    `json:"state" jsonschema:"enum=downloading,enum=installing"`
	Length    int64     `json:"length" jsonschema:"description=Artefact size in bytes"`
	StartedAt time.Time `json:"started_at"`
}

// InstalledClass is the installed version of one artefact class.
type InstalledClass struct {
	Class       string    `json:"class"`
	Version     string    `json:"version"`
	Targets     []string  `json:"targets" jsonschema:"description=Targets installed at this version"`
	InstalledAt time.Time `json:"installed_at"`
}

// OfferResult is the last outcome of one offer.
type OfferResult struct {
	enroll.UpdateStatus
	Attempts int       `json:"attempts"`
	At       time.Time `json:"at"`
}

// Status describes the updater for the local management API (UI-02).
type Status struct {
	Compatible   string           `json:"compatible" jsonschema:"description=RAUC compatible string of this appliance (empty when RAUC is unavailable)"`
	AgentVersion string           `json:"agent_version"`
	Classes      []string         `json:"classes" jsonschema:"description=Artefact classes this appliance can install"`
	Installed    []InstalledClass `json:"installed"`
	Current      *Progress        `json:"current"`
	// RebootPending is set when an install that needs a reboot finished after the last boot.
	RebootPending bool          `json:"reboot_pending"`
	CanReboot     bool          `json:"can_reboot" jsonschema:"description=A reboot command is configured"`
	History       []OfferResult `json:"history" jsonschema:"description=Last outcome per offer, newest first"`
	BootedAt      time.Time     `json:"booted_at"`
}

// ErrNoReboot means no install is waiting for a reboot, or rebooting is not configured.
var ErrNoReboot = errors.New("updater: no reboot is pending")

func (u *Updater) progress(o enroll.UpdateOffer, c tufrepo.Custom, length int64, state string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	p := Progress{RolloutID: o.RolloutID, Target: o.Target, Class: c.Class, Version: c.Version, State: state, Length: length, StartedAt: u.now().UTC()}
	if u.cur != nil && u.cur.Target == o.Target {
		p.StartedAt = u.cur.StartedAt
	}
	u.cur = &p
}

// rebootPendingLocked: the newest installed result that needs a reboot is newer than the boot.
func (u *Updater) rebootPendingLocked() bool {
	for _, d := range u.st.Done {
		if d.State == enroll.UpdateInstalled && d.RebootPending && d.At.After(u.boot) {
			return true
		}
	}
	return false
}

// Status returns a snapshot of installed versions, the running offer and recent outcomes.
func (u *Updater) Status() Status {
	u.mu.Lock()
	defer u.mu.Unlock()
	st := Status{
		Compatible: u.o.Compatible, AgentVersion: u.o.AgentVersion, BootedAt: u.boot.UTC(),
		Classes: slices.Sorted(maps.Keys(u.o.Installers)), Installed: []InstalledClass{}, History: []OfferResult{},
		RebootPending: u.rebootPendingLocked(), CanReboot: len(u.o.RebootCommand) > 0,
	}
	for c, s := range u.st.Classes {
		st.Installed = append(st.Installed, InstalledClass{Class: c, Version: s.Version, Targets: append([]string{}, s.Paths...), InstalledAt: s.InstalledAt})
	}
	sort.Slice(st.Installed, func(i, j int) bool { return st.Installed[i].Class < st.Installed[j].Class })
	if u.cur != nil {
		p := *u.cur
		st.Current = &p
	}
	for _, d := range u.st.Done {
		st.History = append(st.History, OfferResult{UpdateStatus: d.UpdateStatus, Attempts: d.Attempts, At: d.At})
	}
	sort.Slice(st.History, func(i, j int) bool {
		if !st.History[i].At.Equal(st.History[j].At) {
			return st.History[i].At.After(st.History[j].At)
		}
		return st.History[i].Target < st.History[j].Target
	})
	return st
}

// Reboot runs the reboot command to finish an install that is waiting for one. It refuses while
// an offer is being applied, so a reboot never interrupts a download or an install.
func (u *Updater) Reboot(ctx context.Context) error {
	u.mu.Lock()
	pending, busy := u.rebootPendingLocked(), u.busy || u.cur != nil
	u.mu.Unlock()
	switch {
	case len(u.o.RebootCommand) == 0:
		return fmt.Errorf("%w: no reboot command is configured", ErrNoReboot)
	case !pending:
		return ErrNoReboot
	case busy:
		return errors.New("updater: an update is being applied; reboot when it has finished")
	}
	u.o.Log.Warn("rebooting to finish an installed update (operator request)")
	if out, err := exec.CommandContext(ctx, u.o.RebootCommand[0], u.o.RebootCommand[1:]...).CombinedOutput(); err != nil {
		return fmt.Errorf("reboot command failed: %v: %s", err, clip(string(out)))
	}
	return nil
}

// bootTime reads btime from /proc/stat; fallback is returned when it cannot.
func bootTime(path string, fallback time.Time) time.Time {
	f, err := os.Open(path)
	if err != nil {
		return fallback
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "btime "); ok {
			if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil && n > 0 {
				return time.Unix(n, 0)
			}
		}
	}
	return fallback
}
