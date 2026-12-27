// Package osslot is the agent's part of GencoreOS's A/B updates (ADR-0081 §5):
//
//   - the health gate: once the agent has been ready for five checks in a row, the booted slot
//     is marked good (`rauc status mark-good booted`), which resets GRUB's attempt count, and
//     /run/gencore-os/boot-good tells gencore-boot-check.timer not to roll back;
//   - rollback detection: an update records which slot was booted when it was installed; after
//     the next boot, the same slot booted again means the new release was rolled back.
//
// On the software edition (no rauc.slot= on the kernel command line) everything here is a no-op.
package osslot

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gencore/ngfw/agent/internal/runner"
)

// Defaults of the image (ADR-0081).
const (
	DefaultCmdline = "/proc/cmdline"
	DefaultBootID  = "/proc/sys/kernel/random/boot_id"
	DefaultMarker  = "/run/gencore-os/boot-good"
)

// BootedSlot returns the slot named by rauc.slot= on the kernel command line, or "".
func BootedSlot(cmdlinePath string) string {
	b, err := os.ReadFile(cmdlinePath)
	if err != nil {
		return ""
	}
	for _, f := range strings.Fields(string(b)) {
		if v, ok := strings.CutPrefix(f, "rauc.slot="); ok {
			return v
		}
	}
	return ""
}

// Gate marks the booted slot good once the agent is healthy.
type Gate struct {
	// Ready reports the agent's readiness (the /readyz checks).
	Ready func(context.Context) bool
	// Interval between checks (2 s) and the number in a row that must pass (5, as ADR-0052).
	Interval time.Duration
	Needed   int
	// Cmdline, Marker: the files of the defaults above.
	Cmdline string
	Marker  string
	// MarkGood runs `rauc status mark-good booted` by default, through Exec (privd once the
	// agent runs without root; nil: here).
	MarkGood func(context.Context) error
	Exec     runner.Runner
	// OnGood runs once the slot was marked good (settles a pending update).
	OnGood func()
	Log    *slog.Logger
}

func (g Gate) defaults() Gate {
	if g.Interval == 0 {
		g.Interval = 2 * time.Second
	}
	if g.Needed == 0 {
		g.Needed = 5
	}
	if g.Cmdline == "" {
		g.Cmdline = DefaultCmdline
	}
	if g.Marker == "" {
		g.Marker = DefaultMarker
	}
	if g.MarkGood == nil {
		g.MarkGood = func(ctx context.Context) error {
			out, err := runner.Or(g.Exec).CombinedOutput(ctx, "rauc", "status", "mark-good", "booted")
			if err != nil {
				return fmt.Errorf("rauc status mark-good: %v: %s", err, strings.TrimSpace(string(out)))
			}
			return nil
		}
	}
	if g.Log == nil {
		g.Log = slog.New(slog.DiscardHandler)
	}
	return g
}

// Run checks readiness until the slot is marked good, or ctx ends. It returns at once when not
// booted from an A/B slot.
func (g Gate) Run(ctx context.Context) {
	g = g.defaults()
	slot := BootedSlot(g.Cmdline)
	if slot == "" {
		return
	}
	t := time.NewTicker(g.Interval)
	defer t.Stop()
	inRow := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if !g.Ready(ctx) {
			inRow = 0
			continue
		}
		if inRow++; inRow < g.Needed {
			continue
		}
		if err := g.MarkGood(ctx); err != nil {
			g.Log.Error("cannot mark the booted slot good; trying again", "slot", slot, "err", err)
			inRow = 0
			continue
		}
		err := os.MkdirAll(filepath.Dir(g.Marker), 0o755)
		if err == nil {
			err = os.WriteFile(g.Marker, []byte(slot+"\n"), 0o644)
		}
		// The agent without root (OS-06 B4, ADR-0165): the initrd's directory is root's, so the
		// marker (only its presence counts) goes through privd's fixed command.
		if errors.Is(err, fs.ErrPermission) && g.Exec != nil && g.Marker == DefaultMarker {
			_, err = g.Exec.CombinedOutput(ctx, "touch", DefaultMarker)
		}
		if err != nil {
			// The slot is good for GRUB, and the boot deadline also reads its attempt count.
			g.Log.Error("slot marked good, but the boot deadline's marker could not be written", "file", g.Marker, "err", err)
		}
		g.Log.Info("GencoreOS slot marked good", "slot", slot)
		if g.OnGood != nil {
			g.OnGood()
		}
		return
	}
}

// Pending is an installed update waiting to prove itself: written when the bundle is installed,
// kept through the new release's first starts, removed when that release is marked good (it took)
// or when the previous slot boots again (it was rolled back).
type Pending struct {
	Version string `json:"version"`
	// FromSlot was booted when the update was installed (into the other slot).
	FromSlot string `json:"from_slot"`
	// BootID of that boot: the same boot ID means no reboot yet.
	BootID      string    `json:"boot_id"`
	InstalledAt time.Time `json:"installed_at"`
	// Snapshot holds the agent's state as the previous release left it, taken at the new
	// release's first start, before it could migrate anything; restored on a rollback.
	Snapshot string `json:"snapshot,omitempty"`
}

// Outcome of a pending update.
type Outcome struct {
	Pending
	// Booted is the slot running now; RolledBack when it is the one the update was installed from.
	Booted     string `json:"booted"`
	RolledBack bool   `json:"rolled_back"`
	// Trying: the new release runs but has not been marked good yet.
	Trying bool `json:"trying,omitempty"`
	// Restored: the agent's state was put back as the previous release left it.
	Restored bool `json:"restored,omitempty"`
}

// Record writes a pending update (called after `rauc install` succeeded).
func Record(file, version, cmdlinePath, bootIDPath string, now time.Time) error {
	slot := BootedSlot(cmdlinePath)
	if slot == "" {
		return nil
	}
	return writeJSON(file, Pending{Version: version, FromSlot: slot, BootID: readTrim(bootIDPath), InstalledAt: now.UTC()})
}

func writeJSON(file string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return err
	}
	tmp := file + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, file)
}

func readPending(file string) (*Pending, error) {
	b, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var p Pending
	if err := json.Unmarshal(b, &p); err != nil {
		_ = os.Remove(file)
		return nil, fmt.Errorf("%s: %w (record removed)", file, err)
	}
	return &p, nil
}

// State is the agent's state directory as an update must keep it consistent with the release.
type State struct {
	// Dir is the agent's data directory; Snapshot where its copy is kept (on the data partition,
	// outside Dir).
	Dir, Snapshot string
	// Skip names entries of Dir that are neither saved nor restored: spools and caches the
	// agent rebuilds, captures, and the append-only audit log, whose newer entries must survive
	// a rollback.
	Skip []string
}

// PrepareBoot runs at the agent's start, before it opens its state (ADR-0081 §5):
//   - the new release's first start: save the state as the previous release left it;
//   - the previous slot booted again (rolled back): put that state back, and settle the update.
//
// It returns the update's outcome so far, or nil without a pending update or before its reboot.
func PrepareBoot(file string, st State, cmdlinePath, bootIDPath string) (*Outcome, error) {
	p, err := readPending(file)
	if p == nil || err != nil {
		return nil, err
	}
	if p.BootID != "" && p.BootID == readTrim(bootIDPath) {
		return nil, nil
	}
	booted := BootedSlot(cmdlinePath)
	o := &Outcome{Pending: *p, Booted: booted}
	switch {
	case booted == "":
		return nil, os.Remove(file)
	case booted != p.FromSlot:
		o.Trying = true
		if p.Snapshot == "" && st.Dir != "" {
			_ = os.RemoveAll(st.Snapshot)
			if err := copyTree(st.Dir, st.Snapshot, st.Skip); err != nil {
				_ = os.RemoveAll(st.Snapshot)
				return o, fmt.Errorf("saving the state before the new release: %w", err)
			}
			p.Snapshot = st.Snapshot
			o.Snapshot = st.Snapshot
			if err := writeJSON(file, p); err != nil {
				return o, err
			}
		}
		return o, nil
	default:
		o.RolledBack = true
		if p.Snapshot != "" {
			if _, err := os.Stat(p.Snapshot); err == nil {
				if err := restoreTree(p.Snapshot, st.Dir, st.Skip); err != nil {
					return o, fmt.Errorf("restoring the state of the previous release from %s: %w", p.Snapshot, err)
				}
				o.Restored = true
				_ = os.RemoveAll(p.Snapshot)
			}
		}
		return o, os.Remove(file)
	}
}

// Confirm settles a pending update once its release was marked good: the record and the
// snapshot go. It returns the outcome, or nil when nothing was pending for this slot.
func Confirm(file, cmdlinePath string) (*Outcome, error) {
	p, err := readPending(file)
	if p == nil || err != nil {
		return nil, err
	}
	booted := BootedSlot(cmdlinePath)
	if booted == "" || booted == p.FromSlot {
		return nil, nil
	}
	if p.Snapshot != "" {
		_ = os.RemoveAll(p.Snapshot)
	}
	return &Outcome{Pending: *p, Booted: booted}, os.Remove(file)
}

func skipped(name string, skip []string) bool {
	for _, s := range skip {
		if name == s {
			return true
		}
	}
	return false
}

// copyTree copies dir's entries (except skip at the top level) into dst, keeping modes.
func copyTree(dir, dst string, skip []string) error {
	return filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, path)
		if rel != "." && skipped(strings.SplitN(rel, string(filepath.Separator), 2)[0], skip) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		switch {
		case d.IsDir():
			return os.MkdirAll(target, info.Mode().Perm()|0o700)
		case d.Type()&fs.ModeSymlink != 0:
			l, err := os.Readlink(path)
			if err != nil {
				return err
			}
			return os.Symlink(l, target)
		case d.Type().IsRegular():
			return copyFile(path, target, info.Mode().Perm())
		}
		return nil // sockets, pipes: not state
	})
}

func copyFile(src, dst string, mode fs.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// restoreTree replaces dir's entries (except skip) with the snapshot's.
func restoreTree(snap, dir string, skip []string) error {
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, e := range entries {
		if skipped(e.Name(), skip) {
			continue
		}
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return copyTree(snap, dir, skip)
}

func readTrim(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
