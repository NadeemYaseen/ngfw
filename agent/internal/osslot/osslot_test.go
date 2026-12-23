package osslot

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func write(t *testing.T, p, s string) string {
	t.Helper()
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestBootedSlot(t *testing.T) {
	d := t.TempDir()
	if s := BootedSlot(write(t, filepath.Join(d, "a"), "root=/dev/mapper/root ro rauc.slot=B quiet\n")); s != "B" {
		t.Fatalf("slot %q", s)
	}
	if s := BootedSlot(write(t, filepath.Join(d, "b"), "root=/dev/sda1 ro\n")); s != "" {
		t.Fatalf("software edition: slot %q", s)
	}
	if s := BootedSlot(filepath.Join(d, "missing")); s != "" {
		t.Fatalf("missing file: slot %q", s)
	}
}

func TestGate(t *testing.T) {
	d := t.TempDir()
	cmdline := write(t, filepath.Join(d, "cmdline"), "rauc.slot=A")
	marker := filepath.Join(d, "run", "boot-good")
	// Ready, not ready (resets the count), then ready for good; the first mark-good fails.
	seq := []bool{true, true, true, false, true, true, true, true, true, true, true, true, true, true, true}
	var n, marks atomic.Int32
	g := Gate{
		Ready: func(context.Context) bool {
			i := int(n.Add(1)) - 1
			return i < len(seq) && seq[i]
		},
		Interval: time.Millisecond, Needed: 5, Cmdline: cmdline, Marker: marker,
		MarkGood: func(context.Context) error {
			if marks.Add(1) == 1 {
				return errors.New("rauc busy")
			}
			return nil
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	g.Run(ctx)
	// 3 ready, 1 not, then 5 ready -> first mark fails -> count restarts, 5 more -> marked.
	if marks.Load() != 2 || n.Load() != 14 {
		t.Fatalf("marks %d after %d checks", marks.Load(), n.Load())
	}
	if b, err := os.ReadFile(marker); err != nil || string(b) != "A\n" {
		t.Fatalf("marker %q %v", b, err)
	}

	// The software edition: returns at once, never marks.
	g.Cmdline = write(t, filepath.Join(d, "cmdline2"), "root=/dev/sda1")
	g.MarkGood = func(context.Context) error { t.Fatal("marked on the software edition"); return nil }
	g.Run(ctx)
}

func TestPending(t *testing.T) {
	d := t.TempDir()
	file := filepath.Join(d, "state", "os-pending.json")
	cmdline := write(t, filepath.Join(d, "cmdline"), "rauc.slot=A")
	boot := write(t, filepath.Join(d, "boot_id"), "boot-1\n")
	agent := filepath.Join(d, "agent")
	st := State{Dir: agent, Snapshot: filepath.Join(d, "snapshot"), Skip: []string{"audit", "telemetry"}}
	for p, c := range map[string]string{"config/store.db": "v1", "secrets/k": "s1", "audit/log": "a1", "telemetry/spool": "t1"} {
		if err := os.MkdirAll(filepath.Join(agent, filepath.Dir(p)), 0o700); err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(agent, p), c)
	}
	read := func(p string) string { b, _ := os.ReadFile(filepath.Join(agent, p)); return string(b) }

	if err := Record(file, "0.1.0", cmdline, boot, time.Now()); err != nil {
		t.Fatal(err)
	}
	// No reboot yet: nothing happens.
	if o, err := PrepareBoot(file, st, cmdline, boot); o != nil || err != nil {
		t.Fatalf("before the reboot: %+v %v", o, err)
	}
	// The new release's first start in B: the state is saved, the record kept.
	write(t, boot, "boot-2\n")
	write(t, cmdline, "rauc.slot=B")
	o, err := PrepareBoot(file, st, cmdline, boot)
	if err != nil || o == nil || !o.Trying || o.RolledBack || o.Snapshot == "" {
		t.Fatalf("first start of the new release: %+v %v", o, err)
	}
	if _, err := os.Stat(filepath.Join(st.Snapshot, "audit")); !os.IsNotExist(err) {
		t.Fatal("skipped entry saved")
	}
	// The new release migrates its state and writes audit entries, restarts (no new snapshot).
	write(t, filepath.Join(agent, "config/store.db"), "v2")
	write(t, filepath.Join(agent, "config/new.db"), "v2-only")
	write(t, filepath.Join(agent, "audit/log"), "a1 a2")
	write(t, boot, "boot-3\n")
	if o, err := PrepareBoot(file, st, cmdline, boot); err != nil || !o.Trying {
		t.Fatalf("second start: %+v %v", o, err)
	}
	if b, _ := os.ReadFile(filepath.Join(st.Snapshot, "config/store.db")); string(b) != "v1" {
		t.Fatalf("snapshot overwritten by the new release's state: %q", b)
	}
	// It does not become healthy: slot A again. The state is restored, the audit log kept.
	write(t, boot, "boot-4\n")
	write(t, cmdline, "rauc.slot=A")
	o, err = PrepareBoot(file, st, cmdline, boot)
	if err != nil || o == nil || !o.RolledBack || !o.Restored || o.Version != "0.1.0" {
		t.Fatalf("rollback: %+v %v", o, err)
	}
	if read("config/store.db") != "v1" || read("config/new.db") != "" || read("secrets/k") != "s1" || read("audit/log") != "a1 a2" || read("telemetry/spool") != "t1" {
		t.Fatalf("state after the rollback: store %q new %q audit %q", read("config/store.db"), read("config/new.db"), read("audit/log"))
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("record not removed after the rollback")
	}
	if _, err := os.Stat(st.Snapshot); !os.IsNotExist(err) {
		t.Fatal("snapshot not removed after the rollback")
	}

	// The next update takes: marked good in B, Confirm settles it.
	if err := Record(file, "0.2.0", cmdline, boot, time.Now()); err != nil {
		t.Fatal(err)
	}
	if o, _ := Confirm(file, cmdline); o != nil {
		t.Fatalf("confirmed before the reboot: %+v", o)
	}
	write(t, boot, "boot-5\n")
	write(t, cmdline, "rauc.slot=B")
	if _, err := PrepareBoot(file, st, cmdline, boot); err != nil {
		t.Fatal(err)
	}
	o, err = Confirm(file, cmdline)
	if err != nil || o == nil || o.Booted != "B" || o.Version != "0.2.0" {
		t.Fatalf("confirm: %+v %v", o, err)
	}
	if _, err := os.Stat(st.Snapshot); !os.IsNotExist(err) {
		t.Fatal("snapshot kept after the update took")
	}
	if read("config/store.db") != "v1" {
		t.Fatal("state touched by a successful update's confirmation")
	}
	// Software edition: Record writes nothing.
	sw := write(t, filepath.Join(d, "cmdline-sw"), "root=/dev/sda1")
	if err := Record(file, "0.3.0", sw, boot, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("record on the software edition")
	}
}
