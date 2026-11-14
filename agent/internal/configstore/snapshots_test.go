package configstore

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
)

func TestSnapshotsLifecycle(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, nil)
	var events []EventKind
	s.opts.OnEvent = func(ev Event) { events = append(events, ev.Kind) }

	if _, err := s.CreateSnapshot("bad name!", "", "admin"); err == nil {
		t.Fatal("invalid name accepted")
	}
	sn, err := s.CreateSnapshot("golden", "known good", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if sn.Version != 1 || sn.Hash == "" || sn.Author != "admin" || sn.Note != "known good" {
		t.Fatalf("snapshot = %+v", sn)
	}
	if _, err := s.CreateSnapshot("golden", "", "admin"); !errors.Is(err, ErrSnapshotExists) {
		t.Fatalf("duplicate: %v", err)
	}
	// Change the running config, then restore the snapshot as candidate.
	run, _ := s.Running()
	if err := s.SetCandidate(withHostname(run, "changed")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Commit(context.Background(), CommitOptions{Author: "a", Source: "cli"}); err != nil {
		t.Fatal(err)
	}
	doc, err := s.RestoreSnapshot("golden")
	if err != nil || doc.System.Hostname != "gencore" {
		t.Fatalf("restore = %v %v", doc, err)
	}
	if c, ok := s.Candidate(); !ok || c.System.Hostname != "gencore" {
		t.Fatal("candidate not set from snapshot")
	}
	if _, err := s.RestoreSnapshot("missing"); !errors.Is(err, ErrSnapshotNotFound) {
		t.Fatalf("missing: %v", err)
	}
	// Persisted across reopen.
	s.Close()
	s2 := open(t, dir, nil)
	if list := s2.Snapshots(); len(list) != 1 || list[0].Name != "golden" {
		t.Fatalf("snapshots after reopen = %+v", list)
	}
	// Import: matching hash only.
	imported, err := s2.ImportSnapshots([]Snapshot{{Name: "golden", Version: 1, Hash: sn.Hash}, {Name: "v2", Version: 2, Hash: "deadbeef"}, {Name: "v2ok", Version: 2, Hash: s2.versionMeta(2).Hash}})
	if err != nil || imported != 1 {
		t.Fatalf("import = %d %v", imported, err)
	}
	if err := s2.DeleteSnapshot("golden"); err != nil {
		t.Fatal(err)
	}
	if err := s2.DeleteSnapshot("golden"); !errors.Is(err, ErrSnapshotNotFound) {
		t.Fatalf("second delete: %v", err)
	}
	if len(s2.Snapshots()) != 1 {
		t.Fatal("v2ok should remain")
	}
	if len(events) < 2 || events[0] != EventSnapshotsChanged {
		t.Fatalf("events = %v", events)
	}
}

func TestResetWipesHistory(t *testing.T) {
	dir := t.TempDir()
	ap := &fakeApplier{}
	s := open(t, dir, ap)
	run, _ := s.Running()
	for _, h := range []string{"a", "b"} {
		if err := s.SetCandidate(withHostname(run, h)); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Commit(context.Background(), CommitOptions{Author: "x", Source: "cli"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.CreateSnapshot("keep", "", "x"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetCandidate(withHostname(run, "cand")); err != nil {
		t.Fatal(err)
	}
	// Applier failure → nothing changes.
	ap.failNext = 1
	if _, err := s.Reset(context.Background(), CommitOptions{Author: "admin", Source: "api"}); err == nil {
		t.Fatal("reset with failing applier succeeded")
	}
	if len(s.Versions()) != 3 {
		t.Fatal("history changed after failed reset")
	}
	v, err := s.Reset(context.Background(), CommitOptions{Author: "admin", Source: "api", Message: "rma"})
	if err != nil {
		t.Fatal(err)
	}
	if v.N != 1 || v.Kind != KindReset || v.Result != ResultApplied {
		t.Fatalf("reset version = %+v", v)
	}
	if vs := s.Versions(); len(vs) != 1 || vs[0].N != 1 {
		t.Fatalf("versions after reset = %+v", vs)
	}
	if _, ok := s.Candidate(); ok {
		t.Fatal("candidate survived reset")
	}
	if len(s.Snapshots()) != 0 {
		t.Fatal("snapshots survived reset")
	}
	run, meta := s.Running()
	if run.System.Hostname != "gencore" || meta.Message != "factory reset: rma" {
		t.Fatalf("running after reset = %s %+v", run.System.Hostname, meta)
	}
	entries, _ := os.ReadDir(filepath.Join(dir, "versions"))
	if len(entries) != 1 {
		t.Fatalf("version files after reset = %d", len(entries))
	}
	s.Close()
	s2 := open(t, dir, nil)
	if _, meta := s2.Running(); meta.N != 1 || meta.Kind != KindReset {
		t.Fatalf("reopen after reset = %+v", meta)
	}
}

func TestProcessLockAndReadOnly(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, nil)
	if _, err := Open(Options{Dir: dir, Logger: quiet}); !errors.Is(err, ErrLocked) {
		t.Fatalf("second open: %v", err)
	}
	ro, err := OpenReadOnly(dir, quiet)
	if err != nil {
		t.Fatalf("read-only open while locked: %v", err)
	}
	if _, meta := ro.Running(); meta.N != 1 {
		t.Fatal("read-only running")
	}
	if err := ro.SetCandidate(appconfig.Factory()); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("read-only mutation: %v", err)
	}
	if _, err := ro.Commit(context.Background(), CommitOptions{}); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("read-only commit: %v", err)
	}
	if _, err := ro.CreateSnapshot("x", "", ""); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("read-only snapshot: %v", err)
	}
	ro.Close()
	s.Close()
	if s3, err := Open(Options{Dir: dir, Logger: quiet}); err != nil {
		t.Fatalf("open after close: %v", err)
	} else {
		s3.Close()
	}
	if _, err := OpenReadOnly(t.TempDir(), quiet); !errors.Is(err, ErrEmpty) {
		t.Fatalf("read-only on empty dir: %v", err)
	}
}
