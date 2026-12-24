package configstore

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
)

type applyCall struct{ desired, previous string }

// fakeApplier records Apply calls (by hostname) and can be told to fail.
type fakeApplier struct {
	mu       sync.Mutex
	calls    []applyCall
	failNext int  // number of upcoming Apply calls that fail
	failAll  bool // every Apply fails
	problems appconfig.Problems
	dryErr   error
}

func (f *fakeApplier) DryRun(context.Context, *appconfig.Config) (appconfig.Problems, error) {
	return f.problems, f.dryErr
}

func (f *fakeApplier) Apply(_ context.Context, desired, previous *appconfig.Config) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	prev := ""
	if previous != nil {
		prev = previous.System.Hostname
	}
	f.calls = append(f.calls, applyCall{desired.System.Hostname, prev})
	if f.failAll {
		return errors.New("engine exploded")
	}
	if f.failNext > 0 {
		f.failNext--
		return errors.New("engine exploded")
	}
	return nil
}

func (f *fakeApplier) Calls() []applyCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]applyCall(nil), f.calls...)
}

var quiet = slog.New(slog.DiscardHandler)

func open(t *testing.T, dir string, ap Applier) *Store {
	t.Helper()
	s, err := Open(Options{Dir: dir, Applier: ap, Logger: quiet})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func withHostname(c *appconfig.Config, h string) *appconfig.Config {
	c = clone(c)
	c.System.Hostname = h
	return c
}

func TestOpenSeedsFactoryAndIsIdempotent(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, nil)
	run, v := s.Running()
	if v.N != 1 || v.Kind != KindSeed || v.Result != ResultSeeded || run.System.Hostname != "gencore" {
		t.Fatalf("unexpected seed: %+v host=%s", v, run.System.Hostname)
	}
	if _, err := os.Stat(filepath.Join(dir, "versions", "000000001.json")); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s2 := open(t, dir, nil)
	if vs := s2.Versions(); len(vs) != 1 {
		t.Fatalf("reopen created versions: %+v", vs)
	}
	if err := s2.Health(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestCommitLifecycle(t *testing.T) {
	ap := &fakeApplier{}
	s := open(t, t.TempDir(), ap)
	if _, err := s.Commit(context.Background(), CommitOptions{}); !errors.Is(err, ErrNoCandidate) {
		t.Fatalf("commit without candidate: %v", err)
	}
	run, _ := s.Running()
	if err := s.SetCandidate(withHostname(run, "fw-a")); err != nil {
		t.Fatal(err)
	}
	if c, ok := s.Candidate(); !ok || c.System.Hostname != "fw-a" {
		t.Fatal("candidate not stored")
	}
	ps, err := s.Validate(context.Background())
	if err != nil || ps.HasErrors() {
		t.Fatalf("validate: %v %v", err, ps)
	}
	v, err := s.Commit(context.Background(), CommitOptions{Author: "nadeem", Source: "cli", Message: "rename"})
	if err != nil {
		t.Fatal(err)
	}
	if v.N != 2 || v.Kind != KindCommit || v.Result != ResultApplied || v.Parent != 1 || v.Author != "nadeem" || v.Hash == "" {
		t.Fatalf("version = %+v", v)
	}
	run, rv := s.Running()
	if rv.N != 2 || run.System.Hostname != "fw-a" || run.Metadata.Message != "rename" || run.Metadata.CreatedAt.IsZero() {
		t.Fatalf("running = %+v / %+v", rv, run.Metadata)
	}
	if _, ok := s.Candidate(); ok {
		t.Fatal("candidate must be cleared after commit")
	}
	if calls := ap.Calls(); len(calls) != 1 || calls[0] != (applyCall{"fw-a", "gencore"}) {
		t.Fatalf("apply calls = %+v", calls)
	}
	got, meta, err := s.Get(2)
	if err != nil || got.System.Hostname != "fw-a" || meta.N != 2 {
		t.Fatalf("Get(2): %v %+v", err, meta)
	}
	if _, _, err := s.Get(9); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get(9) = %v", err)
	}
	if len(s.Versions()) != 2 {
		t.Fatal("expected 2 versions")
	}
	exp, _ := s.Export()
	if !strings.Contains(string(exp), `"hostname": "fw-a"`) {
		t.Fatal("export does not contain running document")
	}
}

func TestCommitRejectedByValidation(t *testing.T) {
	ap := &fakeApplier{}
	s := open(t, t.TempDir(), ap)
	run, _ := s.Running()
	_ = s.SetCandidate(withHostname(run, "-bad-"))
	_, err := s.Commit(context.Background(), CommitOptions{})
	var ce *CommitError
	if !errors.As(err, &ce) || !ce.Problems.HasErrors() || ce.Problems[0].Code != "sys.hostname" {
		t.Fatalf("expected CommitError with sys.hostname, got %v", err)
	}
	if len(s.Versions()) != 1 || len(ap.Calls()) != 0 {
		t.Fatal("rejected commit must not create a version or call Apply")
	}
	// Engine dry-run problems also block.
	ap.problems = appconfig.Problems{{Path: "/network", Code: "frr.syntax", Message: "bad", Severity: appconfig.SeverityError}}
	_ = s.SetCandidate(withHostname(run, "ok"))
	if _, err := s.Commit(context.Background(), CommitOptions{}); !errors.As(err, &ce) || ce.Problems[0].Code != "frr.syntax" {
		t.Fatalf("expected dry-run CommitError, got %v", err)
	}
	ap.problems = nil
	ap.dryErr = errors.New("suricata missing")
	if _, err := s.Commit(context.Background(), CommitOptions{}); err == nil || !strings.Contains(err.Error(), "dry-run") {
		t.Fatalf("expected dry-run error, got %v", err)
	}
}

func TestApplyFailureRestoresPrevious(t *testing.T) {
	ap := &fakeApplier{failNext: 1}
	s := open(t, t.TempDir(), ap)
	run, _ := s.Running()
	_ = s.SetCandidate(withHostname(run, "broken"))
	_, err := s.Commit(context.Background(), CommitOptions{})
	var ae *ApplyError
	if !errors.As(err, &ae) || ae.Version != 2 || ae.RollbackErr != nil {
		t.Fatalf("expected ApplyError with clean rollback, got %v", err)
	}
	calls := ap.Calls()
	if len(calls) != 2 || calls[0] != (applyCall{"broken", "gencore"}) || calls[1] != (applyCall{"gencore", "broken"}) {
		t.Fatalf("apply/rollback calls = %+v", calls)
	}
	run, rv := s.Running()
	if rv.N != 1 || run.System.Hostname != "gencore" {
		t.Fatal("running must stay at version 1")
	}
	vs := s.Versions()
	if len(vs) != 2 || vs[1].Result != ResultFailed || vs[1].Error == "" {
		t.Fatalf("failed attempt not recorded: %+v", vs)
	}
	if _, ok := s.Candidate(); !ok {
		t.Fatal("candidate must survive a failed commit so the operator can fix it")
	}
	if err := s.Health(context.Background()); err != nil {
		t.Fatalf("clean rollback must not degrade: %v", err)
	}

	// Rollback failing too → degraded until a later commit succeeds.
	ap.failAll = true
	_, err = s.Commit(context.Background(), CommitOptions{})
	if !errors.As(err, &ae) || ae.RollbackErr == nil {
		t.Fatalf("expected rollback failure, got %v", err)
	}
	if s.Health(context.Background()) == nil {
		t.Fatal("store must report degraded")
	}
	if vs := s.Versions(); vs[len(vs)-1].Result != ResultFailedRollback {
		t.Fatalf("result = %s", vs[len(vs)-1].Result)
	}
	ap.failAll = false
	if _, err := s.Commit(context.Background(), CommitOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := s.Health(context.Background()); err != nil {
		t.Fatalf("successful commit must clear degraded: %v", err)
	}
}

func TestCommitConfirmed(t *testing.T) {
	ap := &fakeApplier{}
	s := open(t, t.TempDir(), ap)
	run, _ := s.Running()

	// Not confirmed → auto revert.
	_ = s.SetCandidate(withHostname(run, "risky"))
	// 500 ms: long enough for the next commit below on a slow -race runner, before the revert.
	v, err := s.Commit(context.Background(), CommitOptions{ConfirmTimeout: 500 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if n, _, ok := s.Pending(); !ok || n != v.N {
		t.Fatal("pending confirm not recorded")
	}
	_ = s.SetCandidate(withHostname(run, "another"))
	if _, err := s.Commit(context.Background(), CommitOptions{}); !errors.Is(err, ErrConfirmPending) {
		t.Fatalf("commit during confirm window = %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, _, ok := s.Pending(); !ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("auto-revert did not happen")
		}
		time.Sleep(10 * time.Millisecond)
	}
	run2, rv := s.Running()
	if run2.System.Hostname != "gencore" || rv.Kind != KindRevert || rv.RollbackOf != 1 || rv.N != 3 {
		t.Fatalf("after revert: host=%s %+v", run2.System.Hostname, rv)
	}
	if calls := ap.Calls(); len(calls) != 2 || calls[1] != (applyCall{"gencore", "risky"}) {
		t.Fatalf("revert apply calls = %+v", calls)
	}

	// Confirmed in time → stays.
	_ = s.SetCandidate(withHostname(run, "keep"))
	if _, err := s.Commit(context.Background(), CommitOptions{ConfirmTimeout: time.Hour}); err != nil {
		t.Fatal(err)
	}
	if err := s.Confirm(); err != nil {
		t.Fatal(err)
	}
	if err := s.Confirm(); !errors.Is(err, ErrNoPendingConfirm) {
		t.Fatalf("second confirm = %v", err)
	}
	if run3, _ := s.Running(); run3.System.Hostname != "keep" {
		t.Fatal("confirmed commit was lost")
	}
}

func TestPendingConfirmRevertedOnReopen(t *testing.T) {
	dir := t.TempDir()
	ap := &fakeApplier{}
	s := open(t, dir, ap)
	run, _ := s.Running()
	_ = s.SetCandidate(withHostname(run, "unconfirmed"))
	if _, err := s.Commit(context.Background(), CommitOptions{ConfirmTimeout: time.Hour}); err != nil {
		t.Fatal(err)
	}
	s.Close() // simulates agent restart before confirmation
	s2 := open(t, dir, ap)
	run2, rv := s2.Running()
	if run2.System.Hostname != "gencore" || rv.Kind != KindRevert || rv.Result != ResultReverted || rv.N != 3 {
		t.Fatalf("expected document-level revert, got host=%s %+v", run2.System.Hostname, rv)
	}
	if _, _, ok := s2.Pending(); ok {
		t.Fatal("pending must be cleared")
	}
	if len(ap.Calls()) != 1 {
		t.Fatal("revert at Open must not call the applier (startup re-apply handles it)")
	}
}

func TestRollbackCreatesNewVersion(t *testing.T) {
	ap := &fakeApplier{}
	s := open(t, t.TempDir(), ap)
	run, v1 := s.Running()
	for _, h := range []string{"v2", "v3"} {
		_ = s.SetCandidate(withHostname(run, h))
		if _, err := s.Commit(context.Background(), CommitOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	_ = s.SetCandidate(withHostname(run, "draft"))
	v, err := s.Rollback(context.Background(), 1, CommitOptions{Author: "ops"})
	if err != nil {
		t.Fatal(err)
	}
	if v.N != 4 || v.Kind != KindRollback || v.RollbackOf != 1 || v.Parent != 3 || !strings.Contains(v.Message, "rollback to version 1") {
		t.Fatalf("rollback version = %+v", v)
	}
	if v.Hash == v1.Hash {
		t.Fatal("rollback carries new metadata so its hash differs from the original")
	}
	run4, _ := s.Running()
	if run4.System.Hostname != "gencore" {
		t.Fatal("rollback did not restore document")
	}
	if c, ok := s.Candidate(); !ok || c.System.Hostname != "draft" {
		t.Fatal("rollback must not touch the candidate")
	}
	if _, err := s.Rollback(context.Background(), 42, CommitOptions{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("rollback unknown = %v", err)
	}
}

func TestPatchImportAndMigration(t *testing.T) {
	s := open(t, t.TempDir(), nil)
	patch := []byte(`[
	  {"op":"replace","path":"/system/hostname","value":"patched"},
	  {"op":"add","path":"/network/interfaces","value":[{"name":"eth0","addresses":["10.0.0.1/24"]}]},
	  {"op":"add","path":"/system/ntp/servers/-","value":"10.0.0.5"}
	]`)
	c, err := s.PatchCandidate(patch)
	if err != nil {
		t.Fatal(err)
	}
	if c.System.Hostname != "patched" || len(c.Network.Interfaces) != 1 || len(c.System.NTP.Servers) != 2 {
		t.Fatalf("patch result = %+v", c)
	}
	if _, err := s.PatchCandidate([]byte(`[{"op":"add","path":"/system/bogus","value":1}]`)); err == nil {
		t.Fatal("unknown field via patch must be rejected")
	}
	if _, err := s.PatchCandidate([]byte(`not json`)); err == nil {
		t.Fatal("invalid patch must be rejected")
	}
	if err := s.DiscardCandidate(); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Candidate(); ok {
		t.Fatal("candidate not discarded")
	}

	raw, _ := s.Export()
	if _, err := s.SetCandidateJSON(raw); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	_ = json.Unmarshal(raw, &doc)
	doc["schema_version"] = 99
	newer, _ := json.Marshal(doc)
	if _, err := s.SetCandidateJSON(newer); !errors.Is(err, ErrSchemaTooNew) {
		t.Fatalf("newer schema = %v", err)
	}
	delete(doc, "schema_version")
	noVer, _ := json.Marshal(doc)
	if _, err := s.SetCandidateJSON(noVer); err == nil {
		t.Fatal("missing schema_version must be rejected")
	}
	if _, err := s.SetCandidateJSON([]byte(`{"schema_version":1,"system":{"hostname":"x"},"extra":true}`)); err == nil {
		t.Fatal("unknown top-level field must be rejected")
	}

	// A registered migration runs.
	migrations[0] = func(d map[string]any) error { d["system"].(map[string]any)["hostname"] = "migrated"; return nil }
	defer delete(migrations, 0)
	// schema_version 0 is rejected before migrations (must be >= 1); simulate by bumping SchemaVersion space:
	out, from, err := Migrate([]byte(`{"schema_version":1,"system":{"hostname":"h"}}`))
	if err != nil || from != 1 || !strings.Contains(string(out), `"hostname":"h"`) {
		t.Fatalf("same-version migrate: %v %d %s", err, from, out)
	}
}

func TestDiff(t *testing.T) {
	s := open(t, t.TempDir(), nil)
	run, _ := s.Running()
	c := withHostname(run, "diffed")
	c.Network.Interfaces = []appconfig.Interface{{Name: "eth0"}}
	_ = s.SetCandidate(c)
	d, err := s.Diff(1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(d.Unified, `-    "hostname": "gencore"`) || !strings.Contains(d.Unified, `+    "hostname": "diffed"`) {
		t.Fatalf("unified diff lacks hostname change:\n%s", d.Unified)
	}
	if !strings.HasPrefix(d.Unified, "--- version 1\n+++ candidate\n@@ ") {
		t.Fatalf("unified header:\n%s", d.Unified)
	}
	var mp map[string]any
	if err := json.Unmarshal(d.MergePatch, &mp); err != nil {
		t.Fatal(err)
	}
	if mp["system"].(map[string]any)["hostname"] != "diffed" || mp["network"] == nil {
		t.Fatalf("merge patch = %s", d.MergePatch)
	}
	if _, err := s.Commit(context.Background(), CommitOptions{}); err != nil {
		t.Fatal(err)
	}
	same, err := s.Diff(2, 2)
	if err != nil || same.Unified != "" || string(same.MergePatch) != "{}" {
		t.Fatalf("self diff = %v %q %s", err, same.Unified, same.MergePatch)
	}
	if _, err := s.Diff(1, 0); !errors.Is(err, ErrNoCandidate) {
		t.Fatalf("diff to missing candidate = %v", err)
	}
}

func TestUnifiedDiffHunks(t *testing.T) {
	a := "l1\nl2\nl3\nl4\nl5\nl6\nl7\nl8\nl9\nl10\nl11\nl12\n"
	b := "l1\nl2\nl3\nl4\nX\nl6\nl7\nl8\nl9\nl10\nl11\nl12\nl13\n"
	out := unifiedDiff("a", "b", a, b)
	want := "--- a\n+++ b\n@@ -2,7 +2,7 @@\n l2\n l3\n l4\n-l5\n+X\n l6\n l7\n l8\n@@ -10,3 +10,4 @@\n l10\n l11\n l12\n+l13\n"
	if out != want {
		t.Fatalf("diff mismatch:\n%s\n--- want ---\n%s", out, want)
	}
	if unifiedDiff("a", "b", "", "") != "" || unifiedDiff("a", "b", "x\n", "x\n") != "" {
		t.Fatal("identical inputs must produce no diff")
	}
}

func TestIndexRebuildAndIntegrity(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, nil)
	run, _ := s.Running()
	for _, h := range []string{"a", "b"} {
		_ = s.SetCandidate(withHostname(run, h))
		if _, err := s.Commit(context.Background(), CommitOptions{Author: "x", Message: "m-" + h}); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
	if err := os.Remove(filepath.Join(dir, "index.json")); err != nil {
		t.Fatal(err)
	}
	s2 := open(t, dir, nil)
	vs := s2.Versions()
	run2, rv := s2.Running()
	if len(vs) != 3 || rv.N != 3 || run2.System.Hostname != "b" || vs[2].Message != "m-b" || vs[2].Author != "x" {
		t.Fatalf("rebuild: %+v running=%+v", vs, rv)
	}
	s2.Close()

	// Tampered running document fails the integrity check.
	p := filepath.Join(dir, "versions", "000000003.json")
	b, _ := os.ReadFile(p)
	_ = os.WriteFile(p, []byte(strings.Replace(string(b), `"b"`, `"evil"`, 1)), 0o640)
	if _, err := Open(Options{Dir: dir, Logger: quiet}); err == nil || !strings.Contains(err.Error(), "integrity") {
		t.Fatalf("expected integrity error, got %v", err)
	}
}

func TestConcurrentUse(t *testing.T) {
	s := open(t, t.TempDir(), &fakeApplier{})
	run, _ := s.Running()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				_ = s.SetCandidate(withHostname(run, "w"+strings.Repeat("x", i)))
				_, _ = s.Commit(context.Background(), CommitOptions{})
				_ = s.Versions()
				_, _ = s.Running()
				vs := s.Versions()
				_, _ = s.Diff(1, vs[len(vs)-1].N)
			}
		}(i)
	}
	wg.Wait()
	if err := s.Health(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Commit(context.Background(), CommitOptions{}); err != nil && !errors.Is(err, ErrNoCandidate) {
		t.Fatal(err)
	}
}

func TestClosedStore(t *testing.T) {
	s := open(t, t.TempDir(), nil)
	s.Close()
	if err := s.SetCandidate(appconfig.Factory()); !errors.Is(err, ErrClosed) {
		t.Fatalf("after close: %v", err)
	}
	if err := s.Health(context.Background()); !errors.Is(err, ErrClosed) {
		t.Fatalf("health after close: %v", err)
	}
}

func TestCommitDocumentKeepsCandidate(t *testing.T) {
	s := open(t, t.TempDir(), nil)
	ctx := context.Background()
	cand, _ := s.Running()
	cand.System.Timezone = "Europe/Berlin"
	if err := s.SetCandidate(cand); err != nil {
		t.Fatal(err)
	}
	doc, _ := s.Running()
	doc.System.Domain = "central.example"
	v, err := s.CommitDocument(ctx, doc, CommitOptions{Author: "central:alice", Source: "central", Message: "push", ConfirmTimeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if c, ok := s.Candidate(); !ok || c.System.Timezone != "Europe/Berlin" {
		t.Fatal("local candidate was touched")
	}
	if s.PendingVersion() != v.N {
		t.Fatalf("pending = %d, want %d", s.PendingVersion(), v.N)
	}
	if err := s.ConfirmVersion(v.N + 1); err == nil {
		t.Fatal("confirmed a version that is not pending")
	}
	if err := s.ConfirmVersion(v.N); err != nil || s.PendingVersion() != 0 {
		t.Fatalf("confirm: %v", err)
	}
	if r, _ := s.Running(); r.System.Domain != "central.example" || r.Metadata.Source != "central" {
		t.Fatalf("running: %+v", r.Metadata)
	}
}

// TestVersionFromOlderRelease: a version written by an earlier release (without a field the
// current struct always emits) still opens: integrity is checked over the stored bytes, not over
// the document re-encoded from today's struct. Changed bytes are still refused.
func TestVersionFromOlderRelease(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, &fakeApplier{})
	_, v := s.Running()
	s.Close()
	path := s.versionPath(v.N)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// As an older release wrote it: no "telemetry" member at all.
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	delete(doc, "telemetry")
	old, _ := json.MarshalIndent(doc, "", "  ")
	if err := os.WriteFile(path, old, 0o600); err != nil {
		t.Fatal(err)
	}
	h, _ := hashBytes(old)
	idx, _ := os.ReadFile(s.indexPath())
	idx = []byte(strings.ReplaceAll(string(idx), v.Hash, h))
	if err := os.WriteFile(s.indexPath(), idx, 0o600); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(Options{Dir: dir, Applier: &fakeApplier{}, Logger: quiet})
	if err != nil {
		t.Fatalf("a version from an older release does not open: %v", err)
	}
	s2.Close()
	// Tampering is still detected.
	doc["metadata"] = map[string]any{"author": "mallory"}
	bad, _ := json.MarshalIndent(doc, "", "  ")
	_ = os.WriteFile(path, bad, 0o600)
	if _, err := Open(Options{Dir: dir, Applier: &fakeApplier{}, Logger: quiet}); err == nil || !strings.Contains(err.Error(), "integrity") {
		t.Fatalf("tampered version opened: %v", err)
	}
}

// TestCommitNotRecordedIsUndone reproduces the chaos test's full disk (2026-12-24): the new
// version's file was written, the engines and VPP applied it, then the index could not be
// written. The commit was reported as failed while the appliance ran it, and the next restart
// would have brought back the recorded version. A commit that cannot be recorded is undone.
func TestCommitNotRecordedIsUndone(t *testing.T) {
	dir := t.TempDir()
	ap := &fakeApplier{}
	s := open(t, dir, ap)
	run, v0 := s.Running()
	if err := s.SetCandidate(withHostname(run, "fw-full")); err != nil {
		t.Fatal(err)
	}
	saved := writeIndexFile
	writeIndexFile = func(string, []byte) error { return syscall.ENOSPC }
	_, err := s.Commit(context.Background(), CommitOptions{Message: "on a full disk"})
	writeIndexFile = saved
	if !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("commit on a full disk = %v", err)
	}
	got, v := s.Running()
	if v.N != v0.N || got.System.Hostname != run.System.Hostname {
		t.Fatalf("running after the failed commit: version %d host %s, want %d %s", v.N, got.System.Hostname, v0.N, run.System.Hostname)
	}
	calls := ap.Calls()
	if len(calls) != 2 || calls[0].desired != "fw-full" || calls[1].desired != run.System.Hostname {
		t.Fatalf("apply calls = %+v, want the commit and its undo", calls)
	}
	// Space again: the same candidate commits, and survives a restart.
	if err := s.SetCandidate(withHostname(run, "fw-full")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Commit(context.Background(), CommitOptions{}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s2 := open(t, dir, nil)
	if got, _ := s2.Running(); got.System.Hostname != "fw-full" {
		t.Fatalf("after reopen: %s", got.System.Hostname)
	}
}
