// Package configstore is the transactional appliance configuration store (AGT-02).
//
// It keeps every committed configuration version on disk, tracks the running version and an
// optional candidate, validates candidates (schema-independent semantics via pkg/appconfig plus
// engine dry-runs via the Applier), and commits atomically: the Applier either applies the new
// document or the previous running document is re-applied. Commit-confirmed semantics
// auto-revert an unconfirmed commit after a timeout, including across an agent restart.
//
// Layout under Options.Dir:
//
//	versions/<n>.json   immutable committed documents (pretty JSON)
//	candidate.json      the candidate, when one exists
//	index.json          running pointer, version metadata, pending confirm
//
// All writes are atomic (temp file + fsync + rename). The index is rebuilt from the version
// files if it is missing. Design: docs/plan/07-config-store-design.md.
package configstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	jsonpatch "github.com/evanphx/json-patch/v5"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// Kind says why a version was created.
type Kind string

const (
	KindSeed     Kind = "seed"     // factory default written by Open on an empty store
	KindCommit   Kind = "commit"   // operator commit of a candidate
	KindRollback Kind = "rollback" // explicit rollback to an earlier version
	KindRevert   Kind = "revert"   // automatic revert of an unconfirmed commit
	KindReset    Kind = "reset"    // factory reset: history wiped, factory document applied as version 1
)

// Result is the outcome recorded for a version.
type Result string

const (
	ResultSeeded         Result = "seeded"
	ResultApplied        Result = "applied"
	ResultFailed         Result = "failed"          // apply failed, previous config restored
	ResultFailedRollback Result = "failed_rollback" // apply failed and restoring the previous config failed too
	ResultReverted       Result = "reverted"        // document-only revert performed at Open (agent restarted during confirm window)
)

// Version is the metadata of one stored document.
type Version struct {
	N          uint64    `json:"n"`
	Hash       string    `json:"hash"` // sha256 of the canonical JSON document
	Kind       Kind      `json:"kind"`
	Author     string    `json:"author,omitempty"`
	Source     string    `json:"source,omitempty"`
	Message    string    `json:"message,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	Parent     uint64    `json:"parent"` // running version at the time
	Result     Result    `json:"result"`
	Error      string    `json:"error,omitempty"`
	DurationMS int64     `json:"duration_ms,omitempty"`
	RollbackOf uint64    `json:"rollback_of,omitempty"` // KindRollback/KindRevert: version whose document was restored
}

type pendingConfirm struct {
	N        uint64    `json:"n"`
	Prev     uint64    `json:"prev"`
	Deadline time.Time `json:"deadline"`
}

type index struct {
	Running  uint64          `json:"running"`
	Versions []Version       `json:"versions"`
	Pending  *pendingConfirm `json:"pending_confirm,omitempty"`
}

// Applier is the renderer pipeline (AGT-03/AGT-04) as seen by the store.
type Applier interface {
	// DryRun validates desired against the engines without changing state (e.g. suricata -T).
	DryRun(ctx context.Context, desired *appconfig.Config) (appconfig.Problems, error)
	// Apply makes the appliance match desired. previous is the running document (never nil
	// after Open). On error the store calls Apply(ctx, previous, desired) to roll back.
	Apply(ctx context.Context, desired, previous *appconfig.Config) error
}

// NoopApplier accepts everything; used until renderers exist and in tests.
type NoopApplier struct{}

// DryRun returns no problems.
func (NoopApplier) DryRun(context.Context, *appconfig.Config) (appconfig.Problems, error) {
	return nil, nil
}

// Apply does nothing.
func (NoopApplier) Apply(context.Context, *appconfig.Config, *appconfig.Config) error { return nil }

// Chain runs appliers in order: DryRun merges their problems, Apply stops at the first error
// (the store then re-applies the previous document through the whole chain). The VPP stage comes
// first because the file engines bind to the interfaces it creates (ADR-0026 §4).
type Chain []Applier

// DryRun implements Applier.
func (c Chain) DryRun(ctx context.Context, desired *appconfig.Config) (appconfig.Problems, error) {
	var all appconfig.Problems
	for _, a := range c {
		ps, err := a.DryRun(ctx, desired)
		if err != nil {
			return all, err
		}
		all = append(all, ps...)
	}
	return all, nil
}

// Apply implements Applier.
func (c Chain) Apply(ctx context.Context, desired, previous *appconfig.Config) error {
	for _, a := range c {
		if err := a.Apply(ctx, desired, previous); err != nil {
			return err
		}
	}
	return nil
}

// EventKind identifies a store state change.
type EventKind string

const (
	EventCandidateChanged   EventKind = "config.candidate_changed"
	EventCandidateDiscarded EventKind = "config.candidate_discarded"
	EventCommitted          EventKind = "config.committed" // also rollback and revert; see Version.Kind
	EventCommitFailed       EventKind = "config.commit_failed"
	EventConfirmed          EventKind = "config.confirmed"
	EventReset              EventKind = "config.reset"
	EventSnapshotsChanged   EventKind = "config.snapshots_changed"
)

// Event describes a store state change delivered to Options.OnEvent.
type Event struct {
	Kind    EventKind `json:"kind"`
	Version *Version  `json:"version,omitempty"` // the version created (commit/rollback/revert/failed) or confirmed
	Running uint64    `json:"running"`           // running version after the change
	Pending bool      `json:"pending"`           // a commit-confirm is outstanding
}

// Options configures a Store.
type Options struct {
	Dir     string
	Applier Applier // nil → NoopApplier
	Logger  *slog.Logger
	Now     func() time.Time // nil → time.Now
	// OnEvent is called synchronously after every state change while the store lock is held.
	// It must return quickly and must not call back into the Store.
	OnEvent func(Event)
	// Validate overrides semantic validation (tests); nil → appconfig.Validate.
	Validate func(*appconfig.Config) appconfig.Problems
	// RevertTimeout bounds the Applier calls made by an automatic revert.
	RevertTimeout time.Duration
	// ReadOnly opens an existing store for inspection without taking the process lock, seeding
	// or reverting; every mutating method returns ErrReadOnly. Used by CLI tools while the agent
	// runs.
	ReadOnly bool
}

// CommitOptions describes a commit or rollback request.
type CommitOptions struct {
	Author  string
	Source  string // ui | api | central | cli | system
	Message string
	// ConfirmTimeout > 0 makes the commit provisional: unless Confirm is called before the
	// timeout the previous configuration is restored automatically.
	ConfirmTimeout time.Duration
}

// Diff is the difference between two documents.
type Diff struct {
	From       uint64          `json:"from"`
	To         uint64          `json:"to"`          // 0 = candidate
	MergePatch json.RawMessage `json:"merge_patch"` // RFC 7386
	Unified    string          `json:"unified"`     // human-readable unified diff of pretty JSON
}

// Errors returned by the store.
var (
	ErrNoCandidate      = errors.New("configstore: no candidate configuration")
	ErrConfirmPending   = errors.New("configstore: a commit is awaiting confirmation")
	ErrNoPendingConfirm = errors.New("configstore: no commit awaiting confirmation")
	ErrNotFound         = errors.New("configstore: version not found")
	ErrSchemaTooNew     = errors.New("configstore: document schema_version is newer than this agent supports")
	ErrClosed           = errors.New("configstore: store is closed")
	ErrReadOnly         = errors.New("configstore: store opened read-only")
	ErrLocked           = errors.New("configstore: directory is in use by another process")
	ErrEmpty            = errors.New("configstore: store is empty")
	ErrSnapshotExists   = errors.New("configstore: snapshot name already exists")
	ErrSnapshotNotFound = errors.New("configstore: snapshot not found")
)

// CommitError reports a commit rejected by validation.
type CommitError struct {
	Problems appconfig.Problems
}

func (e *CommitError) Error() string {
	return fmt.Sprintf("configstore: commit rejected: %d problem(s):\n%s", len(e.Problems.Errors()), e.Problems.Error())
}

// ApplyError reports a commit whose Apply failed. The previous configuration has been restored
// unless RollbackErr is set, in which case the appliance is in a degraded state.
type ApplyError struct {
	Version     uint64
	Err         error
	RollbackErr error
}

func (e *ApplyError) Error() string {
	if e.RollbackErr != nil {
		return fmt.Sprintf("configstore: apply of version %d failed (%v) and rollback failed (%v); appliance degraded", e.Version, e.Err, e.RollbackErr)
	}
	return fmt.Sprintf("configstore: apply of version %d failed, previous configuration restored: %v", e.Version, e.Err)
}

func (e *ApplyError) Unwrap() error { return e.Err }

// Store is the transactional configuration store. All methods are safe for concurrent use.
type Store struct {
	opts Options
	log  *slog.Logger

	mu        sync.Mutex
	idx       index
	running   *appconfig.Config
	candidate *appconfig.Config
	snapshots []Snapshot
	timer     *time.Timer
	degraded  error
	closed    bool
	lock      *os.File
}

// Open loads (or initialises) the store at opts.Dir. An empty store is seeded with
// appconfig.Factory() as version 1. A pending commit-confirm left by a previous agent process
// is reverted at the document level; the caller re-applies Running() at startup.
func Open(opts Options) (*Store, error) {
	if opts.Dir == "" {
		return nil, errors.New("configstore: Dir is required")
	}
	if opts.Applier == nil {
		opts.Applier = NoopApplier{}
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Validate == nil {
		opts.Validate = appconfig.Validate
	}
	if opts.RevertTimeout <= 0 {
		opts.RevertTimeout = 60 * time.Second
	}
	s := &Store{opts: opts, log: opts.Logger.With("component", "configstore", "dir", opts.Dir)}
	if opts.ReadOnly {
		if _, err := os.Stat(s.versionsDir()); errors.Is(err, os.ErrNotExist) {
			return nil, ErrEmpty
		}
		if err := s.loadIndex(); err != nil {
			return nil, err
		}
		if len(s.idx.Versions) == 0 {
			return nil, ErrEmpty
		}
		if err := s.loadRunning(); err != nil {
			return nil, err
		}
		s.loadCandidate()
		s.loadSnapshots()
		return s, nil
	}
	if err := os.MkdirAll(s.versionsDir(), 0o750); err != nil {
		return nil, fmt.Errorf("configstore: create %s: %w", s.versionsDir(), err)
	}
	if err := s.acquireLock(); err != nil {
		return nil, err
	}
	fail := func(err error) (*Store, error) { s.releaseLock(); return nil, err }
	if err := s.loadIndex(); err != nil {
		return fail(err)
	}
	if len(s.idx.Versions) == 0 {
		if err := s.seed(); err != nil {
			return fail(err)
		}
	}
	if err := s.loadRunning(); err != nil {
		return fail(err)
	}
	s.loadCandidate()
	s.loadSnapshots()
	if s.idx.Pending != nil {
		if err := s.revertOnOpen(); err != nil {
			return fail(err)
		}
	}
	return s, nil
}

// OpenReadOnly is Open with Options.ReadOnly set.
func OpenReadOnly(dir string, logger *slog.Logger) (*Store, error) {
	return Open(Options{Dir: dir, Logger: logger, ReadOnly: true})
}

// Dir returns the store directory.
func (s *Store) Dir() string { return s.opts.Dir }

func (s *Store) versionsDir() string { return filepath.Join(s.opts.Dir, "versions") }
func (s *Store) indexPath() string   { return filepath.Join(s.opts.Dir, "index.json") }
func (s *Store) candPath() string    { return filepath.Join(s.opts.Dir, "candidate.json") }
func (s *Store) versionPath(n uint64) string {
	return filepath.Join(s.versionsDir(), fmt.Sprintf("%09d.json", n))
}

// emit delivers an event to Options.OnEvent (caller holds s.mu).
func (s *Store) emit(kind EventKind, v *Version) {
	if s.opts.OnEvent == nil {
		return
	}
	ev := Event{Kind: kind, Running: s.idx.Running, Pending: s.idx.Pending != nil}
	if v != nil {
		vv := *v
		ev.Version = &vv
	}
	s.opts.OnEvent(ev)
}

// ---------------------------------------------------------------------------------------------
// Read side

// Running returns a copy of the running document and its version metadata.
func (s *Store) Running() (*appconfig.Config, Version) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return clone(s.running), s.versionMeta(s.idx.Running)
}

// WithRunning calls f with a copy of the running configuration while holding the commit lock,
// so no commit, rollback or reset changes it until f returns (engine drift repair, AGT-04).
func (s *Store) WithRunning(f func(*appconfig.Config)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f(clone(s.running))
}

// RunningMeta returns the running version metadata without copying the document.
func (s *Store) RunningMeta() Version {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.versionMeta(s.idx.Running)
}

// Candidate returns a copy of the candidate, or nil,false when none exists.
func (s *Store) Candidate() (*appconfig.Config, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.candidate == nil {
		return nil, false
	}
	return clone(s.candidate), true
}

// Versions lists all stored versions, oldest first.
func (s *Store) Versions() []Version {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Version, len(s.idx.Versions))
	copy(out, s.idx.Versions)
	return out
}

// Get loads version n.
func (s *Store) Get(n uint64) (*appconfig.Config, Version, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.versionMeta(n)
	if v.N == 0 {
		return nil, Version{}, ErrNotFound
	}
	c, err := s.loadVersion(n, v.Hash)
	if err != nil {
		return nil, Version{}, err
	}
	return c, v, nil
}

// Pending returns the version awaiting confirmation and its deadline, if any.
func (s *Store) Pending() (n uint64, deadline time.Time, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.idx.Pending == nil {
		return 0, time.Time{}, false
	}
	return s.idx.Pending.N, s.idx.Pending.Deadline, true
}

// Health is a readiness check: it fails while the appliance is degraded (a rollback failed).
func (s *Store) Health(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	return s.degraded
}

// Export returns the running document as pretty JSON.
func (s *Store) Export() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return pretty(s.running)
}

// Diff compares two versions; to == 0 means the candidate (ErrNoCandidate when absent).
func (s *Store) Diff(from, to uint64) (Diff, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, err := s.docFor(from)
	if err != nil {
		return Diff{}, err
	}
	b, err := s.docFor(to)
	if err != nil {
		return Diff{}, err
	}
	ap, _ := pretty(a)
	bp, _ := pretty(b)
	ac, _ := canonical(a)
	bc, _ := canonical(b)
	mp, err := jsonpatch.CreateMergePatch(ac, bc)
	if err != nil {
		return Diff{}, fmt.Errorf("configstore: merge patch: %w", err)
	}
	return Diff{
		From:       from,
		To:         to,
		MergePatch: mp,
		Unified:    unifiedDiff(fmt.Sprintf("version %d", from), labelFor(to), string(ap), string(bp)),
	}, nil
}

func labelFor(n uint64) string {
	if n == 0 {
		return "candidate"
	}
	return fmt.Sprintf("version %d", n)
}

func (s *Store) docFor(n uint64) (*appconfig.Config, error) {
	if n == 0 {
		if s.candidate == nil {
			return nil, ErrNoCandidate
		}
		return s.candidate, nil
	}
	if n == s.idx.Running {
		return s.running, nil
	}
	v := s.versionMeta(n)
	if v.N == 0 {
		return nil, ErrNotFound
	}
	return s.loadVersion(n, v.Hash)
}

// ---------------------------------------------------------------------------------------------
// Candidate editing

// SetCandidate replaces the candidate with a copy of cfg.
func (s *Store) SetCandidate(cfg *appconfig.Config) error {
	if cfg == nil {
		return errors.New("configstore: candidate must not be nil")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.writable(); err != nil {
		return err
	}
	return s.setCandidateLocked(clone(cfg))
}

// SetCandidateJSON imports a raw document: it is migrated to the current schema, decoded
// strictly (unknown fields are errors) and stored as the candidate.
func (s *Store) SetCandidateJSON(raw []byte) (*appconfig.Config, error) {
	cfg, err := decodeDocument(raw)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.writable(); err != nil {
		return nil, err
	}
	if err := s.setCandidateLocked(cfg); err != nil {
		return nil, err
	}
	return clone(cfg), nil
}

// PatchCandidate applies an RFC 6902 JSON Patch to the candidate (or to a copy of the running
// document when no candidate exists) and stores the result as the candidate.
func (s *Store) PatchCandidate(patch []byte) (*appconfig.Config, error) {
	p, err := jsonpatch.DecodePatch(patch)
	if err != nil {
		return nil, fmt.Errorf("configstore: invalid JSON patch: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.writable(); err != nil {
		return nil, err
	}
	base := s.candidate
	if base == nil {
		base = s.running
	}
	raw, err := canonical(base)
	if err != nil {
		return nil, err
	}
	out, err := p.ApplyWithOptions(raw, &jsonpatch.ApplyOptions{SupportNegativeIndices: true, EnsurePathExistsOnAdd: true, AllowMissingPathOnRemove: false})
	if err != nil {
		return nil, fmt.Errorf("configstore: apply JSON patch: %w", err)
	}
	cfg, err := decodeStrict(out)
	if err != nil {
		return nil, err
	}
	if err := s.setCandidateLocked(cfg); err != nil {
		return nil, err
	}
	return clone(cfg), nil
}

// DiscardCandidate removes the candidate.
func (s *Store) DiscardCandidate() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.writable(); err != nil {
		return err
	}
	had := s.candidate != nil
	s.candidate = nil
	if err := os.Remove(s.candPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("configstore: remove candidate: %w", err)
	}
	if had {
		s.emit(EventCandidateDiscarded, nil)
	}
	return nil
}

func (s *Store) setCandidateLocked(cfg *appconfig.Config) error {
	b, err := pretty(cfg)
	if err != nil {
		return err
	}
	if err := writeAtomic(s.candPath(), b); err != nil {
		return err
	}
	s.candidate = cfg
	s.emit(EventCandidateChanged, nil)
	return nil
}

// Validate runs semantic validation and the Applier dry-run on the candidate.
func (s *Store) Validate(ctx context.Context) (appconfig.Problems, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.candidate == nil {
		return nil, ErrNoCandidate
	}
	return s.validateLocked(ctx, s.candidate)
}

func (s *Store) validateLocked(ctx context.Context, cfg *appconfig.Config) (appconfig.Problems, error) {
	problems := s.opts.Validate(cfg)
	if problems.HasErrors() {
		return problems, nil
	}
	more, err := s.opts.Applier.DryRun(ctx, cfg)
	if err != nil {
		return problems, fmt.Errorf("configstore: engine dry-run: %w", err)
	}
	return append(problems, more...), nil
}

// ---------------------------------------------------------------------------------------------
// Commit path

// Commit validates the candidate, stores it as a new version and applies it. On success the
// candidate is cleared and the new version is running. Returns *CommitError when validation
// fails and *ApplyError when the Applier fails (previous configuration restored).
func (s *Store) Commit(ctx context.Context, opts CommitOptions) (Version, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.writable(); err != nil {
		return Version{}, err
	}
	if s.idx.Pending != nil {
		return Version{}, ErrConfirmPending
	}
	if s.candidate == nil {
		return Version{}, ErrNoCandidate
	}
	v, err := s.commitLocked(ctx, clone(s.candidate), KindCommit, 0, opts)
	if err != nil {
		return v, err
	}
	s.candidate = nil
	if err := os.Remove(s.candPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		s.log.Warn("remove candidate after commit", "err", err)
	}
	s.emit(EventCandidateDiscarded, nil)
	return v, nil
}

// CommitDocument validates, stores and applies doc directly, leaving any local candidate
// untouched (configuration pushed by Gencore Central, ADR-0018). Like Commit it returns
// *CommitError or *ApplyError.
func (s *Store) CommitDocument(ctx context.Context, doc *appconfig.Config, opts CommitOptions) (Version, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.writable(); err != nil {
		return Version{}, err
	}
	if s.idx.Pending != nil {
		return Version{}, ErrConfirmPending
	}
	if doc == nil {
		return Version{}, ErrNoCandidate
	}
	return s.commitLocked(ctx, clone(doc), KindCommit, 0, opts)
}

// PendingVersion returns the version awaiting confirmation, or 0.
func (s *Store) PendingVersion() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.idx.Pending == nil {
		return 0
	}
	return s.idx.Pending.N
}

// ConfirmVersion confirms the pending commit only if it is version n, so a caller never
// confirms someone else's provisional commit.
func (s *Store) ConfirmVersion(n uint64) error {
	if p := s.PendingVersion(); p != n {
		return ErrNoPendingConfirm
	}
	return s.Confirm()
}

// Rollback commits the document of version n as a new version and applies it. The candidate,
// if any, is left untouched.
func (s *Store) Rollback(ctx context.Context, n uint64, opts CommitOptions) (Version, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.writable(); err != nil {
		return Version{}, err
	}
	if s.idx.Pending != nil {
		return Version{}, ErrConfirmPending
	}
	meta := s.versionMeta(n)
	if meta.N == 0 {
		return Version{}, ErrNotFound
	}
	doc, err := s.loadVersion(n, meta.Hash)
	if err != nil {
		return Version{}, err
	}
	if opts.Message == "" {
		opts.Message = fmt.Sprintf("rollback to version %d", n)
	}
	return s.commitLocked(ctx, doc, KindRollback, n, opts)
}

func (s *Store) commitLocked(ctx context.Context, doc *appconfig.Config, kind Kind, rollbackOf uint64, opts CommitOptions) (Version, error) {
	start := s.opts.Now()
	doc.SchemaVersion = appconfig.SchemaVersion
	doc.Metadata = appconfig.Metadata{Author: opts.Author, Source: opts.Source, Message: opts.Message, CreatedAt: start.UTC()}

	problems, err := s.validateLocked(ctx, doc)
	if err != nil {
		return Version{}, err
	}
	if problems.HasErrors() {
		return Version{}, &CommitError{Problems: problems}
	}

	n := s.nextN()
	hash, err := s.writeVersion(n, doc)
	if err != nil {
		return Version{}, err
	}
	v := Version{
		N: n, Hash: hash, Kind: kind, Author: opts.Author, Source: opts.Source, Message: opts.Message,
		CreatedAt: start.UTC(), Parent: s.idx.Running, RollbackOf: rollbackOf,
	}

	prev := s.running
	applyErr := s.opts.Applier.Apply(ctx, doc, prev)
	v.DurationMS = s.opts.Now().Sub(start).Milliseconds()
	if applyErr != nil {
		v.Result = ResultFailed
		v.Error = applyErr.Error()
		rbErr := s.opts.Applier.Apply(ctx, prev, doc)
		if rbErr != nil {
			v.Result = ResultFailedRollback
			v.Error += "; rollback: " + rbErr.Error()
			s.degraded = fmt.Errorf("configstore: version %d failed and rollback to %d failed: %w", n, s.idx.Running, rbErr)
			s.log.Error("apply failed and rollback failed; appliance degraded", "version", n, "err", applyErr, "rollback_err", rbErr)
		} else {
			s.log.Warn("apply failed; previous configuration restored", "version", n, "running", s.idx.Running, "err", applyErr)
		}
		s.idx.Versions = append(s.idx.Versions, v)
		if err := s.writeIndex(); err != nil {
			return v, err
		}
		s.emit(EventCommitFailed, &v)
		return v, &ApplyError{Version: n, Err: applyErr, RollbackErr: rbErr}
	}

	v.Result = ResultApplied
	prevDegraded := s.degraded
	s.degraded = nil
	prevN := s.idx.Running
	s.running = doc
	s.idx.Running = n
	s.idx.Versions = append(s.idx.Versions, v)
	if opts.ConfirmTimeout > 0 {
		s.idx.Pending = &pendingConfirm{N: n, Prev: prevN, Deadline: start.Add(opts.ConfirmTimeout)}
		s.timer = time.AfterFunc(opts.ConfirmTimeout, s.autoRevert)
	}
	if err := s.writeIndex(); err != nil {
		// Applied but not recorded (a full disk: QA-05 chaos test, 2026-12-24). The commit
		// was reported as failed while the engines and the data plane ran it, and the next
		// restart would have brought back the recorded version: undo it, so the appliance
		// runs what the store says.
		if s.timer != nil {
			s.timer.Stop()
			s.timer = nil
		}
		s.idx.Pending = nil
		s.idx.Versions = s.idx.Versions[:len(s.idx.Versions)-1]
		s.idx.Running = prevN
		s.running = prev
		s.degraded = prevDegraded
		if rbErr := s.opts.Applier.Apply(ctx, prev, doc); rbErr != nil {
			s.degraded = fmt.Errorf("configstore: version %d could not be recorded and rollback to %d failed: %w", n, prevN, rbErr)
			s.log.Error("commit not recorded and rollback failed; appliance degraded", "version", n, "err", err, "rollback_err", rbErr)
			return Version{}, fmt.Errorf("configstore: commit not recorded: %w; rollback failed: %v", err, rbErr)
		}
		s.log.Warn("commit not recorded; previous configuration restored", "version", n, "running", prevN, "err", err)
		return Version{}, fmt.Errorf("configstore: commit not recorded, previous configuration restored: %w", err)
	}
	s.log.Info("configuration committed", "version", n, "kind", kind, "author", opts.Author, "source", opts.Source, "confirm_timeout", opts.ConfirmTimeout)
	s.emit(EventCommitted, &v)
	return v, nil
}

// Confirm makes a provisional commit permanent.
func (s *Store) Confirm() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.writable(); err != nil {
		return err
	}
	if s.idx.Pending == nil {
		return ErrNoPendingConfirm
	}
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
	n := s.idx.Pending.N
	s.idx.Pending = nil
	if err := s.writeIndex(); err != nil {
		return err
	}
	s.log.Info("configuration confirmed", "version", n)
	v := s.versionMeta(n)
	s.emit(EventConfirmed, &v)
	return nil
}

// autoRevert runs when a provisional commit was not confirmed in time.
func (s *Store) autoRevert() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.idx.Pending == nil {
		return
	}
	p := *s.idx.Pending
	s.idx.Pending = nil
	s.timer = nil
	prevMeta := s.versionMeta(p.Prev)
	doc, err := s.loadVersion(p.Prev, prevMeta.Hash)
	if err != nil {
		s.degraded = fmt.Errorf("configstore: auto-revert of version %d: %w", p.N, err)
		s.log.Error("auto-revert failed to load previous version", "version", p.N, "prev", p.Prev, "err", err)
		_ = s.writeIndex()
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.opts.RevertTimeout)
	defer cancel()
	s.log.Warn("commit not confirmed in time; reverting", "version", p.N, "to", p.Prev)
	_, err = s.commitLocked(ctx, doc, KindRevert, p.Prev, CommitOptions{
		Author: "system", Source: "system", Message: fmt.Sprintf("auto-revert: version %d not confirmed", p.N),
	})
	if err != nil {
		s.log.Error("auto-revert failed", "version", p.N, "err", err)
	}
}

// revertOnOpen handles a pending confirm left by a previous process: the document is reverted
// without touching engines (the agent re-applies Running() at startup).
func (s *Store) revertOnOpen() error {
	p := *s.idx.Pending
	s.idx.Pending = nil
	meta := s.versionMeta(p.Prev)
	doc, err := s.loadVersion(p.Prev, meta.Hash)
	if err != nil {
		return err
	}
	now := s.opts.Now().UTC()
	doc.Metadata = appconfig.Metadata{Author: "system", Source: "system", Message: fmt.Sprintf("auto-revert on restart: version %d not confirmed", p.N), CreatedAt: now}
	n := s.nextN()
	hash, err := s.writeVersion(n, doc)
	if err != nil {
		return err
	}
	s.idx.Versions = append(s.idx.Versions, Version{
		N: n, Hash: hash, Kind: KindRevert, Author: "system", Source: "system", Message: doc.Metadata.Message,
		CreatedAt: now, Parent: s.idx.Running, Result: ResultReverted, RollbackOf: p.Prev,
	})
	s.running = doc
	s.idx.Running = n
	s.log.Warn("unconfirmed commit found at startup; reverted", "version", p.N, "to", p.Prev, "as", n)
	return s.writeIndex()
}

// Close stops background timers and releases the process lock. A pending confirm stays recorded
// and is reverted at next Open.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
	s.releaseLock()
	return nil
}

// writable is the common precondition of mutating methods (caller holds s.mu).
func (s *Store) writable() error {
	if s.closed {
		return ErrClosed
	}
	if s.opts.ReadOnly {
		return ErrReadOnly
	}
	return nil
}

// Reset performs a factory reset: the factory document is applied through the Applier, then the
// whole history, the candidate and all snapshots are deleted and the factory document becomes
// version 1 (kind reset). Nothing changes when the Applier rejects the factory document. Callers
// are responsible for clearing secrets, API keys and sessions.
func (s *Store) Reset(ctx context.Context, opts CommitOptions) (Version, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.writable(); err != nil {
		return Version{}, err
	}
	if s.idx.Pending != nil {
		return Version{}, ErrConfirmPending
	}
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
	now := s.opts.Now().UTC()
	doc := appconfig.Factory()
	doc.Metadata = appconfig.Metadata{Author: opts.Author, Source: opts.Source, Message: "factory reset", CreatedAt: now}
	if opts.Message != "" {
		doc.Metadata.Message = "factory reset: " + opts.Message
	}
	if err := s.opts.Applier.Apply(ctx, doc, s.running); err != nil {
		return Version{}, &ApplyError{Version: 0, Err: err}
	}
	// Remove everything, then write the new version 1 and index.
	entries, err := os.ReadDir(s.versionsDir())
	if err != nil {
		return Version{}, err
	}
	for _, e := range entries {
		_ = os.Remove(filepath.Join(s.versionsDir(), e.Name()))
	}
	_ = os.Remove(s.candPath())
	_ = os.Remove(s.snapshotsPath())
	s.candidate = nil
	s.snapshots = nil
	s.degraded = nil
	hash, err := s.writeVersion(1, doc)
	if err != nil {
		return Version{}, err
	}
	v := Version{N: 1, Hash: hash, Kind: KindReset, Author: opts.Author, Source: opts.Source, Message: doc.Metadata.Message, CreatedAt: now, Result: ResultApplied}
	s.idx = index{Running: 1, Versions: []Version{v}}
	s.running = doc
	if err := s.writeIndex(); err != nil {
		return v, err
	}
	s.log.Warn("factory reset performed", "author", opts.Author, "source", opts.Source)
	s.emit(EventReset, &v)
	return v, nil
}

// ---------------------------------------------------------------------------------------------
// Persistence helpers

func (s *Store) nextN() uint64 {
	var max uint64
	for _, v := range s.idx.Versions {
		if v.N > max {
			max = v.N
		}
	}
	return max + 1
}

func (s *Store) versionMeta(n uint64) Version {
	for _, v := range s.idx.Versions {
		if v.N == n {
			return v
		}
	}
	return Version{}
}

func (s *Store) seed() error {
	doc := appconfig.Factory()
	now := s.opts.Now().UTC()
	doc.Metadata.CreatedAt = now
	hash, err := s.writeVersion(1, doc)
	if err != nil {
		return err
	}
	s.idx = index{Running: 1, Versions: []Version{{
		N: 1, Hash: hash, Kind: KindSeed, Author: "system", Source: "system", Message: doc.Metadata.Message,
		CreatedAt: now, Result: ResultSeeded,
	}}}
	s.log.Info("empty store seeded with factory configuration")
	return s.writeIndex()
}

func (s *Store) writeVersion(n uint64, doc *appconfig.Config) (string, error) {
	b, err := pretty(doc)
	if err != nil {
		return "", err
	}
	h, err := hashDoc(doc)
	if err != nil {
		return "", err
	}
	if err := writeAtomic(s.versionPath(n), b); err != nil {
		return "", err
	}
	return h, nil
}

func (s *Store) writeIndex() error {
	b, err := json.MarshalIndent(&s.idx, "", "  ")
	if err != nil {
		return err
	}
	return writeIndexFile(s.indexPath(), append(b, '\n'))
}

// writeIndexFile writes the index (a seam for tests that simulate a full disk).
var writeIndexFile = writeAtomic

func (s *Store) loadIndex() error {
	b, err := os.ReadFile(s.indexPath())
	switch {
	case err == nil:
		if err := json.Unmarshal(b, &s.idx); err != nil {
			return fmt.Errorf("configstore: parse %s: %w", s.indexPath(), err)
		}
		sort.Slice(s.idx.Versions, func(i, j int) bool { return s.idx.Versions[i].N < s.idx.Versions[j].N })
		return nil
	case errors.Is(err, os.ErrNotExist):
		return s.rebuildIndex()
	default:
		return fmt.Errorf("configstore: read %s: %w", s.indexPath(), err)
	}
}

// rebuildIndex reconstructs metadata from the version files when index.json is missing.
func (s *Store) rebuildIndex() error {
	entries, err := os.ReadDir(s.versionsDir())
	if err != nil {
		return err
	}
	s.idx = index{}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		n, err := strconv.ParseUint(strings.TrimSuffix(name, ".json"), 10, 64)
		if err != nil || n == 0 {
			continue
		}
		b, err := os.ReadFile(filepath.Join(s.versionsDir(), name))
		if err != nil {
			return err
		}
		doc, err := decodeStrict(b)
		if err != nil {
			s.log.Warn("skipping unreadable version file during index rebuild", "file", name, "err", err)
			continue
		}
		h, _ := hashBytes(b)
		s.idx.Versions = append(s.idx.Versions, Version{
			N: n, Hash: h, Kind: KindCommit, Author: doc.Metadata.Author, Source: doc.Metadata.Source,
			Message: doc.Metadata.Message, CreatedAt: doc.Metadata.CreatedAt, Result: ResultApplied,
		})
		if n > s.idx.Running {
			s.idx.Running = n
		}
	}
	sort.Slice(s.idx.Versions, func(i, j int) bool { return s.idx.Versions[i].N < s.idx.Versions[j].N })
	if len(s.idx.Versions) == 0 {
		return nil
	}
	s.log.Warn("index.json missing; rebuilt from version files", "versions", len(s.idx.Versions), "running", s.idx.Running)
	return s.writeIndex()
}

func (s *Store) loadRunning() error {
	meta := s.versionMeta(s.idx.Running)
	if meta.N == 0 {
		return fmt.Errorf("configstore: running version %d is not in the index", s.idx.Running)
	}
	doc, err := s.loadVersion(meta.N, meta.Hash)
	if err != nil {
		return err
	}
	s.running = doc
	return nil
}

func (s *Store) loadVersion(n uint64, wantHash string) (*appconfig.Config, error) {
	b, err := os.ReadFile(s.versionPath(n))
	if err != nil {
		return nil, fmt.Errorf("configstore: read version %d: %w", n, err)
	}
	doc, err := decodeDocument(b)
	if err != nil {
		return nil, fmt.Errorf("configstore: version %d: %w", n, err)
	}
	if wantHash != "" {
		// The stored bytes are checked, not the document re-encoded from today's struct: a field
		// added in a later release must not make every earlier version look tampered with (an
		// upgrade then could not start; found on the lab, 2026-12-02).
		h, err := hashBytes(b)
		if err != nil {
			return nil, fmt.Errorf("configstore: version %d: %w", n, err)
		}
		if h != wantHash {
			return nil, fmt.Errorf("configstore: version %d: integrity check failed (hash %s, index %s)", n, h, wantHash)
		}
	}
	return doc, nil
}

func (s *Store) loadCandidate() {
	b, err := os.ReadFile(s.candPath())
	if err != nil {
		return
	}
	doc, err := decodeDocument(b)
	if err != nil {
		s.log.Warn("candidate.json unreadable; discarding", "err", err)
		_ = os.Remove(s.candPath())
		return
	}
	s.candidate = doc
}

// decodeDocument migrates raw to the current schema and decodes it strictly.
func decodeDocument(raw []byte) (*appconfig.Config, error) {
	migrated, _, err := Migrate(raw)
	if err != nil {
		return nil, err
	}
	return decodeStrict(migrated)
}

func decodeStrict(raw []byte) (*appconfig.Config, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var c appconfig.Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("configstore: decode document: %w", err)
	}
	return &c, nil
}

func clone(c *appconfig.Config) *appconfig.Config {
	if c == nil {
		return nil
	}
	b, err := json.Marshal(c)
	if err != nil {
		panic("configstore: marshal config: " + err.Error())
	}
	var out appconfig.Config
	if err := json.Unmarshal(b, &out); err != nil {
		panic("configstore: unmarshal config: " + err.Error())
	}
	return &out
}

func pretty(c *appconfig.Config) ([]byte, error) {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("configstore: encode document: %w", err)
	}
	return append(b, '\n'), nil
}

// canonical returns compact JSON with sorted keys (encoding/json sorts map keys).
func canonical(c *appconfig.Config) ([]byte, error) {
	b, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	return json.Marshal(v)
}

// hashBytes hashes a stored document file the way hashDoc hashed the document when it was
// committed: the JSON re-encoded with sorted keys and no spaces. It depends only on the bytes.
func hashBytes(b []byte) (string, error) {
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return "", err
	}
	c, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(c)
	return hex.EncodeToString(sum[:]), nil
}

func hashDoc(c *appconfig.Config) (string, error) {
	b, err := canonical(c)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// writeAtomic writes data to path via a temp file, fsync and rename, then fsyncs the directory.
func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return fmt.Errorf("configstore: temp file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		cleanup()
		return fmt.Errorf("configstore: write %s: %w", path, err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		cleanup()
		return fmt.Errorf("configstore: fsync %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Chmod(tmpName, 0o640); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		cleanup()
		return fmt.Errorf("configstore: rename to %s: %w", path, err)
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

// ValidateDocument migrates, decodes and semantically validates a raw document without a store
// (used by "gencore-agent validate"). Decoding failures are returned as the error.
func ValidateDocument(raw []byte) (appconfig.Problems, error) {
	cfg, err := decodeDocument(raw)
	if err != nil {
		return nil, err
	}
	return appconfig.Validate(cfg), nil
}
