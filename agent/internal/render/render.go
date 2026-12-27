// Package render turns the appliance configuration into engine configuration files and applies
// them (AGT-04; framework part of AGT-03). A Pipeline implements configstore.Applier:
//
//   - DryRun renders every engine into a staging directory and runs the engine's own validator
//     (kea-dhcp4 -t, unbound-checkconf, vtysh --dryrun) against the staged files; failures become
//     appconfig.Problems addressed to the owning config section.
//   - Apply renders every engine in order, writes changed files atomically and reloads (or stops)
//     the engine's systemd unit. An engine whose files are unchanged is not touched. If an engine
//     fails, its files are restored from the previous on-disk content before the error is
//     returned; the config store then re-applies the previous document to all engines.
//
// Engines generate their files in Go (ADR-0011): JSON engines marshal Go values, line-based
// engines pass every operator-supplied value through a token whitelist, so configuration data can
// never inject engine commands.
package render

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// File is one rendered artifact. Path is absolute on the appliance (e.g. /etc/kea/kea-dhcp4.conf).
type File struct {
	Path    string
	Content []byte
	Mode    os.FileMode
	// Group owns the file when set, so a service running as its own user can read a file that is
	// not world-readable (Kea runs as _kea). Ignored when the group does not exist.
	Group string
}

// Output is what an engine renders for one configuration.
type Output struct {
	// Enabled says whether the engine should run. Disabled engines are stopped and their files
	// left untouched.
	Enabled bool
	Files   []File
	// Restart asks for a restart rather than a reload, even when the files did not change (an
	// engine bound to interfaces that were recreated). Applied, if set, is called once the
	// engine runs the output.
	Restart bool
	Applied func()
}

// Owned is a path an engine writes: a file, or a directory (ending in "/") whose files it
// writes, not below. Group is the group a file there may be given ("" = none).
type Owned struct {
	Path  string
	Group string
}

// Covers reports whether file path p, with group g, is within o.
func (o Owned) Covers(p, g string) bool {
	if g != "" && g != o.Group {
		return false
	}
	if p != filepath.Clean(p) || !filepath.IsAbs(p) {
		return false
	}
	if strings.HasSuffix(o.Path, "/") {
		return filepath.Dir(p)+"/" == o.Path
	}
	return p == o.Path
}

// owns reports whether engine e declares file f.
func owns(e Engine, f File) bool {
	for _, o := range e.Owns() {
		if o.Covers(f.Path, f.Group) {
			return true
		}
	}
	return false
}

// Context is passed to engines while rendering.
type Context struct {
	Config *appconfig.Config
	// Secret resolves secret:// references (nil = references are an error).
	Secret func(ref string) (string, error)
	Net    *NetInfo
}

// Engine renders and validates one third-party engine.
type Engine interface {
	// Name is a short id (kea, unbound, frr) used in problem codes and logs.
	Name() string
	// Unit is the systemd unit to reload/stop.
	Unit() string
	// Owns declares every path the engine writes, with the group each may be given (ADR-0158).
	// The pipeline refuses a rendered file outside it, and privd builds its allow list from it.
	Owns() []Owned
	// Section is the JSON Pointer of the configuration section the engine renders, used as the
	// path of problems it reports.
	Section() string
	Render(c *Context) (*Output, error)
	// Validate checks staged files; root is the staging directory that holds them at their
	// absolute paths (root + File.Path). It returns ErrValidatorMissing when the tool is absent.
	Validate(ctx context.Context, run Runner, root string, out *Output) error
}

// RestartChecker is an Engine for which some changes of a file cannot be reloaded: the pipeline
// restarts the unit when RestartNeeded says so for a changed file (old is its current content).
type RestartChecker interface {
	RestartNeeded(path string, old, new []byte) bool
}

// SlowValidator is an Engine whose validator needs longer than Options.Timeout (Suricata loads
// its whole ruleset to check a configuration).
type SlowValidator interface {
	ValidateTimeout() time.Duration
}

// OptionalEngine is an Engine whose unit may be absent from the host: its files are written,
// and a unit that is not installed is logged instead of failing the commit.
type OptionalEngine interface {
	Optional() bool
}

// optionalAbsent reports whether err is an optional engine's unit not being installed.
func optionalAbsent(e Engine, err error) bool {
	o, ok := e.(OptionalEngine)
	if !ok || !o.Optional() {
		return false
	}
	var ec interface{ ExitCode() int }
	return errors.As(err, &ec) && ec.ExitCode() == systemctlNotLoaded
}

// ErrValidatorMissing marks a validator binary that is not installed.
var ErrValidatorMissing = errors.New("render: validator not installed")

// Options configures a Pipeline.
type Options struct {
	Engines []Engine
	// Root prefixes every file path (tests and chroots); default "/".
	Root     string
	Runner   Runner
	Services ServiceManager
	// Files reads and writes the engines' files (default LocalFiles{Root}; ADR-0158).
	Files Files
	// Secret resolves secret:// references for engines that need plaintext (BGP passwords).
	Secret func(ref string) (string, error)
	// Strict turns a missing validator into an error (appliance builds); otherwise a warning.
	Strict bool
	// StageDir is the parent of staging directories (default os.TempDir()).
	StageDir string
	Logger   *slog.Logger
	// Timeout bounds one validator or service command (default 30 s).
	Timeout time.Duration
}

// Pipeline renders and applies engines in order.
type Pipeline struct {
	applyMu sync.Mutex
	opts    Options
	log     *slog.Logger
	unitsMu sync.Mutex
	units   map[string]bool // engines' units that run after the last apply (units.go)
}

// New creates a pipeline.
func New(opts Options) (*Pipeline, error) {
	if opts.Runner == nil {
		return nil, errors.New("render: Runner is required")
	}
	if opts.Services == nil {
		opts.Services = Systemd{Runner: opts.Runner}
	}
	if opts.Root == "" {
		opts.Root = "/"
	}
	if opts.Files == nil {
		opts.Files = LocalFiles{Root: opts.Root}
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 30 * time.Second
	}
	seen := map[string]bool{}
	for _, e := range opts.Engines {
		if seen[e.Name()] {
			return nil, fmt.Errorf("render: duplicate engine %q", e.Name())
		}
		seen[e.Name()] = true
	}
	return &Pipeline{opts: opts, log: opts.Logger.With("component", "render")}, nil
}

func (p *Pipeline) context(cfg *appconfig.Config) *Context {
	return &Context{Config: cfg, Secret: p.opts.Secret, Net: NewNetInfo(cfg)}
}

// DryRun implements configstore.Applier.
func (p *Pipeline) DryRun(ctx context.Context, desired *appconfig.Config) (appconfig.Problems, error) {
	stage, err := os.MkdirTemp(p.opts.StageDir, "gencore-render-")
	if err != nil {
		return nil, fmt.Errorf("render: staging dir: %w", err)
	}
	defer os.RemoveAll(stage)
	var problems appconfig.Problems
	c := p.context(desired)
	for _, e := range p.opts.Engines {
		out, err := e.Render(c)
		if err != nil {
			problems = append(problems, appconfig.Problem{Path: e.Section(), Code: "engine." + e.Name() + ".render", Message: err.Error(), Severity: appconfig.SeverityError})
			continue
		}
		if !out.Enabled {
			continue
		}
		if err := checkOwned(e, out.Files); err != nil {
			problems = append(problems, appconfig.Problem{Path: e.Section(), Code: "engine." + e.Name() + ".render", Message: err.Error(), Severity: appconfig.SeverityError})
			continue
		}
		// Files identical to those on disk were validated when they were applied: checking them
		// again only costs time (Suricata needs tens of seconds and much memory on a small
		// appliance, and a commit that changes the routing must not fail on it).
		if p.onDisk(out.Files) {
			continue
		}
		dir := filepath.Join(stage, e.Name())
		if err := writeFiles(dir, out.Files); err != nil {
			return nil, err
		}
		timeout := p.opts.Timeout
		if s, ok := e.(SlowValidator); ok {
			timeout = max(timeout, s.ValidateTimeout())
		}
		vctx, cancel := context.WithTimeout(ctx, timeout)
		err = e.Validate(vctx, p.opts.Runner, dir, out)
		cancel()
		switch {
		case err == nil:
		case errors.Is(err, ErrValidatorMissing):
			sev := appconfig.SeverityWarning
			if p.opts.Strict {
				sev = appconfig.SeverityError
			}
			problems = append(problems, appconfig.Problem{Path: e.Section(), Code: "engine." + e.Name() + ".validator_missing", Message: err.Error(), Severity: sev})
		default:
			problems = append(problems, appconfig.Problem{Path: e.Section(), Code: "engine." + e.Name() + ".invalid", Message: trimOutput(err.Error()), Severity: appconfig.SeverityError})
		}
	}
	return problems, nil
}

// Apply implements configstore.Applier. previous is unused: engines are reconciled against the
// files on disk, which makes Apply idempotent and lets the store use it for rollback.
func (p *Pipeline) Apply(ctx context.Context, desired, _ *appconfig.Config) error {
	return p.apply(ctx, desired, nil)
}

// Repair applies the running configuration again (AGT-04): an engine file that differs from
// what it renders (edited or removed by hand) is written back and its engine reloaded, and an
// engine that should run but does not is started. It returns the files it wrote back. The
// caller holds the configuration still (configstore.Store.WithRunning), so a commit cannot
// race it.
func (p *Pipeline) Repair(ctx context.Context, running *appconfig.Config) ([]string, error) {
	var drifted []string
	err := p.apply(ctx, running, &drifted)
	return drifted, err
}

func (p *Pipeline) apply(ctx context.Context, desired *appconfig.Config, drifted *[]string) error {
	// The startup apply runs in the background (it can wait for VPP's interfaces) while commits
	// may arrive: one apply at a time.
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	c := p.context(desired)
	for _, e := range p.opts.Engines {
		if err := p.applyEngine(ctx, c, e, drifted); err != nil {
			return fmt.Errorf("render: %s: %w", e.Name(), err)
		}
	}
	return nil
}

func (p *Pipeline) applyEngine(ctx context.Context, c *Context, e Engine, drifted *[]string) error {
	out, err := e.Render(c)
	if err != nil {
		return err
	}
	if out.Enabled {
		if err := checkOwned(e, out.Files); err != nil {
			return err
		}
	}
	cctx, cancel := context.WithTimeout(ctx, p.opts.Timeout)
	defer cancel()
	if !out.Enabled {
		p.markUnit(e.Unit(), false)
		if err := p.opts.Services.Stop(cctx, e.Unit()); err != nil {
			return fmt.Errorf("stop %s: %w", e.Unit(), err)
		}
		p.log.Debug("engine disabled", "engine", e.Name())
		return nil
	}
	// Snapshot current content so a failed reload can be undone.
	type backup struct {
		path    string
		content []byte
		existed bool
	}
	var backups []backup
	var changed []File
	for _, f := range out.Files {
		old, err := p.opts.Files.Read(f.Path)
		switch {
		case err == nil:
			if bytes.Equal(old, f.Content) {
				continue
			}
			backups = append(backups, backup{path: f.Path, content: old, existed: true})
			if rc, ok := e.(RestartChecker); ok && !out.Restart && rc.RestartNeeded(f.Path, old, f.Content) {
				p.log.Info("engine change needs a restart", "engine", e.Name(), "file", f.Path)
				out.Restart = true
			}
		case errors.Is(err, os.ErrNotExist):
			backups = append(backups, backup{path: f.Path})
		default:
			return fmt.Errorf("read %s: %w", f.Path, err)
		}
		changed = append(changed, f)
	}
	done := func() {
		if out.Applied != nil {
			out.Applied()
		}
	}
	// Ownership is enforced even when the content is unchanged (a file written by an earlier
	// version may lack the group).
	defer func() {
		if err := p.opts.Files.Own(out.Files); err != nil {
			p.log.Warn("engine file ownership not set", "engine", e.Name(), "err", err)
		}
	}()
	if len(changed) == 0 {
		// Files match; make sure the engine runs (idempotent start).
		act, verb := p.opts.Services.Start, "start"
		if out.Restart {
			act, verb = p.opts.Services.Restart, "restart"
		}
		if err := act(cctx, e.Unit()); err != nil && !optionalAbsent(e, err) {
			return fmt.Errorf("%s %s: %w", verb, e.Unit(), err)
		} else if err != nil {
			p.markUnit(e.Unit(), false)
		} else {
			p.markUnit(e.Unit(), true)
		}
		done()
		return nil
	}
	restore := func() {
		for _, b := range backups {
			if b.existed {
				_ = p.opts.Files.Write([]File{{Path: b.path, Content: b.content, Mode: 0o640}})
			} else {
				_ = p.opts.Files.Remove(b.path)
			}
		}
	}
	if drifted != nil {
		paths := make([]string, len(changed))
		for i, f := range changed {
			paths[i] = f.Path
		}
		p.log.Warn("engine configuration differs from the running configuration; writing it back", "engine", e.Name(), "files", paths)
		*drifted = append(*drifted, paths...)
	}
	if err := p.opts.Files.Write(changed); err != nil {
		restore()
		return err
	}
	act, verb := p.opts.Services.ReloadOrRestart, "reload"
	if out.Restart {
		act, verb = p.opts.Services.Restart, "restart"
	}
	if err := act(cctx, e.Unit()); err != nil && optionalAbsent(e, err) {
		p.log.Info("engine configuration written; its service is not installed", "engine", e.Name(), "unit", e.Unit())
		p.markUnit(e.Unit(), false)
		done()
		return nil
	} else if err != nil {
		restore()
		rctx, rcancel := context.WithTimeout(context.Background(), p.opts.Timeout)
		defer rcancel()
		_ = act(rctx, e.Unit())
		return fmt.Errorf("%s %s: %w", verb, e.Unit(), err)
	}
	p.markUnit(e.Unit(), true)
	done()
	p.log.Info("engine configuration applied", "engine", e.Name(), "files", len(changed), "restart", out.Restart)
	return nil
}

// checkOwned refuses a rendered file the engine does not declare (ADR-0158).
func checkOwned(e Engine, files []File) error {
	for _, f := range files {
		if !owns(e, f) {
			return fmt.Errorf("render: %s rendered %s (group %q), which it does not declare", e.Name(), f.Path, f.Group)
		}
	}
	return nil
}

// writeFiles writes files under root at their absolute paths.
func writeFiles(root string, files []File) error {
	for _, f := range files {
		full := filepath.Join(root, f.Path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return fmt.Errorf("create %s: %w", filepath.Dir(full), err)
		}
		mode := f.Mode
		if mode == 0 {
			mode = 0o640
		}
		if err := writeAtomic(full, f.Content, mode); err != nil {
			return err
		}
		setGroup(full, f.Group)
	}
	return nil
}

// setGroup gives a file to a group (best effort: the group may not exist, e.g. in tests).
func setGroup(path, group string) {
	if group == "" {
		return
	}
	g, err := user.LookupGroup(group)
	if err != nil {
		return
	}
	if gid, err := strconv.Atoi(g.Gid); err == nil {
		_ = os.Chown(path, -1, gid)
	}
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	name := tmp.Name()
	fail := func(err error) error {
		_ = tmp.Close()
		_ = os.Remove(name)
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := tmp.Chmod(mode); err != nil {
		return fail(err)
	}
	if _, err := tmp.Write(data); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := os.Rename(name, path); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// trimOutput keeps validator output readable in a problem message.
func trimOutput(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 2000 {
		s = s[:2000] + "…"
	}
	return s
}

// onDisk reports whether every file exists on disk with exactly this content.
func (p *Pipeline) onDisk(files []File) bool {
	for _, f := range files {
		old, err := p.opts.Files.Read(f.Path)
		if err != nil || !bytes.Equal(old, f.Content) {
			return false
		}
	}
	return len(files) > 0
}
