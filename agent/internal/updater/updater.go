// Package updater installs TUF-verified artefacts on the appliance (AGT-08, ADR-0022 §6).
//
// For each offer it refreshes TUF metadata against the device's own root, resolves the target
// through its class delegation, checks class, hardware compatibility, minimum agent version and
// version ordering, streams the artefact to disk verifying TUF's length and SHA-256, and hands it
// to the installer for its class. Central (or a mirror) is only a transport: nothing it says is
// trusted without the TUF chain.
package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/config"
	"github.com/theupdateframework/go-tuf/v2/metadata/updater"

	"github.com/gencore/ngfw/agent/internal/runner"
	"github.com/gencore/ngfw/pkg/download"
	"github.com/gencore/ngfw/pkg/enroll"
	"github.com/gencore/ngfw/pkg/tufrepo"
)

// errNotPublished: verified metadata does not contain the offered target.
var errNotPublished = errors.New("target is not published in verified TUF metadata")

// DefaultSeedRoot is where GencoreOS images ship the trusted TUF root.
const DefaultSeedRoot = "/usr/share/gencore/tuf/root.json"

// Target is a verified target handed to an installer.
type Target struct {
	Path   string
	Custom tufrepo.Custom
	Length int64
	SHA256 string
}

// Wanter is an optional Installer method: whether this appliance needs a target at all (a URL
// category list it does not use, for example). Targets it does not want are not offered.
type Wanter interface {
	Wants(path string) bool
}

// Installer installs one class of artefact. file is the verified download.
type Installer interface {
	Install(ctx context.Context, file string, t Target) (rebootNeeded bool, err error)
}

// Options configures an Updater.
type Options struct {
	// Dir holds TUF metadata, downloads and state (<data_dir>/updater).
	Dir string
	// SeedRoot is the root.json shipped in the image; used until the TUF chain replaces it.
	SeedRoot string
	// MetadataURL and TargetsURL are the repository locations (Central's device channel or a
	// mirror); HTTP is the client (the device-certificate client for Central). URLs, when set,
	// is asked instead on every use: the mirror can change with the configuration (ADR-0085).
	MetadataURL, TargetsURL string
	URLs                    func() (metadata, targets string)
	HTTP                    *http.Client
	// AgentVersion is this build's version; Compatible is the device's RAUC compatible string.
	AgentVersion, Compatible string
	// Installers by class; a class without one is rejected.
	Installers map[string]Installer
	// Gate, when set, may refuse a class before anything is fetched: the licence's hook
	// (ADR-0132 §3). A refusal is reported as rejected but not recorded as final, so the offer
	// runs once the licence allows it.
	Gate func(class string) error
	// Report receives progress; failures to report are retried with the next offer.
	Report func(context.Context, enroll.UpdateStatus) error
	// RebootCommand runs after an install that needs a reboot when the offer allows one.
	RebootCommand []string
	// Exec runs the reboot command (privd once the agent runs without root, ADR-0158); nil: here.
	Exec runner.Runner
	// MaxDownload bounds any one artefact (default 4 GiB).
	MaxDownload int64
	// BootTime reports when the system last booted (default: /proc/stat btime, else the
	// updater's start); an install that needs a reboot is pending until a later boot.
	BootTime func() time.Time
	Now      func() time.Time
	Log      *slog.Logger
}

type classState struct {
	Version     string    `json:"version"`
	Paths       []string  `json:"paths"` // targets installed at this version
	InstalledAt time.Time `json:"installed_at"`
	// Previous is the state before the last version change, restored by Revert when the new
	// version did not take (a GencoreOS slot rolled back, ADR-0081 §5).
	Previous *classState `json:"previous,omitempty"`
}

type fileState struct {
	Version     string    `json:"version"`
	InstalledAt time.Time `json:"installed_at"`
}

type doneEntry struct {
	enroll.UpdateStatus
	Attempts int       `json:"attempts"`
	At       time.Time `json:"at"`
}

type state struct {
	Classes map[string]classState `json:"classes"`
	// Files are the versions installed per target path of per-file classes (tufrepo.PerFile).
	Files map[string]fileState `json:"files,omitempty"`
	// Done holds the last status per offer so a repeated offer is answered, not re-run. Failed
	// offers (transport, installer) are retried a few times; rejected and installed are final.
	Done map[string]doneEntry `json:"done"`
}

// Retry policy for failed offers.
const (
	maxAttempts = 3
	retryAfter  = 15 * time.Minute
)

// Updater applies offers one at a time.
type Updater struct {
	o    Options
	mu   sync.Mutex
	st   state
	busy bool
	cur  *Progress
	boot time.Time
}

// New loads state and the trusted root.
func New(o Options) (*Updater, error) {
	if o.Dir == "" || o.URLs == nil && (o.MetadataURL == "" || o.TargetsURL == "") {
		return nil, errors.New("updater: Dir, and MetadataURL and TargetsURL or URLs, are required")
	}
	if o.SeedRoot == "" {
		o.SeedRoot = DefaultSeedRoot
	}
	if o.HTTP == nil {
		o.HTTP = download.Default()
	}
	if o.MaxDownload == 0 {
		o.MaxDownload = 4 << 30
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	o.Log = o.Log.With("component", "updater")
	for _, d := range []string{"metadata", "downloads"} {
		if err := os.MkdirAll(filepath.Join(o.Dir, d), 0o700); err != nil {
			return nil, err
		}
	}
	u := &Updater{o: o, st: state{Classes: map[string]classState{}, Done: map[string]doneEntry{}}}
	if b, err := os.ReadFile(u.statePath()); err == nil {
		if err := json.Unmarshal(b, &u.st); err != nil {
			return nil, fmt.Errorf("updater: state: %w", err)
		}
	}
	if u.st.Files == nil {
		u.st.Files = map[string]fileState{}
	}
	if u.st.Classes == nil {
		u.st.Classes = map[string]classState{}
	}
	if u.st.Done == nil {
		u.st.Done = map[string]doneEntry{}
	}
	if _, err := u.trustedRoot(); err != nil {
		return nil, err
	}
	if o.BootTime != nil {
		u.boot = o.BootTime()
	} else {
		u.boot = bootTime("/proc/stat", u.now())
	}
	return u, nil
}

func (u *Updater) now() time.Time {
	if u.o.Now != nil {
		return u.o.Now()
	}
	return time.Now()
}

func (u *Updater) statePath() string { return filepath.Join(u.o.Dir, "state.json") }

func (u *Updater) save() error {
	b, _ := json.MarshalIndent(u.st, "", "  ")
	tmp := u.statePath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, u.statePath())
}

// trustedRoot is the newest root go-tuf persisted, else the image's seed.
func (u *Updater) trustedRoot() ([]byte, error) {
	if b, err := os.ReadFile(filepath.Join(u.o.Dir, "metadata", "root.json")); err == nil {
		return b, nil
	}
	b, err := os.ReadFile(u.o.SeedRoot)
	if err != nil {
		return nil, fmt.Errorf("updater: trusted TUF root: %w", err)
	}
	return b, nil
}

// Installed returns the installed version per class.
// Revert restores a class's state from before its last version change: the version that was
// installed did not take (a GencoreOS slot rolled back). It reports the version restored.
func (u *Updater) Revert(class, failed string) (string, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	cur, ok := u.st.Classes[class]
	if !ok || cur.Version != failed {
		return cur.Version, nil
	}
	if cur.Previous == nil {
		delete(u.st.Classes, class)
	} else {
		u.st.Classes[class] = *cur.Previous
	}
	return u.st.Classes[class].Version, u.save()
}

func (u *Updater) Installed() map[string]string {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := map[string]string{}
	for c, s := range u.st.Classes {
		out[c] = s.Version
	}
	return out
}

func offerKey(o enroll.UpdateOffer) string { return o.RolloutID + "|" + o.Target }

// Handle starts an offer in the background unless another one is running. A finished offer is
// answered from state (its status is re-reported) instead of being run again; a failed one is
// retried after a pause, a few times.
func (u *Updater) Handle(ctx context.Context, o enroll.UpdateOffer) {
	u.mu.Lock()
	if d, ok := u.st.Done[offerKey(o)]; ok {
		retry := d.State == enroll.UpdateFailed && d.Attempts < maxAttempts && u.now().Sub(d.At) >= retryAfter
		if !retry {
			u.mu.Unlock()
			u.report(ctx, d.UpdateStatus)
			return
		}
	}
	if u.busy {
		u.mu.Unlock()
		return
	}
	u.busy = true
	u.mu.Unlock()
	go func() {
		defer func() { u.mu.Lock(); u.busy = false; u.mu.Unlock() }()
		u.Apply(ctx, o)
	}()
}

// HandleAll runs offers one after another in the background, unless an update is running
// (the next check offers them again). start is called before each.
func (u *Updater) HandleAll(ctx context.Context, offers []enroll.UpdateOffer, start func(enroll.UpdateOffer)) {
	if len(offers) == 0 {
		return
	}
	u.mu.Lock()
	if u.busy {
		u.mu.Unlock()
		return
	}
	u.busy = true
	u.mu.Unlock()
	go func() {
		defer func() { u.mu.Lock(); u.busy = false; u.mu.Unlock() }()
		for _, o := range offers {
			if ctx.Err() != nil {
				return
			}
			u.mu.Lock()
			d, done := u.st.Done[offerKey(o)]
			u.mu.Unlock()
			retry := d.State == enroll.UpdateFailed && d.Attempts < maxAttempts && u.now().Sub(d.At) >= retryAfter
			if done && !retry {
				continue
			}
			if start != nil {
				start(o)
			}
			u.Apply(ctx, o)
		}
	}()
}

func (u *Updater) report(ctx context.Context, s enroll.UpdateStatus) {
	if u.o.Report == nil {
		return
	}
	if err := u.o.Report(ctx, s); err != nil {
		u.o.Log.Warn("update status not reported; it is sent again with the next offer", "target", s.Target, "state", s.State, "err", err)
	}
}

// Apply runs one offer to completion and returns its final status.
func (u *Updater) Apply(ctx context.Context, o enroll.UpdateOffer) enroll.UpdateStatus {
	if u.o.Gate != nil {
		if class, ok := tufrepo.ClassOf(o.Target); ok {
			if err := u.o.Gate(class); err != nil {
				st := enroll.UpdateStatus{RolloutID: o.RolloutID, Target: o.Target, State: enroll.UpdateRejected, Detail: clip(err.Error())}
				u.report(ctx, st)
				u.o.Log.Debug("update not installed", "target", o.Target, "rollout", o.RolloutID, "reason", st.Detail)
				return st
			}
		}
	}
	st := u.apply(ctx, o)
	u.mu.Lock()
	u.cur = nil
	u.mu.Unlock()
	if st.State == enroll.UpdateFailed && ctx.Err() != nil {
		return st // shutting down: not final, the offer runs again after restart
	}
	u.mu.Lock()
	prev := u.st.Done[offerKey(o)]
	u.st.Done[offerKey(o)] = doneEntry{UpdateStatus: st, Attempts: prev.Attempts + 1, At: u.now().UTC()}
	if len(u.st.Done) > 256 { // bounded: forget the oldest-looking entries
		for k := range u.st.Done {
			if k != offerKey(o) {
				delete(u.st.Done, k)
				break
			}
		}
	}
	if err := u.save(); err != nil {
		u.o.Log.Error("save updater state", "err", err)
	}
	u.mu.Unlock()
	u.report(ctx, st)
	level := slog.LevelInfo
	if st.State != enroll.UpdateInstalled {
		level = slog.LevelWarn
	}
	u.o.Log.Log(ctx, level, "update finished", "target", o.Target, "rollout", o.RolloutID, "state", st.State, "detail", st.Detail)
	return st
}

func (u *Updater) apply(ctx context.Context, o enroll.UpdateOffer) enroll.UpdateStatus {
	res := enroll.UpdateStatus{RolloutID: o.RolloutID, Target: o.Target}
	reject := func(format string, a ...any) enroll.UpdateStatus {
		res.State, res.Detail = enroll.UpdateRejected, clip(fmt.Sprintf(format, a...))
		return res
	}
	fail := func(format string, a ...any) enroll.UpdateStatus {
		res.State, res.Detail = enroll.UpdateFailed, clip(fmt.Sprintf(format, a...))
		return res
	}
	if err := tufrepo.ValidPath(o.Target); err != nil {
		return reject("%v", err)
	}

	// 1. TUF refresh against our own root, 2. resolve through the delegation.
	tf, err := u.resolve(ctx, o.Target)
	if errors.Is(err, errNotPublished) {
		return reject("%v", err)
	}
	if err != nil {
		return fail("TUF metadata refresh: %v", err)
	}
	// 3. Class and custom fields.
	c, err := tufrepo.CustomOf(tf)
	if err != nil {
		return reject("%v", err)
	}
	res.Version = c.Version
	inst := u.o.Installers[c.Class]
	if inst == nil {
		return reject("no installer for class %q on this appliance", c.Class)
	}
	// 4. Hardware compatibility.
	if c.Class == tufrepo.ClassOS && !slices.Contains(c.Compatible, u.o.Compatible) {
		return reject("bundle is for %v, this appliance is %q", c.Compatible, u.o.Compatible)
	}
	// 5. Minimum agent version (development builds without a version pass).
	if c.MinAgentVersion != "" {
		if av := tufrepo.AgentVersion(u.o.AgentVersion); av != "" {
			if cmp, err := tufrepo.CompareVersions(av, c.MinAgentVersion); err != nil || cmp < 0 {
				return reject("needs agent %s or later, running %s", c.MinAgentVersion, u.o.AgentVersion)
			}
		}
	}
	// 6. Version ordering per class.
	u.mu.Lock()
	cur := u.st.Classes[c.Class]
	installed := cur.Version
	paths := cur.Paths
	if tufrepo.PerFile(c.Class) {
		// Each list has its own version: another list's newer version is no downgrade.
		installed, paths = u.st.Files[o.Target].Version, []string{o.Target}
	}
	u.mu.Unlock()
	if installed != "" {
		cmp, err := tufrepo.CompareVersions(c.Version, installed)
		switch {
		case err != nil:
			return reject("%v", err)
		case cmp == 0 && slices.Contains(paths, o.Target):
			res.State, res.Detail = enroll.UpdateInstalled, "already installed"
			return res
		case cmp < 0 && !o.AllowDowngrade:
			return reject("version %s is older than installed %s (downgrade not allowed by the rollout)", c.Version, installed)
		}
	}

	// 7. Download, verifying TUF's length and hash.
	u.progress(o, c, tf.Length, enroll.UpdateDownloading)
	u.report(ctx, enroll.UpdateStatus{RolloutID: o.RolloutID, Target: o.Target, State: enroll.UpdateDownloading, Version: c.Version})
	t := Target{Path: o.Target, Custom: c, Length: tf.Length, SHA256: hex.EncodeToString(tf.Hashes["sha256"])}
	file, err := u.download(ctx, t)
	if err != nil {
		return fail("download: %v", err)
	}
	defer os.Remove(file)

	u.progress(o, c, tf.Length, enroll.UpdateInstalling)
	u.report(ctx, enroll.UpdateStatus{RolloutID: o.RolloutID, Target: o.Target, State: enroll.UpdateInstalling, Version: c.Version})
	reboot, err := inst.Install(ctx, file, t)
	if err != nil {
		return fail("install: %v", err)
	}
	u.mu.Lock()
	next := classState{Version: c.Version, InstalledAt: u.now().UTC()}
	if cur.Version == c.Version {
		next.Paths = append(next.Paths, cur.Paths...)
		next.Previous = cur.Previous
	} else if cur.Version != "" {
		prev := cur
		prev.Previous = nil
		next.Previous = &prev
	}
	next.Paths = append(next.Paths, o.Target)
	if tufrepo.PerFile(c.Class) {
		u.st.Files[o.Target] = fileState{Version: c.Version, InstalledAt: next.InstalledAt}
		// The class keeps its newest version, for the status.
		if cmp, err := tufrepo.CompareVersions(c.Version, cur.Version); cur.Version != "" && (err != nil || cmp < 0) {
			next = cur
		}
	}
	u.st.Classes[c.Class] = next
	err = u.save()
	u.mu.Unlock()
	if err != nil {
		return fail("save state: %v", err)
	}
	res.State = enroll.UpdateInstalled
	if reboot {
		res.RebootPending = true
		res.Detail = u.maybeReboot(ctx, o)
	}
	return res
}

// maybeReboot reboots when the offer allows it and the window is still open.
func (u *Updater) maybeReboot(ctx context.Context, o enroll.UpdateOffer) string {
	if !o.Reboot || len(u.o.RebootCommand) == 0 {
		return "reboot required; not permitted by this rollout"
	}
	if o.WindowEnd != "" {
		end, err := time.Parse(time.RFC3339, o.WindowEnd)
		if err != nil || !u.now().Before(end.Add(-5*time.Minute)) {
			return "reboot required; the maintenance window has closed"
		}
	}
	if out, err := runner.Or(u.o.Exec).CombinedOutput(ctx, u.o.RebootCommand[0], u.o.RebootCommand[1:]...); err != nil {
		return clip(fmt.Sprintf("reboot command failed: %v: %s", err, out))
	}
	return "rebooting"
}

// urls are the repository's metadata and targets locations; "" when no source is set.
func (u *Updater) urls() (string, string) {
	if u.o.URLs != nil {
		return u.o.URLs()
	}
	return u.o.MetadataURL, u.o.TargetsURL
}

// errNoSource: no repository is configured (a mirror-mode appliance without an update server).
var errNoSource = errors.New("no update server is configured")

// client refreshes TUF metadata against the trusted root and returns the go-tuf client.
func (u *Updater) client(ctx context.Context) (*updater.Updater, error) {
	metaURL, targetsURL := u.urls()
	if metaURL == "" || targetsURL == "" {
		return nil, errNoSource
	}
	root, err := u.trustedRoot()
	if err != nil {
		return nil, err
	}
	cfg, err := config.New(metaURL, root)
	if err != nil {
		return nil, err
	}
	cfg.RemoteTargetsURL = targetsURL
	cfg.LocalMetadataDir = filepath.Join(u.o.Dir, "metadata")
	cfg.LocalTargetsDir = filepath.Join(u.o.Dir, "downloads")
	cfg.PrefixTargetsWithHash = true
	cfg.Fetcher = &fetcher{ctx: ctx, client: u.o.HTTP}
	up, err := updater.New(cfg)
	if err != nil {
		return nil, err
	}
	if u.o.Now != nil {
		up.UnsafeSetRefTime(u.o.Now())
	}
	if err := up.Refresh(); err != nil {
		return nil, err
	}
	return up, nil
}

func (u *Updater) resolve(ctx context.Context, target string) (*metadata.TargetFiles, error) {
	up, err := u.client(ctx)
	if err != nil {
		return nil, err
	}
	tf, err := up.GetTargetInfo(target)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errNotPublished, err)
	}
	tf.Path = target
	return tf, nil
}

// download streams a target to disk (go-tuf would buffer it in memory) and verifies length and
// SHA-256 from the verified metadata before returning its path.
func (u *Updater) download(ctx context.Context, t Target) (string, error) {
	if t.Length <= 0 || t.Length > u.o.MaxDownload || len(t.SHA256) != 64 {
		return "", fmt.Errorf("target length %d or hash unusable (limit %d)", t.Length, u.o.MaxDownload)
	}
	ctx, cancel := context.WithTimeout(ctx, transferTime(t.Length))
	defer cancel()
	dir, name := path.Split(t.Path)
	_, targetsURL := u.urls()
	url := strings.TrimRight(targetsURL, "/") + "/" + dir + t.SHA256 + "." + name
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	resp, err := download.Do(u.o.HTTP, req, 0)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s: %s", url, resp.Status)
	}
	dest := filepath.Join(u.o.Dir, "downloads", t.SHA256)
	f, err := os.OpenFile(dest+".part", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	defer os.Remove(dest + ".part")
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, t.Length+1))
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	switch {
	case err != nil:
		return "", err
	case n != t.Length:
		return "", fmt.Errorf("length %d does not match verified length %d", n, t.Length)
	case hex.EncodeToString(h.Sum(nil)) != t.SHA256:
		return "", errors.New("content does not match the verified SHA-256")
	}
	return dest, os.Rename(dest+".part", dest)
}

// transferTime bounds a download of n bytes: at least a minute, otherwise 64 KiB/s, at most
// four hours (the same rule Central applies to its write deadline).
func transferTime(n int64) time.Duration {
	return min(4*time.Hour, max(time.Minute, time.Duration(n/(64<<10))*time.Second))
}

func clip(s string) string {
	if len(s) > 1024 {
		return s[:1021] + "..."
	}
	return s
}

// fetcher is go-tuf's metadata transport: one attempt (offers are retried at a higher level),
// cancelled with the offer's context, bounded by maxLength, 404 reported as go-tuf expects so the
// root-chain walk stops.
type fetcher struct {
	ctx    context.Context
	client *http.Client
}

func (f *fetcher) DownloadFile(url string, maxLength int64, _ time.Duration) ([]byte, error) {
	req, err := http.NewRequestWithContext(f.ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := download.Do(f.client, req, 0)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, &metadata.ErrDownloadHTTP{StatusCode: resp.StatusCode, URL: url}
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxLength+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > maxLength {
		return nil, &metadata.ErrDownloadLengthMismatch{Msg: fmt.Sprintf("%s is larger than %d bytes", url, maxLength)}
	}
	return b, nil
}
