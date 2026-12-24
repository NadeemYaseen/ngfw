package updater

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/gencore/ngfw/pkg/enroll"
	"github.com/gencore/ngfw/pkg/tufrepo"
)

// Available is a target an update server offers that this appliance can install (ADR-0085).
type Available struct {
	Target  string `json:"target"`
	Class   string `json:"class"`
	Version string `json:"version"`
	Length  int64  `json:"length" jsonschema:"description=Artefact size in bytes"`
	Reboot  bool   `json:"reboot" jsonschema:"description=Installing it needs a reboot"`
	// Auto: installed without an operator (data classes); otherwise the operator installs it.
	Auto bool `json:"auto"`
}

// Available lists, per class this appliance installs, the newest target on the channel that is
// compatible, accepted by this agent and newer than the installed version. Only verified
// metadata is read: the TUF refresh runs first.
func (u *Updater) Available(ctx context.Context, channel string) ([]Available, error) {
	up, err := u.client(ctx)
	if err != nil {
		return nil, err
	}
	installed := u.Installed()
	u.mu.Lock()
	files := maps.Clone(u.st.Files)
	u.mu.Unlock()
	var out []Available
	for class, inst := range u.o.Installers {
		// Walking to a path under the class loads its delegated role into the trusted set.
		_, _ = up.GetTargetInfo(class + "/.list")
		role, ok := up.GetTrustedMetadataSet().Targets[class]
		if !ok {
			continue
		}
		var best *Available
		for p, tf := range role.Signed.Targets {
			c, err := tufrepo.CustomOf(tf)
			if err != nil || c.Class != class || tufrepo.ValidPath(p) != nil || !onChannel(c.Channel, channel) {
				continue
			}
			if class == tufrepo.ClassOS && !slices.Contains(c.Compatible, u.o.Compatible) {
				continue
			}
			if c.MinAgentVersion != "" {
				if av := tufrepo.AgentVersion(u.o.AgentVersion); av != "" {
					if cmp, err := tufrepo.CompareVersions(av, c.MinAgentVersion); err != nil || cmp < 0 {
						continue
					}
				}
			}
			if w, ok := inst.(Wanter); ok && !w.Wants(p) {
				continue
			}
			cur := installed[class]
			if tufrepo.PerFile(class) {
				cur = files[p].Version
			}
			if cur != "" {
				if cmp, err := tufrepo.CompareVersions(c.Version, cur); err != nil || cmp <= 0 {
					continue
				}
			}
			if tufrepo.PerFile(class) {
				// Independent lists: each newer one is offered.
				out = append(out, Available{Target: p, Class: class, Version: c.Version, Length: tf.Length, Reboot: c.Reboot})
				continue
			}
			if best != nil {
				if cmp, err := tufrepo.CompareVersions(c.Version, best.Version); err != nil || cmp < 0 || cmp == 0 && p > best.Target {
					continue
				}
			}
			best = &Available{Target: p, Class: class, Version: c.Version, Length: tf.Length, Reboot: c.Reboot}
		}
		if best != nil {
			out = append(out, *best)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Class != out[j].Class {
			return out[i].Class < out[j].Class
		}
		return out[i].Target < out[j].Target
	})
	return out, nil
}

// onChannel: the stable channel takes stable targets; beta takes both.
func onChannel(target, channel string) bool {
	if channel == tufrepo.ChannelBeta {
		return target == tufrepo.ChannelStable || target == tufrepo.ChannelBeta
	}
	return target == tufrepo.ChannelStable
}

// MirrorStatus is the update server's state for the local API.
type MirrorStatus struct {
	Server    string      `json:"server" jsonschema:"description=system.updates.server; empty when none is set"`
	Channel   string      `json:"channel"`
	CheckedAt time.Time   `json:"checked_at,omitzero"`
	Error     string      `json:"error,omitempty" jsonschema:"description=Why the last check failed"`
	Available []Available `json:"available"`
}

// DataClasses install without an operator when a mirror offers them (ADR-0085 §4).
var DataClasses = []string{tufrepo.ClassGeoIP, tufrepo.ClassRulesets, tufrepo.ClassFeeds}

// mirrorRollout marks offers that came from an update server rather than a Central rollout.
const mirrorRollout = "mirror"

// ErrNotAvailable: the target is not among the server's installable targets.
var ErrNotAvailable = errors.New("updater: the update server does not offer this target for this appliance")

// ErrBusy: an update is already being applied.
var ErrBusy = errors.New("updater: an update is being applied")

// Mirror checks an update server on a schedule for an appliance not enrolled in Central
// (ADR-0085): data classes install by themselves, the rest waits for the operator.
type Mirror struct {
	U *Updater
	// Settings returns the configured server (base URL, "" for none) and channel.
	Settings func() (server, channel string)
	// FirstDelay and Interval schedule the checks (defaults 5 min and 6 h).
	FirstDelay, Interval time.Duration
	Log                  *slog.Logger

	mu   sync.Mutex
	st   MirrorStatus
	ctx  context.Context
	kick chan struct{}
}

// URLs maps the configured server to the repository's metadata and targets locations, for
// Options.URLs.
func URLs(settings func() (string, string)) func() (string, string) {
	return func() (string, string) {
		s, _ := settings()
		if s == "" {
			return "", ""
		}
		s = trimSlash(s)
		return s + "/metadata", s + "/targets"
	}
}

func trimSlash(s string) string {
	for len(s) > 0 && s[len(s)-1] == '/' {
		s = s[:len(s)-1]
	}
	return s
}

func (m *Mirror) log() *slog.Logger {
	if m.Log == nil {
		return slog.Default()
	}
	return m.Log
}

// Run checks after FirstDelay, then every Interval and on Kick, until ctx ends.
func (m *Mirror) Run(ctx context.Context) error {
	first, every := m.FirstDelay, m.Interval
	if first == 0 {
		first = 5 * time.Minute
	}
	if every == 0 {
		every = 6 * time.Hour
	}
	m.mu.Lock()
	m.ctx = ctx
	if m.kick == nil {
		m.kick = make(chan struct{}, 1)
	}
	kick := m.kick
	m.mu.Unlock()
	t := time.NewTimer(first)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		case <-kick:
			if !t.Stop() {
				select {
				case <-t.C:
				default:
				}
			}
		}
		m.check(ctx)
		t.Reset(every)
	}
}

// Check checks the server now and returns the result.
func (m *Mirror) Check(ctx context.Context) MirrorStatus {
	m.check(ctx)
	return m.Status()
}

func (m *Mirror) check(ctx context.Context) {
	server, channel := m.Settings()
	if channel == "" {
		channel = tufrepo.ChannelStable
	}
	st := MirrorStatus{Server: server, Channel: channel, Available: []Available{}}
	if server != "" {
		st.CheckedAt = m.U.now().UTC()
		avail, err := m.U.Available(ctx, channel)
		if err != nil {
			st.Error = clip(err.Error())
			m.log().Warn("update server check failed", "server", server, "err", err)
		}
		for _, a := range avail {
			a.Auto = slices.Contains(DataClasses, a.Class) && !a.Reboot
			st.Available = append(st.Available, a)
		}
	}
	m.mu.Lock()
	m.st = st
	run := m.ctx
	m.mu.Unlock()
	if run == nil {
		run = ctx
	}
	var auto []enroll.UpdateOffer
	for _, a := range st.Available {
		if a.Auto {
			// The version is part of the offer: a list's next version is a new offer, not one
			// already answered.
			auto = append(auto, enroll.UpdateOffer{RolloutID: mirrorRollout + ":" + a.Version, Target: a.Target})
		}
	}
	m.U.HandleAll(run, auto, func(o enroll.UpdateOffer) {
		m.log().Info("installing an update from the update server", "target", o.Target, "rollout", o.RolloutID)
	})
}

// Status is the last check's result, with the current settings.
func (m *Mirror) Status() MirrorStatus {
	server, channel := m.Settings()
	if channel == "" {
		channel = tufrepo.ChannelStable
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.st
	st.Available = append([]Available{}, st.Available...)
	if st.Server != server || st.Channel != channel {
		// The settings changed since the check: its result is not this server's.
		st = MirrorStatus{Server: server, Channel: channel, Available: []Available{}}
	}
	return st
}

// Install starts installing an available target in the background (the operator's choice for
// classes that do not install by themselves). Its progress and result show in the updater's
// status; a reboot, when needed, is the operator's separate action.
func (m *Mirror) Install(target string) error {
	st := m.Status()
	i := slices.IndexFunc(st.Available, func(a Available) bool { return a.Target == target })
	if i < 0 {
		return fmt.Errorf("%w: %s", ErrNotAvailable, target)
	}
	m.U.mu.Lock()
	busy := m.U.busy || m.U.cur != nil
	m.U.mu.Unlock()
	if busy {
		return ErrBusy
	}
	m.mu.Lock()
	run := m.ctx
	m.mu.Unlock()
	if run == nil {
		return errors.New("updater: the update server checks are not running")
	}
	// A new rollout id per request: an earlier failed attempt does not block this one.
	m.U.Handle(run, enroll.UpdateOffer{RolloutID: fmt.Sprintf("local-%d", m.U.now().Unix()), Target: target})
	return nil
}
