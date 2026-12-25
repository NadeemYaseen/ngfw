// Package licensing keeps the appliance's licence (DOC-04, ADR-0132): a file an admin installs
// locally, or one Central assigns over the device channel. It verifies licences offline with
// pkg/license, reports their state, and answers the gating question "may this subscription
// service run" for the updater. It never stops traffic.
package licensing

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/gencore/ngfw/pkg/license"
)

// Sources of the licence in effect.
const (
	SourceLocal   = "local"
	SourceCentral = "central"
)

const (
	fileLocal   = "local.lic"
	fileCentral = "central.lic"
	fileState   = "state.json"
)

// ErrNoLocal is returned by RemoveLocal when no local licence is installed.
var ErrNoLocal = errors.New("licensing: no local licence is installed")

// Options configures a Manager.
type Options struct {
	// Dir holds the licence files and the clock guard (<data_dir>/license).
	Dir string
	// Keys are the trusted keys (license.TrustedKeys).
	Keys license.Keyring
	// DeviceID is this appliance's device id (licences bound to others are refused).
	DeviceID string
	Now      func() time.Time
	Log      *slog.Logger
}

type state struct {
	// MaxSeen is the latest time the manager has seen; the clock is not trusted to go back
	// more than clockSlack before it (an expired licence is not revived by setting the clock
	// back).
	MaxSeen time.Time `json:"max_seen"`
}

const clockSlack = 24 * time.Hour

// Manager holds the licences.
type Manager struct {
	o       Options
	mu      sync.Mutex
	local   *license.License
	central *license.License
	st      state
	// Problems loading or receiving a licence, shown on the status.
	localErr, centralErr string
}

// Open loads the stored licences; a stored file that no longer verifies is reported, not fatal.
func Open(o Options) (*Manager, error) {
	if o.Dir == "" {
		return nil, errors.New("licensing: Dir is required")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	o.Log = o.Log.With("component", "license")
	if err := os.MkdirAll(o.Dir, 0o750); err != nil {
		return nil, err
	}
	m := &Manager{o: o}
	if b, err := os.ReadFile(filepath.Join(o.Dir, fileState)); err == nil {
		_ = json.Unmarshal(b, &m.st)
	}
	load := func(name string) (*license.License, string) {
		b, err := os.ReadFile(filepath.Join(o.Dir, name))
		if errors.Is(err, os.ErrNotExist) {
			return nil, ""
		}
		if err != nil {
			return nil, err.Error()
		}
		l, err := m.check(b)
		if err != nil {
			o.Log.Error("stored licence does not verify; ignored", "file", name, "err", err)
			return nil, "the stored licence is not valid on this appliance: " + err.Error()
		}
		return l, ""
	}
	m.local, m.localErr = load(fileLocal)
	m.central, m.centralErr = load(fileCentral)
	if l := m.Effective(); l != nil {
		o.Log.Info("licence loaded", "id", l.ID, "customer", l.Customer, "state", l.StateAt(m.now()), "expires", l.ExpiresAt.Format(time.DateOnly))
	}
	return m, nil
}

// now is the guarded clock: never earlier than clockSlack before the latest time seen.
func (m *Manager) now() time.Time {
	t := m.o.Now().UTC()
	if floor := m.st.MaxSeen.Add(-clockSlack); t.Before(floor) {
		return floor
	}
	return t
}

// Tick records the time; call it periodically (the clock guard is persisted).
func (m *Manager) Tick() {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.o.Now().UTC()
	if t.Sub(m.st.MaxSeen) < time.Hour {
		return
	}
	m.st.MaxSeen = t
	b, _ := json.Marshal(m.st)
	if err := writeAtomic(filepath.Join(m.o.Dir, fileState), b); err != nil {
		m.o.Log.Warn("licence clock guard not saved", "err", err)
	}
}

// check verifies a licence for this appliance.
func (m *Manager) check(data []byte) (*license.License, error) {
	l, err := m.o.Keys.Verify(data)
	if err != nil {
		return nil, err
	}
	if m.o.DeviceID != "" && !l.BoundTo(m.o.DeviceID) {
		return nil, fmt.Errorf("licence %s is bound to other appliances (this one is %s)", l.ID, m.o.DeviceID)
	}
	return l, nil
}

// Install verifies and stores a licence file uploaded by an admin. Fleet licences are refused
// (they are held by Central), and so are licences already past their grace period or not yet
// started (a renewal is issued to start at once).
func (m *Manager) Install(data []byte) (*license.License, error) {
	l, err := m.check(data)
	if err != nil {
		return nil, err
	}
	if l.Kind == license.KindFleet {
		return nil, fmt.Errorf("licence %s is a fleet licence: install it in Gencore Central, which assigns it to this appliance", l.ID)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	switch l.StateAt(m.now()) {
	case license.StateExpired:
		return nil, fmt.Errorf("licence %s expired on %s and its grace period has ended", l.ID, l.ExpiresAt.Format(time.DateOnly))
	case license.StateNotYetValid:
		return nil, fmt.Errorf("licence %s starts on %s; install it then", l.ID, l.NotBefore.Format(time.DateOnly))
	}
	if err := writeAtomic(filepath.Join(m.o.Dir, fileLocal), l.Raw); err != nil {
		return nil, err
	}
	m.local, m.localErr = l, ""
	m.o.Log.Info("licence installed", "id", l.ID, "customer", l.Customer, "expires", l.ExpiresAt.Format(time.DateOnly))
	return l, nil
}

// RemoveLocal deletes the locally installed licence.
func (m *Manager) RemoveLocal() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.local == nil && m.localErr == "" {
		return ErrNoLocal
	}
	if err := os.Remove(filepath.Join(m.o.Dir, fileLocal)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	m.local, m.localErr = nil, ""
	return nil
}

// CentralHash is the SHA-256 of the licence Central assigned ("" = none), compared with the
// heartbeat reply's license_hash.
func (m *Manager) CentralHash() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.central == nil {
		return ""
	}
	return m.central.SHA256
}

// SetCentral stores the licence Central assigned; nil data removes it. A licence that does not
// verify is refused and the previous one kept.
func (m *Manager) SetCentral(data []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if data == nil {
		if err := os.Remove(filepath.Join(m.o.Dir, fileCentral)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if m.central != nil {
			m.o.Log.Info("Central removed the licence assignment", "id", m.central.ID)
		}
		m.central, m.centralErr = nil, ""
		return nil
	}
	l, err := m.check(data)
	if err != nil {
		m.centralErr = "the licence Central assigned was refused: " + err.Error()
		return err
	}
	if err := writeAtomic(filepath.Join(m.o.Dir, fileCentral), l.Raw); err != nil {
		return err
	}
	m.central, m.centralErr = l, ""
	m.o.Log.Info("licence assigned by Central", "id", l.ID, "expires", l.ExpiresAt.Format(time.DateOnly))
	return nil
}

// Effective is the licence in effect: Central's assignment, else the local one.
func (m *Manager) Effective() *license.License {
	l, _ := m.effective()
	return l
}

func (m *Manager) effective() (*license.License, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.central != nil {
		return m.central, SourceCentral
	}
	if m.local != nil {
		return m.local, SourceLocal
	}
	return nil, ""
}

// Allows reports whether the feature's service may run now.
func (m *Manager) Allows(feature string) (bool, string) {
	l, _ := m.effective()
	m.mu.Lock()
	now := m.now()
	m.mu.Unlock()
	return license.Allows(l, now, feature)
}

// GateClass is the updater's hook: nil when the update-repository class may be installed, an
// error naming the reason when the licence does not entitle it.
func (m *Manager) GateClass(class string) error {
	f := license.ClassFeature(class)
	if f == "" {
		return nil
	}
	if ok, why := m.Allows(f); !ok {
		return fmt.Errorf("licence: %s updates are not entitled: %s", class, why)
	}
	return nil
}

// Entitlement is one feature's state.
type Entitlement struct {
	Feature string `json:"feature"`
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason,omitempty"`
}

// Summary is what the API shows of a licence (everything but the signature).
type Summary struct {
	ID         string    `json:"id"`
	Customer   string    `json:"customer"`
	Kind       string    `json:"kind"`
	Tier       string    `json:"tier"`
	Appliances int       `json:"appliances"`
	DeviceIDs  []string  `json:"device_ids,omitempty"`
	Features   []string  `json:"features"`
	IssuedAt   time.Time `json:"issued_at"`
	NotBefore  time.Time `json:"not_before"`
	ExpiresAt  time.Time `json:"expires_at"`
	GraceDays  int       `json:"grace_days"`
	Dev        bool      `json:"dev,omitempty"`
	DevKey     bool      `json:"dev_key,omitempty" jsonschema:"description=Signed by a development key, not Gencore's production key"`
	Note       string    `json:"note,omitempty"`
	KeyID      string    `json:"key_id"`
	SHA256     string    `json:"sha256"`
}

// Summarize is the licence's summary (nil for nil).
func Summarize(l *license.License) *Summary {
	if l == nil {
		return nil
	}
	return &Summary{ID: l.ID, Customer: l.Customer, Kind: l.Kind, Tier: l.Tier, Appliances: l.Appliances, DeviceIDs: l.DeviceIDs,
		Features: l.Features, IssuedAt: l.IssuedAt, NotBefore: l.NotBefore, ExpiresAt: l.ExpiresAt, GraceDays: l.GraceDays,
		Dev: l.Dev, DevKey: l.DevKey, Note: l.Note, KeyID: l.KeyID, SHA256: l.SHA256}
}

// Status is the appliance's licence state for the API and the support bundle.
type Status struct {
	license.Status
	// Source says where the licence in effect came from: local or central ("" = none).
	Source  string   `json:"source,omitempty" jsonschema:"enum=local,enum=central,enum="`
	License *Summary `json:"license,omitempty"`
	// Local is set when a local licence is installed but Central's assignment is in effect.
	Local        *Summary      `json:"local,omitempty"`
	DeviceID     string        `json:"device_id"`
	Entitlements []Entitlement `json:"entitlements"`
	// Enforced is false while no licence is installed (ADR-0132 §6: nothing is withheld).
	Enforced bool `json:"enforced"`
	// Problems loading or receiving licences.
	Errors []string `json:"errors"`
	// ClockHeld is set when the system clock is behind the latest time seen and that time is
	// used instead.
	ClockHeld bool `json:"clock_held,omitempty"`
}

// Status reports the licence in effect.
func (m *Manager) Status() Status {
	l, src := m.effective()
	m.mu.Lock()
	now := m.now()
	held := now.After(m.o.Now().UTC())
	errs := []string{}
	for _, e := range []string{m.centralErr, m.localErr} {
		if e != "" {
			errs = append(errs, e)
		}
	}
	var local *Summary
	if src == SourceCentral && m.local != nil {
		local = Summarize(m.local)
	}
	m.mu.Unlock()
	st := Status{Status: license.Evaluate(l, now), Source: src, License: Summarize(l), Local: local, DeviceID: m.o.DeviceID,
		Enforced: l != nil, Errors: errs, ClockHeld: held}
	for _, f := range license.Features {
		ok, why := license.Allows(l, now, f)
		st.Entitlements = append(st.Entitlements, Entitlement{Feature: f, Allowed: ok, Reason: why})
	}
	return st
}

func writeAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
