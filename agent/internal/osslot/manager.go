package osslot

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/gencore/ngfw/agent/internal/runner"
)

// Manager installs GencoreOS update bundles that an administrator uploads (ADR-0081 §8): the
// way to update an appliance that is not managed by Central. RAUC checks the bundle's signature
// against the image's keyring and its compatible string; the agent never trusts the upload.
type Manager struct {
	// Command is RAUC's command line tool ("rauc").
	Command string
	// Exec runs rauc (privd once the agent runs without root, ADR-0158); nil: here.
	Exec runner.Runner
	// Spool is the directory uploads are written to (on the data partition).
	Spool string
	// Pending is the record of an installed update waiting for its reboot (shared with the
	// Central updater's RAUC installer).
	Pending string
	// Reboot restarts the machine ("systemctl reboot").
	Reboot func(context.Context) error
	Log    *slog.Logger
	// Cmdline and BootID: the defaults' files, replaceable in tests.
	Cmdline, BootID string
	Now             func() time.Time
	// Encrypted reports whether the data partition is encrypted (bootsec); nil: it is not.
	Encrypted func() bool

	mu         sync.Mutex
	installing bool
	started    time.Time
	version    string // of the bundle being installed or waiting for the reboot
	lastErr    string
	rebootDue  bool
	outcome    *Outcome
}

// Slot is one slot group as `rauc status` reports it.
type Slot struct {
	Name        string `json:"name"`     // rootfs.0
	Bootname    string `json:"bootname"` // A
	State       string `json:"state"`    // booted, active, inactive
	BootStatus  string `json:"boot_status,omitempty"`
	Version     string `json:"version,omitempty"`
	InstalledAt string `json:"installed_at,omitempty"`
}

// Status is the appliance's GencoreOS update state.
type Status struct {
	// Available is false on the software edition (a bundle installed on Debian).
	Available  bool   `json:"available"`
	Booted     string `json:"booted,omitempty"`
	Primary    string `json:"primary,omitempty"`
	Compatible string `json:"compatible,omitempty"`
	Slots      []Slot `json:"slots,omitempty"`
	// Installing: a bundle is being written into the other slot.
	Installing bool      `json:"installing"`
	Started    time.Time `json:"started,omitzero"`
	Version    string    `json:"version,omitempty"`
	// RebootPending: an installed bundle waits for the reboot that starts it.
	RebootPending bool   `json:"reboot_pending"`
	Error         string `json:"error,omitempty"`
	// LastUpdate: what became of the previous update after its reboot (rolled back or not).
	LastUpdate *Outcome `json:"last_update,omitempty"`
}

// Errors the API maps to 409.
var (
	ErrUnavailable = errors.New("this appliance does not run GencoreOS's A/B image (software edition): update it with the release bundle's installer")
	ErrBusy        = errors.New("an update is being installed")
	ErrNoReboot    = errors.New("no installed update waits for a reboot")
)

func (m *Manager) cmd() string {
	if m.Command == "" {
		return "rauc"
	}
	return m.Command
}

func (m *Manager) now() time.Time {
	if m.Now == nil {
		return time.Now()
	}
	return m.Now()
}

func (m *Manager) cmdline() string {
	if m.Cmdline == "" {
		return DefaultCmdline
	}
	return m.Cmdline
}

func (m *Manager) bootID() string {
	if m.BootID == "" {
		return DefaultBootID
	}
	return m.BootID
}

// Available reports whether the machine booted from an A/B slot and RAUC is installed.
func (m *Manager) Available() bool {
	if BootedSlot(m.cmdline()) == "" {
		return false
	}
	_, err := exec.LookPath(m.cmd())
	return err == nil
}

// SetOutcome records what became of the last update (osslot.Check at start).
func (m *Manager) SetOutcome(o *Outcome) {
	m.mu.Lock()
	m.outcome = o
	m.mu.Unlock()
}

// Status reads RAUC's view of the slots and adds the manager's own state.
func (m *Manager) Status(ctx context.Context) Status {
	m.mu.Lock()
	st := Status{Installing: m.installing, Started: m.started, Version: m.version, RebootPending: m.rebootDue, Error: m.lastErr, LastUpdate: m.outcome}
	m.mu.Unlock()
	if !m.Available() {
		return st
	}
	st.Available = true
	st.Booted = BootedSlot(m.cmdline())
	out, err := runner.Or(m.Exec).Output(ctx, m.cmd(), "status", "--detailed", "--output-format=json")
	if err != nil {
		if st.Error == "" {
			st.Error = "rauc status: " + err.Error()
		}
		return st
	}
	if err := parseRAUCStatus(out, &st); err != nil && st.Error == "" {
		st.Error = err.Error()
	}
	return st
}

// parseRAUCStatus reads `rauc status --detailed --output-format=json` (RAUC 1.13): slots is a
// list of one-key objects; only the parent slots (rootfs.N) are reported.
func parseRAUCStatus(b []byte, st *Status) error {
	var raw struct {
		Compatible  string                       `json:"compatible"`
		Booted      string                       `json:"booted"`
		BootPrimary string                       `json:"boot_primary"`
		Slots       []map[string]json.RawMessage `json:"slots"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return fmt.Errorf("rauc status: %w", err)
	}
	st.Compatible = raw.Compatible
	if raw.Booted != "" {
		st.Booted = raw.Booted
	}
	for _, one := range raw.Slots {
		for name, v := range one {
			var s struct {
				Class      string  `json:"class"`
				Bootname   string  `json:"bootname"`
				State      string  `json:"state"`
				BootStatus string  `json:"boot_status"`
				Parent     *string `json:"parent"`
				SlotStatus struct {
					Bundle struct {
						Version string `json:"version"`
					} `json:"bundle"`
					Installed struct {
						Timestamp string `json:"timestamp"`
					} `json:"installed"`
				} `json:"slot_status"`
			}
			if err := json.Unmarshal(v, &s); err != nil {
				return fmt.Errorf("rauc status: slot %s: %w", name, err)
			}
			if s.Parent != nil || s.Bootname == "" {
				continue
			}
			if name == raw.BootPrimary {
				st.Primary = s.Bootname
			}
			st.Slots = append(st.Slots, Slot{Name: name, Bootname: s.Bootname, State: s.State, BootStatus: s.BootStatus,
				Version: s.SlotStatus.Bundle.Version, InstalledAt: s.SlotStatus.Installed.Timestamp})
		}
	}
	return nil
}

// Install writes an uploaded bundle to the spool, checks it with `rauc info` and starts
// `rauc install` in the background; Status follows it. The upload is read before anything else
// happens, so a broken connection installs nothing.
func (m *Manager) Install(ctx context.Context, body io.Reader) (string, error) {
	if !m.Available() {
		return "", ErrUnavailable
	}
	m.mu.Lock()
	if m.installing {
		m.mu.Unlock()
		return "", ErrBusy
	}
	m.installing, m.started, m.lastErr, m.version = true, m.now(), "", ""
	m.mu.Unlock()
	fail := func(err error) (string, error) {
		m.mu.Lock()
		m.installing, m.lastErr = false, err.Error()
		m.mu.Unlock()
		return "", err
	}
	if err := os.MkdirAll(m.Spool, 0o700); err != nil {
		return fail(err)
	}
	file := filepath.Join(m.Spool, "update.raucb")
	f, err := os.OpenFile(file, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return fail(err)
	}
	_, err = io.Copy(f, body)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(file)
		return fail(fmt.Errorf("upload: %w", err))
	}
	// The signature, compatible string and format, before the slot is touched; on an encrypted
	// appliance also that the release can open the data partition (ADR-0131 §7).
	info, err := InspectBundle(ctx, m.Exec, m.cmd(), file, m.Encrypted != nil && m.Encrypted())
	if err != nil {
		_ = os.Remove(file)
		return fail(err)
	}
	m.mu.Lock()
	m.version = info.Version
	m.mu.Unlock()
	m.log().Info("GencoreOS update uploaded; installing into the other slot", "version", info.Version)
	go m.install(file, info.Version)
	return info.Version, nil
}

func (m *Manager) install(file, version string) {
	defer os.Remove(file)
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	out, err := runner.Or(m.Exec).CombinedOutput(ctx, m.cmd(), "install", file)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.installing = false
	if err != nil {
		m.lastErr = "rauc install: " + lastLine(out, err)
		m.log().Error("GencoreOS update failed", "version", version, "err", m.lastErr)
		return
	}
	if err := Record(m.Pending, version, m.cmdline(), m.bootID(), m.now()); err != nil {
		m.log().Error("GencoreOS update installed, but its record for the reboot was not written", "err", err)
	}
	m.rebootDue = true
	m.log().Info("GencoreOS update installed; it starts with the next reboot", "version", version)
}

// RebootNow restarts into the installed update.
func (m *Manager) RebootNow(ctx context.Context) error {
	m.mu.Lock()
	due, busy := m.rebootDue, m.installing
	m.mu.Unlock()
	switch {
	case busy:
		return ErrBusy
	case !due:
		return ErrNoReboot
	}
	if m.Reboot == nil {
		return errors.New("no reboot command")
	}
	return m.Reboot(ctx)
}

func (m *Manager) log() *slog.Logger {
	if m.Log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return m.Log
}

func raucError(err error) string {
	var ee *exec.ExitError
	if errors.As(err, &ee) && len(ee.Stderr) > 0 {
		return lastLine(ee.Stderr, err)
	}
	// Through privd, the error's message is rauc's standard error.
	return lastLine([]byte(err.Error()), err)
}

func lastLine(out []byte, err error) string {
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if l := strings.TrimSpace(lines[len(lines)-1]); l != "" {
		return l
	}
	return err.Error()
}
