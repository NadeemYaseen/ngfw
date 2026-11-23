package central

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gencore/ngfw/pkg/enroll"
)

// fileOverride holds the local override (ADR-0023). It is device-local state, never part of the
// configuration document, so Central cannot turn it off.
const fileOverride = "local-override.json"

type overrideFile struct {
	Enabled bool `json:"enabled"`
	enroll.LocalOverride
}

func (c *Client) loadOverride() error {
	b, err := os.ReadFile(filepath.Join(c.dir, fileOverride))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var f overrideFile
	if err := json.Unmarshal(b, &f); err != nil {
		return fmt.Errorf("central: %s: %w", fileOverride, err)
	}
	if f.Enabled {
		o := f.LocalOverride
		c.override = &o
	}
	return nil
}

func (c *Client) overrideLocked() *enroll.LocalOverride {
	if c.override == nil {
		return nil
	}
	o := *c.override
	return &o
}

// Override returns the local override, or nil when it is off.
func (c *Client) Override() *enroll.LocalOverride {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.overrideLocked()
}

// ErrOverrideReason means the reason is too long or not text.
var ErrOverrideReason = errors.New("central: reason must be at most 256 characters of text")

// SetOverride turns the local override on or off and persists it before returning. Turning it on
// again keeps the original start time and updates the reason.
func (c *Client) SetOverride(on bool, by, reason string) (*enroll.LocalOverride, error) {
	reason = strings.TrimSpace(reason)
	if !utf8.ValidString(reason) || utf8.RuneCountInString(reason) > 256 || strings.ContainsAny(reason, "\x00\r\n") {
		return nil, ErrOverrideReason
	}
	if len(by) > 64 {
		by = by[:64]
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var next *enroll.LocalOverride
	if on {
		o := enroll.LocalOverride{Since: time.Now().UTC().Truncate(time.Second), By: by, Reason: reason}
		if c.override != nil {
			o.Since = c.override.Since
		}
		next = &o
	}
	f := overrideFile{Enabled: next != nil}
	if next != nil {
		f.LocalOverride = *next
	}
	b, _ := json.MarshalIndent(f, "", "  ")
	if err := writeAtomic(filepath.Join(c.dir, fileOverride), b, 0o600); err != nil {
		return nil, err
	}
	prev := c.override != nil
	c.override = next
	switch {
	case on && !prev:
		c.log.Warn("local override on: Central configuration and updates are not applied", "by", by, "reason", reason)
	case !on && prev:
		c.log.Warn("local override off: Central configuration and updates apply from the next heartbeat", "by", by)
	}
	return c.overrideLocked(), nil
}

// LinkStatus describes the device channel for the local management API.
type LinkStatus struct {
	CentralURL   string    `json:"central_url"`
	DeviceID     string    `json:"device_id"`
	CertNotAfter time.Time `json:"cert_not_after"`
	// LastContact is the last successful heartbeat (zero before the first).
	LastContact time.Time `json:"last_contact"`
	LastError   string    `json:"last_error,omitempty"`
	// Central configuration versions (ADR-0018).
	AppliedVersion int                   `json:"applied_version"`
	PendingVersion int                   `json:"pending_version,omitempty" jsonschema:"description=Committed provisionally; confirmed after the next heartbeat"`
	FailedVersion  int                   `json:"failed_version,omitempty"`
	LocalOverride  *enroll.LocalOverride `json:"local_override"`
}

// Status reports the device channel state.
func (c *Client) Status() LinkStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := LinkStatus{CentralURL: c.st.URL, DeviceID: c.st.DeviceID, LastContact: c.lastContact,
		AppliedVersion: c.cfgState.AppliedVersion, PendingVersion: c.cfgState.PendingVersion, FailedVersion: c.cfgState.FailedVersion,
		LocalOverride: c.overrideLocked()}
	if c.leaf != nil {
		st.CertNotAfter = c.leaf.NotAfter.UTC()
	}
	if c.lastHBErr != nil {
		st.LastError = c.lastHBErr.Error()
	}
	return st
}
