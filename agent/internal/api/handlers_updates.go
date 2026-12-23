package api

import (
	"context"
	"errors"
	"io"
	"net/http"

	"github.com/invopop/jsonschema"

	"github.com/gencore/ngfw/agent/internal/osslot"
	"github.com/gencore/ngfw/agent/internal/updater"
)

// UpdatesInfo is the appliance's software update state (AGT-08, UI-02).
type UpdatesInfo struct {
	Enabled bool `json:"enabled"`
	// Reason says why updates are off (not enrolled, no trusted root, disabled).
	Reason string          `json:"reason,omitempty"`
	Status *updater.Status `json:"status,omitempty"`
	// Mirror is the update server's state; absent when Central manages the updates.
	Mirror *updater.MirrorStatus `json:"mirror,omitempty"`
}

// UpdateInstallRequest names an available target (ADR-0085).
type UpdateInstallRequest struct {
	Target string `json:"target" jsonschema:"required,description=A target from mirror.available"`
}

func (s *Server) handleUpdates(_ http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	u := s.opts.Updates
	if u.Source == nil {
		reason := u.Off
		if reason == "" {
			reason = "updates are not available in this build"
		}
		return UpdatesInfo{Reason: reason}, nil
	}
	st := u.Source.Status()
	info := UpdatesInfo{Enabled: true, Status: &st}
	if u.Mirror != nil {
		m := u.Mirror.Status()
		info.Mirror = &m
	}
	return info, nil
}

func (s *Server) mirror() (MirrorSource, error) {
	if s.opts.Updates.Mirror == nil {
		if s.opts.Updates.Source != nil {
			return nil, errf(http.StatusConflict, "updates.central", "Gencore Central manages this appliance's updates")
		}
		return nil, errf(http.StatusConflict, "updates.unavailable", "updates are off on this appliance")
	}
	return s.opts.Updates.Mirror, nil
}

func (s *Server) handleUpdatesCheck(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	m, err := s.mirror()
	if err != nil {
		return nil, err
	}
	st := m.Check(r.Context())
	if st.Server == "" {
		return nil, errf(http.StatusConflict, "updates.no_server", "no update server is set (system.updates.server)")
	}
	return st, nil
}

func (s *Server) handleUpdatesInstall(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	m, err := s.mirror()
	if err != nil {
		return nil, err
	}
	var req UpdateInstallRequest
	if err := decodeJSON(r, &req, false); err != nil {
		return nil, err
	}
	err = m.Install(req.Target)
	switch {
	case errors.Is(err, updater.ErrNotAvailable):
		return nil, errf(http.StatusConflict, "updates.not_available", "%v", err)
	case errors.Is(err, updater.ErrBusy):
		return nil, errf(http.StatusConflict, "updates.busy", "%v", err)
	case err != nil:
		return nil, errf(http.StatusConflict, "updates.unavailable", "%v", err)
	}
	return nil, nil
}

func (s *Server) handleUpdatesReboot(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	if s.opts.Updates.Source == nil {
		return nil, errf(http.StatusConflict, "updates.unavailable", "updates are off on this appliance")
	}
	err := s.opts.Updates.Source.Reboot(r.Context())
	switch {
	case errors.Is(err, updater.ErrNoReboot):
		return nil, errf(http.StatusConflict, "updates.no_reboot", "%v", err)
	case err != nil:
		return nil, errf(http.StatusConflict, "updates.busy", "%v", err)
	}
	return nil, nil
}

// OSSource installs GencoreOS update bundles uploaded by an administrator (ADR-0081 §8);
// *osslot.Manager implements it.
type OSSource interface {
	Status(ctx context.Context) osslot.Status
	Install(ctx context.Context, body io.Reader) (string, error)
	RebootNow(ctx context.Context) error
}

// OSBundle documents the upload: a RAUC bundle (.raucb) as the request body.
type OSBundle struct{}

// JSONSchema implements jsonschema's custom schema hook: raw bytes, not JSON.
func (OSBundle) JSONSchema() *jsonschema.Schema {
	return &jsonschema.Schema{Type: "string", Format: "binary", Description: "a GencoreOS update bundle (gencoreos-<version>.raucb)"}
}

// OSInstallResult names the release being installed.
type OSInstallResult struct {
	Version string `json:"version"`
}

func (s *Server) handleOSStatus(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	if s.opts.OS == nil {
		return osslot.Status{}, nil
	}
	return s.opts.OS.Status(r.Context()), nil
}

func (s *Server) handleOSInstall(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	if s.opts.OS == nil {
		return nil, errf(http.StatusConflict, "os.unavailable", "%v", osslot.ErrUnavailable)
	}
	v, err := s.opts.OS.Install(r.Context(), r.Body)
	var tooBig *http.MaxBytesError
	switch {
	case errors.As(err, &tooBig):
		return nil, errf(http.StatusRequestEntityTooLarge, "os.too_large", "the bundle is larger than %d bytes", tooBig.Limit)
	case errors.Is(err, osslot.ErrUnavailable):
		return nil, errf(http.StatusConflict, "os.unavailable", "%v", err)
	case errors.Is(err, osslot.ErrBusy):
		return nil, errf(http.StatusConflict, "os.busy", "%v", err)
	case err != nil:
		return nil, errf(http.StatusUnprocessableEntity, "os.bundle", "%v", err)
	}
	return OSInstallResult{Version: v}, nil
}

func (s *Server) handleOSReboot(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	if s.opts.OS == nil {
		return nil, errf(http.StatusConflict, "os.unavailable", "%v", osslot.ErrUnavailable)
	}
	err := s.opts.OS.RebootNow(r.Context())
	switch {
	case errors.Is(err, osslot.ErrNoReboot):
		return nil, errf(http.StatusConflict, "os.no_reboot", "%v", err)
	case errors.Is(err, osslot.ErrBusy):
		return nil, errf(http.StatusConflict, "os.busy", "%v", err)
	case err != nil:
		return nil, errf(http.StatusInternalServerError, "os.reboot", "%v", err)
	}
	return nil, nil
}
