package api

import (
	"errors"
	"net/http"

	"github.com/gencore/ngfw/agent/internal/updater"
)

// UpdatesInfo is the appliance's software update state (AGT-08, UI-02).
type UpdatesInfo struct {
	Enabled bool `json:"enabled"`
	// Reason says why updates are off (not enrolled, no trusted root, disabled).
	Reason string          `json:"reason,omitempty"`
	Status *updater.Status `json:"status,omitempty"`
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
	return UpdatesInfo{Enabled: true, Status: &st}, nil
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
