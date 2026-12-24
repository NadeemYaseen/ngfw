package api

import (
	"errors"
	"net/http"
	"time"

	"github.com/gencore/ngfw/agent/internal/access"
)

// AccessSource is network access control's runtime state (FW-15, ADR-0112).
type AccessSource interface {
	// Devices are the devices in the controlled networks, and approved ones not seen now.
	Devices() []access.AccessDevice
	Sessions() []access.PortalSession
	Approve(mac, name, by string, expires time.Time) (access.DeviceApproval, error)
	Revoke(mac string) error
	Logout(id string) error
}

// AccessStatus is GET /api/v1/access.
type AccessStatus struct {
	Enabled  bool                   `json:"enabled" jsonschema:"description=identity.access_control is configured"`
	Mode     string                 `json:"mode,omitempty"`
	Devices  []access.AccessDevice  `json:"devices"`
	Sessions []access.PortalSession `json:"sessions"`
}

// AccessApproveRequest is POST /api/v1/access/devices/{mac}/approve.
type AccessApproveRequest struct {
	Name string `json:"name,omitempty" jsonschema:"maxLength=64,description=A name for the device"`
	// Hours limits the approval (0: until revoked).
	Hours int `json:"hours,omitempty" jsonschema:"minimum=0,maximum=8760,description=Approval lifetime in hours; 0 = until revoked"`
}

func (s *Server) accessSource() (AccessSource, error) {
	if s.opts.Access == nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "network access control is not managed by this agent")
	}
	return s.opts.Access, nil
}

func (s *Server) handleAccess(_ http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	src, err := s.accessSource()
	if err != nil {
		return nil, err
	}
	st := AccessStatus{Devices: src.Devices(), Sessions: src.Sessions()}
	if cfg, _ := s.opts.Store.Running(); cfg != nil && cfg.Identity != nil && cfg.Identity.AccessControl != nil {
		st.Enabled, st.Mode = true, cfg.Identity.AccessControl.AccessMode()
	}
	if st.Devices == nil {
		st.Devices = []access.AccessDevice{}
	}
	if st.Sessions == nil {
		st.Sessions = []access.PortalSession{}
	}
	return st, nil
}

func (s *Server) handleAccessApprove(_ http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	src, err := s.accessSource()
	if err != nil {
		return nil, err
	}
	var req AccessApproveRequest
	if err := decodeJSON(r, &req, true); err != nil {
		return nil, err
	}
	mac := r.PathValue("mac")
	auditDetail(r, "mac", mac)
	if len(req.Name) > 64 {
		return nil, errf(http.StatusBadRequest, "access.name", "name is longer than 64 characters")
	}
	if req.Hours < 0 || req.Hours > 8760 {
		return nil, errf(http.StatusBadRequest, "access.hours", "hours must be 0..8760")
	}
	var until time.Time
	if req.Hours > 0 {
		until = time.Now().Add(time.Duration(req.Hours) * time.Hour)
	}
	a, err := src.Approve(mac, req.Name, p.User, until)
	if errors.Is(err, access.ErrBadMAC) {
		return nil, errf(http.StatusBadRequest, "access.mac", "%q is not a unicast MAC address", mac)
	}
	if err != nil {
		return nil, errf(http.StatusInternalServerError, "access.save", "%s", err.Error())
	}
	return a, nil
}

func (s *Server) handleAccessRevoke(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	src, err := s.accessSource()
	if err != nil {
		return nil, err
	}
	mac := r.PathValue("mac")
	auditDetail(r, "mac", mac)
	switch err := src.Revoke(mac); {
	case errors.Is(err, access.ErrBadMAC):
		return nil, errf(http.StatusBadRequest, "access.mac", "%q is not a unicast MAC address", mac)
	case errors.Is(err, access.ErrNotFound):
		return nil, errf(http.StatusNotFound, "access.not_found", "device %s is neither approved nor logged in", mac)
	case err != nil:
		return nil, errf(http.StatusInternalServerError, "access.save", "%s", err.Error())
	}
	return nil, nil
}

func (s *Server) handleAccessLogout(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	src, err := s.accessSource()
	if err != nil {
		return nil, err
	}
	id := r.PathValue("id")
	auditDetail(r, "session", id)
	if err := src.Logout(id); errors.Is(err, access.ErrNotFound) {
		return nil, errf(http.StatusNotFound, "access.not_found", "no portal session %s", id)
	} else if err != nil {
		return nil, errf(http.StatusInternalServerError, "access.save", "%s", err.Error())
	}
	return nil, nil
}
