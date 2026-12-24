package api

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"
)

// OpenVPNControl is the agent's OpenVPN server (DP-20, ADR-0113).
type OpenVPNControl interface {
	Status() OpenVPNStatus
	// Profile is the client profile (.ovpn) and its file name.
	Profile() ([]byte, string, error)
	Disconnect(ctx context.Context, cid uint64) error
}

// ErrOpenVPNOff means no OpenVPN server is configured.
var ErrOpenVPNOff = errors.New("no OpenVPN server is configured (vpn.openvpn)")

// OpenVPNStatus is the OpenVPN server's live state.
type OpenVPNStatus struct {
	Configured bool `json:"configured" jsonschema:"description=vpn.openvpn is configured and enabled in the running configuration"`
	// Running: the agent is connected to the server's management interface.
	Running bool            `json:"running" jsonschema:"description=The agent is connected to the server: it decides logins"`
	Clients []OpenVPNClient `json:"clients"`
}

// OpenVPNClient is one connected client.
type OpenVPNClient struct {
	ID       uint64    `json:"id" jsonschema:"description=OpenVPN's client id (for disconnect)"`
	User     string    `json:"user"`
	Address  string    `json:"address" jsonschema:"description=The client's public address and port"`
	Virtual  string    `json:"virtual,omitempty" jsonschema:"description=Its address in the pool"`
	BytesIn  uint64    `json:"bytes_in"`
	BytesOut uint64    `json:"bytes_out"`
	Since    time.Time `json:"since"`
	Cipher   string    `json:"cipher,omitempty"`
}

func (s *Server) handleOpenVPN(_ http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	if s.opts.OpenVPN == nil {
		return OpenVPNStatus{Clients: []OpenVPNClient{}}, nil
	}
	st := s.opts.OpenVPN.Status()
	if st.Clients == nil {
		st.Clients = []OpenVPNClient{}
	}
	return st, nil
}

func (s *Server) handleOpenVPNProfile(w http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	if s.opts.OpenVPN == nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "OpenVPN is not managed by this agent")
	}
	body, name, err := s.opts.OpenVPN.Profile()
	switch {
	case errors.Is(err, ErrOpenVPNOff):
		return nil, errf(http.StatusConflict, "vpn.openvpn_off", "%s", err.Error())
	case err != nil:
		return nil, errf(http.StatusServiceUnavailable, "vpn.openvpn_profile", "%s", err.Error())
	}
	w.Header().Set("Content-Type", "application/x-openvpn-profile")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
	return responded, nil
}

func (s *Server) handleOpenVPNDisconnect(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	if s.opts.OpenVPN == nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "OpenVPN is not managed by this agent")
	}
	id, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil {
		return nil, errf(http.StatusBadRequest, "request.bad_id", "the client id is a number")
	}
	auditDetail(r, "client", r.PathValue("id"))
	if err := s.opts.OpenVPN.Disconnect(r.Context(), id); err != nil {
		return nil, errf(http.StatusConflict, "vpn.disconnect", "%s", err.Error())
	}
	return nil, nil
}
