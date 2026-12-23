package api

import (
	"errors"
	"net/http"
	"time"
)

// PPPoEServerStatus is the live state of the PPPoE server (DP-17, ADR-0092).
type PPPoEServerStatus struct {
	// State: running (configured and enabled), disabled or off (not configured).
	State    string               `json:"state" jsonschema:"enum=running,enum=disabled,enum=off"`
	Sessions []PPPoEServerSession `json:"sessions"`
	// Errors are session reports the agent could not read, by ppp interface.
	Errors map[string]string `json:"errors,omitempty"`
}

// PPPoEServerSession is one subscriber's session.
type PPPoEServerSession struct {
	// Interface is pppd's interface (ppp0, ...): what disconnect takes.
	Interface string    `json:"interface"`
	User      string    `json:"user"`
	MAC       string    `json:"mac"`
	Address   string    `json:"address"`
	Profile   string    `json:"profile"`
	SessionID uint16    `json:"session_id"`
	Since     time.Time `json:"since"`
}

// PPPoEServerControl is the PPPoE server's live side.
type PPPoEServerControl interface {
	Status() PPPoEServerStatus
	// Disconnect ends the session on a ppp interface; ErrNoPPPoESession when there is none.
	Disconnect(iface string) error
}

// ErrNoPPPoESession is what PPPoEServerControl.Disconnect returns for an unknown session.
var ErrNoPPPoESession = errors.New("no such PPPoE session")

func (s *Server) handlePPPoEServer(_ http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	if s.opts.PPPoEServer == nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "the data plane is not managed by this agent")
	}
	st := s.opts.PPPoEServer.Status()
	if st.Sessions == nil {
		st.Sessions = []PPPoEServerSession{}
	}
	return st, nil
}

func (s *Server) handlePPPoEServerDisconnect(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	if s.opts.PPPoEServer == nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "the data plane is not managed by this agent")
	}
	iface := r.PathValue("interface")
	auditDetail(r, "interface", iface)
	if err := s.opts.PPPoEServer.Disconnect(iface); err != nil {
		if errors.Is(err, ErrNoPPPoESession) {
			return nil, errf(http.StatusNotFound, "pppoe.no_session", "no PPPoE session on %s", iface)
		}
		return nil, errf(http.StatusConflict, "pppoe.disconnect", "%s", err.Error())
	}
	return nil, nil
}
