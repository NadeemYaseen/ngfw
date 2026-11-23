package api

import (
	"errors"
	"net/http"

	"github.com/gencore/ngfw/agent/internal/central"
	"github.com/gencore/ngfw/pkg/enroll"
)

// CentralLink is the device channel as the API sees it; *central.Client implements it.
type CentralLink interface {
	Status() central.LinkStatus
	SetOverride(on bool, by, reason string) (*enroll.LocalOverride, error)
}

// CentralInfo is the appliance's link to Gencore Central (AGT-07).
type CentralInfo struct {
	Enrolled bool                `json:"enrolled"`
	Link     *central.LinkStatus `json:"link,omitempty"`
}

// OverrideRequest turns the local override on or off (ADR-0023).
type OverrideRequest struct {
	Enabled bool   `json:"enabled" jsonschema:"required"`
	Reason  string `json:"reason,omitempty" jsonschema:"maxLength=256,description=Shown in Central next to the device"`
}

func (s *Server) handleCentral(_ http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	if s.opts.Central == nil {
		return CentralInfo{}, nil
	}
	st := s.opts.Central.Status()
	return CentralInfo{Enrolled: true, Link: &st}, nil
}

func (s *Server) handleSetOverride(_ http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	if s.opts.Central == nil {
		return nil, errf(http.StatusConflict, "central.not_enrolled", "this appliance is not enrolled in Gencore Central")
	}
	var in OverrideRequest
	if err := decodeJSON(r, &in, false); err != nil {
		return nil, err
	}
	if _, err := s.opts.Central.SetOverride(in.Enabled, p.User, in.Reason); err != nil {
		if errors.Is(err, central.ErrOverrideReason) {
			return nil, errf(http.StatusUnprocessableEntity, "request.invalid", "%v", err)
		}
		return nil, err
	}
	st := s.opts.Central.Status()
	return CentralInfo{Enrolled: true, Link: &st}, nil
}
