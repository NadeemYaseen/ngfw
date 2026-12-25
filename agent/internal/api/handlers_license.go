package api

import (
	"errors"
	"net/http"

	"github.com/gencore/ngfw/agent/internal/licensing"
	"github.com/gencore/ngfw/pkg/license"
)

// LicenseSource is the appliance's licence (DOC-04, ADR-0132); *licensing.Manager implements it.
type LicenseSource interface {
	Status() licensing.Status
	Install(data []byte) (*license.License, error)
	RemoveLocal() error
}

// LicenseInstallRequest carries a licence file as issued by Gencore.
type LicenseInstallRequest struct {
	// License is the content of the .lic file (JSON text).
	License string `json:"license" jsonschema:"required,minLength=2,maxLength=65536"`
}

func (s *Server) needLicense() error {
	if s.opts.License == nil {
		return errf(http.StatusServiceUnavailable, "license.unavailable", "licence management is not available on this agent")
	}
	return nil
}

func (s *Server) handleLicense(_ http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	if err := s.needLicense(); err != nil {
		return nil, err
	}
	return s.opts.License.Status(), nil
}

func (s *Server) handleInstallLicense(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	if err := s.needLicense(); err != nil {
		return nil, err
	}
	var in LicenseInstallRequest
	if err := decodeJSON(r, &in, false); err != nil {
		return nil, err
	}
	l, err := s.opts.License.Install([]byte(in.License))
	if err != nil {
		code := "license.invalid"
		switch {
		case errors.Is(err, license.ErrSignature), errors.Is(err, license.ErrUnknownKey):
			code = "license.signature"
		case errors.Is(err, license.ErrFormat):
			code = "license.format"
		}
		return nil, errf(http.StatusUnprocessableEntity, code, "%v", err)
	}
	auditDetail(r, "license_id", l.ID)
	auditDetail(r, "expires_at", l.ExpiresAt)
	return s.opts.License.Status(), nil
}

func (s *Server) handleRemoveLicense(_ http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	if err := s.needLicense(); err != nil {
		return nil, err
	}
	if err := s.opts.License.RemoveLocal(); err != nil {
		if errors.Is(err, licensing.ErrNoLocal) {
			return nil, errf(http.StatusNotFound, "license.none", "no licence is installed locally")
		}
		return nil, err
	}
	return s.opts.License.Status(), nil
}
