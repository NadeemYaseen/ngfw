package api

import (
	"context"
	"net/http"
	"time"
)

// TLSInspectionControl manages the TLS inspection CA (DPI-10, ADR-0181 §4).
type TLSInspectionControl interface {
	// CA returns the inspection CA's certificate, making the CA on first use.
	CA() (TLSInspectionCA, error)
	// Import replaces the CA with an enterprise sub-CA and re-renders the proxy.
	Import(ctx context.Context, certPEM, keyPEM string) (TLSInspectionCA, error)
	// Renew makes a new CA and re-renders the proxy: clients must install the new certificate.
	Renew(ctx context.Context) (TLSInspectionCA, error)
}

// TLSInspectionCA is the certificate clients install to trust the inspection proxy. The key
// never leaves the appliance.
type TLSInspectionCA struct {
	PEM     string    `json:"pem"`
	Subject string    `json:"subject"`
	SHA256  string    `json:"sha256" jsonschema:"description=Fingerprint of the certificate (hex), to check on clients"`
	Expires time.Time `json:"expires"`
}

// TLSCAImport is an enterprise sub-CA with its key (PEM).
type TLSCAImport struct {
	CertPEM string `json:"cert_pem" jsonschema:"required"`
	KeyPEM  string `json:"key_pem" jsonschema:"required"`
}

func (s *Server) tlsControl() (TLSInspectionControl, error) {
	if s.opts.TLSInspection == nil {
		return nil, errf(http.StatusServiceUnavailable, "dataplane.unavailable", "TLS inspection is not managed by this agent")
	}
	return s.opts.TLSInspection, nil
}

func (s *Server) handleTLSCA(_ http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	c, err := s.tlsControl()
	if err != nil {
		return nil, err
	}
	ca, err := c.CA()
	if err != nil {
		return nil, errf(http.StatusServiceUnavailable, "tls.ca_unavailable", "%s", err.Error())
	}
	return ca, nil
}

func (s *Server) handleTLSCAImport(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	c, err := s.tlsControl()
	if err != nil {
		return nil, err
	}
	var req TLSCAImport
	if err := decodeJSON(r, &req, false); err != nil {
		return nil, err
	}
	if len(req.CertPEM) > 64<<10 || len(req.KeyPEM) > 64<<10 {
		return nil, errf(http.StatusBadRequest, "tls.ca_invalid", "certificate or key too large")
	}
	ca, err := c.Import(r.Context(), req.CertPEM, req.KeyPEM)
	if err != nil {
		return nil, errf(http.StatusBadRequest, "tls.ca_invalid", "%s", err.Error())
	}
	auditDetail(r, "sha256", ca.SHA256)
	return ca, nil
}

func (s *Server) handleTLSCARenew(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	c, err := s.tlsControl()
	if err != nil {
		return nil, err
	}
	ca, err := c.Renew(r.Context())
	if err != nil {
		return nil, errf(http.StatusConflict, "tls.ca_renew", "%s", err.Error())
	}
	auditDetail(r, "sha256", ca.SHA256)
	return ca, nil
}
