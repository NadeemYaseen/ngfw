package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/gencore/ngfw/agent/internal/bootsec"
)

// BootSecuritySource is the appliance's boot security (OS-10, ADR-0131); bootsec.Reader
// implements it.
type BootSecuritySource interface {
	Status() bootsec.Status
	RecoveryKey() (string, error)
	ConfirmRecoveryKey() error
	UpdateESP(ctx context.Context) (string, error)
}

// RecoveryKeyInfo is the data partition's recovery key, shown once to an administrator.
type RecoveryKeyInfo struct {
	Key string `json:"key" jsonschema:"description=The systemd recovery key (eight groups of eight letters). Typed at the console when the TPM refuses to release the data partition's key."`
}

// ESPUpdateResult is what replacing the ESP's boot loaders did.
type ESPUpdateResult struct {
	Output string `json:"output"`
}

func (s *Server) bootSecurity() BootSecuritySource {
	if s.opts.BootSecurity != nil {
		return s.opts.BootSecurity
	}
	return bootsec.Reader{}
}

func (s *Server) handleBootSecurity(_ http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	return s.bootSecurity().Status(), nil
}

func (s *Server) handleRecoveryKey(_ http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	k, err := s.bootSecurity().RecoveryKey()
	switch {
	case errors.Is(err, bootsec.ErrNoRecoveryKey):
		return nil, errf(http.StatusNotFound, "boot_security.no_recovery_key", "%v", err)
	case err != nil:
		return nil, errf(http.StatusInternalServerError, "boot_security.recovery_key", "%v", err)
	}
	return RecoveryKeyInfo{Key: k}, nil
}

func (s *Server) handleRecoveryKeyConfirm(_ http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	err := s.bootSecurity().ConfirmRecoveryKey()
	switch {
	case errors.Is(err, bootsec.ErrNoRecoveryKey):
		return nil, errf(http.StatusNotFound, "boot_security.no_recovery_key", "%v", err)
	case err != nil:
		return nil, errf(http.StatusInternalServerError, "boot_security.recovery_key", "%v", err)
	}
	return nil, nil
}

func (s *Server) handleESPUpdate(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	out, err := s.bootSecurity().UpdateESP(r.Context())
	switch {
	case errors.Is(err, bootsec.ErrNotImage):
		return nil, errf(http.StatusConflict, "boot_security.not_image", "%v", err)
	case err != nil:
		return nil, errf(http.StatusInternalServerError, "boot_security.esp", "%v", err)
	}
	return ESPUpdateResult{Output: out}, nil
}
