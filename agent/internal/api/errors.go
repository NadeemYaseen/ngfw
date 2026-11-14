package api

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/gencore/ngfw/agent/internal/auth"
	"github.com/gencore/ngfw/agent/internal/backup"
	"github.com/gencore/ngfw/agent/internal/configstore"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// Error is the API error body (RFC 9457 problem details, media type application/problem+json).
type Error struct {
	Type      string               `json:"type"`                 // always "about:blank"; codes carry the semantics
	Title     string               `json:"title"`                // HTTP status text
	Status    int                  `json:"status"`               //
	Code      string               `json:"code,omitempty"`       // stable machine code, e.g. auth.invalid_credentials
	Detail    string               `json:"detail,omitempty"`     // human readable
	Instance  string               `json:"instance,omitempty"`   // request path
	RequestID string               `json:"request_id,omitempty"` //
	Problems  appconfig.Problems   `json:"problems,omitempty"`   // validation findings (422)
	Version   *configstore.Version `json:"version,omitempty"`    // the failed version for apply errors
}

func (e *Error) Error() string {
	if e.Detail != "" {
		return fmt.Sprintf("%d %s: %s", e.Status, e.Code, e.Detail)
	}
	return fmt.Sprintf("%d %s", e.Status, e.Code)
}

// errf builds an Error.
func errf(status int, code, format string, args ...any) *Error {
	return &Error{Type: "about:blank", Title: http.StatusText(status), Status: status, Code: code, Detail: fmt.Sprintf(format, args...)}
}

// toError converts any error into an API error with a sensible status.
func toError(err error) *Error {
	var e *Error
	if errors.As(err, &e) {
		return e
	}
	var ce *configstore.CommitError
	if errors.As(err, &ce) {
		out := errf(http.StatusUnprocessableEntity, "config.invalid", "the configuration has %d validation error(s)", len(ce.Problems.Errors()))
		out.Problems = ce.Problems
		return out
	}
	var ae *configstore.ApplyError
	if errors.As(err, &ae) {
		code := "config.apply_failed"
		if ae.RollbackErr != nil {
			code = "config.apply_failed_degraded"
		}
		out := errf(http.StatusInternalServerError, code, "%s", ae.Error())
		return out
	}
	switch {
	case errors.Is(err, configstore.ErrNoCandidate):
		return errf(http.StatusNotFound, "config.no_candidate", "there is no candidate configuration")
	case errors.Is(err, configstore.ErrConfirmPending):
		return errf(http.StatusConflict, "config.confirm_pending", "a commit is awaiting confirmation; confirm it or wait for the automatic revert")
	case errors.Is(err, configstore.ErrNoPendingConfirm):
		return errf(http.StatusConflict, "config.no_pending_confirm", "no commit is awaiting confirmation")
	case errors.Is(err, configstore.ErrNotFound):
		return errf(http.StatusNotFound, "config.version_not_found", "configuration version not found")
	case errors.Is(err, configstore.ErrSchemaTooNew):
		return errf(http.StatusUnprocessableEntity, "config.schema_too_new", "%s", err.Error())
	case errors.Is(err, configstore.ErrClosed):
		return errf(http.StatusServiceUnavailable, "config.store_closed", "the configuration store is shutting down")
	case errors.Is(err, configstore.ErrReadOnly):
		return errf(http.StatusServiceUnavailable, "config.store_read_only", "the configuration store is read-only")
	case errors.Is(err, configstore.ErrSnapshotExists):
		return errf(http.StatusConflict, "config.snapshot_exists", "a snapshot with that name already exists")
	case errors.Is(err, configstore.ErrSnapshotNotFound):
		return errf(http.StatusNotFound, "config.snapshot_not_found", "snapshot not found")
	case errors.Is(err, backup.ErrPassphraseRequired):
		return errf(http.StatusBadRequest, "backup.passphrase_required", "the bundle is encrypted; send the passphrase in %s", BackupPassphraseHeader)
	case errors.Is(err, backup.ErrBadPassphrase):
		return errf(http.StatusBadRequest, "backup.bad_passphrase", "wrong passphrase or corrupted bundle")
	case errors.Is(err, backup.ErrBadFormat), errors.Is(err, backup.ErrChecksum):
		return errf(http.StatusUnprocessableEntity, "backup.bad_bundle", "%s", err.Error())
	case errors.Is(err, backup.ErrSecretsNeedPassphrase), errors.Is(err, backup.ErrWeakPassphrase):
		return errf(http.StatusBadRequest, "backup.passphrase", "%s", strings.TrimPrefix(err.Error(), "backup: "))
	case errors.Is(err, auth.ErrWeakPassword):
		return errf(http.StatusUnprocessableEntity, "auth.weak_password", "%s", strings.TrimPrefix(err.Error(), "auth: "))
	case errors.Is(err, auth.ErrKeyExists):
		return errf(http.StatusConflict, "auth.api_key_exists", "an API key with that name already exists")
	case errors.Is(err, auth.ErrKeyNotFound):
		return errf(http.StatusNotFound, "auth.api_key_not_found", "API key not found")
	case errors.Is(err, auth.ErrTooManyKeys):
		return errf(http.StatusConflict, "auth.too_many_api_keys", "the maximum number of API keys is reached")
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "invalid JSON patch"):
		return errf(http.StatusBadRequest, "config.bad_patch", "%s", msg)
	case strings.Contains(msg, "apply JSON patch"):
		return errf(http.StatusUnprocessableEntity, "config.patch_failed", "%s", msg)
	case strings.HasPrefix(msg, "configstore: ") && (strings.Contains(msg, "decode") || strings.Contains(msg, "schema_version") || strings.Contains(msg, "unknown field") || strings.Contains(msg, "invalid character") || strings.Contains(msg, "migrat")):
		return errf(http.StatusUnprocessableEntity, "config.bad_document", "%s", msg)
	}
	return errf(http.StatusInternalServerError, "internal", "%s", msg)
}
