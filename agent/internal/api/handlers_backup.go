package api

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gencore/ngfw/agent/internal/auth"
	"github.com/gencore/ngfw/agent/internal/backup"
	"github.com/gencore/ngfw/agent/internal/configstore"
	"github.com/gencore/ngfw/agent/internal/version"
)

// BackupPassphraseHeader carries the passphrase for restore/inspect of encrypted bundles.
const BackupPassphraseHeader = "X-Backup-Passphrase"

// BackupRequest describes a backup bundle to download.
type BackupRequest struct {
	IncludeSecrets bool   `json:"include_secrets,omitempty" jsonschema:"description=Include secrets (password hashes, PSKs) and API keys; requires passphrase and password (interactive re-authentication)"`
	IncludeHistory bool   `json:"include_history,omitempty" jsonschema:"description=Include every stored version, not only the running document"`
	Passphrase     string `json:"passphrase,omitempty" jsonschema:"description=Encrypts the bundle (AES-256-GCM, Argon2id); at least 12 characters; mandatory with include_secrets"`
	Password       string `json:"password,omitempty" jsonschema:"description=The caller's current password; required with include_secrets"`
}

// RestoreResponse is the result of a restore.
type RestoreResponse struct {
	Manifest backup.Manifest `json:"manifest"`
	Result   backup.Result   `json:"result"`
}

// FactoryResetRequest confirms a factory reset.
type FactoryResetRequest struct {
	Password string `json:"password" jsonschema:"required,description=The caller's current password"`
	Confirm  string `json:"confirm" jsonschema:"required,enum=RESET,description=Must be the literal string RESET"`
	Message  string `json:"message,omitempty" jsonschema:"maxLength=200"`
}

// FactoryResetResponse reports what was wiped.
type FactoryResetResponse struct {
	Version         configstore.Version `json:"version"`
	SecretsDeleted  int                 `json:"secrets_deleted"`
	APIKeysDeleted  int                 `json:"api_keys_deleted"`
	SessionsRevoked int                 `json:"sessions_revoked"`
	SetupRequired   bool                `json:"setup_required"`
}

// SnapshotCreateRequest names the running version.
type SnapshotCreateRequest struct {
	Name string `json:"name" jsonschema:"required,pattern=^[A-Za-z0-9][A-Za-z0-9._-]{0\\,63}$"`
	Note string `json:"note,omitempty" jsonschema:"maxLength=500"`
}

// SnapshotList lists snapshots.
type SnapshotList struct {
	Snapshots []configstore.Snapshot `json:"snapshots"`
}

// reauth verifies the caller's current password (interactive sessions only).
func (s *Server) reauth(p *Principal, password string) error {
	if p.Method != methodSession {
		return errf(http.StatusForbidden, "auth.session_required", "this operation requires an interactive login, not an API key")
	}
	u, ok := s.view().users[p.User]
	if !ok {
		return errf(http.StatusUnauthorized, "auth.session_invalid", "user no longer exists")
	}
	hash, set, err := s.credential(u)
	if err != nil {
		return err
	}
	valid := false
	if set && password != "" {
		valid, err = auth.VerifyPassword(hash, password)
		if err != nil {
			return err
		}
	}
	if !valid {
		return errf(http.StatusForbidden, "auth.reauth_failed", "password confirmation failed")
	}
	return nil
}

func (s *Server) handleBackup(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	var req BackupRequest
	if err := decodeJSON(r, &req, true); err != nil {
		return nil, err
	}
	if req.IncludeSecrets {
		if err := s.reauth(p, req.Password); err != nil {
			return nil, err
		}
	}
	data, m, err := backup.Create(s.opts.Store, s.opts.Secrets, s.opts.APIKeys, backup.CreateOptions{
		IncludeSecrets: req.IncludeSecrets, IncludeHistory: req.IncludeHistory, Passphrase: req.Passphrase,
		Author: p.User, AgentVersion: version.Version, Now: s.opts.Now,
	})
	if err != nil {
		return nil, err
	}
	auditDetail(r, "secrets", m.HasSecrets)
	auditDetail(r, "history", m.HasHistory)
	auditDetail(r, "encrypted", m.Encrypted)
	auditDetail(r, "running", m.Running.N)
	name := fmt.Sprintf("%s-backup-%s.gencore.json", m.Hostname, m.CreatedAt.Format("20060102-150405"))
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
	return responded, nil
}

func (s *Server) readBundle(r *http.Request) ([]byte, error) {
	if err := requireMedia(r, "application/json", "application/octet-stream"); err != nil {
		return nil, err
	}
	data, err := readBody(r)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, errf(http.StatusBadRequest, "request.empty", "a backup bundle is required as the request body")
	}
	return data, nil
}

func (s *Server) handleBackupInspect(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	data, err := s.readBundle(r)
	if err != nil {
		return nil, err
	}
	return backup.Inspect(data)
}

func (s *Server) handleRestore(_ http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	data, err := s.readBundle(r)
	if err != nil {
		return nil, err
	}
	q := r.URL.Query()
	mode := backup.RestoreMode(q.Get("mode"))
	if mode == "" {
		mode = backup.ModeCandidate
	}
	if mode != backup.ModeCandidate && mode != backup.ModeCommit {
		return nil, errf(http.StatusBadRequest, "request.bad_query", "mode must be candidate or commit")
	}
	if mode == backup.ModeCommit && !Allowed(p.Role, PermConfigCommit) {
		return nil, errf(http.StatusForbidden, "auth.forbidden", "role %q lacks permission %q", p.Role, PermConfigCommit)
	}
	restoreSecrets := q.Get("secrets") == "true"
	restoreKeys := q.Get("api_keys") == "true"
	if (restoreSecrets || restoreKeys) && p.Method != methodSession {
		return nil, errf(http.StatusForbidden, "auth.session_required", "restoring secrets or API keys requires an interactive login")
	}
	payload, m, err := backup.Decode(data, r.Header.Get(BackupPassphraseHeader))
	if err != nil {
		return nil, err
	}
	auditDetail(r, "bundle_host", m.Hostname)
	auditDetail(r, "bundle_created", m.CreatedAt)
	auditDetail(r, "mode", string(mode))
	auditDetail(r, "secrets", restoreSecrets && m.HasSecrets)
	res, err := backup.Restore(r.Context(), s.opts.Store, s.opts.Secrets, s.opts.APIKeys, payload, backup.RestoreOptions{
		Mode: mode, RestoreSecrets: restoreSecrets, RestoreAPIKeys: restoreKeys, Author: p.User, Source: "api",
		Message: fmt.Sprintf("restored from backup of %s (%s)", m.Hostname, m.CreatedAt.Format(time.RFC3339)),
	})
	if res.Version != nil {
		auditDetail(r, "version", res.Version.N)
	}
	if err != nil {
		return nil, err
	}
	s.invalidateView()
	return RestoreResponse{Manifest: m, Result: res}, nil
}

func (s *Server) handleFactoryReset(_ http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	var req FactoryResetRequest
	if err := decodeJSON(r, &req, false); err != nil {
		return nil, err
	}
	if req.Confirm != "RESET" {
		return nil, errf(http.StatusBadRequest, "request.confirm", `confirm must be the literal string "RESET"`)
	}
	if len(req.Message) > 200 {
		return nil, errf(http.StatusBadRequest, "request.message_too_long", "message must be at most 200 characters")
	}
	if err := s.reauth(p, req.Password); err != nil {
		return nil, err
	}
	v, err := s.opts.Store.Reset(r.Context(), configstore.CommitOptions{Author: p.User, Source: "api", Message: req.Message})
	if err != nil {
		return nil, err
	}
	out := FactoryResetResponse{Version: v, SetupRequired: true}
	if n, err := s.opts.Secrets.DeleteAll(); err != nil {
		s.log.Error("factory reset: deleting secrets failed", "err", err)
	} else {
		out.SecretsDeleted = n
	}
	if n, err := s.opts.APIKeys.DeleteAll(); err != nil {
		s.log.Error("factory reset: deleting api keys failed", "err", err)
	} else {
		out.APIKeysDeleted = n
	}
	for _, sess := range s.opts.Sessions.List("") {
		out.SessionsRevoked += s.opts.Sessions.RevokeUser(sess.User, "")
	}
	s.invalidateView()
	auditDetail(r, "secrets_deleted", out.SecretsDeleted)
	auditDetail(r, "api_keys_deleted", out.APIKeysDeleted)
	auditDetail(r, "sessions_revoked", out.SessionsRevoked)
	s.log.Warn("factory reset completed", "by", p.User, "src", clientIP(r))
	return out, nil
}

func (s *Server) handleSnapshots(_ http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	list := s.opts.Store.Snapshots()
	if list == nil {
		list = []configstore.Snapshot{}
	}
	return SnapshotList{Snapshots: list}, nil
}

func (s *Server) handleSnapshotCreate(_ http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	var req SnapshotCreateRequest
	if err := decodeJSON(r, &req, false); err != nil {
		return nil, err
	}
	sn, err := s.opts.Store.CreateSnapshot(strings.TrimSpace(req.Name), req.Note, p.User)
	if err != nil {
		if errors.Is(err, configstore.ErrSnapshotExists) || errors.Is(err, configstore.ErrReadOnly) || errors.Is(err, configstore.ErrClosed) {
			return nil, err
		}
		return nil, errf(http.StatusBadRequest, "request.bad_snapshot", "%s", strings.TrimPrefix(err.Error(), "configstore: "))
	}
	auditDetail(r, "name", sn.Name)
	auditDetail(r, "version", sn.Version)
	return sn, nil
}

func (s *Server) handleSnapshotDelete(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	name := r.PathValue("name")
	auditDetail(r, "name", name)
	return nil, s.opts.Store.DeleteSnapshot(name)
}

func (s *Server) handleSnapshotRestore(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	name := r.PathValue("name")
	auditDetail(r, "name", name)
	cfg, err := s.opts.Store.RestoreSnapshot(name)
	if err != nil {
		return nil, err
	}
	return CandidateResponse{Config: cfg, Problems: nonNilProblems(cfg), Base: s.opts.Store.RunningMeta().N}, nil
}
