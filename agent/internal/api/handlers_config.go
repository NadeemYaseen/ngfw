package api

import (
	"fmt"
	"net/http"
	"time"

	"github.com/gencore/ngfw/agent/internal/configstore"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// ConfigDocument is a stored configuration with its version metadata.
type ConfigDocument struct {
	Version configstore.Version `json:"version"`
	Config  *appconfig.Config   `json:"config"`
}

// CandidateResponse is the candidate after an edit, with semantic validation findings.
type CandidateResponse struct {
	Config   *appconfig.Config  `json:"config"`
	Problems appconfig.Problems `json:"problems"`
	Base     uint64             `json:"base" jsonschema:"description=Running version the candidate was derived from"`
}

// ValidateResponse is the result of semantic validation plus engine dry-runs.
type ValidateResponse struct {
	Valid    bool               `json:"valid"`
	Problems appconfig.Problems `json:"problems"`
}

// CommitRequest describes a commit (or rollback) of the candidate.
type CommitRequest struct {
	Message        string             `json:"message,omitempty" jsonschema:"maxLength=500"`
	ConfirmTimeout appconfig.Duration `json:"confirm_timeout,omitempty" jsonschema:"description=Revert automatically unless confirmed within this duration (e.g. \"5m\"); empty = permanent"`
}

// PendingConfirm describes an unconfirmed commit.
type PendingConfirm struct {
	Version  uint64    `json:"version"`
	Deadline time.Time `json:"deadline"`
}

// ConfigStatus summarises the store.
type ConfigStatus struct {
	Running       configstore.Version `json:"running"`
	HasCandidate  bool                `json:"has_candidate"`
	Pending       *PendingConfirm     `json:"pending,omitempty"`
	Degraded      string              `json:"degraded,omitempty" jsonschema:"description=Set when the last apply failed and the previous configuration could not be restored"`
	SchemaVersion int                 `json:"schema_version"`
	Versions      int                 `json:"versions"`
}

// VersionList is a page of version metadata, newest first.
type VersionList struct {
	Versions []configstore.Version `json:"versions"`
	Total    int                   `json:"total"`
}

const maxConfirmTimeout = 24 * time.Hour

func (s *Server) handleConfigStatus(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	st := s.opts.Store
	_, hasCand := st.Candidate()
	out := ConfigStatus{Running: st.RunningMeta(), HasCandidate: hasCand, SchemaVersion: appconfig.SchemaVersion, Versions: len(st.Versions())}
	if n, deadline, ok := st.Pending(); ok {
		out.Pending = &PendingConfirm{Version: n, Deadline: deadline}
	}
	if err := st.Health(r.Context()); err != nil {
		out.Degraded = err.Error()
	}
	return out, nil
}

func (s *Server) handleConfigRunning(_ http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	cfg, v := s.opts.Store.Running()
	return ConfigDocument{Version: v, Config: cfg}, nil
}

func (s *Server) handleConfigExport(w http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	b, err := s.opts.Store.Export()
	if err != nil {
		return nil, err
	}
	v := s.opts.Store.RunningMeta()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-config-v%d.json"`, s.view().hostname, v.N))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b)
	return responded, nil
}

func (s *Server) handleCandidateGet(_ http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	cfg, ok := s.opts.Store.Candidate()
	if !ok {
		return nil, configstore.ErrNoCandidate
	}
	return CandidateResponse{Config: cfg, Problems: nonNil(appconfig.Validate(cfg)), Base: s.opts.Store.RunningMeta().N}, nil
}

func (s *Server) handleCandidatePut(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	if err := requireMedia(r, "application/json"); err != nil {
		return nil, err
	}
	raw, err := readBody(r)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, errf(http.StatusBadRequest, "request.empty", "a configuration document is required")
	}
	cfg, err := s.opts.Store.SetCandidateJSON(raw)
	if err != nil {
		return nil, err
	}
	problems := nonNil(appconfig.Validate(cfg))
	auditDetail(r, "problems", len(problems.Errors()))
	return CandidateResponse{Config: cfg, Problems: problems, Base: s.opts.Store.RunningMeta().N}, nil
}

func (s *Server) handleCandidatePatch(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	if err := requireMedia(r, "application/json-patch+json", "application/json"); err != nil {
		return nil, err
	}
	raw, err := readBody(r)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, errf(http.StatusBadRequest, "request.empty", "a JSON Patch document is required")
	}
	cfg, err := s.opts.Store.PatchCandidate(raw)
	if err != nil {
		return nil, err
	}
	problems := nonNil(appconfig.Validate(cfg))
	auditDetail(r, "problems", len(problems.Errors()))
	return CandidateResponse{Config: cfg, Problems: problems, Base: s.opts.Store.RunningMeta().N}, nil
}

func (s *Server) handleCandidateDelete(_ http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	if _, ok := s.opts.Store.Candidate(); !ok {
		return nil, configstore.ErrNoCandidate
	}
	return nil, s.opts.Store.DiscardCandidate()
}

func (s *Server) handleValidate(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	problems, err := s.opts.Store.Validate(r.Context())
	if err != nil {
		return nil, err
	}
	return ValidateResponse{Valid: !problems.HasErrors(), Problems: nonNil(problems)}, nil
}

func commitOptions(req CommitRequest, p *Principal) (configstore.CommitOptions, error) {
	if len(req.Message) > 500 {
		return configstore.CommitOptions{}, errf(http.StatusBadRequest, "request.message_too_long", "message must be at most 500 characters")
	}
	ct := req.ConfirmTimeout.Std()
	if ct < 0 || ct > maxConfirmTimeout {
		return configstore.CommitOptions{}, errf(http.StatusBadRequest, "request.bad_confirm_timeout", "confirm_timeout must be between 0 and %s", maxConfirmTimeout)
	}
	if ct > 0 && ct < time.Second {
		return configstore.CommitOptions{}, errf(http.StatusBadRequest, "request.bad_confirm_timeout", "confirm_timeout must be at least 1s")
	}
	return configstore.CommitOptions{Author: p.User, Source: "api", Message: req.Message, ConfirmTimeout: ct}, nil
}

func (s *Server) handleCommit(_ http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	var req CommitRequest
	if err := decodeJSON(r, &req, true); err != nil {
		return nil, err
	}
	opts, err := commitOptions(req, p)
	if err != nil {
		return nil, err
	}
	auditDetail(r, "message", req.Message)
	if opts.ConfirmTimeout > 0 {
		auditDetail(r, "confirm_timeout", opts.ConfirmTimeout.String())
	}
	v, err := s.opts.Store.Commit(r.Context(), opts)
	if v.N != 0 {
		auditDetail(r, "version", v.N)
		auditDetail(r, "result", string(v.Result))
	}
	if err != nil {
		return nil, err
	}
	return v, nil
}

func (s *Server) handleConfirm(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	n, _, _ := s.opts.Store.Pending()
	if err := s.opts.Store.Confirm(); err != nil {
		return nil, err
	}
	auditDetail(r, "version", n)
	return s.opts.Store.RunningMeta(), nil
}

func (s *Server) handleRollback(_ http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	n, err := pathUint(r, "n")
	if err != nil {
		return nil, err
	}
	var req CommitRequest
	if err := decodeJSON(r, &req, true); err != nil {
		return nil, err
	}
	opts, err := commitOptions(req, p)
	if err != nil {
		return nil, err
	}
	auditDetail(r, "rollback_of", n)
	v, err := s.opts.Store.Rollback(r.Context(), n, opts)
	if v.N != 0 {
		auditDetail(r, "version", v.N)
		auditDetail(r, "result", string(v.Result))
	}
	if err != nil {
		return nil, err
	}
	return v, nil
}

func (s *Server) handleVersions(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	limit, err := queryUint(r, "limit", 100)
	if err != nil {
		return nil, err
	}
	before, err := queryUint(r, "before", 0)
	if err != nil {
		return nil, err
	}
	if limit == 0 || limit > 1000 {
		limit = 1000
	}
	all := s.opts.Store.Versions()
	out := VersionList{Total: len(all), Versions: []configstore.Version{}}
	for i := len(all) - 1; i >= 0 && uint64(len(out.Versions)) < limit; i-- {
		if before == 0 || all[i].N < before {
			out.Versions = append(out.Versions, all[i])
		}
	}
	return out, nil
}

func (s *Server) handleVersionGet(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	n, err := pathUint(r, "n")
	if err != nil {
		return nil, err
	}
	cfg, v, err := s.opts.Store.Get(n)
	if err != nil {
		return nil, err
	}
	return ConfigDocument{Version: v, Config: cfg}, nil
}

func (s *Server) handleDiff(_ http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	from, err := queryUint(r, "from", s.opts.Store.RunningMeta().N)
	if err != nil {
		return nil, err
	}
	to, err := queryUint(r, "to", 0)
	if err != nil {
		return nil, err
	}
	if from == 0 {
		return nil, errf(http.StatusBadRequest, "request.bad_query", "from must be a stored version number")
	}
	return s.opts.Store.Diff(from, to)
}

func (s *Server) handleConfigSchema(w http.ResponseWriter, _ *http.Request, _ *Principal) (any, error) {
	w.Header().Set("Content-Type", "application/schema+json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(appconfig.Schema())
	return responded, nil
}

// nonNilProblems validates cfg semantically and never returns nil.
func nonNilProblems(cfg *appconfig.Config) appconfig.Problems { return nonNil(appconfig.Validate(cfg)) }

func nonNil(p appconfig.Problems) appconfig.Problems {
	if p == nil {
		return appconfig.Problems{}
	}
	return p
}
