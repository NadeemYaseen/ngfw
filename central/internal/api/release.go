package api

import (
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/gencore/ngfw/central/internal/release"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/pkg/enroll"
	"github.com/gencore/ngfw/pkg/openapi"
	"github.com/gencore/ngfw/pkg/tufrepo"
)

// maxMetadataUpload bounds one metadata upload (every role of a large repository fits easily).
const maxMetadataUpload = 16 << 20

// ReleaseRootInput installs the first TUF root.
type ReleaseRootInput struct {
	Root []byte `json:"root" jsonschema:"required,description=root.json version 1 (base64)"`
}

// ReleaseMetadataInput uploads signed metadata from the release runner.
type ReleaseMetadataInput struct {
	Files []tufrepo.File `json:"files" jsonschema:"required,maxItems=64,description=Root versions, targets and class delegations in upload order; data is base64"`
}

// ReleaseAccepted lists the documents an upload changed.
type ReleaseAccepted struct {
	Accepted []ReleaseDoc `json:"accepted"`
}

// ReleaseDoc names one stored metadata version.
type ReleaseDoc struct {
	Role    string `json:"role"`
	Version int64  `json:"version"`
}

// BlobResult reports a stored artefact.
type BlobResult struct {
	SHA256 string `json:"sha256"`
	Length int64  `json:"length"`
}

var shaParam = openapi.Param{Name: "sha256", In: "path", Description: "Lower-case hex SHA-256 of the artefact", Schema: map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$"}}

// transferTime is the deadline for moving n bytes: at least a minute, otherwise enough for
// 64 KiB/s (slow branch-office links), at most four hours. Unknown sizes get the maximum.
func transferTime(n int64) time.Duration {
	const floor, ceiling = time.Minute, 4 * time.Hour
	if n < 0 {
		return ceiling
	}
	return min(ceiling, max(floor, time.Duration(n/(64<<10))*time.Second))
}

func (s *Server) needRelease() error {
	if s.release == nil {
		return errf(http.StatusServiceUnavailable, "release.unavailable", "Central has no release directory configured (GENCORE_CENTRAL_RELEASE_DIR)")
	}
	return nil
}

func releaseErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, tufrepo.ErrRejected), errors.Is(err, release.ErrBlob):
		return errf(http.StatusUnprocessableEntity, "release.rejected", "%v", err)
	case errors.Is(err, release.ErrNotConfigured):
		return errf(http.StatusConflict, "release.not_initialised", "%v", err)
	case errors.Is(err, release.ErrNotFound):
		return errf(http.StatusNotFound, "resource.not_found", "no such release file")
	}
	return err
}

func (s *Server) releaseRoutes() []Route {
	var maxBlob int64 = 1
	if s.release != nil {
		maxBlob = s.release.MaxBlobSize() + 1
	}
	return []Route{
		{Method: "GET", Path: "/api/v1/releases/status", ID: "releases.status", Tag: "releases", Summary: "Online key and the version and expiry of every TUF role", MinRole: RoleAuditor, Response: release.Status{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				if err := s.needRelease(); err != nil {
					return nil, err
				}
				st, err := s.release.Status(r.Context())
				return st, releaseErr(err)
			}},
		{Method: "GET", Path: "/api/v1/releases/online-key", ID: "releases.online_key", Tag: "releases", Summary: "Central's snapshot/timestamp public key in TUF form, for the release team's root metadata", MinRole: RoleAuditor,
			RawSuccess: map[string]any{"description": "TUF key object", "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object"}}}},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				if err := s.needRelease(); err != nil {
					return nil, err
				}
				k, err := s.release.PublicKey(r.Context())
				if err != nil {
					return nil, releaseErr(err)
				}
				b, err := release.KeyJSON(k)
				if err != nil {
					return nil, err
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(b)
				return nil, nil
			}},
		{Method: "GET", Path: "/api/v1/releases/targets", ID: "releases.targets", Tag: "releases", Summary: "Published targets and whether their artefacts have been uploaded", MinRole: RoleAuditor, Response: []release.Target{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				if err := s.needRelease(); err != nil {
					return nil, err
				}
				t, err := s.release.Targets(r.Context())
				return t, releaseErr(err)
			}},
		{Method: "POST", Path: "/api/v1/releases/root", ID: "releases.install_root", Tag: "releases", Summary: "Install the first TUF root (out-of-band trust anchor); later roots arrive through the root chain", MinRole: RoleAdmin, Audit: true,
			Request: ReleaseRootInput{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				if err := s.needRelease(); err != nil {
					return nil, err
				}
				var in ReleaseRootInput
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				return nil, releaseErr(s.release.InstallRoot(r.Context(), in.Root, principal(r.Context()).Name))
			}},
		{Method: "POST", Path: "/api/v1/releases/metadata", ID: "releases.upload_metadata", Tag: "releases", Summary: "Upload signed root, targets and delegation metadata; everything is verified against the trusted chain before it is stored", MinRole: RoleAdmin, Audit: true,
			MaxBody: maxMetadataUpload, Request: ReleaseMetadataInput{}, Response: ReleaseAccepted{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				if err := s.needRelease(); err != nil {
					return nil, err
				}
				var in ReleaseMetadataInput
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				if len(in.Files) == 0 || len(in.Files) > 64 {
					return nil, errf(http.StatusUnprocessableEntity, "resource.invalid", "files: 1-64 documents")
				}
				acc, err := s.release.Import(r.Context(), in.Files, principal(r.Context()).Name)
				if err != nil {
					return nil, releaseErr(err)
				}
				out := ReleaseAccepted{Accepted: []ReleaseDoc{}}
				for _, a := range acc {
					out.Accepted = append(out.Accepted, ReleaseDoc{a.Role, a.Version})
				}
				return out, nil
			}},
		{Method: "PUT", Path: "/api/v1/releases/blobs/{sha256}", ID: "releases.upload_blob", Tag: "releases", Summary: "Upload an artefact (raw body); stored only when its SHA-256 matches the path", MinRole: RoleAdmin, Audit: true,
			MaxBody: maxBlob, Params: []openapi.Param{shaParam}, Request: "", Response: BlobResult{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				if err := s.needRelease(); err != nil {
					return nil, err
				}
				sum := r.PathValue("sha256")
				// The listener's 30 s read timeout suits API calls, not bundle uploads.
				_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(transferTime(r.ContentLength)))
				n, err := s.release.PutBlob(r.Context(), sum, r.Body)
				if err != nil {
					return nil, releaseErr(err)
				}
				return BlobResult{SHA256: sum, Length: n}, nil
			}},
	}
}

// RolloutInput creates a rollout.
type RolloutInput struct {
	Name              string                   `json:"name" jsonschema:"required"`
	Target            string                   `json:"target" jsonschema:"required,description=Published TUF target path"`
	GroupID           *string                  `json:"group_id,omitempty" jsonschema:"description=Only devices in this group (default: every active device)"`
	Stages            []store.RolloutStage     `json:"stages" jsonschema:"required,minItems=1,maxItems=10,description=Strictly increasing percentages ending at 100"`
	MaxFailures       int                      `json:"max_failures,omitempty" jsonschema:"minimum=0,description=Pause when more devices fail (default 0: the first failure pauses)"`
	MaxFailurePercent int                      `json:"max_failure_percent,omitempty" jsonschema:"minimum=0,maximum=100,description=Also pause when this share of finished devices failed (0 = off)"`
	Window            *store.MaintenanceWindow `json:"maintenance_window,omitempty"`
	AllowDowngrade    bool                     `json:"allow_downgrade,omitempty" jsonschema:"description=Let devices install an older version than they run"`
	Reboot            *bool                    `json:"reboot,omitempty" jsonschema:"description=Let devices reboot after installing (default true)"`
}

var actionParam = openapi.Param{Name: "action", In: "path", Description: "pause, resume or cancel", Schema: map[string]any{"type": "string", "enum": []string{"pause", "resume", "cancel"}}}

func (s *Server) rolloutRoutes() []Route {
	return []Route{
		{Method: "GET", Path: "/api/v1/rollouts", ID: "rollouts.list", Tag: "releases", Summary: "Rollouts, newest first", MinRole: RoleAuditor, Response: []store.Rollout{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				if err := s.needRelease(); err != nil {
					return nil, err
				}
				return s.release.St.ListRollouts(r.Context(), 200)
			}},
		{Method: "POST", Path: "/api/v1/rollouts", ID: "rollouts.create", Tag: "releases", Summary: "Start a staged rollout of a published target", MinRole: RoleAdmin, Audit: true,
			Request: RolloutInput{}, Response: store.Rollout{}, Status: http.StatusCreated,
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				if err := s.needRelease(); err != nil {
					return nil, err
				}
				var in RolloutInput
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				if in.GroupID != nil && !reUUID.MatchString(*in.GroupID) {
					return nil, errf(http.StatusUnprocessableEntity, "resource.invalid", "group_id must be a UUID")
				}
				if err := tufrepo.ValidPath(in.Target); err != nil {
					return nil, errf(http.StatusUnprocessableEntity, "resource.invalid", "%v", err)
				}
				// A downgrade can bring back fixed vulnerabilities: a rollback attack the update
				// framework otherwise refuses (ADR-0022). It needs a recent sign-in (ADR-0159).
				if in.AllowDowngrade {
					if err := s.stepUp(r, "a rollout with allow_downgrade"); err != nil {
						return nil, err
					}
				}
				reboot := in.Reboot == nil || *in.Reboot
				ro, err := s.release.CreateRollout(r.Context(), store.Rollout{Name: in.Name, Target: in.Target, GroupID: in.GroupID, Stages: in.Stages,
					MaxFailures: in.MaxFailures, MaxFailurePercent: in.MaxFailurePercent, Window: in.Window, AllowDowngrade: in.AllowDowngrade, Reboot: reboot,
					CreatedBy: principal(r.Context()).Name})
				if errors.Is(err, release.ErrInvalidRollout) {
					return nil, errf(http.StatusUnprocessableEntity, "resource.invalid", "%v", err)
				}
				return ro, err
			}},
		{Method: "GET", Path: "/api/v1/rollouts/{id}", ID: "rollouts.get", Tag: "releases", Summary: "A rollout with device counts and per-device status", MinRole: RoleAuditor,
			Params: []openapi.Param{idParam}, Response: release.RolloutDetail{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				if err := s.needRelease(); err != nil {
					return nil, err
				}
				id, err := pathID(r)
				if err != nil {
					return nil, err
				}
				return s.release.Rollout(r.Context(), id)
			}},
		{Method: "POST", Path: "/api/v1/rollouts/{id}/{action}", ID: "rollouts.transition", Tag: "releases", Summary: "Pause, resume or cancel a rollout (cancel needs admin)", MinRole: RoleOperator, Audit: true,
			Params: []openapi.Param{idParam, actionParam}, Response: store.Rollout{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				if err := s.needRelease(); err != nil {
					return nil, err
				}
				id, err := pathID(r)
				if err != nil {
					return nil, err
				}
				p := principal(r.Context())
				action := r.PathValue("action")
				if action == "cancel" && !p.global(RoleAdmin) {
					return nil, forbidden(p, "cancel rollouts")
				}
				ro, err := s.release.Transition(r.Context(), id, action, p.Name)
				if errors.Is(err, release.ErrInvalidRollout) {
					return nil, errf(http.StatusConflict, "rollout.state", "%v", err)
				}
				return ro, err
			}},
	}
}

func (s *Server) deviceReleaseRoutes() []Route {
	raw := func(desc, ct string) map[string]any {
		return map[string]any{"description": desc, "content": map[string]any{ct: map[string]any{"schema": map[string]any{"type": "string", "format": "binary"}}}}
	}
	return []Route{
		{Method: "POST", Path: enroll.PathUpdateStatus, ID: "device.update_status", Tag: "device-channel", Summary: "Report progress on an update offer", MinRole: RoleDevice,
			Request: enroll.UpdateStatus{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				if err := s.needRelease(); err != nil {
					return nil, err
				}
				var st enroll.UpdateStatus
				if err := decode(r, &st); err != nil {
					return nil, err
				}
				switch st.State {
				case enroll.UpdateDownloading, enroll.UpdateInstalling, enroll.UpdateInstalled, enroll.UpdateFailed, enroll.UpdateRejected:
				default:
					return nil, errf(http.StatusUnprocessableEntity, "resource.invalid", "unknown state %q", st.State)
				}
				if !reUUID.MatchString(st.RolloutID) || len(st.Target) > 220 || len(st.Version) > 64 {
					return nil, errf(http.StatusUnprocessableEntity, "resource.invalid", "rollout_id must be a UUID; target and version bounded")
				}
				if len(st.Detail) > 1024 {
					st.Detail = st.Detail[:1024]
				}
				return nil, s.release.Report(r.Context(), principal(r.Context()).TokenID, st)
			}},
		{Method: "GET", Path: enroll.PathTUF + "/{file}", ID: "device.tuf_metadata", Tag: "device-channel", Summary: "TUF metadata: timestamp.json or <version>.<role>.json (ADR-0022)", MinRole: RoleDevice,
			Params:     []openapi.Param{{Name: "file", In: "path", Description: "Metadata file name", Schema: map[string]any{"type": "string"}}},
			RawSuccess: raw("Signed TUF metadata", "application/json"),
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				if err := s.needRelease(); err != nil {
					return nil, err
				}
				b, err := s.release.Metadata(r.Context(), r.PathValue("file"))
				if err != nil {
					return nil, releaseErr(err)
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(b)
				return nil, nil
			}},
		{Method: "GET", Path: enroll.PathTUF + "/targets/{path...}", ID: "device.tuf_target", Tag: "device-channel", Summary: "An artefact by its consistent-snapshot path <dir>/<sha256>.<name>", MinRole: RoleDevice,
			Params:     []openapi.Param{{Name: "path", In: "path", Description: "Target path with hash prefix", Schema: map[string]any{"type": "string"}}},
			RawSuccess: raw("Artefact bytes", "application/octet-stream"),
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				if err := s.needRelease(); err != nil {
					return nil, err
				}
				f, n, err := s.release.OpenTarget(r.Context(), r.PathValue("path"))
				if err != nil {
					return nil, releaseErr(err)
				}
				defer f.Close()
				_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(transferTime(n)))
				w.Header().Set("Content-Type", "application/octet-stream")
				w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
				_, _ = io.CopyN(w, f, n)
				return nil, nil
			}},
	}
}
