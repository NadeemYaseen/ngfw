package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	jsonpatch "github.com/evanphx/json-patch/v5"

	"github.com/gencore/ngfw/central/internal/compile"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/enroll"
	"github.com/gencore/ngfw/pkg/openapi"
	"github.com/gencore/ngfw/pkg/policy"
	"github.com/gencore/ngfw/pkg/textdiff"
)

// DeployRequest deploys the compiled configuration.
type DeployRequest struct {
	Message   string     `json:"message" jsonschema:"required,maxLength=512"`
	NotBefore *time.Time `json:"not_before,omitempty" jsonschema:"description=Scheduled push: devices receive the version from this time"`
}

// Preview is a compiled document and its difference from the current desired version.
type Preview struct {
	compile.Result
	Diff *ConfigDiff `json:"diff,omitempty"`
}

// ConfigDiff compares two device configurations.
type ConfigDiff struct {
	From       int             `json:"from"`
	To         int             `json:"to" jsonschema:"description=0 = the preview"`
	MergePatch json.RawMessage `json:"merge_patch"`
	Unified    string          `json:"unified"`
}

// DeployResult is one device's outcome in a group deploy.
type DeployResult struct {
	DeviceID string               `json:"device_id"`
	Name     string               `json:"name"`
	Version  *store.ConfigVersion `json:"version,omitempty"`
	Error    string               `json:"error,omitempty"`
	Problems appconfig.Problems   `json:"problems,omitempty"`
}

var nParam = openapi.Param{Name: "n", In: "path", Description: "Config version", Schema: map[string]any{"type": "integer", "minimum": 1}}

func pathN(r *http.Request) (int, error) {
	n, err := strconv.Atoi(r.PathValue("n"))
	if err != nil || n < 1 {
		return 0, errf(http.StatusBadRequest, "request.bad_version", "version must be a positive integer")
	}
	return n, nil
}

func validDocJSON(doc json.RawMessage, what string) error {
	var m map[string]any
	if err := json.Unmarshal(doc, &m); err != nil || m == nil {
		return errf(http.StatusUnprocessableEntity, "resource.invalid", "%s must be a JSON object", what)
	}
	return nil
}

func validVars(vars map[string]any) error {
	for k := range vars {
		if !compile.ValidVarName(k) {
			return errf(http.StatusUnprocessableEntity, "resource.invalid", "invalid variable name %q", k)
		}
	}
	return nil
}

func validatePackage(doc json.RawMessage) error {
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.DisallowUnknownFields()
	var p policy.Policy
	if err := dec.Decode(&p); err != nil {
		return errf(http.StatusUnprocessableEntity, "policy.invalid", "not a policy document: %v", err)
	}
	if err := policy.Validate(&p); err != nil {
		return errf(http.StatusUnprocessableEntity, "policy.invalid", "%v", err)
	}
	return nil
}

// compileDevice builds the device document from its layers.
func (s *Server) compileDevice(r *http.Request, deviceID, message string) (compile.Result, store.Layers, error) {
	return s.compileFor(r.Context(), deviceID, message, principal(r.Context()).Name)
}

// compileFor compiles a device's configuration on behalf of actor (a principal, or a rollout).
func (s *Server) compileFor(ctx context.Context, deviceID, message, actor string) (compile.Result, store.Layers, error) {
	l, err := s.b.CompileLayers(ctx, deviceID)
	if err != nil {
		return compile.Result{}, l, err
	}
	in := compile.Input{
		Override: l.Overrides, GroupVars: l.GroupVars, DeviceVars: l.DeviceVars,
		Builtins: map[string]any{"device.name": l.Device.Name, "device.id": l.Device.ID, "device.serial": l.Device.Serial, "group.name": l.GroupName},
		Metadata: appconfig.Metadata{Author: "central:" + actor, Source: "central", Message: message},
	}
	if l.Template != nil {
		in.Template, in.TemplateDefaults = l.Template.Document, l.Template.Defaults
	}
	if l.Package != nil {
		in.Package = l.Package.Document
		in.Libraries = compileLibraries(l.Libraries)
	}
	res, err := compile.Compile(in)
	if compile.IsCompileError(err) {
		return res, l, errf(http.StatusUnprocessableEntity, "config.compile_failed", "%v", err)
	}
	return res, l, err
}

func diffDocs(fromN, toN int, a, b json.RawMessage) (*ConfigDiff, error) {
	ca, err := canonicalJSON(a)
	if err != nil {
		return nil, err
	}
	cb, err := canonicalJSON(b)
	if err != nil {
		return nil, err
	}
	mp, err := jsonpatch.CreateMergePatch(ca, cb)
	if err != nil {
		return nil, err
	}
	pa, pb := prettyJSON(a), prettyJSON(b)
	label := func(n int) string {
		if n == 0 {
			return "preview"
		}
		return fmt.Sprintf("version %d", n)
	}
	return &ConfigDiff{From: fromN, To: toN, MergePatch: mp, Unified: textdiff.Unified(label(fromN), label(toN), pa, pb)}, nil
}

// canonicalJSON drops metadata so diffs show settings only.
func canonicalJSON(doc json.RawMessage) ([]byte, error) {
	var v map[string]any
	if err := json.Unmarshal(doc, &v); err != nil {
		return nil, err
	}
	delete(v, "metadata")
	return json.Marshal(v)
}

func prettyJSON(doc json.RawMessage) string {
	c, err := canonicalJSON(doc)
	if err != nil {
		return string(doc)
	}
	var buf bytes.Buffer
	_ = json.Indent(&buf, c, "", "  ")
	return buf.String() + "\n"
}

func (s *Server) deploy(r *http.Request, d store.Device, req DeployRequest) (store.ConfigVersion, compile.Result, error) {
	return s.deployAs(r.Context(), principal(r.Context()).Name, d, req)
}

// deployAs compiles, validates and stores a new desired version for d on behalf of actor.
func (s *Server) deployAs(ctx context.Context, actor string, d store.Device, req DeployRequest) (store.ConfigVersion, compile.Result, error) {
	res, l, err := s.compileFor(ctx, d.ID, req.Message, actor)
	if err != nil {
		return store.ConfigVersion{}, res, err
	}
	if res.Problems.HasErrors() {
		return store.ConfigVersion{}, res, errf(http.StatusUnprocessableEntity, "config.invalid", "the compiled configuration has %d validation error(s)", countErrors(res.Problems))
	}
	nv := store.NewConfigVersion{Document: res.Document, ContentHash: res.ContentHash, Author: actor, Msg: req.Message}
	if l.Template != nil {
		nv.TemplateID, nv.TemplateRev = &l.Template.ID, l.Template.Revision
	}
	if l.Package != nil {
		nv.PackageID, nv.PackageRev = &l.Package.ID, l.Package.Revision
	}
	if req.NotBefore != nil {
		nv.NotBefore = *req.NotBefore
	}
	v, err := s.b.CreateConfigVersion(ctx, d.ID, nv)
	return v, res, err
}

func countErrors(ps appconfig.Problems) int {
	n := 0
	for _, p := range ps {
		if p.Severity == appconfig.SeverityError {
			n++
		}
	}
	return n
}

// problemsError carries validation problems to the client with a 422.
type problemsError struct {
	*httpError
	Problems appconfig.Problems
}

func (s *Server) configRoutes() []Route {
	return []Route{
		{Method: "GET", Path: "/api/v1/templates", ID: "templates.list", Tag: "config", Summary: "List config templates", MinRole: RoleAuditor, Scoped: true, Response: []store.Template{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) { return s.b.ListTemplates(r.Context()) }},
		{Method: "POST", Path: "/api/v1/templates", ID: "templates.create", Tag: "config", Summary: "Create a config template", MinRole: RoleOperator, Audit: true,
			Request: store.TemplateInput{}, Response: store.Template{}, Status: http.StatusCreated,
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				var in store.TemplateInput
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				if err := validDocJSON(in.Document, "document"); err != nil {
					return nil, err
				}
				if err := validVars(in.Defaults); err != nil {
					return nil, err
				}
				return s.b.CreateTemplate(r.Context(), in, principal(r.Context()).Name)
			}},
		{Method: "GET", Path: "/api/v1/templates/{id}", ID: "templates.get", Tag: "config", Summary: "Get a config template", MinRole: RoleAuditor, Scoped: true, Response: store.Template{},
			Params: []openapi.Param{idParam},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				id, err := pathID(r)
				if err != nil {
					return nil, err
				}
				return s.b.GetTemplate(r.Context(), id)
			}},
		{Method: "PUT", Path: "/api/v1/templates/{id}", ID: "templates.update", Tag: "config", Summary: "Replace a config template (bumps its revision; deploy to apply)", MinRole: RoleOperator, Audit: true,
			Params: []openapi.Param{idParam}, Request: store.TemplateInput{}, Response: store.Template{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				id, err := pathID(r)
				if err != nil {
					return nil, err
				}
				var in store.TemplateInput
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				if err := validDocJSON(in.Document, "document"); err != nil {
					return nil, err
				}
				if err := validVars(in.Defaults); err != nil {
					return nil, err
				}
				return s.b.UpdateTemplate(r.Context(), id, in, principal(r.Context()).Name)
			}},
		{Method: "DELETE", Path: "/api/v1/templates/{id}", ID: "templates.delete", Tag: "config", Summary: "Delete an unassigned config template", MinRole: RoleOperator, Audit: true,
			Params: []openapi.Param{idParam},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				id, err := pathID(r)
				if err != nil {
					return nil, err
				}
				return nil, s.b.DeleteTemplate(r.Context(), id)
			}},

		{Method: "GET", Path: "/api/v1/policy-packages", ID: "packages.list", Tag: "config", Summary: "List policy packages", MinRole: RoleAuditor, Scoped: true, Response: []store.PolicyPackage{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) { return s.b.ListPackages(r.Context()) }},
		{Method: "POST", Path: "/api/v1/policy-packages", ID: "packages.create", Tag: "config", Summary: "Create a policy package (validated as a pkg/policy document)", MinRole: RoleOperator, Audit: true,
			Request: store.PackageInput{}, Response: store.PolicyPackage{}, Status: http.StatusCreated,
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				var in store.PackageInput
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				if err := s.validatePackageInput(r.Context(), in); err != nil {
					return nil, err
				}
				return s.b.CreatePackage(r.Context(), in, principal(r.Context()).Name)
			}},
		{Method: "GET", Path: "/api/v1/policy-packages/{id}", ID: "packages.get", Tag: "config", Summary: "Get a policy package", MinRole: RoleAuditor, Scoped: true, Response: store.PolicyPackage{},
			Params: []openapi.Param{idParam},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				id, err := pathID(r)
				if err != nil {
					return nil, err
				}
				return s.b.GetPackage(r.Context(), id)
			}},
		{Method: "PUT", Path: "/api/v1/policy-packages/{id}", ID: "packages.update", Tag: "config", Summary: "Replace a policy package (bumps its revision; deploy to apply)", MinRole: RoleOperator, Audit: true,
			Params: []openapi.Param{idParam}, Request: store.PackageInput{}, Response: store.PolicyPackage{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				id, err := pathID(r)
				if err != nil {
					return nil, err
				}
				var in store.PackageInput
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				if err := s.validatePackageInput(r.Context(), in); err != nil {
					return nil, err
				}
				return s.b.UpdatePackage(r.Context(), id, in, principal(r.Context()).Name)
			}},
		{Method: "DELETE", Path: "/api/v1/policy-packages/{id}", ID: "packages.delete", Tag: "config", Summary: "Delete an unassigned policy package", MinRole: RoleOperator, Audit: true,
			Params: []openapi.Param{idParam},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				id, err := pathID(r)
				if err != nil {
					return nil, err
				}
				return nil, s.b.DeletePackage(r.Context(), id)
			}},

		{Method: "GET", Path: "/api/v1/groups/{id}/config", ID: "groups.config_get", Tag: "config", Summary: "A group's template, policy package and variables", MinRole: RoleAuditor, Scoped: true,
			Params: []openapi.Param{idParam}, Response: store.ConfigAssignment{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				id, err := s.groupFor(r, RoleAuditor)
				if err != nil {
					return nil, err
				}
				return s.b.GroupConfig(r.Context(), id)
			}},
		{Method: "PUT", Path: "/api/v1/groups/{id}/config", ID: "groups.config_put", Tag: "config", Summary: "Assign a template, policy package and variables to a group", MinRole: RoleOperator, Scoped: true, Audit: true,
			Params: []openapi.Param{idParam}, Request: store.ConfigAssignment{}, Response: store.ConfigAssignment{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				id, err := s.groupFor(r, RoleOperator)
				if err != nil {
					return nil, err
				}
				var in store.ConfigAssignment
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				if len(in.Overrides) > 0 {
					return nil, errf(http.StatusUnprocessableEntity, "resource.invalid", "overrides are per device")
				}
				if err := validVars(in.Variables); err != nil {
					return nil, err
				}
				return s.b.SetGroupConfig(r.Context(), id, in)
			}},
		{Method: "GET", Path: "/api/v1/devices/{id}/config", ID: "devices.config_get", Tag: "config", Summary: "A device's own template, package, variables and overrides", MinRole: RoleAuditor, Scoped: true,
			Params: []openapi.Param{idParam}, Response: store.ConfigAssignment{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				d, err := s.deviceFor(r, RoleAuditor)
				if err != nil {
					return nil, err
				}
				return s.b.DeviceConfig(r.Context(), d.ID)
			}},
		{Method: "PUT", Path: "/api/v1/devices/{id}/config", ID: "devices.config_put", Tag: "config", Summary: "Set a device's own template, package, variables and override patch", MinRole: RoleOperator, Scoped: true, Audit: true,
			Params: []openapi.Param{idParam}, Request: store.ConfigAssignment{}, Response: store.ConfigAssignment{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				d, err := s.deviceFor(r, RoleOperator)
				if err != nil {
					return nil, err
				}
				var in store.ConfigAssignment
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				if err := validVars(in.Variables); err != nil {
					return nil, err
				}
				if len(in.Overrides) > 0 && string(in.Overrides) != "null" {
					if err := validDocJSON(in.Overrides, "overrides"); err != nil {
						return nil, err
					}
				}
				return s.b.SetDeviceConfig(r.Context(), d.ID, in)
			}},
		{Method: "POST", Path: "/api/v1/devices/{id}/config/preview", ID: "devices.config_preview", Tag: "config", Summary: "Compile the device configuration and diff it against the desired version", MinRole: RoleAuditor, Scoped: true,
			Params: []openapi.Param{idParam}, Response: Preview{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				d, err := s.deviceFor(r, RoleAuditor)
				if err != nil {
					return nil, err
				}
				res, _, err := s.compileDevice(r, d.ID, "preview")
				if err != nil {
					return nil, err
				}
				p := Preview{Result: res}
				if d.Config.DesiredVersion > 0 {
					cur, err := s.b.GetConfigVersion(r.Context(), d.ID, d.Config.DesiredVersion, true)
					if err != nil {
						return nil, err
					}
					if p.Diff, err = diffDocs(cur.Version, 0, cur.Document, res.Document); err != nil {
						return nil, err
					}
				}
				return p, nil
			}},
		{Method: "POST", Path: "/api/v1/devices/{id}/config/deploy", ID: "devices.config_deploy", Tag: "config", Summary: "Compile, validate and store a new desired version (delivered at the next heartbeat or at not_before)", MinRole: RoleOperator, Scoped: true, Audit: true,
			Params: []openapi.Param{idParam}, Request: DeployRequest{}, Response: store.ConfigVersion{}, Status: http.StatusCreated,
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				d, err := s.deviceFor(r, RoleOperator)
				if err != nil {
					return nil, err
				}
				var in DeployRequest
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				v, res, err := s.deploy(r, d, in)
				if err != nil {
					var he *httpError
					if errors.As(err, &he) && he.code == "config.invalid" {
						return nil, &problemsError{httpError: he, Problems: res.Problems}
					}
					return nil, err
				}
				return v, nil
			}},
		{Method: "POST", Path: "/api/v1/groups/{id}/config/deploy", ID: "groups.config_deploy", Tag: "config", Summary: "Deploy to every device in a group; each device is compiled and validated on its own", MinRole: RoleOperator, Scoped: true, Audit: true,
			Params: []openapi.Param{idParam}, Request: DeployRequest{}, Response: []DeployResult{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				id, err := s.groupFor(r, RoleOperator)
				if err != nil {
					return nil, err
				}
				var in DeployRequest
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				// A staged rollout owns the group's deploys while it is active (ADR-0160).
				if b, err := s.configRolloutBackend(); err == nil {
					if ro, err := b.ActiveConfigRollout(r.Context(), id); err == nil {
						return nil, errf(http.StatusConflict, "config_rollouts.active", "rollout %q is %s on this group; finish or cancel it first", ro.Name, ro.Status)
					} else if !errors.Is(err, store.ErrNotFound) {
						return nil, err
					}
				}
				devices, err := s.b.ListDevices(r.Context(), store.DeviceFilter{GroupID: id})
				if err != nil {
					return nil, err
				}
				out := []DeployResult{}
				for _, d := range devices {
					dr := DeployResult{DeviceID: d.ID, Name: d.Name}
					v, res, err := s.deploy(r, d, in)
					if err != nil {
						dr.Error, dr.Problems = err.Error(), res.Problems
					} else {
						dr.Version = &v
					}
					out = append(out, dr)
				}
				return out, nil
			}},
		{Method: "GET", Path: "/api/v1/devices/{id}/config/versions", ID: "devices.config_versions", Tag: "config", Summary: "Deployed config versions, newest first", MinRole: RoleAuditor, Scoped: true,
			Params: []openapi.Param{idParam}, Response: []store.ConfigVersion{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				d, err := s.deviceFor(r, RoleAuditor)
				if err != nil {
					return nil, err
				}
				return s.b.ListConfigVersions(r.Context(), d.ID)
			}},
		{Method: "GET", Path: "/api/v1/devices/{id}/config/versions/{n}", ID: "devices.config_version", Tag: "config", Summary: "One config version with its document", MinRole: RoleAuditor, Scoped: true,
			Params: []openapi.Param{idParam, nParam}, Response: store.ConfigVersion{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				d, err := s.deviceFor(r, RoleAuditor)
				if err != nil {
					return nil, err
				}
				n, err := pathN(r)
				if err != nil {
					return nil, err
				}
				return s.b.GetConfigVersion(r.Context(), d.ID, n, true)
			}},
		{Method: "GET", Path: "/api/v1/devices/{id}/config/diff", ID: "devices.config_diff", Tag: "config", Summary: "Difference between two config versions", MinRole: RoleAuditor, Scoped: true, Response: ConfigDiff{},
			Params: []openapi.Param{idParam,
				{Name: "from", In: "query", Required: true, Schema: map[string]any{"type": "integer", "minimum": 1}},
				{Name: "to", In: "query", Required: true, Schema: map[string]any{"type": "integer", "minimum": 1}}},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				d, err := s.deviceFor(r, RoleAuditor)
				if err != nil {
					return nil, err
				}
				from, err1 := queryInt(r, "from")
				to, err2 := queryInt(r, "to")
				if err1 != nil || err2 != nil || from < 1 || to < 1 {
					return nil, errf(http.StatusBadRequest, "request.bad_query", "from and to must be version numbers")
				}
				a, err := s.b.GetConfigVersion(r.Context(), d.ID, int(from), true)
				if err != nil {
					return nil, err
				}
				b, err := s.b.GetConfigVersion(r.Context(), d.ID, int(to), true)
				if err != nil {
					return nil, err
				}
				return diffDocs(a.Version, b.Version, a.Document, b.Document)
			}},
		{Method: "POST", Path: "/api/v1/devices/{id}/config/versions/{n}/redeploy", ID: "devices.config_redeploy", Tag: "config", Summary: "Roll back: deploy an earlier version's document again as a new version", MinRole: RoleOperator, Scoped: true, Audit: true,
			Params: []openapi.Param{idParam, nParam}, Request: DeployRequest{}, Response: store.ConfigVersion{}, Status: http.StatusCreated,
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				d, err := s.deviceFor(r, RoleOperator)
				if err != nil {
					return nil, err
				}
				n, err := pathN(r)
				if err != nil {
					return nil, err
				}
				var in DeployRequest
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				old, err := s.b.GetConfigVersion(r.Context(), d.ID, n, true)
				if err != nil {
					return nil, err
				}
				nv := store.NewConfigVersion{Document: old.Document, ContentHash: old.ContentHash, Author: principal(r.Context()).Name, Msg: in.Message,
					TemplateID: old.TemplateID, TemplateRev: old.TemplateRev, PackageID: old.PackageID, PackageRev: old.PackageRev, RedeployOf: &n}
				if in.NotBefore != nil {
					nv.NotBefore = *in.NotBefore
				}
				return s.b.CreateConfigVersion(r.Context(), d.ID, nv)
			}},
	}
}

// groupFor checks the caller's role on the path's group.
func (s *Server) groupFor(r *http.Request, min string) (string, error) {
	id, err := pathID(r)
	if err != nil {
		return "", err
	}
	p := principal(r.Context())
	if !p.can(RoleAuditor, &id) {
		return "", store.ErrNotFound
	}
	if !p.can(min, &id) {
		return "", forbidden(p, "change this group")
	}
	return id, nil
}

// deviceConfigRoutes serve configuration to devices (mTLS).
func (s *Server) deviceConfigRoutes() []Route {
	return []Route{
		{Method: "GET", Path: enroll.PathConfig, ID: "device.config", Tag: "device-channel", Summary: "The caller's desired configuration", MinRole: RoleDevice, Response: enroll.ConfigDocument{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				v, err := s.b.DesiredConfig(r.Context(), principal(r.Context()).TokenID, true)
				if err != nil {
					return nil, err
				}
				return enroll.ConfigDocument{Version: v.Version, ContentHash: v.ContentHash, Message: v.Message, Author: "central:" + v.Author, Document: v.Document}, nil
			}},
		{Method: "POST", Path: enroll.PathConfigStatus, ID: "device.config_status", Tag: "device-channel", Summary: "Report the outcome of applying a configuration version", MinRole: RoleDevice, Audit: true,
			Request: enroll.ConfigStatus{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				var in enroll.ConfigStatus
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				err := s.b.RecordApply(r.Context(), principal(r.Context()).TokenID, store.ApplyReport{Version: in.Version, Applied: in.Applied, Error: in.Error, RunningHash: in.RunningHash})
				if errors.Is(err, store.ErrStaleReport) {
					return nil, errf(http.StatusUnprocessableEntity, "config.unknown_version", "version %d was never deployed to this device", in.Version)
				}
				return nil, err
			}},
	}
}
