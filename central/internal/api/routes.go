package api

import (
	"net/http"
	"regexp"
	"time"

	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/pkg/openapi"
)

var (
	idParam    = openapi.Param{Name: "id", In: "path", Description: "Resource id (UUID)", Schema: map[string]any{"type": "string", "format": "uuid"}}
	reUUID     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	statusEnum = map[string]bool{"": true, "pending": true, "active": true, "disabled": true}
)

func pathID(r *http.Request) (string, error) {
	id := r.PathValue("id")
	if !reUUID.MatchString(id) {
		return "", errf(http.StatusBadRequest, "request.bad_id", "id must be a UUID")
	}
	return id, nil
}

// Health is the readiness body.
type Health struct {
	Status  string `json:"status"`
	Version string `json:"version"`
}

// GroupInput creates a group.
type GroupInput struct {
	Name        string `json:"name" jsonschema:"required,pattern=^[A-Za-z0-9][A-Za-z0-9 ._-]{0\\,63}$"`
	Description string `json:"description,omitempty" jsonschema:"maxLength=256"`
}

// TokenInput creates an API token.
type TokenInput struct {
	Name     string `json:"name" jsonschema:"required,minLength=1,maxLength=64"`
	Role     string `json:"role" jsonschema:"required,enum=auditor,enum=operator,enum=admin"`
	TTLHours int    `json:"ttl_hours,omitempty" jsonschema:"minimum=0,maximum=87600,description=0 = no expiry"`
}

// CreatedToken returns the secret once.
type CreatedToken struct {
	store.Token
	Secret string `json:"secret" jsonschema:"description=Shown only once"`
}

// AuditPage is one page of audit entries.
type AuditPage struct {
	Entries []store.AuditEntry `json:"entries"`
}

// AuditVerification reports the chain check.
type AuditVerification struct {
	Entries int64  `json:"entries"`
	Valid   bool   `json:"valid"`
	Error   string `json:"error,omitempty"`
}

// deviceFor loads the path's device and checks the caller's role on its group. Devices the
// caller cannot even read are reported as not found.
func (s *Server) deviceFor(r *http.Request, min string) (store.Device, error) {
	id, err := pathID(r)
	if err != nil {
		return store.Device{}, err
	}
	d, err := s.b.GetDevice(r.Context(), id)
	if err != nil {
		return d, err
	}
	p := principal(r.Context())
	if !p.can(RoleAuditor, d.GroupID) {
		return store.Device{}, store.ErrNotFound
	}
	if !p.can(min, d.GroupID) {
		return store.Device{}, forbidden(p, "change this device")
	}
	return d, nil
}

func (s *Server) routeTable() []Route {
	return []Route{
		{Method: "GET", Path: "/healthz", ID: "meta.live", Tag: "meta", Summary: "Liveness", Response: Health{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				return Health{Status: "ok", Version: s.version}, nil
			}},
		{Method: "GET", Path: "/readyz", ID: "meta.ready", Tag: "meta", Summary: "Readiness (database reachable)", Response: Health{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				if err := s.b.Ping(r.Context()); err != nil {
					return nil, errf(http.StatusServiceUnavailable, "db.unavailable", "database not reachable")
				}
				return Health{Status: "ready", Version: s.version}, nil
			}},
		{Method: "GET", Path: "/api/v1/openapi.json", ID: "meta.openapi", Tag: "meta", Summary: "This OpenAPI document",
			RawSuccess: map[string]any{"description": "This document", "content": map[string]any{"application/vnd.oai.openapi+json": map[string]any{"schema": map[string]any{"type": "object"}}}},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				doc, err := s.OpenAPI()
				if err != nil {
					return nil, err
				}
				w.Header().Set("Content-Type", "application/vnd.oai.openapi+json")
				_, _ = w.Write(doc)
				return nil, nil
			}},

		{Method: "GET", Path: "/api/v1/groups", ID: "groups.list", Tag: "inventory", Summary: "List device groups", MinRole: RoleAuditor, Scoped: true, Response: []store.Group{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				all, err := s.b.ListGroups(r.Context())
				p := principal(r.Context())
				if err != nil || p.global(RoleAuditor) {
					return all, err
				}
				out := []store.Group{}
				for _, g := range all {
					if p.can(RoleAuditor, &g.ID) {
						out = append(out, g)
					}
				}
				return out, nil
			}},
		{Method: "POST", Path: "/api/v1/groups", ID: "groups.create", Tag: "inventory", Summary: "Create a device group", MinRole: RoleOperator, Audit: true,
			Request: GroupInput{}, Response: store.Group{}, Status: http.StatusCreated,
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				var in GroupInput
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				return s.b.CreateGroup(r.Context(), in.Name, in.Description)
			}},
		{Method: "DELETE", Path: "/api/v1/groups/{id}", ID: "groups.delete", Tag: "inventory", Summary: "Delete a group (its devices become ungrouped)", MinRole: RoleOperator, Audit: true,
			Params: []openapi.Param{idParam},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				id, err := pathID(r)
				if err != nil {
					return nil, err
				}
				return nil, s.b.DeleteGroup(r.Context(), id)
			}},

		{Method: "GET", Path: "/api/v1/devices", ID: "devices.list", Tag: "inventory", Summary: "List devices", MinRole: RoleAuditor, Scoped: true, Response: []store.Device{},
			Params: []openapi.Param{
				{Name: "group_id", In: "query", Description: "Only devices in this group", Schema: map[string]any{"type": "string", "format": "uuid"}},
				{Name: "status", In: "query", Description: "pending | active | disabled", Schema: map[string]any{"type": "string", "enum": []string{"pending", "active", "disabled"}}},
				{Name: "label", In: "query", Description: "key=value label match", Schema: map[string]any{"type": "string"}},
				{Name: "limit", In: "query", Description: "At most this many (default and max 1000)", Schema: map[string]any{"type": "integer", "minimum": 1, "maximum": 1000}},
			},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				q := r.URL.Query()
				f := store.DeviceFilter{GroupID: q.Get("group_id"), Status: q.Get("status"), Label: q.Get("label")}
				if f.GroupID != "" && !reUUID.MatchString(f.GroupID) {
					return nil, errf(http.StatusBadRequest, "request.bad_query", "group_id must be a UUID")
				}
				if !statusEnum[f.Status] {
					return nil, errf(http.StatusBadRequest, "request.bad_query", "unknown status %q", f.Status)
				}
				limit, err := queryInt(r, "limit")
				if err != nil {
					return nil, err
				}
				f.Limit = int(limit)
				if p := principal(r.Context()); !p.global(RoleAuditor) {
					f.GroupIDs = []string{}
					for g := range p.Groups {
						if p.can(RoleAuditor, &g) {
							f.GroupIDs = append(f.GroupIDs, g)
						}
					}
				}
				return s.b.ListDevices(r.Context(), f)
			}},
		{Method: "POST", Path: "/api/v1/devices", ID: "devices.create", Tag: "inventory", Summary: "Pre-register a device (pending until it enrolls)", MinRole: RoleOperator, Scoped: true, Audit: true,
			Request: store.DeviceInput{}, Response: store.Device{}, Status: http.StatusCreated,
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				var in store.DeviceInput
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				if !reUUID.MatchString(in.ID) {
					return nil, errf(http.StatusUnprocessableEntity, "resource.invalid", "id must be the agent's device id (UUID)")
				}
				if p := principal(r.Context()); !p.can(RoleOperator, in.GroupID) {
					return nil, forbidden(p, "create devices")
				}
				return s.b.CreateDevice(r.Context(), in)
			}},
		{Method: "GET", Path: "/api/v1/devices/{id}", ID: "devices.get", Tag: "inventory", Summary: "Get a device", MinRole: RoleAuditor, Scoped: true, Response: store.Device{},
			Params:  []openapi.Param{idParam},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) { return s.deviceFor(r, RoleAuditor) }},
		{Method: "PATCH", Path: "/api/v1/devices/{id}", ID: "devices.update", Tag: "inventory", Summary: "Rename, regroup, relabel, enable or disable a device", MinRole: RoleOperator, Scoped: true, Audit: true,
			Params: []openapi.Param{idParam}, Request: store.DevicePatch{}, Response: store.Device{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				d, err := s.deviceFor(r, RoleOperator)
				if err != nil {
					return nil, err
				}
				id := d.ID
				var p store.DevicePatch
				if err := decode(r, &p); err != nil {
					return nil, err
				}
				if p.GroupID != nil && *p.GroupID != "" && !reUUID.MatchString(*p.GroupID) {
					return nil, errf(http.StatusUnprocessableEntity, "resource.invalid", "group_id must be a UUID or empty")
				}
				if p.GroupID != nil {
					var target *string
					if *p.GroupID != "" {
						target = p.GroupID
					}
					if caller := principal(r.Context()); !caller.can(RoleOperator, target) {
						return nil, forbidden(caller, "move devices into that group")
					}
				}
				return s.b.UpdateDevice(r.Context(), id, p)
			}},
		{Method: "DELETE", Path: "/api/v1/devices/{id}", ID: "devices.delete", Tag: "inventory", Summary: "Remove a device from the inventory", MinRole: RoleOperator, Scoped: true, Audit: true,
			Params: []openapi.Param{idParam},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				d, err := s.deviceFor(r, RoleOperator)
				if err != nil {
					return nil, err
				}
				return nil, s.b.DeleteDevice(r.Context(), d.ID)
			}},

		{Method: "GET", Path: "/api/v1/tokens", ID: "tokens.list", Tag: "access", Summary: "List live API tokens", MinRole: RoleAdmin, Response: []store.Token{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) { return s.b.ListTokens(r.Context()) }},
		{Method: "POST", Path: "/api/v1/tokens", ID: "tokens.create", Tag: "access", Summary: "Create an API token (the secret is returned once)", MinRole: RoleAdmin, Audit: true,
			Request: TokenInput{}, Response: CreatedToken{}, Status: http.StatusCreated,
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				var in TokenInput
				if err := decode(r, &in); err != nil {
					return nil, err
				}
				if in.Name == "" || len(in.Name) > 64 || in.TTLHours < 0 || in.TTLHours > 87600 {
					return nil, errf(http.StatusUnprocessableEntity, "resource.invalid", "name must be 1-64 characters and ttl_hours 0-87600")
				}
				tok, secret, err := s.b.CreateToken(r.Context(), in.Name, in.Role, principal(r.Context()).Name, time.Duration(in.TTLHours)*time.Hour)
				if err != nil {
					return nil, err
				}
				return CreatedToken{Token: tok, Secret: secret}, nil
			}},
		{Method: "DELETE", Path: "/api/v1/tokens/{id}", ID: "tokens.revoke", Tag: "access", Summary: "Revoke an API token", MinRole: RoleAdmin, Audit: true,
			Params: []openapi.Param{idParam},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				id, err := pathID(r)
				if err != nil {
					return nil, err
				}
				return nil, s.b.RevokeToken(r.Context(), id)
			}},

		{Method: "GET", Path: "/api/v1/audit", ID: "audit.list", Tag: "audit", Summary: "Audit entries, newest first", MinRole: RoleAuditor, Response: AuditPage{},
			Params: []openapi.Param{
				{Name: "before", In: "query", Description: "Only entries with seq below this (paging cursor)", Schema: map[string]any{"type": "integer", "minimum": 0}},
				{Name: "limit", In: "query", Description: "Page size (default 100, max 1000)", Schema: map[string]any{"type": "integer", "minimum": 1, "maximum": 1000}},
			},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				before, err := queryInt(r, "before")
				if err != nil {
					return nil, err
				}
				limit, err := queryInt(r, "limit")
				if err != nil {
					return nil, err
				}
				e, err := s.b.ListAudit(r.Context(), before, int(limit))
				return AuditPage{Entries: e}, err
			}},
		{Method: "GET", Path: "/api/v1/audit/verify", ID: "audit.verify", Tag: "audit", Summary: "Verify the audit hash chain", MinRole: RoleAuditor, Response: AuditVerification{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				n, err := s.b.VerifyAudit(r.Context())
				v := AuditVerification{Entries: n, Valid: err == nil}
				if err != nil {
					v.Error = err.Error()
				}
				return v, nil
			}},
	}
}
