package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/invopop/jsonschema"

	"github.com/gencore/ngfw/agent/internal/analytics"
	"github.com/gencore/ngfw/agent/internal/audit"
	"github.com/gencore/ngfw/agent/internal/auth"
	"github.com/gencore/ngfw/agent/internal/configstore"
	"github.com/gencore/ngfw/agent/internal/events"
	"github.com/gencore/ngfw/agent/internal/health"
	"github.com/gencore/ngfw/agent/internal/version"
	"github.com/gencore/ngfw/agent/internal/vppconn"
)

// APIVersion is the OpenAPI info.version of the local API contract (independent of the build).
const APIVersion = "1.0.0"

type openAPIDoc struct {
	OpenAPI    string                           `json:"openapi"`
	Info       map[string]any                   `json:"info"`
	Servers    []map[string]any                 `json:"servers"`
	Tags       []map[string]any                 `json:"tags"`
	Paths      map[string]map[string]*operation `json:"paths"`
	Components components                       `json:"components"`
	Security   []map[string][]string            `json:"security"`
}

type components struct {
	Schemas         map[string]any `json:"schemas"`
	SecuritySchemes map[string]any `json:"securitySchemes"`
	Responses       map[string]any `json:"responses"`
}

type operation struct {
	OperationID  string                 `json:"operationId"`
	Summary      string                 `json:"summary,omitempty"`
	Description  string                 `json:"description,omitempty"`
	Tags         []string               `json:"tags"`
	Parameters   []map[string]any       `json:"parameters,omitempty"`
	RequestBody  map[string]any         `json:"requestBody,omitempty"`
	Responses    map[string]any         `json:"responses"`
	Security     *[]map[string][]string `json:"security,omitempty"` // nil = inherit global; empty = public
	XPermission  string                 `json:"x-gencore-permission,omitempty"`
	XAudited     bool                   `json:"x-gencore-audited,omitempty"`
	XSessionOnly bool                   `json:"x-gencore-session-only,omitempty"`
	XWebSocket   bool                   `json:"x-gencore-websocket,omitempty"`
}

// schemaNames gives stable, readable component names to types whose Go names are ambiguous.
var schemaNames = map[reflect.Type]string{
	reflect.TypeOf(version.Info{}):          "BuildInfo",
	reflect.TypeOf(configstore.Version{}):   "ConfigVersion",
	reflect.TypeOf(configstore.Diff{}):      "ConfigDiff",
	reflect.TypeOf(configstore.Event{}):     "ConfigEvent",
	reflect.TypeOf(health.Result{}):         "HealthCheck",
	reflect.TypeOf(audit.Entry{}):           "AuditEntry",
	reflect.TypeOf(audit.Actor{}):           "AuditActor",
	reflect.TypeOf(auth.Session{}):          "Session",
	reflect.TypeOf(auth.APIKey{}):           "APIKey",
	reflect.TypeOf(events.Event{}):          "Event",
	reflect.TypeOf(Error{}):                 "Error",
	reflect.TypeOf(vppconn.Snapshot{}):      "DataplaneSnapshot",
	reflect.TypeOf(analytics.Dashboard{}):   "AnalyticsDashboard",
	reflect.TypeOf(analytics.Alert{}):       "AnalyticsAlert",
	reflect.TypeOf(analytics.AlertDetail{}): "AnalyticsAlertDetail",
	reflect.TypeOf(analytics.Session{}):     "AnalyticsSession",
	reflect.TypeOf(analytics.ClientStat{}):  "AnalyticsClient",
}

type schemaBuilder struct {
	r     *jsonschema.Reflector
	defs  map[string]json.RawMessage
	names map[string]reflect.Type
}

func newSchemaBuilder() *schemaBuilder {
	b := &schemaBuilder{defs: map[string]json.RawMessage{}, names: map[string]reflect.Type{}}
	b.r = &jsonschema.Reflector{
		RequiredFromJSONSchemaTags: true,
		Namer: func(t reflect.Type) string {
			if n, ok := schemaNames[t]; ok {
				return n
			}
			name := t.Name()
			if prev, ok := b.names[name]; ok && prev != t {
				// Qualify with the package base name on collision (e.g. policy.Zone vs Zone).
				pkg := t.PkgPath()
				pkg = pkg[strings.LastIndex(pkg, "/")+1:]
				name = upperFirst(pkg) + name
			}
			b.names[name] = t
			return name
		},
	}
	return b
}

// inline reflects v and returns its root schema (definitions are merged into the builder).
func (b *schemaBuilder) inline(v any) (any, error) {
	s := b.r.Reflect(v)
	for name, def := range s.Definitions {
		raw, err := json.Marshal(def)
		if err != nil {
			return nil, err
		}
		if prev, ok := b.defs[name]; ok && !bytes.Equal(prev, raw) {
			return nil, fmt.Errorf("openapi: schema name collision for %q", name)
		}
		b.defs[name] = raw
	}
	s.Definitions = nil
	s.Version = ""
	s.ID = ""
	return s, nil
}

// OpenAPI renders the OpenAPI 3.1 document from the route table.
func (s *Server) OpenAPI() ([]byte, error) {
	return GenerateOpenAPI(s.routes)
}

var rePathParam = regexp.MustCompile(`\{([a-zA-Z_][a-zA-Z0-9_]*)\}`)

// GenerateOpenAPI builds the document for a route table.
func GenerateOpenAPI(routes []Route) ([]byte, error) {
	b := newSchemaBuilder()
	errSchema, err := b.inline(Error{})
	if err != nil {
		return nil, err
	}
	doc := openAPIDoc{
		OpenAPI: "3.1.0",
		Info: map[string]any{
			"title":       "Gencore NGFW appliance API",
			"version":     APIVersion,
			"description": "Local management API of gencore-agent: configuration store (candidate/commit/rollback), authentication, audit log and live events. Served over HTTPS (TLS 1.3) on the management interfaces. Errors use RFC 9457 problem details (application/problem+json) with a stable `code`.",
			"contact":     map[string]any{"name": "Gencore"},
		},
		Servers: []map[string]any{{"url": "/", "description": "The appliance itself"}},
		Paths:   map[string]map[string]*operation{},
		Components: components{
			Schemas: map[string]any{},
			SecuritySchemes: map[string]any{
				"bearerAuth": map[string]any{"type": "http", "scheme": "bearer", "description": "Session token (gst_…) from POST /auth/login or API key (gak_…) from POST /auth/api-keys"},
				"apiKeyAuth": map[string]any{"type": "apiKey", "in": "header", "name": APIKeyHeader, "description": "API key as a header instead of Authorization: Bearer"},
				"cookieAuth": map[string]any{"type": "apiKey", "in": "cookie", "name": CookieName, "description": "Browser session cookie set by POST /auth/login; mutating requests must also send " + CSRFHeader},
			},
			Responses: map[string]any{},
		},
		Security: []map[string][]string{{"bearerAuth": {}}, {"apiKeyAuth": {}}, {"cookieAuth": {}}},
	}
	errorResponses := map[string]string{
		"BadRequest":            "Malformed request (code request.*, config.bad_patch)",
		"Unauthorized":          "Missing or invalid credential (code auth.*)",
		"Forbidden":             "Authenticated but not permitted, CSRF failure, or source address not allowed",
		"NotFound":              "No such version, candidate, user or key",
		"Conflict":              "State conflict (pending confirm, duplicate name, setup already done)",
		"UnprocessableEntity":   "Semantic validation failed; `problems` lists findings with JSON Pointer paths",
		"TooManyRequests":       "Rate limited or account locked (Retry-After)",
		"InternalServerError":   "Unexpected failure; for commits, apply failed and the previous configuration was restored (`version` carries the failed version)",
		"RequestEntityTooLarge": "Body exceeds the size limit",
	}
	for name, desc := range errorResponses {
		doc.Components.Responses[name] = map[string]any{
			"description": desc,
			"content":     map[string]any{"application/problem+json": map[string]any{"schema": errSchema}},
		}
	}
	tags := map[string]bool{}
	for _, rt := range routes {
		op := &operation{
			OperationID: rt.OperationID, Summary: rt.Summary, Description: rt.Description, Tags: []string{rt.Tag},
			Responses: map[string]any{}, XPermission: string(rt.Permission), XAudited: rt.Audit, XSessionOnly: rt.SessionOnly, XWebSocket: rt.WebSocket,
		}
		tags[rt.Tag] = true
		declared := map[string]bool{}
		for _, p := range rt.Params {
			declared[p.Name] = true
			op.Parameters = append(op.Parameters, map[string]any{"name": p.Name, "in": p.In, "required": p.Required || p.In == "path", "description": p.Description, "schema": p.Schema})
		}
		for _, m := range rePathParam.FindAllStringSubmatch(rt.Path, -1) {
			if !declared[m[1]] {
				return nil, fmt.Errorf("openapi: %s %s: path parameter %q not declared", rt.Method, rt.Path, m[1])
			}
		}
		if rt.Request != nil {
			schema, err := b.inline(rt.Request)
			if err != nil {
				return nil, err
			}
			media := rt.RequestMedia
			if media == "" {
				media = "application/json"
			}
			op.RequestBody = map[string]any{"required": true, "content": map[string]any{media: map[string]any{"schema": schema}}}
		}
		status := rt.Status
		switch {
		case rt.WebSocket:
			schema, err := b.inline(rt.Response)
			if err != nil {
				return nil, err
			}
			op.Responses["101"] = map[string]any{"description": "Switching Protocols: WebSocket stream of Event messages (JSON text frames)", "x-gencore-message-schema": schema}
		case rt.Response != nil:
			if status == 0 {
				status = http.StatusOK
			}
			schema, err := b.inline(rt.Response)
			if err != nil {
				return nil, err
			}
			media := "application/json"
			if rt.OperationID == "meta.config_schema" {
				media = "application/schema+json"
			}
			op.Responses[fmt.Sprint(status)] = map[string]any{"description": http.StatusText(status), "content": map[string]any{media: map[string]any{"schema": schema}}}
		default:
			if status == 0 {
				status = http.StatusNoContent
			}
			desc := http.StatusText(status)
			if rt.OperationID == "system.support_bundle" {
				op.Responses["200"] = map[string]any{"description": "Support bundle", "content": map[string]any{"application/gzip": map[string]any{"schema": map[string]any{"type": "string", "format": "binary"}}}}
				break
			}
			if rt.OperationID == "meta.openapi" {
				op.Responses["200"] = map[string]any{"description": "This document", "content": map[string]any{"application/vnd.oai.openapi+json": map[string]any{"schema": map[string]any{"type": "object"}}}}
				break
			}
			op.Responses[fmt.Sprint(status)] = map[string]any{"description": desc}
		}
		ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/responses/" + name} }
		op.Responses["400"] = ref("BadRequest")
		op.Responses["500"] = ref("InternalServerError")
		if rt.Permission != PermNone {
			op.Responses["401"] = ref("Unauthorized")
			op.Responses["403"] = ref("Forbidden")
		} else {
			op.Security = &[]map[string][]string{}
		}
		if rt.Method != http.MethodGet || len(rt.Params) > 0 || strings.Contains(rt.Path, "candidate") {
			op.Responses["404"] = ref("NotFound")
		}
		if rt.Method != http.MethodGet {
			op.Responses["409"] = ref("Conflict")
			op.Responses["422"] = ref("UnprocessableEntity")
		}
		if rt.Request != nil {
			op.Responses["413"] = ref("RequestEntityTooLarge")
		}
		if rt.OperationID == "system.dataplane" || rt.OperationID == "system.hardware" || strings.HasPrefix(rt.OperationID, "analytics.") {
			op.Responses["503"] = ref("ServiceUnavailable")
		}
		if rt.OperationID == "auth.login" || rt.OperationID == "auth.setup" {
			op.Responses["429"] = ref("TooManyRequests")
		}
		if doc.Paths[rt.Path] == nil {
			doc.Paths[rt.Path] = map[string]*operation{}
		}
		method := strings.ToLower(rt.Method)
		if _, dup := doc.Paths[rt.Path][method]; dup {
			return nil, fmt.Errorf("openapi: duplicate route %s %s", rt.Method, rt.Path)
		}
		doc.Paths[rt.Path][method] = op
	}
	tagNames := make([]string, 0, len(tags))
	for t := range tags {
		tagNames = append(tagNames, t)
	}
	sort.Strings(tagNames)
	for _, t := range tagNames {
		doc.Tags = append(doc.Tags, map[string]any{"name": t})
	}
	for name, raw := range b.defs {
		doc.Components.Schemas[name] = raw
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	out = bytes.ReplaceAll(out, []byte(`"#/$defs/`), []byte(`"#/components/schemas/`))
	return append(out, '\n'), nil
}

func upperFirst(s string) string {
	if s == "" {
		return s
	}
	r := []rune(s)
	r[0] = unicode.ToUpper(r[0])
	return string(r)
}
