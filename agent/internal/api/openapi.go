package api

import (
	"reflect"
	"strings"

	"github.com/gencore/ngfw/agent/internal/analytics"
	"github.com/gencore/ngfw/agent/internal/audit"
	"github.com/gencore/ngfw/agent/internal/auth"
	"github.com/gencore/ngfw/agent/internal/configstore"
	"github.com/gencore/ngfw/agent/internal/events"
	"github.com/gencore/ngfw/agent/internal/health"
	"github.com/gencore/ngfw/agent/internal/version"
	"github.com/gencore/ngfw/agent/internal/vppconn"
	"github.com/gencore/ngfw/pkg/openapi"
)

// APIVersion is the OpenAPI info.version of the local API contract (independent of the build).
const APIVersion = "1.0.0"

// schemaNames gives stable, readable component names to types whose Go names are ambiguous.
var schemaNames = map[reflect.Type]string{
	reflect.TypeOf(version.Info{}):           "BuildInfo",
	reflect.TypeOf(configstore.Version{}):    "ConfigVersion",
	reflect.TypeOf(configstore.Diff{}):       "ConfigDiff",
	reflect.TypeOf(configstore.Event{}):      "ConfigEvent",
	reflect.TypeOf(health.Result{}):          "HealthCheck",
	reflect.TypeOf(audit.Entry{}):            "AuditEntry",
	reflect.TypeOf(audit.Actor{}):            "AuditActor",
	reflect.TypeOf(auth.Session{}):           "Session",
	reflect.TypeOf(auth.APIKey{}):            "APIKey",
	reflect.TypeOf(events.Event{}):           "Event",
	reflect.TypeOf(Error{}):                  "Error",
	reflect.TypeOf(vppconn.Snapshot{}):       "DataplaneSnapshot",
	reflect.TypeOf(analytics.Dashboard{}):    "AnalyticsDashboard",
	reflect.TypeOf(analytics.Alert{}):        "AnalyticsAlert",
	reflect.TypeOf(analytics.AlertDetail{}):  "AnalyticsAlertDetail",
	reflect.TypeOf(analytics.Session{}):      "AnalyticsSession",
	reflect.TypeOf(analytics.ClientStat{}):   "AnalyticsClient",
	reflect.TypeOf(analytics.ClientDetail{}): "AnalyticsClientDetail",
}

// OpenAPI renders the OpenAPI 3.1 document from the route table.
func (s *Server) OpenAPI() ([]byte, error) {
	return GenerateOpenAPI(s.routes)
}

// GenerateOpenAPI builds the document for a route table.
func GenerateOpenAPI(routes []Route) ([]byte, error) {
	ops := make([]openapi.Operation, 0, len(routes))
	for _, rt := range routes {
		op := openapi.Operation{
			Method: rt.Method, Path: rt.Path, ID: rt.OperationID, Summary: rt.Summary, Description: rt.Description, Tag: rt.Tag,
			Public: rt.Permission == PermNone, Permission: string(rt.Permission), Audited: rt.Audit, SessionOnly: rt.SessionOnly,
			WebSocket: rt.WebSocket, Request: rt.Request, Response: rt.Response, RequestMedia: rt.RequestMedia, Status: rt.Status, RawSuccess: rt.RawSuccess,
			NotFound: strings.Contains(rt.Path, "candidate"),
		}
		for _, p := range rt.Params {
			op.Params = append(op.Params, openapi.Param{Name: p.Name, In: p.In, Description: p.Description, Required: p.Required, Schema: p.Schema})
		}
		switch rt.OperationID {
		case "meta.config_schema":
			op.ResponseMedia = "application/schema+json"
		case "system.support_bundle":
			op.RawSuccess = map[string]any{"description": "Support bundle", "content": map[string]any{"application/gzip": map[string]any{"schema": map[string]any{"type": "string", "format": "binary"}}}}
		case "meta.openapi":
			op.RawSuccess = map[string]any{"description": "This document", "content": map[string]any{"application/vnd.oai.openapi+json": map[string]any{"schema": map[string]any{"type": "object"}}}}
		case "auth.login", "auth.setup":
			op.Errors = []string{"TooManyRequests"}
		}
		if rt.OperationID == "system.dataplane" || rt.OperationID == "system.hardware" || strings.HasPrefix(rt.OperationID, "analytics.") || strings.HasPrefix(rt.OperationID, "ipdr.") {
			op.Errors = append(op.Errors, "ServiceUnavailable")
		}
		ops = append(ops, op)
	}
	return openapi.Generate(openapi.Document{
		Title:       "Gencore NGFW appliance API",
		Version:     APIVersion,
		Description: "Local management API of gencore-agent: configuration store (candidate/commit/rollback), authentication, audit log and live events. Served over HTTPS (TLS 1.3) on the management interfaces. Errors use RFC 9457 problem details (application/problem+json) with a stable `code`.",
		Servers:     []map[string]any{{"url": "/", "description": "The appliance itself"}},
		SecuritySchemes: map[string]any{
			"bearerAuth": map[string]any{"type": "http", "scheme": "bearer", "description": "Session token (gst_…) from POST /auth/login or API key (gak_…) from POST /auth/api-keys"},
			"apiKeyAuth": map[string]any{"type": "apiKey", "in": "header", "name": APIKeyHeader, "description": "API key as a header instead of Authorization: Bearer"},
			"cookieAuth": map[string]any{"type": "apiKey", "in": "cookie", "name": CookieName, "description": "Browser session cookie set by POST /auth/login; mutating requests must also send " + CSRFHeader},
		},
		Security:  []map[string][]string{{"bearerAuth": {}}, {"apiKeyAuth": {}}, {"cookieAuth": {}}},
		ErrorType: Error{},
		ErrorResponses: map[string]string{
			"BadRequest":            "Malformed request (code request.*, config.bad_patch)",
			"Unauthorized":          "Missing or invalid credential (code auth.*)",
			"Forbidden":             "Authenticated but not permitted, CSRF failure, or source address not allowed",
			"NotFound":              "No such version, candidate, user or key",
			"Conflict":              "State conflict (pending confirm, duplicate name, setup already done)",
			"UnprocessableEntity":   "Semantic validation failed; `problems` lists findings with JSON Pointer paths",
			"TooManyRequests":       "Rate limited or account locked (Retry-After)",
			"InternalServerError":   "Unexpected failure; for commits, apply failed and the previous configuration was restored (`version` carries the failed version)",
			"RequestEntityTooLarge": "Body exceeds the size limit",
			"ServiceUnavailable":    "A subsystem (data plane, analytics store, hardware detection) is not available right now",
		},
		SchemaNames: schemaNames, PackagePrefixes: map[string]string{"ipdr": "IPDR"},
	}, ops)
}
