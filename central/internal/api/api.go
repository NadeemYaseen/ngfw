// Package api is the Gencore Central HTTP API gateway (CEN-01). One route table drives routing,
// role checks, auditing and the OpenAPI document. Errors are RFC 9457 problem details.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gencore/ngfw/central/internal/ca"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/pkg/enroll"
	"github.com/gencore/ngfw/pkg/openapi"
)

// APIVersion is the contract version of the Central API.
const APIVersion = "0.1.0"

// Role levels; a route requires at least MinRole.
const (
	RolePublic   = ""
	RoleAuditor  = "auditor"
	RoleOperator = "operator"
	RoleAdmin    = "admin"
)

var roleLevel = map[string]int{RoleAuditor: 1, RoleOperator: 2, RoleAdmin: 3}

// Error is a problem-details body.
type Error struct {
	Type   string `json:"type" jsonschema:"required"`
	Title  string `json:"title" jsonschema:"required"`
	Status int    `json:"status" jsonschema:"required"`
	Code   string `json:"code" jsonschema:"required,description=Stable machine-readable error code"`
	Detail string `json:"detail,omitempty"`
}

type httpError struct {
	status int
	code   string
	detail string
}

func (e *httpError) Error() string { return e.code + ": " + e.detail }

func errf(status int, code, format string, a ...any) error {
	return &httpError{status: status, code: code, detail: fmt.Sprintf(format, a...)}
}

// Principal is the authenticated caller.
type Principal struct {
	TokenID, Name, Role string
}

type ctxKey struct{}

func principal(ctx context.Context) Principal {
	p, _ := ctx.Value(ctxKey{}).(Principal)
	return p
}

// Route is one API operation.
type Route struct {
	Method, Path, ID, Tag, Summary string
	MinRole                        string
	Audit                          bool
	Request, Response              any
	Status                         int
	Params                         []openapi.Param
	Handler                        func(w http.ResponseWriter, r *http.Request) (any, error)
	RawSuccess                     map[string]any
}

// Backend is what the API needs from the store.
type Backend interface {
	Ping(ctx context.Context) error
	Authenticate(ctx context.Context, secret string) (store.Token, error)
	ListGroups(ctx context.Context) ([]store.Group, error)
	CreateGroup(ctx context.Context, name, description string) (store.Group, error)
	DeleteGroup(ctx context.Context, id string) error
	ListDevices(ctx context.Context, f store.DeviceFilter) ([]store.Device, error)
	GetDevice(ctx context.Context, id string) (store.Device, error)
	CreateDevice(ctx context.Context, in store.DeviceInput) (store.Device, error)
	UpdateDevice(ctx context.Context, id string, p store.DevicePatch) (store.Device, error)
	DeleteDevice(ctx context.Context, id string) error
	CreateToken(ctx context.Context, name, role, createdBy string, ttl time.Duration) (store.Token, string, error)
	ListTokens(ctx context.Context) ([]store.Token, error)
	RevokeToken(ctx context.Context, id string) error
	CreateEnrollToken(ctx context.Context, name string, groupID *string, maxUses int, ttl time.Duration, autoApprove bool, createdBy string) (store.EnrollToken, string, error)
	ListEnrollTokens(ctx context.Context) ([]store.EnrollToken, error)
	RevokeEnrollToken(ctx context.Context, id string) error
	Enroll(ctx context.Context, req enroll.Request, sign store.Signer) (store.EnrollResult, error)
	ApproveDevice(ctx context.Context, id string, sign store.Signer) (store.Device, error)
	ResetEnrollment(ctx context.Context, id string) (store.Device, error)
	DeviceByCertificate(ctx context.Context, id, serial string) (store.Device, error)
	RenewCertificate(ctx context.Context, id, presented, csr string, sign store.Signer) (string, error)
	RecordHeartbeat(ctx context.Context, id string, hb enroll.Heartbeat) error
	AppendAudit(ctx context.Context, e store.AuditEntry) (store.AuditEntry, error)
	ListAudit(ctx context.Context, before int64, limit int) ([]store.AuditEntry, error)
	VerifyAudit(ctx context.Context) (int64, error)
}

// Server serves the operator API and the device listener.
type Server struct {
	b         Backend
	ca        *ca.CA
	log       *slog.Logger
	routes    []Route // operator API
	devRoutes []Route // device listener
	mux       *http.ServeMux
	deviceMux *http.ServeMux
	maxBody   int64
	version   string
}

// New builds the server. authority may be nil (enrolment then answers 503).
func New(b Backend, authority *ca.CA, log *slog.Logger, version string) *Server {
	if log == nil {
		log = slog.Default()
	}
	s := &Server{b: b, ca: authority, log: log.With("component", "api"), mux: http.NewServeMux(), deviceMux: http.NewServeMux(), maxBody: 1 << 20, version: version}
	s.routes = append(s.routeTable(), s.enrollmentRoutes()...)
	s.devRoutes = s.deviceRoutes()
	notFound := func(w http.ResponseWriter, r *http.Request) {
		writeError(w, errf(http.StatusNotFound, "request.not_found", "no route for %s %s", r.Method, r.URL.Path))
	}
	for _, rt := range s.routes {
		s.mux.Handle(rt.Method+" "+rt.Path, s.wrap(rt))
	}
	s.mux.HandleFunc("/", notFound)
	for _, rt := range s.devRoutes {
		s.deviceMux.Handle(rt.Method+" "+rt.Path, s.wrap(rt))
	}
	s.deviceMux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, Health{Status: "ok", Version: s.version})
	})
	s.deviceMux.HandleFunc("/", notFound)
	return s
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	s.mux.ServeHTTP(w, r)
}

// statusWriter records whether a handler wrote its own response.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func written(w http.ResponseWriter) bool {
	sw, ok := w.(*statusWriter)
	return ok && sw.status != 0
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) wrap(rt Route) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		w = &statusWriter{ResponseWriter: w}
		r.Body = http.MaxBytesReader(w, r.Body, s.maxBody)
		p, err := s.authenticate(r, rt)
		var out any
		if err == nil {
			r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, p))
			out, err = rt.Handler(w, r)
		}
		status := rt.Status
		if status == 0 {
			status = http.StatusOK
			if out == nil {
				status = http.StatusNoContent
			}
		}
		if rw, ok := w.(*statusWriter); ok && rw.status != 0 && err == nil && out == nil {
			status = rw.status
		}
		if err != nil {
			status = writeError(w, err)
		} else if out != nil {
			writeJSON(w, status, out)
		} else if rt.RawSuccess == nil && !written(w) {
			w.WriteHeader(status)
		}
		// Anonymous 401s are not audited (scanners would flood the log); a presented but invalid
		// token and every 403 are.
		denied := status == http.StatusForbidden || (status == http.StatusUnauthorized && r.Header.Get("Authorization") != "")
		// Malformed bodies on public routes (the enrolment endpoint) are scanner noise, not events.
		junk := rt.MinRole == RolePublic && (status == http.StatusBadRequest || status == http.StatusRequestEntityTooLarge)
		if (rt.Audit || denied) && !junk {
			s.audit(r, rt, p, status)
		}
		s.log.Debug("request", "op", rt.ID, "status", status, "dur", time.Since(start))
	})
}

func (s *Server) authenticate(r *http.Request, rt Route) (Principal, error) {
	if rt.MinRole == RolePublic {
		return Principal{}, nil
	}
	if rt.MinRole == RoleDevice {
		p, _, err := s.deviceFromTLS(r)
		return p, err
	}
	auth := r.Header.Get("Authorization")
	secret, ok := strings.CutPrefix(auth, "Bearer ")
	if !ok || secret == "" {
		return Principal{}, errf(http.StatusUnauthorized, "auth.missing", "an API token is required (Authorization: Bearer gct_…)")
	}
	tok, err := s.b.Authenticate(r.Context(), secret)
	if errors.Is(err, store.ErrNotFound) {
		return Principal{}, errf(http.StatusUnauthorized, "auth.invalid", "the token is unknown, expired or revoked")
	}
	if err != nil {
		return Principal{}, err
	}
	p := Principal{TokenID: tok.ID, Name: tok.Name, Role: tok.Role}
	if roleLevel[p.Role] < roleLevel[rt.MinRole] {
		return p, errf(http.StatusForbidden, "auth.forbidden", "role %s may not %s (needs %s)", p.Role, rt.ID, rt.MinRole)
	}
	return p, nil
}

func (s *Server) audit(r *http.Request, rt Route, p Principal, status int) {
	if s.b == nil {
		return // document generation and database-free tests
	}
	result := "success"
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		result = "denied"
	case status >= 400:
		result = "failure"
	}
	actor := p.Name
	if actor == "" {
		actor = "anonymous"
	}
	target := r.PathValue("id")
	method := "token"
	if rt.MinRole == RoleDevice || strings.HasPrefix(rt.Path, "/enroll/") {
		method = "device"
		if target == "" && p.TokenID != "" {
			target = p.TokenID
		}
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
	defer cancel()
	if _, err := s.b.AppendAudit(ctx, store.AuditEntry{Actor: actor, Method: method, Action: rt.ID, Target: target, Result: result, Status: status, SourceIP: clientIP(r)}); err != nil {
		s.log.Error("audit append failed", "op", rt.ID, "err", err)
	}
}

func writeError(w http.ResponseWriter, err error) int {
	var he *httpError
	var mbe *http.MaxBytesError
	switch {
	case errors.As(err, &he):
	case errors.As(err, &mbe):
		he = &httpError{http.StatusRequestEntityTooLarge, "request.too_large", "the request body exceeds the size limit"}
	case errors.Is(err, store.ErrNotFound):
		he = &httpError{http.StatusNotFound, "resource.not_found", "no such resource"}
	case errors.Is(err, store.ErrConflict):
		he = &httpError{http.StatusConflict, "resource.conflict", err.Error()}
	case errors.Is(err, store.ErrInvalid):
		he = &httpError{http.StatusUnprocessableEntity, "resource.invalid", err.Error()}
	default:
		slog.Default().Error("internal error", "err", err)
		he = &httpError{http.StatusInternalServerError, "internal", "an unexpected error occurred"}
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(he.status)
	_ = json.NewEncoder(w).Encode(Error{Type: "about:blank", Title: http.StatusText(he.status), Status: he.status, Code: he.code, Detail: he.detail})
	return he.status
}

func decode(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return err
		}
		return errf(http.StatusBadRequest, "request.bad_json", "invalid JSON body: %v", err)
	}
	return nil
}

func queryInt(r *http.Request, name string) (int64, error) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return 0, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return 0, errf(http.StatusBadRequest, "request.bad_query", "%s must be a non-negative integer", name)
	}
	return n, nil
}

// OpenAPI renders the document for this server's routes.
func (s *Server) OpenAPI() ([]byte, error) {
	return GenerateOpenAPI(append(append([]Route{}, s.routes...), s.devRoutes...))
}

// GenerateOpenAPI renders the document for a route table.
func GenerateOpenAPI(routes []Route) ([]byte, error) {
	ops := make([]openapi.Operation, 0, len(routes))
	for _, rt := range routes {
		op := openapi.Operation{
			Method: rt.Method, Path: rt.Path, ID: rt.ID, Summary: rt.Summary, Tag: rt.Tag,
			Public: rt.MinRole == RolePublic, Permission: rt.MinRole, Audited: rt.Audit,
			Request: rt.Request, Response: rt.Response, Status: rt.Status, Params: rt.Params, RawSuccess: rt.RawSuccess,
		}
		if rt.MinRole == RoleDevice {
			op.Security = deviceSecurity
		}
		if rt.Tag == "device-channel" {
			op.Description = "Served on the device listener (default :8443, TLS 1.3, CA-issued server certificate), not on the operator API."
		}
		if rt.Tag == "device-channel" || rt.ID == "ca.get" || rt.ID == "enrollment_tokens.create" || rt.ID == "devices.approve" {
			op.Errors = append(op.Errors, "ServiceUnavailable")
		}
		if rt.ID == "meta.ready" {
			op.Errors = []string{"ServiceUnavailable"}
		}
		ops = append(ops, op)
	}
	return openapi.Generate(openapi.Document{
		Title:       "Gencore Central API",
		Version:     APIVersion,
		Description: "Fleet management API of Gencore Central: device inventory and groups, enrolment, API tokens and the audit log; plus the device channel served on the separate device listener. Authenticate with an API token (Authorization: Bearer gct_…). `x-gencore-permission` is the minimum role (auditor < operator < admin). Errors use RFC 9457 problem details with a stable `code`.",
		Servers:     []map[string]any{{"url": "/", "description": "This Central instance"}},
		SecuritySchemes: map[string]any{
			"bearerAuth": map[string]any{"type": "http", "scheme": "bearer", "description": "API token (gct_…) created with `gencore-central create-token` or POST /api/v1/tokens"},
			"deviceCert": map[string]any{"type": "mutualTLS", "description": "Device certificate issued at enrolment (URI SAN urn:gencore:device:<uuid>); the device must be active and the certificate current"},
		},
		Security:  []map[string][]string{{"bearerAuth": {}}},
		ErrorType: Error{},
		ErrorResponses: map[string]string{
			"BadRequest":            "Malformed request (code request.*)",
			"Unauthorized":          "Missing or invalid token (code auth.missing, auth.invalid)",
			"Forbidden":             "The token's role is below the operation's minimum (code auth.forbidden)",
			"NotFound":              "No such resource",
			"Conflict":              "Duplicate name or id (code resource.conflict)",
			"UnprocessableEntity":   "A field failed validation (code resource.invalid)",
			"RequestEntityTooLarge": "Body exceeds 1 MiB",
			"InternalServerError":   "Unexpected failure",
			"ServiceUnavailable":    "The database is not reachable, or the device CA is not configured",
		},
	}, ops)
}
