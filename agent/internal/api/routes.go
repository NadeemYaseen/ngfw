package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gencore/ngfw/agent/internal/audit"
)

// handlerFunc is the signature of every route handler. It returns the response body (nil → 204
// unless Route.Status says otherwise) or an error, which is converted with toError. Handlers that
// write the response themselves (downloads, WebSocket) return responded.
type handlerFunc func(w http.ResponseWriter, r *http.Request, p *Principal) (any, error)

// responded tells wrap that the handler has already written the response.
var responded = &struct{ handled bool }{true}

// Param documents a path or query parameter.
type Param struct {
	Name        string
	In          string // path | query
	Description string
	Required    bool
	Schema      map[string]any
}

// Route is one API operation: routing, authorization and documentation in a single declaration.
type Route struct {
	Method      string
	Path        string // net/http pattern, e.g. /api/v1/config/versions/{n}
	OperationID string // also the audit action, e.g. config.commit
	Summary     string
	Description string
	Tag         string
	Permission  Permission
	// Audit records every call (mutations, exports). Authentication/authorization failures are
	// audited for all non-public routes regardless.
	Audit bool
	// SessionOnly rejects API keys (password changes, logout).
	SessionOnly bool
	// Request/Response are Go values whose types document the bodies (nil = none). RequestMedia
	// overrides the request media type (default application/json).
	Request      any
	Response     any
	RequestMedia string
	Status       int // success status (default 200, or 204 when Response is nil)
	Params       []Param
	WebSocket    bool
	// RawSuccess documents a success answer that is not JSON.
	RawSuccess map[string]any
	// MaxBody and Timeout replace the server's body limit and handler timeout for this route
	// (uploads of update bundles).
	MaxBody int64
	Timeout time.Duration
	Handler handlerFunc
}

func (s *Server) wrap(rt Route) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := s.opts.Now()
		var p *Principal
		var result any
		var err error

		if rt.Permission != PermNone {
			pr, aerr := s.authenticate(r)
			switch {
			case aerr != nil:
				err = aerr
			case rt.SessionOnly && pr.Method != methodSession:
				p = &pr
				err = errf(http.StatusForbidden, "auth.session_required", "this operation requires an interactive login, not an API key")
			case !Allowed(pr.Role, rt.Permission):
				p = &pr
				err = errf(http.StatusForbidden, "auth.forbidden", "role %q lacks permission %q", pr.Role, rt.Permission)
			case pr.session.MFAPending && !mfaAllowed[rt.OperationID]:
				p = &pr
				err = errf(http.StatusForbidden, "auth.mfa_enrollment_required", "enrol a second factor (POST /api/v1/auth/mfa/enroll) before using the API")
			default:
				p = &pr
			}
		}
		if err == nil {
			if rt.WebSocket {
				result, err = rt.Handler(w, r, p)
			} else {
				timeout := s.opts.RequestTimeout
				if rt.Timeout > 0 {
					timeout = rt.Timeout
				}
				if rt.MaxBody > 0 && r.Body != nil {
					r.Body = http.MaxBytesReader(w, r.Body, rt.MaxBody)
				}
				ctx, cancel := context.WithTimeout(r.Context(), timeout)
				result, err = rt.Handler(w, r.WithContext(ctx), p)
				cancel()
			}
		}

		status := rt.Status
		var apiErr *Error
		switch {
		case err != nil:
			apiErr = toError(err)
			s.writeError(w, r, apiErr)
			status = apiErr.Status
		case result == responded:
			if sw, ok := w.(*statusWriter); ok && sw.status != 0 {
				status = sw.status
			} else if status == 0 {
				status = http.StatusOK
			}
		case result == nil:
			if status == 0 {
				status = http.StatusNoContent
			}
			w.WriteHeader(status)
		default:
			if status == 0 {
				status = http.StatusOK
			}
			writeJSON(w, status, result)
		}

		denied := apiErr != nil && (apiErr.Status == http.StatusUnauthorized || apiErr.Status == http.StatusForbidden)
		if rt.Audit || (denied && rt.Permission != PermNone) {
			s.auditRequest(r, rt, p, status, apiErr, s.opts.Now().Sub(start).Milliseconds())
		}
	})
}

// auditRequest appends the audit entry for a request.
func (s *Server) auditRequest(r *http.Request, rt Route, p *Principal, status int, apiErr *Error, durationMS int64) {
	e := audit.Entry{
		Actor:      audit.Actor{Method: "none"},
		SourceIP:   clientIP(r),
		Action:     rt.OperationID,
		Target:     r.URL.Path,
		Status:     status,
		DurationMS: durationMS,
		RequestID:  info(r).id,
		Result:     audit.ResultSuccess,
	}
	if p != nil {
		e.Actor = audit.Actor{Name: p.User, Role: string(p.Role), Method: p.Method, KeyID: p.KeyID}
	}
	detail := info(r).detail
	if apiErr != nil {
		if apiErr.Status == http.StatusUnauthorized || apiErr.Status == http.StatusForbidden {
			e.Result = audit.ResultDenied
		} else {
			e.Result = audit.ResultFailure
		}
		detail["error"] = apiErr.Code
		if apiErr.Detail != "" {
			detail["error_detail"] = truncateStr(apiErr.Detail, 500)
		}
	}
	if len(detail) > 0 {
		e.Detail = audit.JSON(detail)
	}
	if _, err := s.opts.Audit.Append(e); err != nil {
		s.log.Error("audit append failed", "action", rt.OperationID, "err", err)
	}
}

// auditEvent appends an entry not tied to a route outcome (login attempts, setup).
func (s *Server) auditEvent(r *http.Request, action string, actor audit.Actor, result audit.Result, status int, detail map[string]any) {
	e := audit.Entry{Actor: actor, SourceIP: clientIP(r), Action: action, Target: r.URL.Path, Result: result, Status: status, RequestID: info(r).id}
	if len(detail) > 0 {
		e.Detail = audit.JSON(detail)
	}
	if _, err := s.opts.Audit.Append(e); err != nil {
		s.log.Error("audit append failed", "action", action, "err", err)
	}
}

// ---------------------------------------------------------------------------------------------
// Request/response helpers

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func (s *Server) writeError(w http.ResponseWriter, r *http.Request, e *Error) {
	e.RequestID = info(r).id
	e.Instance = r.URL.Path
	if e.Type == "" {
		e.Type = "about:blank"
	}
	if e.Title == "" {
		e.Title = http.StatusText(e.Status)
	}
	if e.Status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer realm="gencore-agent"`)
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(e.Status)
	_ = json.NewEncoder(w).Encode(e)
}

// readBody reads the whole body, mapping the size limit to 413.
func readBody(r *http.Request) ([]byte, error) {
	b, err := io.ReadAll(r.Body)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return nil, errf(http.StatusRequestEntityTooLarge, "request.too_large", "request body exceeds %d bytes", mbe.Limit)
		}
		return nil, errf(http.StatusBadRequest, "request.read", "cannot read request body: %v", err)
	}
	return b, nil
}

// requireMedia checks the request Content-Type against the accepted types (empty body allowed
// when allowEmpty).
func requireMedia(r *http.Request, accepted ...string) error {
	ct := r.Header.Get("Content-Type")
	if ct == "" {
		if r.ContentLength == 0 {
			return nil
		}
		return errf(http.StatusUnsupportedMediaType, "request.media_type", "Content-Type is required (%s)", strings.Join(accepted, ", "))
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return errf(http.StatusUnsupportedMediaType, "request.media_type", "invalid Content-Type %q", ct)
	}
	for _, a := range accepted {
		if mt == a {
			return nil
		}
	}
	return errf(http.StatusUnsupportedMediaType, "request.media_type", "Content-Type %q not accepted; use %s", mt, strings.Join(accepted, " or "))
}

// decodeJSON decodes a JSON body into dst (unknown fields rejected). An empty body is allowed
// when optional is true.
func decodeJSON(r *http.Request, dst any, optional bool) error {
	if err := requireMedia(r, "application/json"); err != nil {
		return err
	}
	b, err := readBody(r)
	if err != nil {
		return err
	}
	if len(strings.TrimSpace(string(b))) == 0 {
		if optional {
			return nil
		}
		return errf(http.StatusBadRequest, "request.empty", "request body is required")
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return errf(http.StatusBadRequest, "request.bad_json", "invalid JSON body: %v", err)
	}
	if dec.More() {
		return errf(http.StatusBadRequest, "request.bad_json", "request body must contain a single JSON value")
	}
	return nil
}

// pathUint parses a positive integer path value.
func pathUint(r *http.Request, name string) (uint64, error) {
	v := r.PathValue(name)
	n, err := strconv.ParseUint(v, 10, 64)
	if err != nil || n == 0 {
		return 0, errf(http.StatusBadRequest, "request.bad_path", "%s must be a positive integer, got %q", name, v)
	}
	return n, nil
}

// queryUint parses an optional unsigned query parameter.
func queryUint(r *http.Request, name string, def uint64) (uint64, error) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return def, nil
	}
	n, err := strconv.ParseUint(v, 10, 64)
	if err != nil {
		return 0, errf(http.StatusBadRequest, "request.bad_query", "%s must be an unsigned integer, got %q", name, v)
	}
	return n, nil
}

func truncateStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
