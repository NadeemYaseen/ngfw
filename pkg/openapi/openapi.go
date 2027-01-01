// Package openapi generates OpenAPI 3.1 documents from route tables, shared by gencore-agent and
// Gencore Central. Request/response bodies are Go values reflected with invopop/jsonschema;
// errors are RFC 9457 problem details referenced as component responses.
package openapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"path"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/invopop/jsonschema"
)

// Param documents a path or query parameter.
type Param struct {
	Name        string
	In          string // path | query
	Description string
	Required    bool
	Schema      map[string]any
}

// Operation is one documented route.
type Operation struct {
	Method, Path, ID, Summary, Description, Tag string
	// Public operations need no credential (security: []).
	Public bool
	// Permission, Audited, SessionOnly and WebSocket become x-gencore-* extensions.
	Permission  string
	Audited     bool
	SessionOnly bool
	WebSocket   bool
	// Request and Response are Go values whose types document the bodies (nil = none).
	Request       any
	Response      any
	RequestMedia  string // default application/json
	ResponseMedia string // default application/json
	Status        int    // success status (default 200, or 204 without Response)
	Params        []Param
	// RawSuccess replaces the generated success response (downloads, this document).
	RawSuccess map[string]any
	// NotFound adds a 404 response for GET routes without parameters.
	NotFound bool
	// Errors lists additional component responses (e.g. ServiceUnavailable, TooManyRequests).
	Errors []string
	// Security overrides the document-level requirement for a non-public operation.
	Security []map[string][]string
}

// Document holds the document-level fields.
type Document struct {
	Title, Version, Description string
	Servers                     []map[string]any
	SecuritySchemes             map[string]any
	Security                    []map[string][]string
	// ErrorType is the problem-details body type used by every error response.
	ErrorType any
	// ErrorResponses maps component response names to descriptions.
	ErrorResponses map[string]string
	// SchemaNames gives stable component names to types whose Go names are ambiguous.
	SchemaNames map[reflect.Type]string
	// PackagePrefixes are put before the names of all types of a package (its base name), so a
	// shared package's types are called the same in every document.
	PackagePrefixes map[string]string
}

type doc struct {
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

type schemaBuilder struct {
	r     *jsonschema.Reflector
	defs  map[string]json.RawMessage
	names map[string]reflect.Type
}

func newSchemaBuilder(fixed map[reflect.Type]string, prefixes map[string]string) *schemaBuilder {
	b := &schemaBuilder{defs: map[string]json.RawMessage{}, names: map[string]reflect.Type{}}
	b.r = &jsonschema.Reflector{
		RequiredFromJSONSchemaTags: true,
		Namer: func(t reflect.Type) string {
			if n, ok := fixed[t]; ok {
				return n
			}
			name := t.Name()
			if p := prefixes[path.Base(t.PkgPath())]; p != "" {
				return p + strings.TrimPrefix(name, p)
			}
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

var rePathParam = regexp.MustCompile(`\{([a-zA-Z_][a-zA-Z0-9_]*)\}`)

// Generate renders the document. It fails on undeclared path parameters, duplicate routes,
// schema name collisions and references to undefined error responses.
func Generate(d Document, ops []Operation) ([]byte, error) {
	b := newSchemaBuilder(d.SchemaNames, d.PackagePrefixes)
	errSchema, err := b.inline(d.ErrorType)
	if err != nil {
		return nil, err
	}
	out := doc{
		OpenAPI: "3.1.0",
		Info:    map[string]any{"title": d.Title, "version": d.Version, "description": d.Description, "contact": map[string]any{"name": "Gencore"}},
		Servers: d.Servers,
		Paths:   map[string]map[string]*operation{},
		Components: components{
			Schemas:         map[string]any{},
			SecuritySchemes: d.SecuritySchemes,
			Responses:       map[string]any{},
		},
		Security: d.Security,
	}
	for name, desc := range d.ErrorResponses {
		out.Components.Responses[name] = map[string]any{
			"description": desc,
			"content":     map[string]any{"application/problem+json": map[string]any{"schema": errSchema}},
		}
	}
	ref := func(name string) (map[string]any, error) {
		if _, ok := d.ErrorResponses[name]; !ok {
			return nil, fmt.Errorf("openapi: error response %q is not defined", name)
		}
		return map[string]any{"$ref": "#/components/responses/" + name}, nil
	}
	tags := map[string]bool{}
	for _, rt := range ops {
		op := &operation{
			OperationID: rt.ID, Summary: rt.Summary, Description: rt.Description, Tags: []string{rt.Tag},
			Responses: map[string]any{}, XPermission: rt.Permission, XAudited: rt.Audited, XSessionOnly: rt.SessionOnly, XWebSocket: rt.WebSocket,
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
		case rt.RawSuccess != nil:
			if status == 0 {
				status = http.StatusOK
			}
			op.Responses[fmt.Sprint(status)] = rt.RawSuccess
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
			media := rt.ResponseMedia
			if media == "" {
				media = "application/json"
			}
			op.Responses[fmt.Sprint(status)] = map[string]any{"description": http.StatusText(status), "content": map[string]any{media: map[string]any{"schema": schema}}}
		default:
			if status == 0 {
				status = http.StatusNoContent
			}
			op.Responses[fmt.Sprint(status)] = map[string]any{"description": http.StatusText(status)}
		}
		names := []string{"BadRequest", "InternalServerError"}
		if !rt.Public {
			names = append(names, "Unauthorized", "Forbidden")
			if rt.Security != nil {
				sec := rt.Security
				op.Security = &sec
			}
		} else {
			op.Security = &[]map[string][]string{}
		}
		if rt.Method != http.MethodGet || len(rt.Params) > 0 || rt.NotFound {
			names = append(names, "NotFound")
		}
		if rt.Method != http.MethodGet {
			names = append(names, "Conflict", "UnprocessableEntity")
		}
		if rt.Request != nil {
			names = append(names, "RequestEntityTooLarge")
		}
		names = append(names, rt.Errors...)
		codes := map[string]string{
			"BadRequest": "400", "Unauthorized": "401", "Forbidden": "403", "NotFound": "404", "Conflict": "409",
			"RequestEntityTooLarge": "413", "UnprocessableEntity": "422", "TooManyRequests": "429",
			"InternalServerError": "500", "BadGateway": "502", "ServiceUnavailable": "503",
		}
		for _, n := range names {
			code, ok := codes[n]
			if !ok {
				return nil, fmt.Errorf("openapi: %s: unknown error response %q", rt.ID, n)
			}
			r, err := ref(n)
			if err != nil {
				return nil, err
			}
			op.Responses[code] = r
		}
		if out.Paths[rt.Path] == nil {
			out.Paths[rt.Path] = map[string]*operation{}
		}
		method := strings.ToLower(rt.Method)
		if _, dup := out.Paths[rt.Path][method]; dup {
			return nil, fmt.Errorf("openapi: duplicate route %s %s", rt.Method, rt.Path)
		}
		out.Paths[rt.Path][method] = op
	}
	tagNames := make([]string, 0, len(tags))
	for t := range tags {
		tagNames = append(tagNames, t)
	}
	sort.Strings(tagNames)
	for _, t := range tagNames {
		out.Tags = append(out.Tags, map[string]any{"name": t})
	}
	for name, raw := range b.defs {
		out.Components.Schemas[name] = raw
	}
	res, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, err
	}
	res = bytes.ReplaceAll(res, []byte(`"#/$defs/`), []byte(`"#/components/schemas/`))
	return append(res, '\n'), nil
}

func upperFirst(s string) string {
	if s == "" {
		return s
	}
	r := []rune(s)
	r[0] = unicode.ToUpper(r[0])
	return string(r)
}

var reRef = regexp.MustCompile(`"\$ref":\s*"#/components/(schemas|responses)/([^"]+)"`)

// CheckRefs verifies that every local $ref in a generated document resolves.
func CheckRefs(document []byte) error {
	var d struct {
		Components struct {
			Schemas   map[string]json.RawMessage `json:"schemas"`
			Responses map[string]json.RawMessage `json:"responses"`
		} `json:"components"`
	}
	if err := json.Unmarshal(document, &d); err != nil {
		return err
	}
	var missing []string
	for _, m := range reRef.FindAllSubmatch(document, -1) {
		kind, name := string(m[1]), string(m[2])
		ok := false
		if kind == "schemas" {
			_, ok = d.Components.Schemas[name]
		} else {
			_, ok = d.Components.Responses[name]
		}
		if !ok {
			missing = append(missing, kind+"/"+name)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return fmt.Errorf("openapi: unresolved references: %s", strings.Join(missing, ", "))
	}
	return nil
}
