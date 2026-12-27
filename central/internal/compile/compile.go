// Package compile turns Central's config layers into one appliance document (ADR-0018): template,
// then policy package (replaces /policy), then the device override merge patch, then variable
// substitution in the parsed JSON tree, then the appliance's own strict decode and validation.
package compile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	jsonpatch "github.com/evanphx/json-patch/v5"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// Input holds every layer for one device.
type Input struct {
	Template json.RawMessage // object; required
	Package  json.RawMessage // policy document; optional
	// Libraries are the package's shared object libraries, in its order (ADR-0161).
	Libraries []Library
	Override  json.RawMessage // RFC 7386 merge patch; optional
	// Vars in increasing precedence: built-ins, template defaults, group, device.
	Builtins, TemplateDefaults, GroupVars, DeviceVars map[string]any
	Metadata                                          appconfig.Metadata
}

// Result is a compiled document.
type Result struct {
	Config      *appconfig.Config  `json:"-"`
	Document    json.RawMessage    `json:"document"` // pretty JSON
	ContentHash string             `json:"content_hash"`
	Problems    appconfig.Problems `json:"problems"`
}

// Error is a compile failure that is the operator's to fix (not an internal error).
type Error struct {
	Path, Message string
}

func (e *Error) Error() string {
	if e.Path == "" {
		return "compile: " + e.Message
	}
	return fmt.Sprintf("compile: %s: %s", e.Path, e.Message)
}

var reVar = regexp.MustCompile(`\$\$\{|\$\{([A-Za-z_][A-Za-z0-9_.-]{0,63})\}`)

// ValidVarName reports whether name can be used as ${name}.
func ValidVarName(name string) bool {
	m := reVar.FindStringSubmatch("${" + name + "}")
	return m != nil && m[1] == name
}

func mergeVars(layers ...map[string]any) map[string]any {
	out := map[string]any{}
	for _, l := range layers {
		for k, v := range l {
			out[k] = v
		}
	}
	return out
}

// substitute walks v replacing ${name} in string leaves (ADR-0018 §2).
func substitute(v any, vars map[string]any, path string) (any, error) {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			nv, err := substitute(e, vars, path+"/"+escapePointer(k))
			if err != nil {
				return nil, err
			}
			x[k] = nv
		}
		return x, nil
	case []any:
		for i, e := range x {
			nv, err := substitute(e, vars, path+"/"+strconv.Itoa(i))
			if err != nil {
				return nil, err
			}
			x[i] = nv
		}
		return x, nil
	case string:
		if !strings.Contains(x, "${") {
			return x, nil
		}
		// Whole-value reference keeps the variable's JSON type.
		if m := reVar.FindStringSubmatch(x); m != nil && m[1] != "" && m[0] == x {
			val, ok := vars[m[1]]
			if !ok {
				return nil, &Error{Path: path, Message: fmt.Sprintf("undefined variable %q", m[1])}
			}
			return val, nil
		}
		var missing string
		out := reVar.ReplaceAllStringFunc(x, func(tok string) string {
			if tok == "$${" {
				return "${"
			}
			name := tok[2 : len(tok)-1]
			val, ok := vars[name]
			if !ok {
				missing = name
				return tok
			}
			switch vv := val.(type) {
			case string:
				return vv
			case nil:
				return ""
			default:
				b, _ := json.Marshal(vv)
				return string(b)
			}
		})
		if missing != "" {
			return nil, &Error{Path: path, Message: fmt.Sprintf("undefined variable %q", missing)}
		}
		return out, nil
	}
	return v, nil
}

func escapePointer(s string) string { return strings.NewReplacer("~", "~0", "/", "~1").Replace(s) }

// Compile builds and validates the device document.
func Compile(in Input) (Result, error) {
	if len(bytes.TrimSpace(in.Template)) == 0 {
		return Result{}, &Error{Message: "no template is assigned to the device or its group"}
	}
	var doc map[string]any
	if err := json.Unmarshal(in.Template, &doc); err != nil || doc == nil {
		return Result{}, &Error{Path: "template", Message: "the template must be a JSON object"}
	}
	if len(bytes.TrimSpace(in.Package)) > 0 {
		merged, err := MergeLibraries(in.Package, in.Libraries)
		if err != nil {
			return Result{}, err
		}
		var pol map[string]any
		if err := json.Unmarshal(merged, &pol); err != nil || pol == nil {
			return Result{}, &Error{Path: "policy_package", Message: "the policy package must be a JSON object"}
		}
		doc["policy"] = pol
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return Result{}, err
	}
	if ov := bytes.TrimSpace(in.Override); len(ov) > 0 && !bytes.Equal(ov, []byte("null")) && !bytes.Equal(ov, []byte("{}")) {
		if raw, err = jsonpatch.MergePatch(raw, ov); err != nil {
			return Result{}, &Error{Path: "overrides", Message: "invalid merge patch: " + err.Error()}
		}
	}
	var tree any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&tree); err != nil {
		return Result{}, err
	}
	vars := mergeVars(in.Builtins, in.TemplateDefaults, in.GroupVars, in.DeviceVars)
	if tree, err = substitute(tree, vars, ""); err != nil {
		return Result{}, err
	}
	if m, ok := tree.(map[string]any); ok {
		delete(m, "metadata")
	}
	raw, err = json.Marshal(tree)
	if err != nil {
		return Result{}, err
	}
	strict := json.NewDecoder(bytes.NewReader(raw))
	strict.DisallowUnknownFields()
	var cfg appconfig.Config
	if err := strict.Decode(&cfg); err != nil {
		return Result{}, &Error{Message: "the compiled document does not match the appliance schema: " + err.Error()}
	}
	cfg.Metadata = in.Metadata
	res := Result{Config: &cfg, Problems: appconfig.Validate(&cfg)}
	if res.Problems == nil {
		res.Problems = appconfig.Problems{}
	}
	sort.SliceStable(res.Problems, func(i, j int) bool { return res.Problems[i].Severity < res.Problems[j].Severity })
	if res.Document, err = json.MarshalIndent(&cfg, "", "  "); err != nil {
		return Result{}, err
	}
	if res.ContentHash, err = appconfig.ContentHash(&cfg); err != nil {
		return Result{}, err
	}
	return res, nil
}

// IsCompileError reports whether err is the operator's to fix.
func IsCompileError(err error) bool {
	var ce *Error
	return errors.As(err, &ce)
}
