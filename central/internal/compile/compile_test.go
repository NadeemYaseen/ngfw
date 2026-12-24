package compile

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// template returns the factory document with placeholders, as an operator would author it.
func template(t *testing.T) json.RawMessage {
	f := appconfig.Factory()
	b, _ := json.Marshal(f)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	sys := m["system"].(map[string]any)
	sys["hostname"] = "${device.name}"
	sys["domain"] = "${site}.example.com"
	sys["timezone"] = "${tz}"
	out, _ := json.Marshal(m)
	return out
}

func TestCompileLayersAndVariables(t *testing.T) {
	res, err := Compile(Input{
		Template:         template(t),
		Override:         json.RawMessage(`{"system":{"timezone":"Asia/Karachi"}}`),
		Builtins:         map[string]any{"device.name": "lhr-fw-1"},
		TemplateDefaults: map[string]any{"tz": "UTC", "site": "default"},
		GroupVars:        map[string]any{"site": "emea"},
		DeviceVars:       map[string]any{"site": "lhr"},
		Metadata:         appconfig.Metadata{Author: "alice", Source: "central", Message: "m"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Problems.HasErrors() {
		t.Fatalf("problems: %v", res.Problems)
	}
	c := res.Config
	if c.System.Hostname != "lhr-fw-1" || c.System.Domain != "lhr.example.com" || c.System.Timezone != "Asia/Karachi" || c.Metadata.Source != "central" {
		t.Fatalf("compiled system: %+v", c.System)
	}
	h, _ := appconfig.ContentHash(c)
	if res.ContentHash != h || len(res.Document) == 0 {
		t.Fatal("hash/document")
	}
}

func TestCompileErrors(t *testing.T) {
	cases := map[string]Input{
		"no template":        {},
		"undefined variable": {Template: template(t), Builtins: map[string]any{"device.name": "x"}},
		"must be a JSON":     {Template: json.RawMessage(`[1]`)},
		"invalid merge":      {Template: template(t), Override: json.RawMessage(`{bad`)},
		"appliance schema":   {Template: json.RawMessage(`{"schema_version":1,"bogus":true}`)},
	}
	for want, in := range cases {
		_, err := Compile(in)
		if err == nil || !IsCompileError(err) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
}

func TestSubstitution(t *testing.T) {
	vars := map[string]any{"mtu": json.Number("9000"), "name": "wan", "list": []any{"a", "b"}}
	in := map[string]any{"a": "${mtu}", "b": "eth-${name}-${mtu}", "c": []any{"${list}"}, "d": "literal $${name}", "e": "no vars"}
	out, err := substitute(in, vars, "")
	if err != nil {
		t.Fatal(err)
	}
	m := out.(map[string]any)
	if m["a"] != json.Number("9000") || m["b"] != "eth-wan-9000" || m["d"] != "literal ${name}" || m["e"] != "no vars" {
		t.Fatalf("%v", m)
	}
	if l := m["c"].([]any)[0].([]any); len(l) != 2 {
		t.Fatalf("whole-value list: %v", m["c"])
	}
	// A value containing JSON syntax stays a string: no structure injection.
	out, _ = substitute(map[string]any{"x": "pre-${v}"}, map[string]any{"v": `","admin":true,"`}, "")
	if out.(map[string]any)["x"] != `pre-","admin":true,"` {
		t.Fatal("injection")
	}
	if !ValidVarName("device.name") || ValidVarName("bad name") || ValidVarName("") {
		t.Fatal("var names")
	}
}

func TestPackageReplacesPolicyAndProblemsSurface(t *testing.T) {
	pkg := json.RawMessage(`{"schema_version":1,"zones":[{"name":"lan","interfaces":["nonexistent0"]}],"rules":[]}`)
	res, err := Compile(Input{Template: template(t), Package: pkg, Builtins: map[string]any{"device.name": "x"}, TemplateDefaults: map[string]any{"tz": "UTC", "site": "s"}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Config.Policy == nil || len(res.Config.Policy.Zones) != 1 {
		t.Fatalf("package not applied: %+v", res.Config.Policy)
	}
	if !res.Problems.HasErrors() {
		t.Fatal("expected a validation error for the unknown interface")
	}
}

// Custom applications (DPI-06, ADR-0120) are part of the appliance document: a template sets
// them, a device override adds to them, and the appliance's validation checks them.
func TestCustomAppsInTemplates(t *testing.T) {
	vars := Input{Builtins: map[string]any{"device.name": "x"}, TemplateDefaults: map[string]any{"tz": "UTC", "site": "s"}}
	var m map[string]any
	_ = json.Unmarshal(template(t), &m)
	sec, _ := m["security"].(map[string]any)
	if sec == nil {
		sec = map[string]any{}
		m["security"] = sec
	}
	sec["dpi"] = map[string]any{"custom_apps": []any{map[string]any{"name": "Payroll", "hosts": []any{"payroll.${site}.example.com"}}}}
	tmpl, _ := json.Marshal(m)

	in := vars
	in.Template = tmpl
	res, err := Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	apps := res.Config.Security.DPI.CustomApps
	if res.Problems.HasErrors() || len(apps) != 1 || apps[0].Hosts[0] != "payroll.s.example.com" {
		t.Fatalf("compiled: %+v %v", apps, res.Problems)
	}

	in.Override = json.RawMessage(`{"security":{"dpi":{"custom_apps":[{"name":"Bad.Name","hosts":["x.example"]}]}}}`)
	res, err = Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Problems.HasErrors() {
		t.Fatal("an invalid custom application name must be a problem")
	}
}
