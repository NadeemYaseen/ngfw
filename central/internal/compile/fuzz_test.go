package compile

import (
	"encoding/json"
	"testing"
)

// FuzzSubstitute: variable substitution over arbitrary JSON never panics and keeps it JSON.
func FuzzSubstitute(f *testing.F) {
	f.Add(`{"a":"${x}","b":["pre-${x}-${y}"],"c":"$${x}"}`, `{"x":"v","y":3}`)
	f.Add(`"${"`, `{}`)
	f.Add(`{"a":"${a}${a}${a}"}`, `{"a":"${a}"}`)
	f.Fuzz(func(t *testing.T, doc, vars string) {
		var tree any
		if json.Unmarshal([]byte(doc), &tree) != nil {
			return
		}
		var vm map[string]any
		if json.Unmarshal([]byte(vars), &vm) != nil {
			return
		}
		out, err := substitute(tree, vm, "")
		if err != nil {
			return
		}
		if _, err := json.Marshal(out); err != nil {
			t.Fatalf("substituted tree does not marshal: %v", err)
		}
	})
}
