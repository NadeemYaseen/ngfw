package ingest

import (
	"bytes"
	"encoding/json"
	"testing"
)

// FuzzStamp: whatever a device sends, accepted output rows are JSON objects owned by the caller.
func FuzzStamp(f *testing.F) {
	for _, s := range []string{`{"a":1}`, "{\"device_id\":\"" + dev + "\"}\n{\"x\":[1,2]}", `{"device_id":"other"}`, `[1]`, "\n\n", `{"a":"\u0000"}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		out, n, err := Stamp(bytes.NewReader(in), dev)
		if err != nil {
			return
		}
		lines := bytes.Split(bytes.TrimSpace(out), []byte("\n"))
		if n == 0 {
			return
		}
		if len(lines) != n {
			t.Fatalf("%d rows, %d lines", n, len(lines))
		}
		for _, l := range lines {
			var row map[string]any
			if err := json.Unmarshal(l, &row); err != nil || row["device_id"] != dev {
				t.Fatalf("row %q: %v", l, err)
			}
		}
	})
}
