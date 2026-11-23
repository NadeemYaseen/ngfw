package syslogfwd

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"
)

// FuzzEncode: attacker-controlled text and fields (IDS signatures, user names) must not inject
// extra syslog lines, and JSON output must stay valid.
func FuzzEncode(f *testing.F) {
	f.Add("ET POLICY\nfake", "k", "v]\"=|\\", "id\r\n")
	f.Add("", "", "", "")
	f.Fuzz(func(t *testing.T, text, key, val, id string) {
		m := Message{Time: time.Unix(0, 0), Severity: SevWarning, Kind: "ids", ID: id, Text: text, Fields: map[string]string{key: val}}
		for _, f := range []Format{FormatRFC5424, FormatCEF} {
			if b := Encode(f, m, "host\nx", "1.0"); bytes.ContainsAny(b, "\r\n") {
				t.Fatalf("%s output contains a line break: %q", f, b)
			}
		}
		var obj map[string]any
		if err := json.Unmarshal(Encode(FormatJSON, m, "h", "1"), &obj); err != nil {
			t.Fatalf("json output invalid: %v", err)
		}
	})
}
