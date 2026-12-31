package eve

import (
	"encoding/json"
	"strings"
)

// TLSCopyIf is the interface Suricata captures TLS inspection's decrypted copy on
// (render.TLSCopyIf, ADR-0182).
const TLSCopyIf = "gc-tlscopy"

// copyServerPort is the copy's server port (tlsproxy.CopyServerPort); the real one is 443.
const copyServerPort, realServerPort = 80, 443

// fromTLSCopy adjusts an event of the decrypted copy (ADR-0182 §4) and returns the record line
// to keep with it; false drops the event:
//   - the server port goes back to 443, so the addresses and ports are the real connection's;
//   - HTTP records are dropped: the proxy's web_requests has them, with the operator's URL choice;
//   - without URL logging, files lose their name and URL, and alerts keep only the host of their
//     http object.
//
// Decrypted marks the event: alerts are recorded as allowed (the copy was inspected after the
// fact) and tagged gencore_source=tls-inspection.
func fromTLSCopy(ev *Event, line []byte, urls bool) ([]byte, bool) {
	if ev.EventType == "http" {
		return nil, false
	}
	ev.Decrypted = true
	if ev.DestPort == copyServerPort {
		ev.DestPort = realServerPort
	}
	if ev.SrcPort == copyServerPort {
		ev.SrcPort = realServerPort
	}
	if !urls {
		if ev.FileInfo != nil {
			ev.FileInfo.Filename = ""
		}
		if ev.HTTP != nil {
			ev.HTTP.URL = ""
		}
	}
	if ev.EventType != "alert" {
		return line, true
	}
	var m map[string]any
	if err := json.Unmarshal(line, &m); err != nil {
		return line, true
	}
	m["src_port"], m["dest_port"] = ev.SrcPort, ev.DestPort
	m["gencore_source"] = "tls-inspection"
	if h, ok := m["http"].(map[string]any); ok && !urls {
		m["http"] = map[string]any{"hostname": h["hostname"]}
	}
	// Suricata's payload fields carry the decrypted request itself.
	if !urls {
		for k := range m {
			if strings.HasPrefix(k, "payload") || k == "packet" {
				delete(m, k)
			}
		}
		ev.PayloadPrintable = ""
	}
	b, err := json.Marshal(m)
	if err != nil {
		return line, true
	}
	return b, true
}
