package hasync

import (
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// Shared are the sections the primary owns (ADR-0122 §4), as paths in the document. The rest
// is each node's own: system, the interfaces and the links built on them (VLANs, bonds,
// bridges, PPPoE sessions), LLDP, the Central link, and the node's part of ha (role, peer
// address, pair key). Routing is shared except the router IDs.
var Shared = [][]string{
	{"policy"},
	{"vpn"},
	{"security"},
	{"identity"},
	{"telemetry", "flows"},
	{"telemetry", "retention"},
	{"telemetry", "reports"},
	{"network", "dns"},
	{"network", "dhcp"},
	{"network", "routing"},
	{"network", "static_routes"},
	{"network", "vrfs"},
	{"network", "router_advertisements"},
	{"network", "multi_wan"},
	{"network", "shapers"},
	{"network", "pppoe_server"},
	{"ha", "mode"},
	{"ha", "vrrp"},
}

// ownInShared are per-node values inside shared sections, kept from the node's own document.
var ownInShared = [][]string{
	{"network", "routing", "bgp", "router_id"},
	{"network", "routing", "ospf", "router_id"},
}

// SharedPart extracts the shared sections of cfg (absent ones are omitted), without the
// node's own values inside them.
func SharedPart(cfg *appconfig.Config) (map[string]json.RawMessage, error) {
	doc, err := toMap(cfg)
	if err != nil {
		return nil, err
	}
	for _, p := range ownInShared {
		del(doc, p)
	}
	out := map[string]json.RawMessage{}
	for _, p := range Shared {
		v, ok := get(doc, p)
		if !ok {
			continue
		}
		b, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		out[strings.Join(p, ".")] = b
	}
	return out, nil
}

// Merge returns local with the shared sections replaced by shared: a section absent from
// shared is removed (the primary does not have it). The node's own values inside shared
// sections (router IDs) are kept.
func Merge(local *appconfig.Config, shared map[string]json.RawMessage) (*appconfig.Config, error) {
	doc, err := toMap(local)
	if err != nil {
		return nil, err
	}
	keep := map[string]any{}
	for _, p := range ownInShared {
		if v, ok := get(doc, p); ok {
			keep[strings.Join(p, ".")] = v
		}
	}
	for _, p := range Shared {
		raw, ok := shared[strings.Join(p, ".")]
		if !ok {
			del(doc, p)
			continue
		}
		var v any
		if err := json.Unmarshal(raw, &v); err != nil {
			return nil, fmt.Errorf("section %s: %w", strings.Join(p, "."), err)
		}
		set(doc, p, v)
	}
	for _, p := range ownInShared {
		if v, ok := keep[strings.Join(p, ".")]; ok {
			if _, parent := get(doc, p[:len(p)-1]); parent {
				set(doc, p, v)
			}
		} else {
			del(doc, p)
		}
	}
	b, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	var out appconfig.Config
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Equal reports whether two shared parts are the same.
func Equal(a, b map[string]json.RawMessage) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		vb, ok := b[k]
		if !ok || !jsonEqual(va, vb) {
			return false
		}
	}
	return true
}

var reRef = regexp.MustCompile(`"(secret://[a-zA-Z0-9_.-]{1,64})"`)

// Refs are the secret:// references the shared part uses, sorted.
func Refs(shared map[string]json.RawMessage) []string {
	seen := map[string]bool{}
	for _, raw := range shared {
		for _, m := range reRef.FindAllSubmatch(raw, -1) {
			seen[string(m[1])] = true
		}
	}
	return slices.Sorted(maps.Keys(seen))
}

func toMap(cfg *appconfig.Config) (map[string]any, error) {
	b, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	return m, json.Unmarshal(b, &m)
}

func get(m map[string]any, p []string) (any, bool) {
	var cur any = m
	for _, k := range p {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		if cur, ok = mm[k]; !ok {
			return nil, false
		}
	}
	return cur, true
}

func set(m map[string]any, p []string, v any) {
	for _, k := range p[:len(p)-1] {
		next, ok := m[k].(map[string]any)
		if !ok {
			next = map[string]any{}
			m[k] = next
		}
		m = next
	}
	m[p[len(p)-1]] = v
}

func del(m map[string]any, p []string) {
	for _, k := range p[:len(p)-1] {
		next, ok := m[k].(map[string]any)
		if !ok {
			return
		}
		m = next
	}
	delete(m, p[len(p)-1])
}

func jsonEqual(a, b json.RawMessage) bool {
	var va, vb any
	if json.Unmarshal(a, &va) != nil || json.Unmarshal(b, &vb) != nil {
		return false
	}
	ca, _ := json.Marshal(va)
	cb, _ := json.Marshal(vb)
	return string(ca) == string(cb)
}
