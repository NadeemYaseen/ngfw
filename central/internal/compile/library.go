package compile

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/gencore/ngfw/pkg/policy"
)

// Shared object libraries (CEN-04, ADR-0161): objects kept once and used by many policy packages.
// A package's own object overrides a library object with the same name, as device-group
// objects override shared ones in other managers. Two libraries of one package defining the
// same name is an error: which one is meant is not clear.

// Library is a named library document.
type Library struct {
	Name     string
	Document json.RawMessage
}

// LibraryDoc is what a library holds.
type LibraryDoc struct {
	AddressObjects []policy.AddressObject `json:"address_objects,omitempty"`
	ServiceObjects []policy.ServiceObject `json:"service_objects,omitempty"`
	AppObjects     []policy.AppObject     `json:"app_objects,omitempty"`
	Schedules      []policy.Schedule      `json:"schedules,omitempty"`
}

// libraryKeys are the policy lists a library contributes to, with their names in messages.
var libraryKeys = []struct{ key, what string }{
	{"address_objects", "address object"},
	{"service_objects", "service object"},
	{"app_objects", "application object"},
	{"schedules", "schedule"},
}

// libraryZone stands in for the zones a library has none of when it is validated alone.
const libraryZone = "gencore-library-check"

// ValidateLibrary checks a library document on its own: its objects are well-formed and the
// groups in it name members of the same library.
func ValidateLibrary(doc json.RawMessage) error {
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.DisallowUnknownFields()
	var l LibraryDoc
	if err := dec.Decode(&l); err != nil {
		return &Error{Path: "document", Message: "not an object library (address_objects, service_objects, app_objects, schedules): " + err.Error()}
	}
	p := policy.Policy{SchemaVersion: policy.SchemaVersion, Zones: []policy.Zone{{Name: libraryZone}}, Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny},
		AddressObjects: l.AddressObjects, ServiceObjects: l.ServiceObjects, AppObjects: l.AppObjects, Schedules: l.Schedules}
	if err := policy.Validate(&p); err != nil {
		return &Error{Path: "document", Message: err.Error()}
	}
	return nil
}

// MergeLibraries adds the libraries' objects to a policy package document. The package's own
// objects keep their names; a name two libraries define is an error.
func MergeLibraries(pkg json.RawMessage, libs []Library) (json.RawMessage, error) {
	if len(libs) == 0 {
		return pkg, nil
	}
	var doc map[string]any
	if err := json.Unmarshal(pkg, &doc); err != nil || doc == nil {
		return nil, &Error{Path: "policy_package", Message: "the policy package must be a JSON object"}
	}
	for _, k := range libraryKeys {
		own, _ := doc[k.key].([]any)
		taken := map[string]bool{}
		for _, o := range own {
			if m, ok := o.(map[string]any); ok {
				if n, ok := m["name"].(string); ok {
					taken[n] = true
				}
			}
		}
		from := map[string]string{}
		var added []any
		for _, l := range libs {
			var ld map[string]any
			if err := json.Unmarshal(l.Document, &ld); err != nil {
				return nil, &Error{Path: "libraries", Message: fmt.Sprintf("library %q is not a JSON object", l.Name)}
			}
			objs, _ := ld[k.key].([]any)
			for _, o := range objs {
				m, _ := o.(map[string]any)
				n, _ := m["name"].(string)
				if taken[n] {
					continue
				}
				if prev, ok := from[n]; ok {
					return nil, &Error{Path: "libraries", Message: fmt.Sprintf("%s %q is defined in libraries %q and %q; rename one or define it in the package", k.what, n, prev, l.Name)}
				}
				from[n] = l.Name
				added = append(added, o)
			}
		}
		if len(added) > 0 {
			doc[k.key] = append(own, added...)
		}
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	return out, nil
}
