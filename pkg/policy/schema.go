package policy

import (
	_ "embed"

	"github.com/invopop/jsonschema"
)

//go:embed schema/policy.schema.json
var schemaJSON []byte

// Schema returns the committed JSON Schema (draft 2020-12) for Policy documents.
// It is regenerated with `go run ./pkg/policy/cmd/policy-schema` and checked in CI.
func Schema() []byte {
	return schemaJSON
}

// SchemaID is the $id of the generated schema.
const SchemaID = "https://schemas.gencore.io/ngfw/policy/v1.schema.json"

// GenerateSchema builds the JSON Schema from the Go types using struct tags.
func GenerateSchema() *jsonschema.Schema {
	r := &jsonschema.Reflector{
		ExpandedStruct:             true,
		RequiredFromJSONSchemaTags: true,
		DoNotReference:             false,
	}
	s := r.Reflect(&Policy{})
	s.ID = jsonschema.ID(SchemaID)
	s.Title = "Gencore NGFW Policy"
	s.Description = "Engine-agnostic security policy document (zones, objects, rules, NAT) — schema_version 1"
	return s
}
