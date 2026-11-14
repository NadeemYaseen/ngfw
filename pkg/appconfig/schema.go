package appconfig

import (
	_ "embed"

	"github.com/invopop/jsonschema"
)

//go:embed schema/config.schema.json
var schemaJSON []byte

// SchemaID is the $id of the generated schema.
const SchemaID = "https://schemas.gencore.io/ngfw/config/v1.schema.json"

// Schema returns the committed JSON Schema (draft 2020-12) for Config documents.
// It is regenerated with `go run ./pkg/appconfig/cmd/appconfig-schema` and checked in CI.
func Schema() []byte { return schemaJSON }

// GenerateSchema builds the JSON Schema from the Go types using struct tags.
func GenerateSchema() *jsonschema.Schema {
	r := &jsonschema.Reflector{
		ExpandedStruct:             true,
		RequiredFromJSONSchemaTags: true,
	}
	s := r.Reflect(&Config{})
	s.ID = jsonschema.ID(SchemaID)
	s.Title = "Gencore NGFW Appliance Configuration"
	s.Description = "Complete appliance configuration document (system, network, policy, vpn, security, ha, telemetry) — schema_version 1"
	return s
}
