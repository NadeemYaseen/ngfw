package appconfig

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"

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

// Canonical returns compact JSON with sorted object keys.
func Canonical(c *Config) ([]byte, error) {
	b, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	return json.Marshal(v)
}

// ContentHash is the hex SHA-256 of the canonical document without metadata: two documents with
// the same settings hash equally whoever committed them (drift detection, ADR-0018 §5).
func ContentHash(c *Config) (string, error) {
	cc := *c
	cc.Metadata = Metadata{}
	b, err := Canonical(&cc)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}
