package configstore

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// migration transforms a raw document from schema version v to v+1 in place.
type migration func(doc map[string]any) error

// migrations maps a source schema_version to the function that upgrades it by one.
// Add an entry here whenever appconfig.SchemaVersion is bumped. Migrations are forward only.
var migrations = map[int]migration{}

// Migrate upgrades a raw document to appconfig.SchemaVersion. It returns the migrated JSON and
// the version it started from. Documents newer than this agent are refused (ErrSchemaTooNew) so
// an agent downgrade cannot silently corrupt configuration.
func Migrate(raw []byte) ([]byte, int, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		return nil, 0, fmt.Errorf("configstore: parse document: %w", err)
	}
	from, err := schemaVersionOf(doc)
	if err != nil {
		return nil, 0, err
	}
	if from > appconfig.SchemaVersion {
		return nil, from, fmt.Errorf("%w: document %d, agent %d", ErrSchemaTooNew, from, appconfig.SchemaVersion)
	}
	if from == appconfig.SchemaVersion {
		return raw, from, nil
	}
	for v := from; v < appconfig.SchemaVersion; v++ {
		m, ok := migrations[v]
		if !ok {
			return nil, from, fmt.Errorf("configstore: no migration from schema_version %d", v)
		}
		if err := m(doc); err != nil {
			return nil, from, fmt.Errorf("configstore: migration %d→%d: %w", v, v+1, err)
		}
		doc["schema_version"] = json.Number(fmt.Sprint(v + 1))
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return nil, from, err
	}
	return out, from, nil
}

func schemaVersionOf(doc map[string]any) (int, error) {
	v, ok := doc["schema_version"]
	if !ok {
		return 0, fmt.Errorf("configstore: document has no schema_version")
	}
	n, ok := v.(json.Number)
	if !ok {
		return 0, fmt.Errorf("configstore: schema_version must be an integer")
	}
	i, err := n.Int64()
	if err != nil || i < 1 {
		return 0, fmt.Errorf("configstore: schema_version must be a positive integer")
	}
	return int(i), nil
}
