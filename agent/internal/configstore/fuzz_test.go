package configstore

import (
	"encoding/json"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// FuzzDecodeDocument: any document an operator or Central submits is decoded and validated
// without panics (SEC-03).
func FuzzDecodeDocument(f *testing.F) {
	b, _ := json.Marshal(appconfig.Factory())
	f.Add(b)
	f.Add([]byte(`{"schema_version":1}`))
	f.Add([]byte(`{"schema_version":99}`))
	f.Add([]byte(`{"schema_version":1,"network":{"interfaces":[{"name":"x","addresses":["300.1.1.1/40"]}]}}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		cfg, err := decodeDocument(raw)
		if err != nil {
			return
		}
		_ = appconfig.Validate(cfg)
	})
}
