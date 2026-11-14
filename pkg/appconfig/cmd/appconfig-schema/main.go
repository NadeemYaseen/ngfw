// Command appconfig-schema prints the JSON Schema for appliance configuration documents.
// Usage: go run ./pkg/appconfig/cmd/appconfig-schema > pkg/appconfig/schema/config.schema.json
package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/gencore/ngfw/pkg/appconfig"
)

func main() {
	b, err := json.MarshalIndent(appconfig.GenerateSchema(), "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, "appconfig-schema:", err)
		os.Exit(1)
	}
	os.Stdout.Write(append(b, '\n'))
}
