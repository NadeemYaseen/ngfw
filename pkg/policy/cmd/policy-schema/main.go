// Command policy-schema prints the JSON Schema for Gencore policy documents.
// Usage: go run ./pkg/policy/cmd/policy-schema > pkg/policy/schema/policy.schema.json
package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/gencore/ngfw/pkg/policy"
)

func main() {
	b, err := json.MarshalIndent(policy.GenerateSchema(), "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, "policy-schema:", err)
		os.Exit(1)
	}
	os.Stdout.Write(append(b, '\n'))
}
