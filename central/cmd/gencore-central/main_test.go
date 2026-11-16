package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestCommands(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"openapi"}, &out, &errb); code != 0 || !strings.Contains(out.String(), `"Gencore Central API"`) {
		t.Fatalf("openapi: %d %s", code, errb.String())
	}
	t.Setenv("GENCORE_CENTRAL_DB_URL", "")
	t.Setenv("GENCORE_CENTRAL_DB_URL_FILE", "")
	if code := run([]string{"migrate"}, &out, &errb); code != 1 || !strings.Contains(errb.String(), "GENCORE_CENTRAL_DB_URL") {
		t.Fatalf("migrate without db: %d %s", code, errb.String())
	}
	if code := run([]string{"bogus"}, &out, &errb); code != 2 {
		t.Fatalf("bogus: %d", code)
	}
}
