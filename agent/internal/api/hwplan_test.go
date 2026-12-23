package api

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// The hardware page plans with the workers VPP was started with (ADR-0084).
func TestAppliedWorkers(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "startup.conf")
	conf := "unix {\n  nodaemon\n}\ncpu {\n  main-core 0\n  corelist-workers 1-3,6\n}\n"
	if err := os.WriteFile(p, []byte(conf), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := appliedWorkers(p); !reflect.DeepEqual(got, []int{1, 2, 3, 6}) {
		t.Fatalf("workers %v", got)
	}
	if err := os.WriteFile(p, []byte("cpu { main-core 0 corelist-workers 2 }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := appliedWorkers(p); !reflect.DeepEqual(got, []int{2}) {
		t.Fatalf("one-line stanza: %v", got)
	}
	if got := appliedWorkers(filepath.Join(dir, "missing")); got != nil {
		t.Fatalf("missing file: %v", got)
	}
}
