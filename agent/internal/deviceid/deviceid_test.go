package deviceid

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadCreatesAndKeeps(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	id, err := Load(dir)
	if err != nil || !reUUID.MatchString(id) {
		t.Fatalf("Load = %q %v", id, err)
	}
	again, err := Load(dir)
	if err != nil || again != id {
		t.Fatalf("second Load = %q %v (want %q)", again, err, id)
	}
	if err := os.WriteFile(filepath.Join(dir, "device-id"), []byte("garbage\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil {
		t.Fatal("corrupt id accepted")
	}
}
