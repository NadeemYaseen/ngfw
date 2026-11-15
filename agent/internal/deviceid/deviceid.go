// Package deviceid provides the stable appliance identifier used in telemetry rows and, later,
// in Central enrollment. It is a random UUIDv4 generated once and kept in <data_dir>/device-id.
package deviceid

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var reUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// Load returns the device id stored in dir, creating it on first use.
func Load(dir string) (string, error) {
	path := filepath.Join(dir, "device-id")
	b, err := os.ReadFile(path)
	switch {
	case err == nil:
		id := strings.TrimSpace(string(b))
		if !reUUID.MatchString(id) {
			return "", fmt.Errorf("deviceid: %s does not hold a UUIDv4", path)
		}
		return id, nil
	case errors.Is(err, os.ErrNotExist):
	default:
		return "", fmt.Errorf("deviceid: read %s: %w", path, err)
	}
	id := New()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(id+"\n"), 0o640); err != nil {
		return "", fmt.Errorf("deviceid: write: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return "", fmt.Errorf("deviceid: rename: %w", err)
	}
	return id, nil
}

// New returns a random UUIDv4.
func New() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
