// Package chtest lets tests share one ClickHouse server. Central's ClickHouse migrations name
// the gencore database (and gencore_local on a cluster) directly, so unlike PostgreSQL
// (central/internal/pgtest) a test cannot have a database of its own. The tests that recreate
// gencore, or read it, take turns instead. `go test ./...` runs packages as separate processes
// in parallel, so the turn is an exclusive lock on a file named after the server's URL, held
// until the test ends.
package chtest

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// Lock waits until no other test, in this process or another, holds the server at url, then
// holds it until t ends. Call it once per test, before the test touches the gencore database:
// a second call in the same test waits for itself.
func Lock(t testing.TB, url string) {
	t.Helper()
	sum := sha256.Sum256([]byte(strings.TrimRight(url, "/")))
	path := filepath.Join(os.TempDir(), "gencore-chtest-"+hex.EncodeToString(sum[:8])+".lock")
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if err != syscall.EINTR {
			break
		}
	}
	if err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() }) // closing the file releases the lock
}
