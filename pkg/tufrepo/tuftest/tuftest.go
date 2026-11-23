// Package tuftest is an in-memory TUF mirror for tests: it accepts a tufrepo.Repo through the
// same verification Central uses, signs snapshot and timestamp with an online key and serves
// consistent-snapshot paths under /metadata/ and /targets/.
package tuftest

import (
	"net/http"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/tufrepo"
)

// Mirror is a test repository server.
type Mirror struct {
	Repo   *tufrepo.Repo
	Online *tufrepo.Key
	Root1  []byte // the trust anchor to give clients

	mu      sync.Mutex
	trusted *tufrepo.Trusted
	files   map[string][]byte
	blobs   map[string][]byte
	snapV   int64
	tsV     int64
	// Requests counts served paths (tests check what was fetched).
	Requests map[string]int
}

// New creates a repository with fresh keys at now and a mirror for it.
func New(t testing.TB, now time.Time) *Mirror {
	t.Helper()
	online, err := tufrepo.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	r, err := tufrepo.Init(filepath.Join(t.TempDir(), "repo"), tufrepo.InitOptions{Online: online.Public(), Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	root, err := r.Root().ToBytes(false)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := tufrepo.NewTrusted(root, now)
	if err != nil {
		t.Fatal(err)
	}
	m := &Mirror{Repo: r, Online: online, Root1: root, trusted: tr, files: map[string][]byte{"1.root.json": root}, blobs: map[string][]byte{}, Requests: map[string]int{}}
	m.Publish(t, now)
	return m
}

// Add adds a target to the repository and its content to the mirror (call Publish after).
func (m *Mirror) Add(t testing.TB, targetPath string, data []byte, c tufrepo.Custom) {
	t.Helper()
	if _, err := m.Repo.AddTarget(targetPath, data, c); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	m.blobs[targetPath] = data
	m.mu.Unlock()
}

// SetBlob replaces what the mirror serves for a target (tampering tests).
func (m *Mirror) SetBlob(targetPath string, data []byte) {
	m.mu.Lock()
	m.blobs[targetPath] = data
	m.mu.Unlock()
}

// Publish verifies the repository's current files and re-signs snapshot and timestamp at now.
func (m *Mirror) Publish(t testing.TB, now time.Time) {
	t.Helper()
	files, err := m.Repo.Files()
	if err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	next, changed, err := m.trusted.Apply(files, now)
	if err != nil {
		t.Fatal(err)
	}
	m.trusted = next
	for _, a := range changed {
		m.files[strconv.FormatInt(a.Version, 10)+"."+a.Role+".json"] = a.Data
	}
	roles := map[string]int64{}
	if next.Targets != nil {
		roles[tufrepo.RoleTargets] = next.Version(tufrepo.RoleTargets)
		for _, c := range tufrepo.Classes {
			if next.Delegated[c] != nil {
				roles[c] = next.Version(c)
			}
		}
	}
	m.snapV++
	snap, err := tufrepo.SignSnapshot(m.snapV, now.Add(tufrepo.Expiry[tufrepo.RoleSnapshot]), roles, m.Online)
	if err != nil {
		t.Fatal(err)
	}
	m.files[strconv.FormatInt(m.snapV, 10)+".snapshot.json"] = snap
	m.tsV++
	ts, err := tufrepo.SignTimestamp(m.tsV, now.Add(tufrepo.Expiry[tufrepo.RoleTimestamp]), snap, m.Online)
	if err != nil {
		t.Fatal(err)
	}
	m.files["timestamp.json"] = ts
}

// ServeHTTP implements http.Handler.
func (m *Mirror) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := strings.TrimPrefix(r.URL.Path, "/")
	m.Requests[p]++
	if tp, ok := strings.CutPrefix(p, "targets/"); ok {
		dir, base := path.Split(tp)
		_, name, _ := strings.Cut(base, ".")
		if b, ok := m.blobs[dir+name]; ok {
			_, _ = w.Write(b)
			return
		}
	} else if b, ok := m.files[strings.TrimPrefix(p, "metadata/")]; ok {
		_, _ = w.Write(b)
		return
	}
	http.NotFound(w, r)
}
