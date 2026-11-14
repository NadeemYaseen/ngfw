package configstore

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// Snapshot is a named pointer to an immutable stored version ("known good" markers).
type Snapshot struct {
	Name      string    `json:"name"`
	Version   uint64    `json:"version"`
	Hash      string    `json:"hash"`
	Author    string    `json:"author,omitempty"`
	Note      string    `json:"note,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// MaxSnapshots bounds the number of named snapshots.
const MaxSnapshots = 100

var reSnapshotName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func (s *Store) snapshotsPath() string { return filepath.Join(s.opts.Dir, "snapshots.json") }

func (s *Store) loadSnapshots() {
	b, err := os.ReadFile(s.snapshotsPath())
	if err != nil {
		return
	}
	var list []Snapshot
	if err := json.Unmarshal(b, &list); err != nil {
		s.log.Warn("snapshots.json unreadable; ignoring", "err", err)
		return
	}
	s.snapshots = list
}

func (s *Store) writeSnapshots() error {
	if len(s.snapshots) == 0 {
		if err := os.Remove(s.snapshotsPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	b, err := json.MarshalIndent(s.snapshots, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(s.snapshotsPath(), append(b, '\n'))
}

// Snapshots lists snapshots sorted by name.
func (s *Store) Snapshots() []Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Snapshot, len(s.snapshots))
	copy(out, s.snapshots)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Snapshot returns one snapshot by name.
func (s *Store) Snapshot(name string) (Snapshot, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.snapshotIndex(name)
	if i < 0 {
		return Snapshot{}, false
	}
	return s.snapshots[i], true
}

func (s *Store) snapshotIndex(name string) int {
	for i, sn := range s.snapshots {
		if sn.Name == name {
			return i
		}
	}
	return -1
}

// CreateSnapshot names the running version.
func (s *Store) CreateSnapshot(name, note, author string) (Snapshot, error) {
	if !reSnapshotName.MatchString(name) {
		return Snapshot{}, errors.New("configstore: snapshot name must be 1-64 characters: letters, digits, '.', '_', '-'")
	}
	if len(note) > 500 {
		return Snapshot{}, errors.New("configstore: snapshot note must be at most 500 characters")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.writable(); err != nil {
		return Snapshot{}, err
	}
	if s.snapshotIndex(name) >= 0 {
		return Snapshot{}, ErrSnapshotExists
	}
	if len(s.snapshots) >= MaxSnapshots {
		return Snapshot{}, fmt.Errorf("configstore: at most %d snapshots are allowed", MaxSnapshots)
	}
	meta := s.versionMeta(s.idx.Running)
	sn := Snapshot{Name: name, Version: meta.N, Hash: meta.Hash, Author: author, Note: note, CreatedAt: s.opts.Now().UTC()}
	s.snapshots = append(s.snapshots, sn)
	if err := s.writeSnapshots(); err != nil {
		s.snapshots = s.snapshots[:len(s.snapshots)-1]
		return Snapshot{}, err
	}
	s.emit(EventSnapshotsChanged, nil)
	return sn, nil
}

// DeleteSnapshot removes a snapshot (the version itself is kept).
func (s *Store) DeleteSnapshot(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.writable(); err != nil {
		return err
	}
	i := s.snapshotIndex(name)
	if i < 0 {
		return ErrSnapshotNotFound
	}
	s.snapshots = append(s.snapshots[:i], s.snapshots[i+1:]...)
	if err := s.writeSnapshots(); err != nil {
		return err
	}
	s.emit(EventSnapshotsChanged, nil)
	return nil
}

// RestoreSnapshot loads the snapshot's document (hash-verified) and makes it the candidate.
func (s *Store) RestoreSnapshot(name string) (*appconfig.Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.writable(); err != nil {
		return nil, err
	}
	i := s.snapshotIndex(name)
	if i < 0 {
		return nil, ErrSnapshotNotFound
	}
	sn := s.snapshots[i]
	doc, err := s.loadVersion(sn.Version, sn.Hash)
	if err != nil {
		return nil, err
	}
	if err := s.setCandidateLocked(doc); err != nil {
		return nil, err
	}
	return clone(doc), nil
}

// ImportSnapshots merges snapshots from a backup whose versions exist here with a matching hash;
// others are skipped. It returns the number imported.
func (s *Store) ImportSnapshots(list []Snapshot) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.writable(); err != nil {
		return 0, err
	}
	n := 0
	for _, sn := range list {
		if !reSnapshotName.MatchString(sn.Name) || s.snapshotIndex(sn.Name) >= 0 || len(s.snapshots) >= MaxSnapshots {
			continue
		}
		meta := s.versionMeta(sn.Version)
		if meta.N == 0 || meta.Hash != sn.Hash {
			continue
		}
		s.snapshots = append(s.snapshots, sn)
		n++
	}
	if n > 0 {
		if err := s.writeSnapshots(); err != nil {
			return 0, err
		}
		s.emit(EventSnapshotsChanged, nil)
	}
	return n, nil
}
