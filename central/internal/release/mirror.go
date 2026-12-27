package release

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/gencore/ngfw/pkg/tufrepo"
)

// MirrorReport says what an export wrote.
type MirrorReport struct {
	Metadata int `json:"metadata" jsonschema:"description=Metadata files written or refreshed"`
	Targets  int `json:"targets" jsonschema:"description=Published targets in the mirror"`
	Removed  int `json:"removed" jsonschema:"description=Target files removed because they are no longer published"`
}

// ExportMirror writes the repository as a static TUF mirror for appliances without Central
// (ADR-0085): dir/metadata holds every root version, the current targets, delegated roles and
// snapshot under their consistent-snapshot names, and timestamp.json; dir/targets holds the
// published targets whose artefacts were uploaded, as <dir>/<sha256>.<name>. Targets go first
// and timestamp.json last, so a mirror copied mid-export never names a file it does not have.
// Target files no longer published are removed; old metadata is kept.
//
// With copyTargets, artefacts are copied; otherwise they are hard-linked to Central's blobs when
// on the same filesystem (no extra space, but the link keeps the blob's mode 0640, so the web
// server must be in Central's group).
func (s *Service) ExportMirror(ctx context.Context, dir string, copyTargets bool) (MirrorReport, error) {
	var rep MirrorReport
	docs, err := s.St.LatestTUF(ctx)
	if err != nil {
		return rep, err
	}
	if _, ok := docs[tufrepo.RoleTimestamp]; !ok {
		return rep, errors.New("release: the repository has no timestamp yet (install a root and import targets first)")
	}
	metaDir, targetsDir := filepath.Join(dir, "metadata"), filepath.Join(dir, "targets")
	for _, d := range []string{metaDir, targetsDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return rep, err
		}
	}

	// 1. Targets.
	targets, err := s.Targets(ctx)
	if err != nil {
		return rep, err
	}
	keep := map[string]bool{}
	for _, t := range targets {
		if !t.Available {
			continue
		}
		if err := tufrepo.ValidPath(t.Path); err != nil {
			return rep, err
		}
		d, name := path.Split(t.Path)
		rel := filepath.FromSlash(d + t.SHA256 + "." + name)
		keep[rel] = true
		dst := filepath.Join(targetsDir, rel)
		if fi, err := os.Stat(dst); err == nil && fi.Size() == t.Length {
			rep.Targets++
			continue
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return rep, err
		}
		if err := s.exportBlob(ctx, t.SHA256, dst, !copyTargets); err != nil {
			return rep, fmt.Errorf("release: target %s: %w", t.Path, err)
		}
		rep.Targets++
	}
	err = filepath.WalkDir(targetsDir, func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(targetsDir, p)
		if !keep[rel] {
			rep.Removed++
			return os.Remove(p)
		}
		return nil
	})
	if err != nil {
		return rep, err
	}

	// 2. Metadata: every root (clients walk the chain), then the current roles, snapshot and
	// timestamp in that order.
	write := func(name string, data []byte) error {
		p := filepath.Join(metaDir, name)
		if old, err := os.ReadFile(p); err == nil && string(old) == string(data) {
			return nil
		}
		rep.Metadata++
		return writeAtomic(p, data)
	}
	for v := int64(1); v <= docs[tufrepo.RoleRoot].Version; v++ {
		d, err := s.St.TUFDocument(ctx, tufrepo.RoleRoot, v)
		if err != nil {
			return rep, fmt.Errorf("release: root version %d: %w", v, err)
		}
		if err := write(strconv.FormatInt(v, 10)+".root.json", d.Data); err != nil {
			return rep, err
		}
	}
	for _, role := range append(append([]string{}, tufrepo.Classes...), tufrepo.RoleTargets, tufrepo.RoleSnapshot) {
		d, ok := docs[role]
		if !ok {
			continue
		}
		if err := write(strconv.FormatInt(d.Version, 10)+"."+role+".json", d.Data); err != nil {
			return rep, err
		}
	}
	return rep, write("timestamp.json", docs[tufrepo.RoleTimestamp].Data)
}

// exportBlob hard-links a blob of a directory store to dst when link is set and both are on one
// filesystem, else copies it from the store through a temporary file (mode 0644).
func (s *Service) exportBlob(ctx context.Context, sum, dst string, link bool) error {
	_ = os.Remove(dst)
	bs := s.blobs()
	if fsb, ok := bs.(FSStore); ok && link {
		if err := os.Link(fsb.path(sum), dst); err == nil {
			return nil
		}
	}
	in, err := bs.Open(ctx, sum)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".export-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), dst)
}

func writeAtomic(p string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(p), "."+strings.TrimSuffix(filepath.Base(p), ".json")+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), p)
}
