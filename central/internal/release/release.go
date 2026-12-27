// Package release is Central's release service (CEN-05, ADR-0022): a TUF mirror that verifies
// root, targets and class-delegation metadata uploaded by the release runner, signs snapshot
// and timestamp with Central's online key, stores artefacts content-addressed on disk and serves
// both to devices over the mTLS device channel.
package release

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"

	"github.com/gencore/ngfw/central/internal/seal"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/pkg/tufrepo"
)

// Refresh margins: a new snapshot when the current one is three days old (expiry 7 days), a new
// timestamp when the current one is six hours old (expiry 1 day).
const (
	snapshotRefresh  = 4 * 24 * time.Hour // remaining lifetime that triggers a new snapshot
	timestampRefresh = 18 * time.Hour
	sealAAD          = "release-online-key"
)

var (
	// ErrNotConfigured means the online key or root has not been installed.
	ErrNotConfigured = errors.New("release: not initialised (gencore-central init-release, then install the root)")
	// ErrNotFound is an unknown metadata file, target or blob.
	ErrNotFound = errors.New("release: not found")
	// ErrBlob is an upload whose content does not match its name or exceeds the limit.
	ErrBlob = errors.New("release: blob rejected")

	reMetaFile = regexp.MustCompile(`^(?:([1-9][0-9]{0,18})\.)?(root|targets|snapshot|timestamp|os|rulesets|feeds|geoip)\.json$`)
	reSHA256   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Service is the release service. Every replica runs one; the database serialises writers.
type Service struct {
	St  *store.Store
	Box *seal.Box
	// Dir holds artefacts as sha256/<hex>; shared between replicas. Used when Blobs is nil.
	Dir string
	// Blobs is where artefacts are kept (ADR-0163); nil means FSStore{Dir}.
	Blobs BlobStore
	// MaxBlob bounds one artefact (default 4 GiB).
	MaxBlob int64
	Log     *slog.Logger
	Now     func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.Default()
}

// Init creates and stores the online key and returns its TUF public key for the release team's
// root metadata. It fails if a key exists.
func (s *Service) Init(ctx context.Context) (*metadata.Key, error) {
	if s.Box == nil {
		return nil, errors.New("release: GENCORE_CENTRAL_SECRETS_KEY_FILE is required to seal the online key")
	}
	k, err := tufrepo.GenerateKey()
	if err != nil {
		return nil, err
	}
	sealed, err := s.Box.Seal(hex.EncodeToString(k.Seed()), sealAAD)
	if err != nil {
		return nil, err
	}
	if err := s.St.SetReleaseKey(ctx, k.ID(), sealed); err != nil {
		if errors.Is(err, store.ErrConflict) {
			return nil, errors.New("release: an online key already exists")
		}
		return nil, err
	}
	return k.Public(), nil
}

// PublicKey returns the online public key.
func (s *Service) PublicKey(ctx context.Context) (*metadata.Key, error) {
	k, err := s.onlineKey(ctx)
	if err != nil {
		return nil, err
	}
	return k.Public(), nil
}

func (s *Service) onlineKey(ctx context.Context) (*tufrepo.Key, error) {
	if s.Box == nil {
		return nil, ErrNotConfigured
	}
	id, sealed, err := s.St.ReleaseKey(ctx)
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrNotConfigured
	}
	if err != nil {
		return nil, err
	}
	seedHex, err := s.Box.Open(sealed, sealAAD)
	if err != nil {
		return nil, err
	}
	seed, err := hex.DecodeString(seedHex)
	if err != nil {
		return nil, err
	}
	k, err := tufrepo.KeyFromSeed(seed)
	if err != nil {
		return nil, err
	}
	if k.ID() != id {
		return nil, errors.New("release: stored online key does not match its id")
	}
	return k, nil
}

func trustedFrom(docs map[string]store.TUFDoc) (*tufrepo.Trusted, error) {
	raw := map[string][]byte{}
	for role, d := range docs {
		if role != tufrepo.RoleSnapshot && role != tufrepo.RoleTimestamp {
			raw[role] = d.Data
		}
	}
	if _, ok := raw[tufrepo.RoleRoot]; !ok {
		return nil, ErrNotConfigured
	}
	return tufrepo.Restore(raw)
}

// InstallRoot installs the first root (out-of-band trust, the same file shipped in appliance
// images). The root must name this Central's online key for snapshot and timestamp.
func (s *Service) InstallRoot(ctx context.Context, root []byte, actor string) error {
	k, err := s.onlineKey(ctx)
	if err != nil {
		return err
	}
	tr, err := tufrepo.NewTrusted(root, s.now())
	if err != nil {
		return err
	}
	if err := onlineKeyListed(tr.Root, k.ID()); err != nil {
		return err
	}
	return s.St.WithRelease(ctx, func(tx store.ReleaseTx) error {
		docs, err := tx.Latest(ctx)
		if err != nil {
			return err
		}
		if _, ok := docs[tufrepo.RoleRoot]; ok {
			return fmt.Errorf("%w: a root is already installed; rotate it through the root chain", tufrepo.ErrRejected)
		}
		if err := tx.Insert(ctx, store.TUFDoc{Role: tufrepo.RoleRoot, Version: tr.Root.Signed.Version, Data: root, ExpiresAt: tr.Root.Signed.Expires, CreatedBy: actor}); err != nil {
			return err
		}
		docs[tufrepo.RoleRoot] = store.TUFDoc{Role: tufrepo.RoleRoot, Version: tr.Root.Signed.Version, Data: root}
		return s.refresh(ctx, tx, docs, k, true, actor)
	})
}

func onlineKeyListed(root *metadata.Metadata[metadata.RootType], id string) error {
	for _, role := range []string{tufrepo.RoleSnapshot, tufrepo.RoleTimestamp} {
		r := root.Signed.Roles[role]
		if r == nil || r.Threshold != 1 || len(r.KeyIDs) != 1 || r.KeyIDs[0] != id {
			return fmt.Errorf("%w: root version %d must name this Central's online key %s (alone, threshold 1) for %s", tufrepo.ErrRejected, root.Signed.Version, id, role)
		}
	}
	return nil
}

// Import verifies and stores uploaded metadata, then signs a new snapshot and timestamp.
func (s *Service) Import(ctx context.Context, files []tufrepo.File, actor string) ([]tufrepo.Accepted, error) {
	k, err := s.onlineKey(ctx)
	if err != nil {
		return nil, err
	}
	var changed []tufrepo.Accepted
	err = s.St.WithRelease(ctx, func(tx store.ReleaseTx) error {
		docs, err := tx.Latest(ctx)
		if err != nil {
			return err
		}
		cur, err := trustedFrom(docs)
		if err != nil {
			return err
		}
		next, acc, err := cur.Apply(files, s.now())
		if err != nil {
			return err
		}
		if err := onlineKeyListed(next.Root, k.ID()); err != nil {
			return err
		}
		rootChanged := false
		for _, a := range acc {
			if err := tx.Insert(ctx, store.TUFDoc{Role: a.Role, Version: a.Version, Data: a.Data, ExpiresAt: next.Expires(a.Role), CreatedBy: actor}); err != nil {
				return err
			}
			docs[a.Role] = store.TUFDoc{Role: a.Role, Version: a.Version, Data: a.Data}
			rootChanged = rootChanged || a.Role == tufrepo.RoleRoot
		}
		changed = acc
		if len(acc) == 0 {
			return nil
		}
		return s.refresh(ctx, tx, docs, k, rootChanged, actor)
	})
	return changed, err
}

// Refresh re-signs snapshot and timestamp when they are stale or near expiry. Every replica
// calls it periodically; the release lock makes it idempotent.
func (s *Service) Refresh(ctx context.Context) error {
	k, err := s.onlineKey(ctx)
	if err != nil {
		return err
	}
	return s.St.WithRelease(ctx, func(tx store.ReleaseTx) error {
		docs, err := tx.Latest(ctx)
		if err != nil {
			return err
		}
		if _, ok := docs[tufrepo.RoleRoot]; !ok {
			return ErrNotConfigured
		}
		return s.refresh(ctx, tx, docs, k, false, "central")
	})
}

func (s *Service) refresh(ctx context.Context, tx store.ReleaseTx, docs map[string]store.TUFDoc, k *tufrepo.Key, force bool, actor string) error {
	now := s.now()
	roles := map[string]int64{}
	if d, ok := docs[tufrepo.RoleTargets]; ok {
		roles[tufrepo.RoleTargets] = d.Version
		for _, c := range tufrepo.Classes {
			if d, ok := docs[c]; ok {
				roles[c] = d.Version
			}
		}
	}
	snap, haveSnap := docs[tufrepo.RoleSnapshot]
	needSnap := force || !haveSnap || snap.ExpiresAt.Sub(now) < snapshotRefresh || !snapshotLists(snap.Data, roles)
	if needSnap {
		v := int64(1)
		if haveSnap {
			v = snap.Version + 1
		}
		exp := now.Add(tufrepo.Expiry[tufrepo.RoleSnapshot]).Truncate(time.Second)
		b, err := tufrepo.SignSnapshot(v, exp, roles, k)
		if err != nil {
			return err
		}
		snap = store.TUFDoc{Role: tufrepo.RoleSnapshot, Version: v, Data: b, ExpiresAt: exp, CreatedBy: actor}
		if err := tx.Insert(ctx, snap); err != nil {
			return err
		}
	}
	ts, haveTS := docs[tufrepo.RoleTimestamp]
	if needSnap || !haveTS || ts.ExpiresAt.Sub(now) < timestampRefresh {
		v := int64(1)
		if haveTS {
			v = ts.Version + 1
		}
		exp := now.Add(tufrepo.Expiry[tufrepo.RoleTimestamp]).Truncate(time.Second)
		b, err := tufrepo.SignTimestamp(v, exp, snap.Data, k)
		if err != nil {
			return err
		}
		if err := tx.Insert(ctx, store.TUFDoc{Role: tufrepo.RoleTimestamp, Version: v, Data: b, ExpiresAt: exp, CreatedBy: actor}); err != nil {
			return err
		}
		s.log().Info("release metadata signed", "snapshot", snap.Version, "timestamp", v)
	}
	return nil
}

// snapshotLists reports whether a snapshot names exactly these role versions.
func snapshotLists(data []byte, roles map[string]int64) bool {
	m, err := (&metadata.Metadata[metadata.SnapshotType]{}).FromBytes(data)
	if err != nil || len(m.Signed.Meta) != len(roles) {
		return false
	}
	for role, v := range roles {
		mf := m.Signed.Meta[role+".json"]
		if mf == nil || mf.Version != v {
			return false
		}
	}
	return true
}

// Run refreshes every interval until ctx ends.
func (s *Service) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if err := s.Refresh(ctx); err != nil && !errors.Is(err, ErrNotConfigured) && ctx.Err() == nil {
			s.log().Warn("release metadata refresh failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Metadata returns a metadata file as devices request it: "timestamp.json" (always the newest)
// or "<version>.<role>.json" (consistent snapshot).
func (s *Service) Metadata(ctx context.Context, name string) ([]byte, error) {
	m := reMetaFile.FindStringSubmatch(name)
	if m == nil {
		return nil, ErrNotFound
	}
	role := m[2]
	if m[1] == "" {
		if role != tufrepo.RoleTimestamp {
			return nil, ErrNotFound
		}
		docs, err := s.St.LatestTUF(ctx)
		if err != nil {
			return nil, err
		}
		d, ok := docs[role]
		if !ok {
			return nil, ErrNotFound
		}
		return d.Data, nil
	}
	if role == tufrepo.RoleTimestamp {
		return nil, ErrNotFound
	}
	v, _ := strconv.ParseInt(m[1], 10, 64)
	d, err := s.St.TUFDocument(ctx, role, v)
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrNotFound
	}
	return d.Data, err
}

// Target is one published artefact.
type Target struct {
	Path      string         `json:"path"`
	Length    int64          `json:"length"`
	SHA256    string         `json:"sha256"`
	Custom    tufrepo.Custom `json:"custom"`
	Available bool           `json:"available" jsonschema:"description=The artefact has been uploaded"`
}

// Targets lists the currently published targets.
func (s *Service) Targets(ctx context.Context) ([]Target, error) {
	tr, err := s.trusted(ctx)
	if err != nil {
		return nil, err
	}
	out := []Target{}
	for p, tf := range tr.TargetsByPath() {
		c, _ := tufrepo.CustomOf(tf)
		sum := hex.EncodeToString(tf.Hashes["sha256"])
		out = append(out, Target{Path: p, Length: tf.Length, SHA256: sum, Custom: c, Available: s.hasBlob(ctx, sum, tf.Length)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

// Target returns one published target.
func (s *Service) Target(ctx context.Context, path string) (Target, error) {
	all, err := s.Targets(ctx)
	if err != nil {
		return Target{}, err
	}
	for _, t := range all {
		if t.Path == path {
			return t, nil
		}
	}
	return Target{}, ErrNotFound
}

func (s *Service) trusted(ctx context.Context) (*tufrepo.Trusted, error) {
	docs, err := s.St.LatestTUF(ctx)
	if err != nil {
		return nil, err
	}
	return trustedFrom(docs)
}

// RoleStatus summarises one role.
type RoleStatus struct {
	Role      string    `json:"role"`
	Version   int64     `json:"version"`
	ExpiresAt time.Time `json:"expires_at"`
	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by"`
}

// Status describes the repository.
type Status struct {
	Configured  bool         `json:"configured"`
	OnlineKeyID string       `json:"online_key_id,omitempty"`
	Roles       []RoleStatus `json:"roles"`
}

// Status reports keys, versions and expiry of every role.
func (s *Service) Status(ctx context.Context) (Status, error) {
	st := Status{Roles: []RoleStatus{}}
	id, _, err := s.St.ReleaseKey(ctx)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return st, err
	}
	st.OnlineKeyID = id
	docs, err := s.St.LatestTUF(ctx)
	if err != nil {
		return st, err
	}
	for _, role := range append([]string{tufrepo.RoleRoot, tufrepo.RoleTargets, tufrepo.RoleSnapshot, tufrepo.RoleTimestamp}, tufrepo.Classes...) {
		if d, ok := docs[role]; ok {
			st.Roles = append(st.Roles, RoleStatus{role, d.Version, d.ExpiresAt, d.CreatedAt, d.CreatedBy})
		}
	}
	_, st.Configured = docs[tufrepo.RoleTimestamp]
	st.Configured = st.Configured && id != ""
	return st, nil
}

func (s *Service) blobs() BlobStore {
	if s.Blobs != nil {
		return s.Blobs
	}
	return FSStore{Dir: s.Dir}
}

func (s *Service) hasBlob(ctx context.Context, sum string, length int64) bool {
	n, err := s.blobs().Size(ctx, sum)
	if err != nil && !errors.Is(err, ErrNotFound) {
		s.log().Warn("artefact store", "sha256", sum, "err", err)
	}
	return err == nil && n == length
}

func (s *Service) maxBlob() int64 {
	if s.MaxBlob > 0 {
		return s.MaxBlob
	}
	return 4 << 30
}

// MaxBlobSize is the upload limit.
func (s *Service) MaxBlobSize() int64 { return s.maxBlob() }

// PutBlob stores an artefact under its SHA-256. The content is streamed to a spool file and
// handed to the store only when its hash matches; existing blobs are left untouched.
func (s *Service) PutBlob(ctx context.Context, sum string, r io.Reader) (int64, error) {
	if !reSHA256.MatchString(sum) {
		return 0, fmt.Errorf("%w: name must be the lower-case hex SHA-256", ErrBlob)
	}
	bs := s.blobs()
	dir := bs.SpoolDir()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return 0, err
	}
	tmp, err := os.CreateTemp(dir, ".upload-*")
	if err != nil {
		return 0, err
	}
	defer os.Remove(tmp.Name())
	h := sha256.New()
	limit := s.maxBlob()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(r, limit+1))
	if err == nil && n > limit {
		err = fmt.Errorf("%w: larger than %d bytes", ErrBlob, limit)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return 0, err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != sum {
		return 0, fmt.Errorf("%w: content hash %s does not match %s", ErrBlob, got, sum)
	}
	if s.hasBlob(ctx, sum, n) {
		return n, nil
	}
	return n, bs.Put(ctx, sum, tmp.Name(), n)
}

// OpenTarget opens an artefact as devices request it with consistent snapshots:
// "<dir>/<sha256>.<name>" for the target "<dir>/<name>". Only published targets are served.
func (s *Service) OpenTarget(ctx context.Context, reqPath string) (io.ReadCloser, int64, error) {
	dir, base := filepath.Split(reqPath)
	sum, name, ok := strings.Cut(base, ".")
	if !ok || !reSHA256.MatchString(sum) {
		return nil, 0, ErrNotFound
	}
	tr, err := s.trusted(ctx)
	if err != nil {
		return nil, 0, err
	}
	tf, ok := tr.TargetsByPath()[dir+name]
	if !ok || hex.EncodeToString(tf.Hashes["sha256"]) != sum || !s.hasBlob(ctx, sum, tf.Length) {
		return nil, 0, ErrNotFound
	}
	f, err := s.blobs().Open(ctx, sum)
	if err != nil {
		return nil, 0, err
	}
	return f, tf.Length, nil
}

// KeyJSON renders a TUF public key as the JSON gencore-release takes.
func KeyJSON(k *metadata.Key) ([]byte, error) { return json.MarshalIndent(k, "", "  ") }
