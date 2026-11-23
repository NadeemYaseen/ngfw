package tufrepo

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"
)

// Repo is the release-side working copy of root, top-level targets and the class delegations
// (ADR-0022 §7). Layout under Dir:
//
//	keys/root-1.key … root-N.key, keys/targets.key, keys/<class>.key   (development keys only)
//	metadata/<N>.root.json   every root version (the chain devices walk)
//	metadata/targets.json, metadata/<class>.json   latest versions
//
// Snapshot and timestamp are not here: Central signs them with its online key.
type Repo struct {
	Dir       string
	Roots     []*metadata.Metadata[metadata.RootType] // ascending versions
	Targets   *metadata.Metadata[metadata.TargetsType]
	Delegated map[string]*metadata.Metadata[metadata.TargetsType]
	Now       func() time.Time
}

// InitOptions configures Init.
type InitOptions struct {
	// Online is Central's snapshot/timestamp public key (gencore-central init-release).
	Online *metadata.Key
	// RootKeys and RootThreshold default to 3 and 2 (ADR-0019).
	RootKeys, RootThreshold int
	Now                     func() time.Time
}

func (r *Repo) now() time.Time {
	if r.Now != nil {
		return r.Now().UTC()
	}
	return time.Now().UTC()
}

func (r *Repo) keyPath(name string) string { return filepath.Join(r.Dir, "keys", name+".key") }
func (r *Repo) metaPath(name string) string {
	return filepath.Join(r.Dir, "metadata", name)
}

// Init creates a new repository with fresh development keys.
func Init(dir string, opts InitOptions) (*Repo, error) {
	if opts.Online == nil {
		return nil, errors.New("tufrepo: the online (Central) public key is required")
	}
	if opts.RootKeys == 0 {
		opts.RootKeys, opts.RootThreshold = 3, 2
	}
	if opts.RootThreshold < 1 || opts.RootThreshold > opts.RootKeys {
		return nil, errors.New("tufrepo: root threshold out of range")
	}
	if _, err := os.Stat(filepath.Join(dir, "metadata")); err == nil {
		return nil, fmt.Errorf("tufrepo: %s already holds a repository", dir)
	}
	for _, d := range []string{"keys", "metadata"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			return nil, err
		}
	}
	r := &Repo{Dir: dir, Delegated: map[string]*metadata.Metadata[metadata.TargetsType]{}, Now: opts.Now}
	now := r.now()

	newKey := func(name string) (*Key, error) {
		k, err := GenerateKey()
		if err != nil {
			return nil, err
		}
		b, err := k.PEM()
		if err != nil {
			return nil, err
		}
		return k, os.WriteFile(r.keyPath(name), b, 0o600)
	}

	root := metadata.Root(now.Add(Expiry[RoleRoot]).Truncate(time.Second))
	root.Signed.ConsistentSnapshot = true
	var rootKeys []*Key
	for i := 1; i <= opts.RootKeys; i++ {
		k, err := newKey("root-" + strconv.Itoa(i))
		if err != nil {
			return nil, err
		}
		rootKeys = append(rootKeys, k)
		if err := root.Signed.AddKey(k.Public(), RoleRoot); err != nil {
			return nil, err
		}
	}
	root.Signed.Roles[RoleRoot].Threshold = opts.RootThreshold
	tk, err := newKey(RoleTargets)
	if err != nil {
		return nil, err
	}
	if err := root.Signed.AddKey(tk.Public(), RoleTargets); err != nil {
		return nil, err
	}
	for _, role := range []string{RoleSnapshot, RoleTimestamp} {
		if err := root.Signed.AddKey(opts.Online, role); err != nil {
			return nil, err
		}
	}
	for _, k := range rootKeys {
		if _, err := root.Sign(k.Signer()); err != nil {
			return nil, err
		}
	}
	r.Roots = append(r.Roots, root)

	targets := metadata.Targets(now.Add(Expiry[RoleTargets]).Truncate(time.Second))
	targets.Signed.Delegations = &metadata.Delegations{Keys: map[string]*metadata.Key{}}
	for _, class := range Classes {
		k, err := newKey(class)
		if err != nil {
			return nil, err
		}
		targets.Signed.Delegations.Keys[k.ID()] = k.Public()
		targets.Signed.Delegations.Roles = append(targets.Signed.Delegations.Roles, metadata.DelegatedRole{
			Name: class, KeyIDs: []string{k.ID()}, Threshold: 1, Terminating: true, Paths: DelegationPaths(class),
		})
		d := metadata.Targets(now.Add(Expiry[class]).Truncate(time.Second))
		if _, err := d.Sign(k.Signer()); err != nil {
			return nil, err
		}
		r.Delegated[class] = d
	}
	if _, err := targets.Sign(tk.Signer()); err != nil {
		return nil, err
	}
	r.Targets = targets
	return r, r.save()
}

// Open loads an existing repository.
func Open(dir string) (*Repo, error) {
	r := &Repo{Dir: dir, Delegated: map[string]*metadata.Metadata[metadata.TargetsType]{}}
	entries, err := os.ReadDir(filepath.Join(dir, "metadata"))
	if err != nil {
		return nil, err
	}
	type rootFile struct {
		n    int
		name string
	}
	var roots []rootFile
	for _, e := range entries {
		if n, ok := strings.CutSuffix(e.Name(), ".root.json"); ok {
			v, err := strconv.Atoi(n)
			if err == nil {
				roots = append(roots, rootFile{v, e.Name()})
			}
		}
	}
	sort.Slice(roots, func(i, j int) bool { return roots[i].n < roots[j].n })
	for _, rf := range roots {
		m, err := (&metadata.Metadata[metadata.RootType]{}).FromFile(r.metaPath(rf.name))
		if err != nil {
			return nil, err
		}
		r.Roots = append(r.Roots, m)
	}
	if len(r.Roots) == 0 {
		return nil, fmt.Errorf("tufrepo: %s has no root metadata", dir)
	}
	if r.Targets, err = (&metadata.Metadata[metadata.TargetsType]{}).FromFile(r.metaPath("targets.json")); err != nil {
		return nil, err
	}
	for _, class := range Classes {
		d, err := (&metadata.Metadata[metadata.TargetsType]{}).FromFile(r.metaPath(class + ".json"))
		if err != nil {
			return nil, err
		}
		r.Delegated[class] = d
	}
	return r, nil
}

func (r *Repo) save() error {
	for _, root := range r.Roots {
		if err := root.ToFile(r.metaPath(fmt.Sprintf("%d.root.json", root.Signed.Version)), true); err != nil {
			return err
		}
	}
	if err := r.Targets.ToFile(r.metaPath("targets.json"), true); err != nil {
		return err
	}
	for class, d := range r.Delegated {
		if err := d.ToFile(r.metaPath(class+".json"), true); err != nil {
			return err
		}
	}
	return nil
}

// Root returns the newest root.
func (r *Repo) Root() *metadata.Metadata[metadata.RootType] { return r.Roots[len(r.Roots)-1] }

// AddTarget adds (or replaces) one target in its class delegation, bumps that role's version
// and expiry and signs it with the class key from keys/.
func (r *Repo) AddTarget(path string, data []byte, c Custom) (*metadata.TargetFiles, error) {
	if err := c.Validate(path); err != nil {
		return nil, err
	}
	class, _ := ClassOf(path)
	tf, err := metadata.TargetFile().FromBytes(path, data, "sha256")
	if err != nil {
		return nil, err
	}
	tf.Custom = c.RawCustom()
	d := r.Delegated[class]
	d.Signed.Targets[path] = tf
	return tf, r.resign(class)
}

// RemoveTarget withdraws a target.
func (r *Repo) RemoveTarget(path string) error {
	class, ok := ClassOf(path)
	if !ok {
		return fmt.Errorf("%w: path %q", ErrInvalidTarget, path)
	}
	if _, ok := r.Delegated[class].Signed.Targets[path]; !ok {
		return fmt.Errorf("tufrepo: no target %q", path)
	}
	delete(r.Delegated[class].Signed.Targets, path)
	return r.resign(class)
}

// Resign re-signs a role with a new version and expiry (periodic refresh before expiry).
func (r *Repo) Resign(role string) error { return r.resign(role) }

func (r *Repo) resign(role string) error {
	k, err := LoadKey(r.keyPath(role))
	if err != nil {
		return fmt.Errorf("tufrepo: signing key for %s: %w", role, err)
	}
	switch {
	case role == RoleTargets:
		r.Targets.Signed.Version++
		r.Targets.Signed.Expires = r.now().Add(Expiry[role]).Truncate(time.Second)
		r.Targets.ClearSignatures()
		_, err = r.Targets.Sign(k.Signer())
	case IsClass(role):
		d := r.Delegated[role]
		d.Signed.Version++
		d.Signed.Expires = r.now().Add(Expiry[role]).Truncate(time.Second)
		d.ClearSignatures()
		_, err = d.Sign(k.Signer())
	default:
		return fmt.Errorf("tufrepo: cannot re-sign %q here", role)
	}
	if err != nil {
		return err
	}
	return r.save()
}

// RotateOnline replaces Central's online key in a new root version signed by the current root
// keys (threshold) — used when Central's key is lost or rotated.
func (r *Repo) RotateOnline(online *metadata.Key) error {
	cur := r.Root()
	next := metadata.Root(r.now().Add(Expiry[RoleRoot]).Truncate(time.Second))
	next.Signed = cur.Signed
	next.Signed.Keys = map[string]*metadata.Key{}
	for id, k := range cur.Signed.Keys {
		next.Signed.Keys[id] = k
	}
	next.Signed.Roles = map[string]*metadata.Role{}
	for name, role := range cur.Signed.Roles {
		cp := *role
		cp.KeyIDs = append([]string(nil), role.KeyIDs...)
		next.Signed.Roles[name] = &cp
	}
	next.Signed.Version = cur.Signed.Version + 1
	next.Signed.Expires = r.now().Add(Expiry[RoleRoot]).Truncate(time.Second)
	for _, role := range []string{RoleSnapshot, RoleTimestamp} {
		for _, id := range append([]string(nil), next.Signed.Roles[role].KeyIDs...) {
			if err := next.Signed.RevokeKey(id, role); err != nil {
				return err
			}
		}
		if err := next.Signed.AddKey(online, role); err != nil {
			return err
		}
	}
	next.Signatures = nil
	for i := 1; ; i++ {
		k, err := LoadKey(r.keyPath("root-" + strconv.Itoa(i)))
		if errors.Is(err, fs.ErrNotExist) {
			break
		}
		if err != nil {
			return err
		}
		if _, err := next.Sign(k.Signer()); err != nil {
			return err
		}
	}
	r.Roots = append(r.Roots, next)
	return r.save()
}

// File is one metadata document as uploaded to Central.
type File struct {
	Role    string `json:"role"`
	Version int64  `json:"version"`
	Data    []byte `json:"data"`
}

// Files returns every root version, targets and the class delegations, in upload order.
func (r *Repo) Files() ([]File, error) {
	var out []File
	for _, root := range r.Roots {
		b, err := root.ToBytes(false)
		if err != nil {
			return nil, err
		}
		out = append(out, File{RoleRoot, root.Signed.Version, b})
	}
	b, err := r.Targets.ToBytes(false)
	if err != nil {
		return nil, err
	}
	out = append(out, File{RoleTargets, r.Targets.Signed.Version, b})
	for _, class := range Classes {
		d := r.Delegated[class]
		b, err := d.ToBytes(false)
		if err != nil {
			return nil, err
		}
		out = append(out, File{class, d.Signed.Version, b})
	}
	return out, nil
}

func sha256Hex(b []byte) (metadata.HexBytes, error) {
	sum := sha256.Sum256(b)
	return metadata.HexBytes(sum[:]), nil
}
