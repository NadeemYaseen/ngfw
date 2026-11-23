package tufrepo

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"
)

// ErrRejected marks uploaded metadata that does not verify against the trusted chain.
var ErrRejected = errors.New("tufrepo: metadata rejected")

func reject(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrRejected, fmt.Sprintf(format, a...))
}

// Trusted is the verified release-side state Central holds (ADR-0022 §1): the newest root, the
// top-level targets and the class delegations, each with the exact bytes that were accepted.
type Trusted struct {
	Root      *metadata.Metadata[metadata.RootType]
	Targets   *metadata.Metadata[metadata.TargetsType]
	Delegated map[string]*metadata.Metadata[metadata.TargetsType]
	Raw       map[string][]byte // role → accepted bytes of the current version
}

// NewTrusted bootstraps from a root the operator installed out of band (the same root.json
// shipped in the appliance image). The root must be self-signed by its own threshold.
func NewTrusted(root []byte, now time.Time) (*Trusted, error) {
	m, err := (&metadata.Metadata[metadata.RootType]{}).FromBytes(root)
	if err != nil {
		return nil, reject("root: %v", err)
	}
	if err := m.VerifyDelegate(RoleRoot, m); err != nil {
		return nil, reject("root is not signed by its own threshold: %v", err)
	}
	if m.Signed.IsExpired(now) {
		return nil, reject("root version %d expired %s", m.Signed.Version, m.Signed.Expires)
	}
	return &Trusted{Root: m, Delegated: map[string]*metadata.Metadata[metadata.TargetsType]{}, Raw: map[string][]byte{RoleRoot: root}}, nil
}

func (t *Trusted) clone() *Trusted {
	c := &Trusted{Root: t.Root, Targets: t.Targets, Delegated: map[string]*metadata.Metadata[metadata.TargetsType]{}, Raw: map[string][]byte{}}
	for k, v := range t.Delegated {
		c.Delegated[k] = v
	}
	for k, v := range t.Raw {
		c.Raw[k] = v
	}
	return c
}

// Version returns the current version of a role (0 if none).
func (t *Trusted) Version(role string) int64 {
	switch {
	case role == RoleRoot:
		return t.Root.Signed.Version
	case role == RoleTargets:
		if t.Targets == nil {
			return 0
		}
		return t.Targets.Signed.Version
	default:
		if d := t.Delegated[role]; d != nil {
			return d.Signed.Version
		}
		return 0
	}
}

// Accepted describes one document a batch changed.
type Accepted struct {
	Role    string
	Version int64
	Data    []byte
}

// Apply verifies a batch of uploaded documents in order and returns the new state and the
// documents that changed it. Documents identical to an already accepted version are skipped,
// so a full re-upload is idempotent. Nothing is changed when any document is rejected.
func (t *Trusted) Apply(files []File, now time.Time) (*Trusted, []Accepted, error) {
	next := t.clone()
	var changed []Accepted
	for _, f := range files {
		ok, err := next.accept(f, now)
		if err != nil {
			return nil, nil, err
		}
		if ok {
			changed = append(changed, Accepted{f.Role, next.Version(f.Role), f.Data})
		}
	}
	// After the whole batch every delegation must verify against the (possibly new) targets,
	// and the (possibly new) targets against the root.
	if next.Targets != nil {
		if err := next.Root.VerifyDelegate(RoleTargets, next.Targets); err != nil {
			return nil, nil, reject("targets version %d no longer verifies against root version %d; upload a re-signed targets", next.Targets.Signed.Version, next.Root.Signed.Version)
		}
		for class, d := range next.Delegated {
			if err := next.Targets.VerifyDelegate(class, d); err != nil {
				return nil, nil, reject("%s version %d no longer verifies against targets version %d; upload a re-signed %s", class, d.Signed.Version, next.Targets.Signed.Version, class)
			}
		}
	}
	return next, changed, nil
}

func (t *Trusted) accept(f File, now time.Time) (bool, error) {
	switch {
	case f.Role == RoleRoot:
		return t.acceptRoot(f.Data, now)
	case f.Role == RoleTargets:
		return t.acceptTargets(f.Data, now)
	case IsClass(f.Role):
		return t.acceptDelegated(f.Role, f.Data, now)
	default:
		return false, reject("unknown role %q", f.Role)
	}
}

func (t *Trusted) acceptRoot(data []byte, now time.Time) (bool, error) {
	m, err := (&metadata.Metadata[metadata.RootType]{}).FromBytes(data)
	if err != nil {
		return false, reject("root: %v", err)
	}
	cur := t.Root.Signed.Version
	switch v := m.Signed.Version; {
	case v <= cur:
		// Older roots are part of the chain the uploader holds; they must be ones we know.
		if v == cur && !bytes.Equal(data, t.Raw[RoleRoot]) {
			return false, reject("root version %d differs from the accepted one", v)
		}
		return false, nil
	case v != cur+1:
		return false, reject("root version %d skips version %d", v, cur+1)
	}
	if err := t.Root.VerifyDelegate(RoleRoot, m); err != nil {
		return false, reject("root version %d is not signed by the threshold of version %d: %v", m.Signed.Version, cur, err)
	}
	if err := m.VerifyDelegate(RoleRoot, m); err != nil {
		return false, reject("root version %d is not signed by its own threshold: %v", m.Signed.Version, err)
	}
	if m.Signed.IsExpired(now) {
		return false, reject("root version %d is expired", m.Signed.Version)
	}
	if !m.Signed.ConsistentSnapshot {
		return false, reject("root version %d disables consistent snapshots", m.Signed.Version)
	}
	t.Root, t.Raw[RoleRoot] = m, data
	return true, nil
}

func (t *Trusted) acceptTargets(data []byte, now time.Time) (bool, error) {
	m, err := (&metadata.Metadata[metadata.TargetsType]{}).FromBytes(data)
	if err != nil {
		return false, reject("targets: %v", err)
	}
	if done, err := t.sameOrNewer(RoleTargets, m.Signed.Version, data); done || err != nil {
		return false, err
	}
	if err := t.Root.VerifyDelegate(RoleTargets, m); err != nil {
		return false, reject("targets version %d is not signed by the root's targets keys: %v", m.Signed.Version, err)
	}
	if m.Signed.IsExpired(now) {
		return false, reject("targets version %d is expired", m.Signed.Version)
	}
	if len(m.Signed.Targets) != 0 {
		return false, reject("top-level targets must list no files; every file belongs to a class delegation")
	}
	if err := checkLayout(m.Signed.Delegations); err != nil {
		return false, err
	}
	t.Targets, t.Raw[RoleTargets] = m, data
	return true, nil
}

// checkLayout enforces ADR-0022 §3: exactly one terminating delegation per class covering
// "<class>/*" and nothing else, so a key for one class can never sign another class's files.
func checkLayout(d *metadata.Delegations) error {
	if d == nil || d.SuccinctRoles != nil || len(d.Roles) != len(Classes) {
		return reject("targets must delegate exactly the classes %v", Classes)
	}
	seen := map[string]bool{}
	for _, r := range d.Roles {
		if !IsClass(r.Name) || seen[r.Name] {
			return reject("unexpected delegation %q", r.Name)
		}
		seen[r.Name] = true
		if !r.Terminating || len(r.PathHashPrefixes) != 0 || !slices.Equal(r.Paths, DelegationPaths(r.Name)) {
			return reject("delegation %q must be terminating with paths %q", r.Name, DelegationPaths(r.Name))
		}
		if r.Threshold < 1 || len(r.KeyIDs) < r.Threshold {
			return reject("delegation %q threshold %d with %d keys", r.Name, r.Threshold, len(r.KeyIDs))
		}
	}
	return nil
}

func (t *Trusted) acceptDelegated(class string, data []byte, now time.Time) (bool, error) {
	if t.Targets == nil {
		return false, reject("%s uploaded before any targets metadata", class)
	}
	m, err := (&metadata.Metadata[metadata.TargetsType]{}).FromBytes(data)
	if err != nil {
		return false, reject("%s: %v", class, err)
	}
	if done, err := t.sameOrNewer(class, m.Signed.Version, data); done || err != nil {
		return false, err
	}
	if err := t.Targets.VerifyDelegate(class, m); err != nil {
		return false, reject("%s version %d is not signed by its delegated keys: %v", class, m.Signed.Version, err)
	}
	if m.Signed.IsExpired(now) {
		return false, reject("%s version %d is expired", class, m.Signed.Version)
	}
	if m.Signed.Delegations != nil {
		return false, reject("%s must not delegate further", class)
	}
	for path, tf := range m.Signed.Targets {
		tf.Path = path
		c, err := CustomOf(tf)
		if err != nil {
			return false, reject("%s: %v", class, err)
		}
		if c.Class != class {
			return false, reject("%s: target %q has class %q", class, path, c.Class)
		}
		if len(tf.Hashes["sha256"]) != 32 || tf.Length <= 0 {
			return false, reject("%s: target %q needs a sha256 hash and a length", class, path)
		}
	}
	t.Delegated[class], t.Raw[class] = m, data
	return true, nil
}

// sameOrNewer: an identical copy of the current version is a no-op, anything else must be newer.
func (t *Trusted) sameOrNewer(role string, v int64, data []byte) (bool, error) {
	cur := t.Version(role)
	if v == cur && bytes.Equal(data, t.Raw[role]) {
		return true, nil
	}
	if v <= cur {
		return true, reject("%s version %d is not newer than accepted version %d (rollback)", role, v, cur)
	}
	return false, nil
}

// TargetsByPath lists every target across the class delegations.
func (t *Trusted) TargetsByPath() map[string]*metadata.TargetFiles {
	out := map[string]*metadata.TargetFiles{}
	for _, d := range t.Delegated {
		for p, tf := range d.Signed.Targets {
			tf.Path = p
			out[p] = tf
		}
	}
	return out
}

// Restore rebuilds the trusted state from documents this package accepted earlier (Central's
// database). Signatures are checked again, but not expiry: an expired root must still be the
// anchor that verifies its successor.
func Restore(raw map[string][]byte) (*Trusted, error) {
	rb, ok := raw[RoleRoot]
	if !ok {
		return nil, errors.New("tufrepo: no root installed")
	}
	root, err := (&metadata.Metadata[metadata.RootType]{}).FromBytes(rb)
	if err != nil {
		return nil, err
	}
	if err := root.VerifyDelegate(RoleRoot, root); err != nil {
		return nil, fmt.Errorf("tufrepo: stored root does not verify: %w", err)
	}
	t := &Trusted{Root: root, Delegated: map[string]*metadata.Metadata[metadata.TargetsType]{}, Raw: map[string][]byte{RoleRoot: rb}}
	if tb, ok := raw[RoleTargets]; ok {
		if t.Targets, err = (&metadata.Metadata[metadata.TargetsType]{}).FromBytes(tb); err != nil {
			return nil, err
		}
		t.Raw[RoleTargets] = tb
		for _, class := range Classes {
			db, ok := raw[class]
			if !ok {
				continue
			}
			d, err := (&metadata.Metadata[metadata.TargetsType]{}).FromBytes(db)
			if err != nil {
				return nil, err
			}
			if err := t.Targets.VerifyDelegate(class, d); err != nil {
				return nil, fmt.Errorf("tufrepo: stored %s does not verify: %w", class, err)
			}
			t.Delegated[class], t.Raw[class] = d, db
		}
	}
	return t, nil
}

// Expires returns the expiry of the current version of a role (zero if none).
func (t *Trusted) Expires(role string) time.Time {
	switch {
	case role == RoleRoot:
		return t.Root.Signed.Expires
	case role == RoleTargets && t.Targets != nil:
		return t.Targets.Signed.Expires
	case t.Delegated[role] != nil:
		return t.Delegated[role].Signed.Expires
	}
	return time.Time{}
}
