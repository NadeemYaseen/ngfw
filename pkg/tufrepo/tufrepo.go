// Package tufrepo holds the Gencore conventions on top of TUF (ADR-0019, ADR-0022): the role
// layout with one delegation per artefact class, the custom.gencore target fields, version
// ordering, Ed25519 file keys for development, and the snapshot/timestamp signing that Central's
// release service performs. It is shared by gencore-release, Central and the agent.
package tufrepo

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

// Top-level role names.
const (
	RoleRoot      = "root"
	RoleTargets   = "targets"
	RoleSnapshot  = "snapshot"
	RoleTimestamp = "timestamp"
)

// Artefact classes; each is a delegated role of the same name covering "<class>/*".
const (
	ClassOS       = "os"
	ClassRulesets = "rulesets"
	ClassFeeds    = "feeds"
	ClassGeoIP    = "geoip"
)

// Classes lists every artefact class in a fixed order.
var Classes = []string{ClassOS, ClassRulesets, ClassFeeds, ClassGeoIP}

// DelegationPaths are the path patterns of a class delegation. TUF matches patterns segment by
// segment, so both depths are listed: "<class>/<name>" and "<class>/<sub>/<name>".
func DelegationPaths(class string) []string { return []string{class + "/*", class + "/*/*"} }

// PerFile reports whether a class's targets are independent files, each with its own version
// (threat feeds, URL category lists and rule feeds, one target per list): versions are ordered
// per target path, and every newer target is offered, not only the class's newest.
func PerFile(class string) bool { return class == ClassFeeds || class == ClassRulesets }

// IsClass reports whether c is a known artefact class.
func IsClass(c string) bool { return slices.Contains(Classes, c) }

// Expiry per role (ADR-0019 key inventory).
var Expiry = map[string]time.Duration{
	RoleRoot:      365 * 24 * time.Hour,
	RoleTargets:   90 * 24 * time.Hour,
	RoleSnapshot:  7 * 24 * time.Hour,
	RoleTimestamp: 24 * time.Hour,
	ClassOS:       30 * 24 * time.Hour,
	ClassGeoIP:    30 * 24 * time.Hour,
	ClassRulesets: 7 * 24 * time.Hour,
	ClassFeeds:    7 * 24 * time.Hour,
}

// Channels a target may be published on.
const (
	ChannelStable = "stable"
	ChannelBeta   = "beta"
)

// Custom is the custom.gencore object every Gencore target carries.
type Custom struct {
	Class           string   `json:"class"`
	Version         string   `json:"version"`
	Compatible      []string `json:"compatible,omitempty"`
	MinAgentVersion string   `json:"min_agent_version,omitempty"`
	Channel         string   `json:"channel"`
	Reboot          bool     `json:"reboot,omitempty"`
}

type customEnvelope struct {
	Gencore *Custom `json:"gencore"`
}

var (
	reVersion    = regexp.MustCompile(`^[0-9]{1,9}(\.[0-9]{1,9}){0,3}$`)
	reCompatible = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	rePath       = regexp.MustCompile(`^[a-z]+/[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$`)
)

// ErrInvalidTarget marks a target whose path or custom fields break the conventions.
var ErrInvalidTarget = errors.New("tufrepo: invalid target")

// ClassOf returns the class a target path belongs to ("os/edge/x.raucb" → "os").
func ClassOf(path string) (string, bool) {
	c, _, ok := strings.Cut(path, "/")
	return c, ok && IsClass(c)
}

// ValidPath checks a target path: "<class>/<name>" or "<class>/<sub>/<name>", no "..", no empty
// segments.
func ValidPath(path string) error {
	if !rePath.MatchString(path) || strings.Contains(path, "//") || strings.HasSuffix(path, "/") || strings.Count(path, "/") > 2 {
		return fmt.Errorf("%w: path %q", ErrInvalidTarget, path)
	}
	for _, seg := range strings.Split(path, "/") {
		if seg == "." || seg == ".." {
			return fmt.Errorf("%w: path %q", ErrInvalidTarget, path)
		}
	}
	if _, ok := ClassOf(path); !ok {
		return fmt.Errorf("%w: path %q has no known class prefix", ErrInvalidTarget, path)
	}
	return nil
}

// Validate checks the fields against the target path.
func (c Custom) Validate(path string) error {
	if err := ValidPath(path); err != nil {
		return err
	}
	class, _ := ClassOf(path)
	switch {
	case c.Class != class:
		return fmt.Errorf("%w: %s: class %q does not match its delegation %q", ErrInvalidTarget, path, c.Class, class)
	case !reVersion.MatchString(c.Version):
		return fmt.Errorf("%w: %s: version %q is not dotted numeric", ErrInvalidTarget, path, c.Version)
	case c.MinAgentVersion != "" && !reVersion.MatchString(c.MinAgentVersion):
		return fmt.Errorf("%w: %s: min_agent_version %q is not dotted numeric", ErrInvalidTarget, path, c.MinAgentVersion)
	case c.Channel != ChannelStable && c.Channel != ChannelBeta:
		return fmt.Errorf("%w: %s: channel must be stable or beta", ErrInvalidTarget, path)
	case class == ClassOS && len(c.Compatible) == 0:
		return fmt.Errorf("%w: %s: os targets need compatible", ErrInvalidTarget, path)
	}
	for _, s := range c.Compatible {
		if !reCompatible.MatchString(s) {
			return fmt.Errorf("%w: %s: compatible %q", ErrInvalidTarget, path, s)
		}
	}
	return nil
}

// RawCustom encodes c as a target's custom field.
func (c Custom) RawCustom() *json.RawMessage {
	b, _ := json.Marshal(customEnvelope{Gencore: &c})
	raw := json.RawMessage(b)
	return &raw
}

// CustomOf decodes and validates a target's custom.gencore object.
func CustomOf(tf *metadata.TargetFiles) (Custom, error) {
	if tf == nil || tf.Custom == nil {
		return Custom{}, fmt.Errorf("%w: no custom.gencore", ErrInvalidTarget)
	}
	var env customEnvelope
	if err := json.Unmarshal(*tf.Custom, &env); err != nil || env.Gencore == nil {
		return Custom{}, fmt.Errorf("%w: custom.gencore: %v", ErrInvalidTarget, err)
	}
	return *env.Gencore, env.Gencore.Validate(tf.Path)
}

// CompareVersions compares dotted numeric versions number by number; missing parts count as 0
// ("1.2" == "1.2.0"). It fails for anything else.
func CompareVersions(a, b string) (int, error) {
	pa, err := versionParts(a)
	if err != nil {
		return 0, err
	}
	pb, err := versionParts(b)
	if err != nil {
		return 0, err
	}
	for i := range max(len(pa), len(pb)) {
		var x, y uint64
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		if x != y {
			if x < y {
				return -1, nil
			}
			return 1, nil
		}
	}
	return 0, nil
}

// AgentVersion extracts the dotted numeric core of a build version ("v1.4.2-3-gabc" → "1.4.2").
// It returns "" for development builds without one.
func AgentVersion(v string) string {
	v = strings.TrimPrefix(v, "v")
	end := 0
	for end < len(v) && (v[end] == '.' || (v[end] >= '0' && v[end] <= '9')) {
		end++
	}
	v = strings.TrimSuffix(v[:end], ".")
	if !reVersion.MatchString(v) {
		return ""
	}
	return v
}

func versionParts(v string) ([]uint64, error) {
	if !reVersion.MatchString(v) {
		return nil, fmt.Errorf("tufrepo: version %q is not dotted numeric", v)
	}
	parts := strings.Split(v, ".")
	out := make([]uint64, len(parts))
	for i, p := range parts {
		n, err := strconv.ParseUint(p, 10, 64)
		if err != nil {
			return nil, err
		}
		out[i] = n
	}
	return out, nil
}

// Key is an Ed25519 signing key. File keys are for development and CI; production keys live in
// HSMs behind the same Signer interface (SEC-02).
type Key struct{ priv ed25519.PrivateKey }

// GenerateKey creates a fresh key.
func GenerateKey() (*Key, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Key{priv: priv}, nil
}

// KeyFromSeed builds a key from a 32-byte seed (sealed storage in Central).
func KeyFromSeed(seed []byte) (*Key, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("tufrepo: key seed must be 32 bytes")
	}
	return &Key{priv: ed25519.NewKeyFromSeed(seed)}, nil
}

// Seed returns the 32-byte seed.
func (k *Key) Seed() []byte { return k.priv.Seed() }

// PEM encodes the private key (PKCS#8).
func (k *Key) PEM() ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(k.priv)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// ParseKey decodes a PKCS#8 PEM Ed25519 key.
func ParseKey(b []byte) (*Key, error) {
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "PRIVATE KEY" {
		return nil, errors.New("tufrepo: key is not a PEM private key")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	ek, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("tufrepo: key is not Ed25519")
	}
	return &Key{priv: ek}, nil
}

// LoadKey reads a key file.
func LoadKey(path string) (*Key, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseKey(b)
}

// Public returns the TUF public key.
func (k *Key) Public() *metadata.Key {
	pk, err := metadata.KeyFromPublicKey(k.priv.Public())
	if err != nil {
		panic(err) // Ed25519 keys always convert
	}
	return pk
}

// ID returns the TUF key id.
func (k *Key) ID() string {
	id, err := k.Public().ID()
	if err != nil {
		panic(err)
	}
	return id
}

// Signer returns a sigstore signer for metadata.Sign.
func (k *Key) Signer() signature.Signer {
	s, err := signature.LoadSigner(k.priv, crypto.Hash(0))
	if err != nil {
		panic(err)
	}
	return s
}

// SignSnapshot builds and signs snapshot metadata listing the given targets role versions.
func SignSnapshot(version int64, expires time.Time, roles map[string]int64, key *Key) ([]byte, error) {
	snap := metadata.Snapshot(expires.UTC().Truncate(time.Second))
	snap.Signed.Version = version
	snap.Signed.Meta = map[string]*metadata.MetaFiles{}
	for role, v := range roles {
		snap.Signed.Meta[role+".json"] = metadata.MetaFile(v)
	}
	if _, err := snap.Sign(key.Signer()); err != nil {
		return nil, err
	}
	return snap.ToBytes(false)
}

// SignTimestamp builds and signs timestamp metadata for a snapshot.
func SignTimestamp(version int64, expires time.Time, snapshot []byte, key *Key) ([]byte, error) {
	s, err := (&metadata.Metadata[metadata.SnapshotType]{}).FromBytes(snapshot)
	if err != nil {
		return nil, err
	}
	ts := metadata.Timestamp(expires.UTC().Truncate(time.Second))
	ts.Signed.Version = version
	mf := metadata.MetaFile(s.Signed.Version)
	mf.Length = int64(len(snapshot))
	sum, err := sha256Hex(snapshot)
	if err != nil {
		return nil, err
	}
	mf.Hashes = metadata.Hashes{"sha256": sum}
	ts.Signed.Meta = map[string]*metadata.MetaFiles{"snapshot.json": mf}
	if _, err := ts.Sign(key.Signer()); err != nil {
		return nil, err
	}
	return ts.ToBytes(false)
}
