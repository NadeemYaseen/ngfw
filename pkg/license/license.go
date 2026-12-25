// Package license parses, verifies and evaluates Gencore licence files (DOC-04, ADR-0132).
//
// A licence file is a small JSON envelope around a payload (the entitlement: customer, tier,
// features, term, number of appliances) and an Ed25519 signature over that payload made with a
// key Gencore holds. Appliances and Central verify it offline against the public keys compiled
// into the product; nothing is fetched from Gencore.
//
//	{"format":"gencore-license-v1","key_id":"…","payload":"<base64 JSON>","signature":"<base64>"}
//
// The signature covers SigningContext followed by the payload bytes exactly as they are in the
// file (base64-decoded), so no JSON canonicalisation is needed and a payload cannot be
// re-encoded without breaking it.
//
// Expiry never stops traffic: past expiry and grace only subscription services stop (signature
// feeds, rulesets, GeoIP, Central capacity). See Evaluate and Allows.
package license

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Format names version 1 of the file format.
const Format = "gencore-license-v1"

// SigningContext is prepended to the payload before signing (domain separation: a Gencore
// signing key can sign nothing else that verifies as a licence).
const SigningContext = "gencore-license-v1\n"

// MaxFileSize bounds a licence file.
const MaxFileSize = 64 << 10

// Kinds of licence.
const (
	// KindAppliance licenses one appliance, standalone or managed by Central.
	KindAppliance = "appliance"
	// KindFleet is a pool of appliance seats held by Central: it sets how many appliances
	// Central may manage and is distributed by Central to each appliance it assigns.
	KindFleet = "fleet"
)

// Tiers (docs/plan/00-vision-and-scope.md). Same software; the tier names the hardware class
// the subscription was sold for and is informational on the appliance.
const (
	TierEdge       = "edge"
	TierEnterprise = "enterprise"
	TierDatacenter = "datacenter"
	TierVirtual    = "virtual"
)

// Tiers lists every tier.
var Tiers = []string{TierEdge, TierEnterprise, TierDatacenter, TierVirtual}

// Features are the subscription services a licence entitles. Forwarding, firewall, NAT,
// routing, VPN, DPI and IDS/IPS with the rules already installed are not features: they work
// with or without a licence (ADR-0132 §3).
const (
	// FeatureIPSUpdates: IDS/IPS ruleset updates from Gencore's update service (class rulesets).
	FeatureIPSUpdates = "ips_updates"
	// FeatureThreatIntel: threat feeds and URL category lists from Gencore's update service
	// (class feeds).
	FeatureThreatIntel = "threat_intel"
	// FeatureGeoIPUpdates: GeoIP/ASN database updates from Gencore's update service (class geoip).
	FeatureGeoIPUpdates = "geoip_updates"
	// FeatureCentral: the appliance may be managed by Gencore Central (counted by Central).
	FeatureCentral = "central"
	// FeatureSupport: Gencore technical support (docs/plan/13-support-processes.md).
	FeatureSupport = "support"
)

// Features lists every feature in a fixed order.
var Features = []string{FeatureIPSUpdates, FeatureThreatIntel, FeatureGeoIPUpdates, FeatureCentral, FeatureSupport}

// DefaultGraceDays is the grace period after expiry when a licence does not set one.
const DefaultGraceDays = 30

// WarnDays is how long before expiry the product starts warning.
const WarnDays = 60

var (
	reID       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	reDeviceID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// Errors returned by Verify. ErrInvalid wraps payload problems.
var (
	ErrFormat     = errors.New("license: not a Gencore licence file")
	ErrUnknownKey = errors.New("license: signed by a key this product does not trust")
	ErrSignature  = errors.New("license: signature does not verify (the file was changed or is damaged)")
	ErrInvalid    = errors.New("license: invalid licence")
)

// Payload is the signed entitlement.
type Payload struct {
	// ID is Gencore's licence number, unique per licence (renewals get a new one).
	ID       string `json:"id" jsonschema:"required"`
	Customer string `json:"customer" jsonschema:"required"`
	Kind     string `json:"kind" jsonschema:"required,enum=appliance,enum=fleet"`
	Tier     string `json:"tier" jsonschema:"required,enum=edge,enum=enterprise,enum=datacenter,enum=virtual"`
	// Appliances is how many appliances the licence covers (1 for an appliance licence).
	Appliances int `json:"appliances" jsonschema:"required,minimum=1"`
	// DeviceIDs optionally binds the licence to appliance device ids (at most Appliances);
	// empty = any appliance (ADR-0132 §5: no hardware binding).
	DeviceIDs []string `json:"device_ids,omitempty"`
	// Features are the subscription services entitled.
	Features  []string  `json:"features" jsonschema:"required"`
	IssuedAt  time.Time `json:"issued_at" jsonschema:"required"`
	NotBefore time.Time `json:"not_before" jsonschema:"required"`
	// ExpiresAt ends the subscription term; GraceDays more follow before services stop.
	ExpiresAt time.Time `json:"expires_at" jsonschema:"required"`
	GraceDays int       `json:"grace_days" jsonschema:"minimum=0,maximum=90"`
	// Dev marks a development or evaluation licence (shown as such everywhere).
	Dev  bool   `json:"dev,omitempty"`
	Note string `json:"note,omitempty"`
}

// File is the on-disk envelope.
type File struct {
	Format    string `json:"format"`
	KeyID     string `json:"key_id"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

// License is a verified licence.
type License struct {
	Payload
	// KeyID names the key that signed it; DevKey is set when that key is a development key.
	KeyID  string `json:"key_id"`
	DevKey bool   `json:"dev_key,omitempty"`
	// SHA256 is the hex SHA-256 of the file as given (Central's distribution hash).
	SHA256 string `json:"sha256"`
	// Raw is the file as given.
	Raw []byte `json:"-"`
}

// Key is a trusted public key.
type Key struct {
	ID     string
	Public ed25519.PublicKey
	// Dev keys sign development licences only; licences they sign must carry dev=true.
	Dev bool
}

// KeyID is the identifier of a public key: the first 16 hex digits of its SHA-256.
func KeyID(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:8])
}

// Keyring is a set of trusted keys.
type Keyring []Key

// Lookup returns the key with the id.
func (k Keyring) Lookup(id string) (Key, bool) {
	for _, x := range k {
		if x.ID == id {
			return x, true
		}
	}
	return Key{}, false
}

// Validate checks the payload's fields (not its dates against the clock).
func (p *Payload) Validate() error {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
	}
	switch {
	case !reID.MatchString(p.ID):
		return bad("id must be 1-64 letters, digits, '.', '_' or '-'")
	case strings.TrimSpace(p.Customer) == "" || len(p.Customer) > 200:
		return bad("customer must be 1-200 characters")
	case p.Kind != KindAppliance && p.Kind != KindFleet:
		return bad("kind must be %q or %q", KindAppliance, KindFleet)
	case !slices.Contains(Tiers, p.Tier):
		return bad("tier must be one of %s", strings.Join(Tiers, ", "))
	case p.Appliances < 1 || p.Appliances > 100000:
		return bad("appliances must be 1-100000")
	case p.Kind == KindAppliance && p.Appliances != 1:
		return bad("an appliance licence covers exactly one appliance")
	case len(p.DeviceIDs) > p.Appliances:
		return bad("more device ids than appliances")
	case p.IssuedAt.IsZero() || p.NotBefore.IsZero() || p.ExpiresAt.IsZero():
		return bad("issued_at, not_before and expires_at are required")
	case !p.ExpiresAt.After(p.NotBefore):
		return bad("expires_at must be after not_before")
	case p.GraceDays < 0 || p.GraceDays > 90:
		return bad("grace_days must be 0-90")
	case len(p.Note) > 1000:
		return bad("note at most 1000 characters")
	}
	seen := map[string]bool{}
	for _, d := range p.DeviceIDs {
		if !reDeviceID.MatchString(d) || seen[d] {
			return bad("device id %q is not a lower-case UUID or repeats", d)
		}
		seen[d] = true
	}
	seenF := map[string]bool{}
	for _, f := range p.Features {
		if !slices.Contains(Features, f) || seenF[f] {
			return bad("unknown or repeated feature %q", f)
		}
		seenF[f] = true
	}
	return nil
}

// Has reports whether the licence entitles the feature (ignoring its term).
func (p *Payload) Has(feature string) bool { return slices.Contains(p.Features, feature) }

// BoundTo reports whether the licence may be used on the device: unbound, or listing it.
func (p *Payload) BoundTo(deviceID string) bool {
	return len(p.DeviceIDs) == 0 || slices.Contains(p.DeviceIDs, deviceID)
}

// Grace is the grace period.
func (p *Payload) Grace() time.Duration { return time.Duration(p.GraceDays) * 24 * time.Hour }

// GraceEnds is when subscription services stop.
func (p *Payload) GraceEnds() time.Time { return p.ExpiresAt.Add(p.Grace()) }

// Sign validates the payload and returns a signed licence file. Times are kept to the second
// in UTC. GraceDays is taken as given (zero is a valid grace; the issuing tool defaults it to
// DefaultGraceDays).
func Sign(priv ed25519.PrivateKey, p Payload) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("license: bad private key")
	}
	p.IssuedAt, p.NotBefore, p.ExpiresAt = p.IssuedAt.UTC().Truncate(time.Second), p.NotBefore.UTC().Truncate(time.Second), p.ExpiresAt.UTC().Truncate(time.Second)
	if err := p.Validate(); err != nil {
		return nil, err
	}
	body, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(priv, append([]byte(SigningContext), body...))
	f := File{Format: Format, KeyID: KeyID(priv.Public().(ed25519.PublicKey)),
		Payload: base64.StdEncoding.EncodeToString(body), Signature: base64.StdEncoding.EncodeToString(sig)}
	out, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// Verify parses a licence file and checks its signature against the keyring and its payload.
// It does not look at the clock: Evaluate does.
func (k Keyring) Verify(data []byte) (*License, error) {
	if len(data) > MaxFileSize {
		return nil, fmt.Errorf("%w: larger than %d bytes", ErrFormat, MaxFileSize)
	}
	var f File
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil || f.Format != Format {
		return nil, ErrFormat
	}
	key, ok := k.Lookup(f.KeyID)
	if !ok {
		return nil, fmt.Errorf("%w (key %s)", ErrUnknownKey, f.KeyID)
	}
	body, err1 := base64.StdEncoding.DecodeString(f.Payload)
	sig, err2 := base64.StdEncoding.DecodeString(f.Signature)
	if err1 != nil || err2 != nil || len(sig) != ed25519.SignatureSize {
		return nil, ErrFormat
	}
	if !ed25519.Verify(key.Public, append([]byte(SigningContext), body...), sig) {
		return nil, ErrSignature
	}
	var p Payload
	pd := json.NewDecoder(bytes.NewReader(body))
	pd.DisallowUnknownFields()
	if err := pd.Decode(&p); err != nil {
		return nil, fmt.Errorf("%w: payload: %v", ErrInvalid, err)
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	if key.Dev && !p.Dev {
		return nil, fmt.Errorf("%w: a development key can only sign development licences", ErrInvalid)
	}
	sum := sha256.Sum256(data)
	return &License{Payload: p, KeyID: f.KeyID, DevKey: key.Dev, SHA256: hex.EncodeToString(sum[:]), Raw: append([]byte(nil), data...)}, nil
}

// ParsePublicKeys reads public keys, one base64 Ed25519 key per line ("#" comments and blank
// lines ignored), as written by `gencore-license keygen`.
func ParsePublicKeys(text []byte, dev bool) (Keyring, error) {
	var out Keyring
	for i, line := range strings.Split(string(text), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		b, err := base64.StdEncoding.DecodeString(line)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("license: line %d: not a base64 Ed25519 public key", i+1)
		}
		pub := ed25519.PublicKey(b)
		out = append(out, Key{ID: KeyID(pub), Public: pub, Dev: dev})
	}
	return out, nil
}

// ParsePrivateKey reads a private key written by `gencore-license keygen` (base64 of the
// 32-byte seed).
func ParsePrivateKey(text []byte) (ed25519.PrivateKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(text)))
	if err != nil || len(b) != ed25519.SeedSize {
		return nil, errors.New("license: not a base64 Ed25519 private key seed")
	}
	return ed25519.NewKeyFromSeed(b), nil
}

// EncodePrivateKey is the private-key file format (base64 seed).
func EncodePrivateKey(priv ed25519.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(priv.Seed()) + "\n"
}

// EncodePublicKey is the public-key line format.
func EncodePublicKey(pub ed25519.PublicKey) string { return base64.StdEncoding.EncodeToString(pub) }
