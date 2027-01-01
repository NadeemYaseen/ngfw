package ipdr

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// EvidenceFormat names the evidence document's format.
const EvidenceFormat = "gencore-ipdr-evidence/1"

// Evidence is what is signed: the questions of one search and their answers.
type Evidence struct {
	Format   string   `json:"format"`
	ID       string   `json:"id"`
	Host     string   `json:"host" jsonschema:"description=The appliance or Central that answered"`
	Version  string   `json:"version" jsonschema:"description=Its software version"`
	By       string   `json:"by"`
	Case     string   `json:"case,omitempty"`
	Agency   string   `json:"agency,omitempty"`
	Ref      string   `json:"reference,omitempty"`
	Reason   string   `json:"reason,omitempty"`
	Created  int64    `json:"created"`
	Finished int64    `json:"finished"`
	Answers  []Answer `json:"answers"`
}

// Signed is the file given to others: the evidence, its digest and its signature.
type Signed struct {
	Evidence json.RawMessage `json:"evidence"`
	// SHA256 is the digest of the canonical form: no white space, keys in order.
	SHA256    string `json:"sha256"`
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key" jsonschema:"description=Ed25519, base64"`
	Signature string `json:"signature" jsonschema:"description=Ed25519 over the canonical form, base64"`
}

// Canonical writes JSON in one way only: object keys sorted, no white space, numbers as they
// were, so that a file that was reformatted on the way still verifies.
func Canonical(b []byte) ([]byte, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	if d.More() {
		return nil, errors.New("more than one JSON value")
	}
	var out bytes.Buffer
	e := json.NewEncoder(&out)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil { // maps are written with sorted keys
		return nil, err
	}
	return bytes.TrimRight(out.Bytes(), "\n"), nil
}

// Signer signs evidence.
type Signer struct {
	key ed25519.PrivateKey
}

// NewSigningKey returns a new key in the form NewSigner takes.
func NewSigningKey() (string, error) {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(k.Seed()), nil
}

// NewSigner reads a key NewSigningKey made.
func NewSigner(s string) (*Signer, error) {
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("the IPDR signing key is damaged")
	}
	return &Signer{ed25519.NewKeyFromSeed(seed)}, nil
}

// PublicKey is the public half, base64.
func (s *Signer) PublicKey() string {
	return base64.StdEncoding.EncodeToString(s.key.Public().(ed25519.PublicKey))
}

// KeyID is a short name of the key: the first 8 bytes of its digest.
func (s *Signer) KeyID() string {
	h := sha256.Sum256(s.key.Public().(ed25519.PublicKey))
	return hex.EncodeToString(h[:8])
}

// seal completes a search with its evidence.
func (s *Signer) seal(x *Search, e Evidence) error {
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if b, err = Canonical(b); err != nil {
		return err
	}
	sum := sha256.Sum256(b)
	x.Evidence, x.SHA256, x.KeyID = b, hex.EncodeToString(sum[:]), s.KeyID()
	x.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(s.key, b))
	return nil
}

// Verdict is the result of checking a file.
type Verdict struct {
	Valid  bool   `json:"valid"`
	Detail string `json:"detail"`
	// Known is true when this host holds the same evidence.
	Known    bool   `json:"known"`
	ID       string `json:"id,omitempty"`
	SHA256   string `json:"sha256,omitempty"`
	By       string `json:"by,omitempty"`
	Case     string `json:"case,omitempty"`
	Created  int64  `json:"created,omitempty"`
	Finished int64  `json:"finished,omitempty"`
}

// Verify checks a Signed file against this host's key.
func (s *Signer) Verify(file []byte) Verdict {
	var f Signed
	if err := json.Unmarshal(file, &f); err != nil || len(f.Evidence) == 0 {
		return Verdict{Detail: "This is not an IPDR evidence file."}
	}
	b, err := Canonical(f.Evidence)
	if err != nil {
		return Verdict{Detail: "The evidence in the file is damaged."}
	}
	sum := sha256.Sum256(b)
	v := Verdict{SHA256: hex.EncodeToString(sum[:])}
	var e Evidence
	if err := json.Unmarshal(b, &e); err != nil || e.Format != EvidenceFormat {
		v.Detail = "The evidence in the file has another format."
		return v
	}
	v.ID, v.By, v.Case, v.Created, v.Finished = e.ID, e.By, e.Case, e.Created, e.Finished
	sig, err := base64.StdEncoding.DecodeString(f.Signature)
	switch {
	case err != nil || !ed25519.Verify(s.key.Public().(ed25519.PublicKey), b, sig):
		v.Detail = "The signature does not match: the file was changed, or another system signed it."
		if f.KeyID != "" && f.KeyID != s.KeyID() {
			v.Detail = fmt.Sprintf("Another system signed this file (key %s, this system's is %s).", f.KeyID, s.KeyID())
		}
	case f.SHA256 != "" && !strings.EqualFold(f.SHA256, v.SHA256):
		v.Detail = "The digest written in the file is not that of its content."
	default:
		v.Valid, v.Detail = true, "The file is genuine: this system signed exactly this content."
	}
	return v
}
