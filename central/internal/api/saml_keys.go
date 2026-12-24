package api

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"sync"
	"time"

	"github.com/crewjam/saml"

	"github.com/gencore/ngfw/central/internal/store"
)

// Rotation of the SAML service-provider key (ADR-0114).

// samlCertWarning is how close to expiry an SP certificate is flagged.
const samlCertWarning = 90 * 24 * time.Hour

type samlPair struct {
	key  *rsa.PrivateKey
	cert *x509.Certificate
}

// samlKeySet is the opened key row: current always, next and previous during a rotation.
type samlKeySet struct {
	generation     int64
	current        samlPair
	next, previous *samlPair
	row            store.SAMLKeys
}

// decryptionKeys are the keys besides the current one that may have been encrypted to: the
// prepared key (an IdP that refreshed early) and the previous key (one that has not yet).
func (k *samlKeySet) decryptionKeys() []*rsa.PrivateKey {
	var out []*rsa.PrivateKey
	for _, p := range []*samlPair{k.next, k.previous} {
		if p != nil {
			out = append(out, p.key)
		}
	}
	return out
}

type samlKeyCache struct {
	mu  sync.Mutex
	set *samlKeySet
}

// spKeys returns the SP's keys, creating the first pair on first use (ADR-0025 §3). The row is
// read on every call and re-opened only when its generation changed (another replica rotated).
func (s *Server) spKeys(ctx context.Context) (*samlKeySet, error) {
	row, err := s.b.SAMLServiceKeys(ctx, s.newSAMLPair)
	if err != nil {
		return nil, err
	}
	s.samlKey.mu.Lock()
	defer s.samlKey.mu.Unlock()
	if c := s.samlKey.set; c != nil && c.generation == row.Generation {
		return c, nil
	}
	set := &samlKeySet{generation: row.Generation, row: row}
	if set.current, err = s.openSAMLPair(row.KeySealed, row.Certificate); err != nil {
		return nil, err
	}
	if row.NextKeySealed != "" {
		p, err := s.openSAMLPair(row.NextKeySealed, row.NextCertificate)
		if err != nil {
			return nil, err
		}
		set.next = &p
	}
	if row.PreviousKeySealed != "" {
		p, err := s.openSAMLPair(row.PreviousKeySealed, row.PreviousCertificate)
		if err != nil {
			return nil, err
		}
		set.previous = &p
	}
	s.samlKey.set = set
	return set, nil
}

// newSAMLPair generates an RSA 3072 key with a 10-year self-signed certificate, the key sealed.
func (s *Server) newSAMLPair() (string, string, error) {
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return "", "", err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "Gencore Central SAML service provider"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(10, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return "", "", err
	}
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", "", err
	}
	sealedKey, err := s.box.Seal(string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})), samlKeyAAD)
	if err != nil {
		return "", "", err
	}
	return sealedKey, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
}

func (s *Server) openSAMLPair(sealed, certPEM string) (samlPair, error) {
	keyPEM, err := s.box.Open(sealed, samlKeyAAD)
	if err != nil {
		return samlPair{}, fmt.Errorf("saml: open SP key: %w", err)
	}
	kb, _ := pem.Decode([]byte(keyPEM))
	cb, _ := pem.Decode([]byte(certPEM))
	if kb == nil || cb == nil {
		return samlPair{}, errors.New("saml: stored SP key pair is not PEM")
	}
	anyKey, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return samlPair{}, err
	}
	key, ok := anyKey.(*rsa.PrivateKey)
	if !ok {
		return samlPair{}, errors.New("saml: stored SP key is not RSA")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return samlPair{}, err
	}
	return samlPair{key: key, cert: cert}, nil
}

// withNextKey publishes the prepared certificate after the current one, for signing and for
// encryption. IdPs encrypt to the first encryption key, so the current key keeps receiving
// assertions until Activate.
func withNextKey(ed *saml.EntityDescriptor, next *samlPair) *saml.EntityDescriptor {
	if next == nil || len(ed.SPSSODescriptors) == 0 {
		return ed
	}
	sp := &ed.SPSSODescriptors[0]
	data := base64.StdEncoding.EncodeToString(next.cert.Raw)
	var extra []saml.KeyDescriptor
	for _, kd := range sp.KeyDescriptors {
		c := kd
		c.KeyInfo.X509Data.X509Certificates = []saml.X509Certificate{{Data: data}}
		extra = append(extra, c)
	}
	sp.KeyDescriptors = append(sp.KeyDescriptors, extra...)
	return ed
}

// SAMLKeyInfo describes one SP key pair.
type SAMLKeyInfo struct {
	SHA256    string    `json:"sha256" jsonschema:"description=Hex SHA-256 fingerprint of the DER certificate"`
	CreatedAt time.Time `json:"created_at"`
	NotAfter  time.Time `json:"not_after"`
	// Expiring is true within 90 days of the certificate's expiry.
	Expiring bool `json:"expiring"`
}

// SAMLKeys is the state of the SP key rotation (ADR-0114).
type SAMLKeys struct {
	Current SAMLKeyInfo `json:"current"`
	// Next is the prepared key, published in the metadata but not yet signing.
	Next *SAMLKeyInfo `json:"next"`
	// Previous still decrypts until RetireAt.
	Previous *SAMLKeyInfo `json:"previous"`
	RetireAt *time.Time   `json:"retire_at"`
	// MetadataURL is what IdPs fetch (or administrators download) to learn the keys.
	MetadataURL string `json:"metadata_url"`
}

func samlKeyInfo(p samlPair, created time.Time, now time.Time) SAMLKeyInfo {
	sum := sha256.Sum256(p.cert.Raw)
	return SAMLKeyInfo{SHA256: hex.EncodeToString(sum[:]), CreatedAt: created, NotAfter: p.cert.NotAfter,
		Expiring: p.cert.NotAfter.Sub(now) < samlCertWarning}
}

func (s *Server) samlKeysView(set *samlKeySet) SAMLKeys {
	now := time.Now()
	v := SAMLKeys{Current: samlKeyInfo(set.current, set.row.CreatedAt, now), MetadataURL: s.publicURL + SAMLMetadataPath}
	if set.next != nil && set.row.NextCreatedAt != nil {
		n := samlKeyInfo(*set.next, *set.row.NextCreatedAt, now)
		v.Next = &n
	}
	if set.previous != nil && set.row.RotatedAt != nil {
		var created time.Time
		if set.row.PreviousCreatedAt != nil {
			created = *set.row.PreviousCreatedAt
		}
		p := samlKeyInfo(*set.previous, created, now)
		v.Previous = &p
		at := set.row.RotatedAt.Add(store.SAMLPreviousKeyRetention)
		v.RetireAt = &at
	}
	return v
}

func (s *Server) samlKeyStep(r *http.Request, step func(ctx context.Context) (store.SAMLKeys, error), conflict string) (any, error) {
	if err := s.samlAvailable(); err != nil {
		return nil, err
	}
	if _, err := s.spKeys(r.Context()); err != nil { // the first pair exists before any step
		return nil, err
	}
	if _, err := step(r.Context()); err != nil {
		if errors.Is(err, store.ErrConflict) {
			return nil, errf(http.StatusConflict, "saml.key_state", "%s", conflict)
		}
		return nil, err
	}
	set, err := s.spKeys(r.Context())
	if err != nil {
		return nil, err
	}
	return s.samlKeysView(set), nil
}

func (s *Server) samlKeyRoutes() []Route {
	return []Route{
		{Method: "GET", Path: "/api/v1/saml/sp-keys", ID: "saml_sp_keys.get", Tag: "iam", Summary: "Central's SAML signing and encryption keys and the state of their rotation", MinRole: RoleAdmin, Response: SAMLKeys{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				if err := s.samlAvailable(); err != nil {
					return nil, err
				}
				set, err := s.spKeys(r.Context())
				if err != nil {
					return nil, err
				}
				return s.samlKeysView(set), nil
			}},
		{Method: "POST", Path: "/api/v1/saml/sp-keys/prepare", ID: "saml_sp_keys.prepare", Tag: "iam", Summary: "Generate the next SAML key and publish it in the metadata (rotation step 1)", MinRole: RoleAdmin, Audit: true, Response: SAMLKeys{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				return s.samlKeyStep(r, func(ctx context.Context) (store.SAMLKeys, error) {
					k, c, err := s.newSAMLPair()
					if err != nil {
						return store.SAMLKeys{}, err
					}
					return s.b.PrepareSAMLKey(ctx, k, c)
				}, "a next key is already prepared: activate or cancel it first")
			}},
		{Method: "POST", Path: "/api/v1/saml/sp-keys/activate", ID: "saml_sp_keys.activate", Tag: "iam", Summary: "Sign with the prepared SAML key; the old key still decrypts for 30 days (rotation step 2)", MinRole: RoleAdmin, Audit: true, Response: SAMLKeys{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				return s.samlKeyStep(r, s.b.ActivateSAMLKey, "no next key is prepared")
			}},
		{Method: "POST", Path: "/api/v1/saml/sp-keys/cancel", ID: "saml_sp_keys.cancel", Tag: "iam", Summary: "Discard the prepared SAML key", MinRole: RoleAdmin, Audit: true, Response: SAMLKeys{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				return s.samlKeyStep(r, s.b.CancelSAMLKey, "no next key is prepared")
			}},
		{Method: "POST", Path: "/api/v1/saml/sp-keys/retire", ID: "saml_sp_keys.retire", Tag: "iam", Summary: "Delete the previous SAML key now (rotation step 3)", MinRole: RoleAdmin, Audit: true, Response: SAMLKeys{},
			Handler: func(w http.ResponseWriter, r *http.Request) (any, error) {
				return s.samlKeyStep(r, s.b.RetireSAMLKey, "there is no previous key")
			}},
	}
}
