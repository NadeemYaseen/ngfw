//go:build cgo

// Package pkcs11keys keeps a TUF repository's release keys on PKCS#11 tokens (ADR-0168): root,
// targets and the class keys never leave the token, which signs. Importing it registers the
// key store kind "pkcs11" with tufrepo (keys/store.json). It needs cgo (the token's module is
// loaded with dlopen), so only the release tool links it.
package pkcs11keys

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"os"
	"strings"
	"sync"

	"github.com/miekg/pkcs11"
	"github.com/sigstore/sigstore/pkg/signature"
	"golang.org/x/term"

	"github.com/gencore/ngfw/pkg/tufrepo"
)

// PKCS#11 3.0 values the 2.40 headers of the binding do not have.
const (
	ckkECEdwards          = 0x40
	ckmECEdwardsKeyPairGn = 0x1055
	ckmEdDSA              = 0x1057
)

var (
	oidEd25519 = []byte{0x06, 0x03, 0x2b, 0x65, 0x70}                               // 1.3.101.112
	oidP256    = []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07} // 1.2.840.10045.3.1.7
)

// PIN sources. A token's PIN is read from GENCORE_PKCS11_PIN_<LABEL> (label upper-cased, other
// characters as "_"), then GENCORE_PKCS11_PIN for the default token, then the terminal.
const pinEnv = "GENCORE_PKCS11_PIN"

func init() {
	tufrepo.RegisterKeyStore(Kind, func(raw json.RawMessage) (tufrepo.KeyStore, error) {
		var c Config
		if err := json.Unmarshal(raw, &c); err != nil {
			return nil, fmt.Errorf("pkcs11keys: config: %w", err)
		}
		return Open(c, nil)
	})
}

// Store is an open set of token sessions.
type Store struct {
	cfg Config
	ctx *pkcs11.Ctx
	pin func(token string) (string, error)
	// owns: this store initialised the module, so Close finalises it (another store in the
	// process may share it).
	owns bool

	mu       sync.Mutex
	sessions map[string]pkcs11.SessionHandle // by token label
}

// Open loads the module. Sessions open, and PINs are asked, when a key is first used. pin
// overrides the PIN source (tests).
func Open(c Config, pin func(token string) (string, error)) (*Store, error) {
	if c.Module == "" || c.Token == "" {
		return nil, errors.New("pkcs11keys: module and token are required")
	}
	if c.KeyPrefix == "" {
		c.KeyPrefix = "gencore-tuf-"
	}
	switch c.KeyType {
	case "":
		c.KeyType = KeyEd25519
	case KeyEd25519, KeyECDSAP256:
	default:
		return nil, fmt.Errorf("pkcs11keys: key type %q (ed25519 or ecdsa-p256)", c.KeyType)
	}
	ctx := pkcs11.New(c.Module)
	if ctx == nil {
		return nil, fmt.Errorf("pkcs11keys: cannot load %s", c.Module)
	}
	owns := true
	if err := ctx.Initialize(); isCode(err, pkcs11.CKR_CRYPTOKI_ALREADY_INITIALIZED) {
		owns = false
	} else if err != nil {
		ctx.Destroy()
		return nil, fmt.Errorf("pkcs11keys: initialize %s: %w", c.Module, err)
	}
	s := &Store{cfg: c, ctx: ctx, pin: pin, owns: owns, sessions: map[string]pkcs11.SessionHandle{}}
	if s.pin == nil {
		s.pin = s.envPIN
	}
	return s, nil
}

func isCode(err error, code uint) bool {
	var e pkcs11.Error
	return errors.As(err, &e) && uint(e) == code
}

func (s *Store) envPIN(token string) (string, error) {
	norm := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' {
			return r - 'a' + 'A'
		}
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			return r
		}
		return '_'
	}, token)
	if p := os.Getenv(pinEnv + "_" + norm); p != "" {
		return p, nil
	}
	if p := os.Getenv(pinEnv); p != "" && token == s.cfg.Token {
		return p, nil
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return "", fmt.Errorf("pkcs11keys: no PIN for token %q (set %s_%s or %s, or run on a terminal)", token, pinEnv, norm, pinEnv)
	}
	defer tty.Close()
	fmt.Fprintf(tty, "PIN for token %q: ", token)
	b, err := term.ReadPassword(int(tty.Fd()))
	fmt.Fprintln(tty)
	return string(b), err
}

func (s *Store) tokenOf(name string) string {
	if t := s.cfg.KeyTokens[name]; t != "" {
		return t
	}
	return s.cfg.Token
}

// errNoToken is a token that is not present: its keys are not available (an officer's root
// token not inserted). It wraps fs.ErrNotExist.
var errNoToken = fmt.Errorf("token not present: %w", fs.ErrNotExist)

// session returns a logged-in session on a token.
func (s *Store) session(token string) (pkcs11.SessionHandle, error) {
	if h, ok := s.sessions[token]; ok {
		return h, nil
	}
	slots, err := s.ctx.GetSlotList(true)
	if err != nil {
		return 0, fmt.Errorf("pkcs11keys: slots: %w", err)
	}
	for _, slot := range slots {
		ti, err := s.ctx.GetTokenInfo(slot)
		if err != nil || strings.TrimRight(ti.Label, " \x00") != token {
			continue
		}
		h, err := s.ctx.OpenSession(slot, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
		if err != nil {
			return 0, fmt.Errorf("pkcs11keys: session on %q: %w", token, err)
		}
		pin, err := s.pin(token)
		if err != nil {
			_ = s.ctx.CloseSession(h)
			return 0, err
		}
		if err := s.ctx.Login(h, pkcs11.CKU_USER, pin); err != nil && !isCode(err, pkcs11.CKR_USER_ALREADY_LOGGED_IN) {
			_ = s.ctx.CloseSession(h)
			return 0, fmt.Errorf("pkcs11keys: login to %q: %w", token, err)
		}
		s.sessions[token] = h
		return h, nil
	}
	return 0, fmt.Errorf("pkcs11keys: %q: %w", token, errNoToken)
}

func (s *Store) find(h pkcs11.SessionHandle, class uint, label string) ([]pkcs11.ObjectHandle, error) {
	if err := s.ctx.FindObjectsInit(h, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, class), pkcs11.NewAttribute(pkcs11.CKA_LABEL, label)}); err != nil {
		return nil, err
	}
	objs, _, err := s.ctx.FindObjects(h, 2)
	if ferr := s.ctx.FindObjectsFinal(h); err == nil {
		err = ferr
	}
	return objs, err
}

// Signer returns the signer of a key on its token.
func (s *Store) Signer(name string) (signature.Signer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.signer(name)
}

func (s *Store) signer(name string) (signature.Signer, error) {
	token, label := s.tokenOf(name), s.cfg.KeyPrefix+name
	h, err := s.session(token)
	if err != nil {
		return nil, err
	}
	privs, err := s.find(h, pkcs11.CKO_PRIVATE_KEY, label)
	if err != nil {
		return nil, fmt.Errorf("pkcs11keys: find %s: %w", label, err)
	}
	pubs, err := s.find(h, pkcs11.CKO_PUBLIC_KEY, label)
	if err != nil {
		return nil, fmt.Errorf("pkcs11keys: find %s: %w", label, err)
	}
	switch {
	case len(privs) == 0:
		return nil, fmt.Errorf("pkcs11keys: no key %q on token %q: %w", label, token, fs.ErrNotExist)
	case len(privs) > 1 || len(pubs) > 1:
		return nil, fmt.Errorf("pkcs11keys: more than one key %q on token %q", label, token)
	case len(pubs) == 0:
		return nil, fmt.Errorf("pkcs11keys: key %q on token %q has no public key object", label, token)
	}
	attrs, err := s.ctx.GetAttributeValue(h, pubs[0], []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, nil),
		pkcs11.NewAttribute(pkcs11.CKA_EC_PARAMS, nil),
		pkcs11.NewAttribute(pkcs11.CKA_EC_POINT, nil)})
	if err != nil {
		return nil, fmt.Errorf("pkcs11keys: public key %s: %w", label, err)
	}
	pub, err := publicKey(attrs[0].Value, attrs[1].Value, attrs[2].Value)
	if err != nil {
		return nil, fmt.Errorf("pkcs11keys: public key %s: %w", label, err)
	}
	return &tokenSigner{store: s, session: h, key: privs[0], pub: pub, label: label}, nil
}

// Generate returns a key that exists on its token, or makes it there: not extractable, sensitive,
// for signing only.
func (s *Store) Generate(name string) (signature.Signer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sg, err := s.signer(name)
	if err == nil || !errors.Is(err, fs.ErrNotExist) || errors.Is(err, errNoToken) {
		return sg, err
	}
	token, label := s.tokenOf(name), s.cfg.KeyPrefix+name
	h, err := s.session(token)
	if err != nil {
		return nil, err
	}
	mech, keyType, params := uint(pkcs11.CKM_EC_KEY_PAIR_GEN), uint(pkcs11.CKK_EC), oidP256
	if s.cfg.KeyType == KeyEd25519 {
		mech, keyType, params = ckmECEdwardsKeyPairGn, ckkECEdwards, oidEd25519
	}
	id := sha256.Sum256([]byte(label))
	pubT := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PUBLIC_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, keyType),
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
		pkcs11.NewAttribute(pkcs11.CKA_VERIFY, true),
		pkcs11.NewAttribute(pkcs11.CKA_EC_PARAMS, params),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
		pkcs11.NewAttribute(pkcs11.CKA_ID, id[:16]),
	}
	privT := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, keyType),
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
		pkcs11.NewAttribute(pkcs11.CKA_PRIVATE, true),
		pkcs11.NewAttribute(pkcs11.CKA_SIGN, true),
		pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, true),
		pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, false),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, label),
		pkcs11.NewAttribute(pkcs11.CKA_ID, id[:16]),
	}
	if _, _, err := s.ctx.GenerateKeyPair(h, []*pkcs11.Mechanism{pkcs11.NewMechanism(mech, nil)}, pubT, privT); err != nil {
		return nil, fmt.Errorf("pkcs11keys: generate %s (%s) on %q: %w", label, s.cfg.KeyType, token, err)
	}
	return s.signer(name)
}

// Close logs out and unloads the module.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for t, h := range s.sessions {
		_ = s.ctx.Logout(h)
		_ = s.ctx.CloseSession(h)
		delete(s.sessions, t)
	}
	var err error
	if s.owns {
		err = s.ctx.Finalize()
	}
	s.ctx.Destroy() // this handle's dlopen reference only
	return err
}

// publicKey decodes a token's EC public key (CKA_EC_POINT is a DER OCTET STRING; some tokens
// return the bare point).
func publicKey(keyType, params, point []byte) (crypto.PublicKey, error) {
	var raw []byte
	if _, err := asn1.Unmarshal(point, &raw); err != nil {
		raw = point
	}
	var kt uint64
	switch len(keyType) {
	case 8:
		kt = binary.NativeEndian.Uint64(keyType)
	case 4:
		kt = uint64(binary.NativeEndian.Uint32(keyType))
	default:
		return nil, fmt.Errorf("key type attribute of %d bytes", len(keyType))
	}
	switch {
	case kt == ckkECEdwards && (bytes.Equal(params, oidEd25519) || bytes.Contains(params, []byte("edwards25519"))):
		if len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("ed25519 point of %d bytes", len(raw))
		}
		return ed25519.PublicKey(raw), nil
	case kt == pkcs11.CKK_EC && bytes.Equal(params, oidP256):
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
		if err != nil {
			return nil, fmt.Errorf("P-256 point: %w", err)
		}
		return pub, nil
	}
	return nil, fmt.Errorf("unsupported key (type %#x): Ed25519 or ECDSA P-256 only", kt)
}

// tokenSigner signs on the token. It is a sigstore signature.Signer, as metadata.Sign needs.
type tokenSigner struct {
	store   *Store
	session pkcs11.SessionHandle
	key     pkcs11.ObjectHandle
	pub     crypto.PublicKey
	label   string
}

func (t *tokenSigner) PublicKey(...signature.PublicKeyOption) (crypto.PublicKey, error) {
	return t.pub, nil
}

// SignMessage signs a message: Ed25519 over the message itself (pure EdDSA), ECDSA over its
// SHA-256 digest, returned ASN.1 DER-encoded as TUF's ecdsa-sha2-nistp256 expects. Each
// signature is verified with the public key before it is returned.
func (t *tokenSigner) SignMessage(message io.Reader, _ ...signature.SignOption) ([]byte, error) {
	msg, err := io.ReadAll(message)
	if err != nil {
		return nil, err
	}
	t.store.mu.Lock()
	defer t.store.mu.Unlock()
	ctx := t.store.ctx
	var sig []byte
	switch pub := t.pub.(type) {
	case ed25519.PublicKey:
		if err := ctx.SignInit(t.session, []*pkcs11.Mechanism{pkcs11.NewMechanism(ckmEdDSA, nil)}, t.key); err != nil {
			return nil, fmt.Errorf("pkcs11keys: sign with %s: %w", t.label, err)
		}
		if sig, err = ctx.Sign(t.session, msg); err != nil {
			return nil, fmt.Errorf("pkcs11keys: sign with %s: %w", t.label, err)
		}
		if !ed25519.Verify(pub, msg, sig) {
			return nil, fmt.Errorf("pkcs11keys: %s returned a signature that does not verify", t.label)
		}
	case *ecdsa.PublicKey:
		digest := sha256.Sum256(msg)
		if err := ctx.SignInit(t.session, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_ECDSA, nil)}, t.key); err != nil {
			return nil, fmt.Errorf("pkcs11keys: sign with %s: %w", t.label, err)
		}
		rs, err := ctx.Sign(t.session, digest[:])
		if err != nil {
			return nil, fmt.Errorf("pkcs11keys: sign with %s: %w", t.label, err)
		}
		if len(rs) != 64 {
			return nil, fmt.Errorf("pkcs11keys: %s returned a %d-byte ECDSA signature", t.label, len(rs))
		}
		r, s := new(big.Int).SetBytes(rs[:32]), new(big.Int).SetBytes(rs[32:])
		if sig, err = asn1.Marshal(struct{ R, S *big.Int }{r, s}); err != nil {
			return nil, err
		}
		if !ecdsa.VerifyASN1(pub, digest[:], sig) {
			return nil, fmt.Errorf("pkcs11keys: %s returned a signature that does not verify", t.label)
		}
	}
	return sig, nil
}
