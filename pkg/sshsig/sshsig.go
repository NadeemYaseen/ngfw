// Package sshsig signs and verifies files in OpenSSH's signature format ("ssh-keygen -Y sign",
// PROTOCOL.sshsig), so release bundles can be checked with ssh-keygen on any workstation and by
// the installed agent (ADR-0071). Only Ed25519 keys and SHA-512 are accepted.
package sshsig

import (
	"bytes"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/ssh"
)

const (
	magic    = "SSHSIG"
	version  = 1
	hashAlg  = "sha512"
	armorBeg = "-----BEGIN SSH SIGNATURE-----"
	armorEnd = "-----END SSH SIGNATURE-----"
)

// Errors of Verify.
var (
	ErrFormat    = errors.New("sshsig: not an SSH signature")
	ErrNamespace = errors.New("sshsig: signature is for another purpose (namespace)")
	ErrUntrusted = errors.New("sshsig: signed by a key that is not trusted")
	ErrSignature = errors.New("sshsig: signature does not match the file")
)

// blob is the binary signature (PROTOCOL.sshsig §3).
type blob struct {
	Magic     [6]byte
	Version   uint32
	PublicKey []byte
	Namespace string
	Reserved  string
	HashAlg   string
	Signature []byte
}

// signedData is what the key signs (PROTOCOL.sshsig §4).
type signedData struct {
	Magic     [6]byte
	Namespace string
	Reserved  string
	HashAlg   string
	Hash      string
}

func digest(r io.Reader) ([]byte, error) {
	h := sha512.New()
	if _, err := io.Copy(h, r); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

func toSign(namespace string, sum []byte) []byte {
	var m [6]byte
	copy(m[:], magic)
	return ssh.Marshal(signedData{Magic: m, Namespace: namespace, HashAlg: hashAlg, Hash: string(sum)})
}

// Sign signs the message for namespace with an Ed25519 signer and returns the armored
// signature, as ssh-keygen -Y sign writes it.
func Sign(signer ssh.Signer, namespace string, message io.Reader) ([]byte, error) {
	if signer.PublicKey().Type() != ssh.KeyAlgoED25519 {
		return nil, fmt.Errorf("sshsig: only Ed25519 keys, not %s", signer.PublicKey().Type())
	}
	if namespace == "" {
		return nil, errors.New("sshsig: empty namespace")
	}
	sum, err := digest(message)
	if err != nil {
		return nil, err
	}
	sig, err := signer.Sign(nil, toSign(namespace, sum))
	if err != nil {
		return nil, err
	}
	var m [6]byte
	copy(m[:], magic)
	raw := ssh.Marshal(blob{Magic: m, Version: version, PublicKey: signer.PublicKey().Marshal(), Namespace: namespace, HashAlg: hashAlg, Signature: ssh.Marshal(sig)})
	var b bytes.Buffer
	b.WriteString(armorBeg + "\n")
	enc := base64.StdEncoding.EncodeToString(raw)
	for len(enc) > 70 {
		b.WriteString(enc[:70] + "\n")
		enc = enc[70:]
	}
	b.WriteString(enc + "\n" + armorEnd + "\n")
	return b.Bytes(), nil
}

// Verify checks an armored signature of message for namespace against the trusted keys and
// returns the key that signed it.
func Verify(message io.Reader, armored []byte, namespace string, trusted []ssh.PublicKey) (ssh.PublicKey, error) {
	s := strings.TrimSpace(string(armored))
	if !strings.HasPrefix(s, armorBeg) || !strings.HasSuffix(s, armorEnd) {
		return nil, ErrFormat
	}
	body := strings.Join(strings.Fields(strings.TrimSuffix(strings.TrimPrefix(s, armorBeg), armorEnd)), "")
	raw, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		return nil, ErrFormat
	}
	var bl blob
	if err := ssh.Unmarshal(raw, &bl); err != nil || string(bl.Magic[:]) != magic || bl.Version != version {
		return nil, ErrFormat
	}
	if bl.Namespace != namespace {
		return nil, ErrNamespace
	}
	if bl.HashAlg != hashAlg {
		return nil, fmt.Errorf("%w: hash %q (only sha512)", ErrFormat, bl.HashAlg)
	}
	pub, err := ssh.ParsePublicKey(bl.PublicKey)
	if err != nil {
		return nil, ErrFormat
	}
	if pub.Type() != ssh.KeyAlgoED25519 {
		return nil, fmt.Errorf("%w: key type %s (only Ed25519)", ErrUntrusted, pub.Type())
	}
	var key ssh.PublicKey
	for _, k := range trusted {
		if bytes.Equal(k.Marshal(), pub.Marshal()) {
			key = k
			break
		}
	}
	if key == nil {
		return nil, ErrUntrusted
	}
	var sig ssh.Signature
	if err := ssh.Unmarshal(bl.Signature, &sig); err != nil {
		return nil, ErrFormat
	}
	sum, err := digest(message)
	if err != nil {
		return nil, err
	}
	if err := key.Verify(toSign(namespace, sum), &sig); err != nil {
		return nil, ErrSignature
	}
	return key, nil
}

// ParseSigners reads trusted keys in ssh-keygen's allowed_signers format
// ("<principal> [namespaces=\"...\"] <key type> <key> [comment]"); blank lines and comments are
// skipped. Only keys allowed for namespace (or for every namespace) are returned.
func ParseSigners(b []byte, namespace string) ([]ssh.PublicKey, error) {
	var out []ssh.PublicKey
	for n, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 3 {
			return nil, fmt.Errorf("allowed signers line %d: too short", n+1)
		}
		rest := strings.Join(f[1:], " ")
		if strings.HasPrefix(f[1], "namespaces=") {
			ns := strings.Trim(strings.TrimPrefix(f[1], "namespaces="), `"`)
			ok := false
			for _, x := range strings.Split(ns, ",") {
				if x == namespace {
					ok = true
				}
			}
			if !ok {
				continue
			}
			rest = strings.Join(f[2:], " ")
		}
		k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(rest))
		if err != nil {
			return nil, fmt.Errorf("allowed signers line %d: %w", n+1, err)
		}
		out = append(out, k)
	}
	return out, nil
}
