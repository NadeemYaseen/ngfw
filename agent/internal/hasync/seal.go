// Package hasync keeps the shared configuration of an HA pair the same on both nodes
// (AGT-10, ADR-0122 §4): the primary pushes the shared sections, and the secrets they
// reference, to the secondary over the sync link; the secondary merges them into its own
// document and commits them.
//
// Messages are sealed with AES-256-GCM under a key derived from the pair key (HKDF-SHA256),
// so one shared secret authenticates and encrypts the exchange end to end; there is no
// certificate to pin. Each message carries its direction and time in the additional data;
// a receiver rejects messages older than five minutes and pushes older than the last one it
// applied from the same primary.
package hasync

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// Directions of a sealed message.
const (
	dirPush = "push"
	dirAck  = "ack"
)

// maxSkew is how far a message's time may be from the receiver's clock.
const maxSkew = 5 * time.Minute

// envelope is a sealed message on the wire.
type envelope struct {
	V     int    `json:"v"`
	Time  int64  `json:"t"` // Unix milliseconds
	Nonce []byte `json:"n"`
	Box   []byte `json:"c"`
}

// sealer seals and opens messages under one pair key.
type sealer struct {
	aead cipher.AEAD
	now  func() time.Time
}

func newSealer(pairKey string, now func() time.Time) (*sealer, error) {
	if len(pairKey) < 16 {
		return nil, errors.New("the pair key is shorter than 16 characters")
	}
	key, err := hkdf.Key(sha256.New, []byte(pairKey), nil, "gencore-ha-sync v1", 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if now == nil {
		now = time.Now
	}
	return &sealer{aead: aead, now: now}, nil
}

func aad(dir string, t int64) []byte {
	return []byte("gencore-ha-sync/v1/" + dir + "/" + strconv.FormatInt(t, 10))
}

// seal encodes v as a sealed envelope for direction dir.
func (s *sealer) seal(dir string, v any) ([]byte, error) {
	plain, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	e := envelope{V: 1, Time: s.now().UnixMilli(), Nonce: make([]byte, s.aead.NonceSize())}
	if _, err := rand.Read(e.Nonce); err != nil {
		return nil, err
	}
	e.Box = s.aead.Seal(nil, e.Nonce, plain, aad(dir, e.Time))
	return json.Marshal(e)
}

// open checks and decodes a sealed envelope of direction dir into v.
func (s *sealer) open(dir string, b []byte, v any) error {
	var e envelope
	if err := json.Unmarshal(b, &e); err != nil {
		return fmt.Errorf("not a sync message: %w", err)
	}
	if e.V != 1 || len(e.Nonce) != s.aead.NonceSize() {
		return errors.New("unsupported sync message")
	}
	plain, err := s.aead.Open(nil, e.Nonce, e.Box, aad(dir, e.Time))
	if err != nil {
		return errors.New("the message does not open with this pair key (the nodes' pair keys differ?)")
	}
	if d := s.now().Sub(time.UnixMilli(e.Time)); d > maxSkew || d < -maxSkew {
		return fmt.Errorf("the message is %v from this node's clock (more than %v): check both nodes' time", d.Round(time.Second), maxSkew)
	}
	return json.Unmarshal(plain, v)
}
