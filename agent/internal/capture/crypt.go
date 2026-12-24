package capture

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"time"
)

// Encrypted segments (SEC-05, ADR-0124 §4). capd holds no secret: it encrypts each segment's
// pcapng to the agent's X25519 public key (capd.json encrypt_to). Per segment it makes an
// ephemeral X25519 key; the data key is HKDF-SHA256 over the shared secret, and the pcapng is
// cut into 64 KiB chunks, each sealed with AES-256-GCM in a fixed-size slot so a packet's
// plaintext offset (the .idx entry) maps to one slot:
//
//	header   encMagic(8) chunk size(4) key id(8) ephemeral public key(32) file id(16)
//	slot i   at encHdrSize + i*(chunk+encSlotOverhead): nonce(12) length(4) ciphertext+tag
//
// Each slot is authenticated with the header, its index and its length. Every slot but the
// last is full; the last is re-sealed with a fresh random nonce as it grows (the data key is
// the segment's own, so random nonces stay far below GCM's limits). A reader that meets a last
// slot being rewritten or torn by a crash ignores it: what it held was not yet readable.
// The .idx and .sum.json sidecars stay plaintext (addresses, ports and times; the same as the
// flow records).

const (
	encMagic        = "GCPCAPE1"
	encHdrSize      = 8 + 4 + 8 + 32 + 16
	encChunk        = 64 << 10
	encSlotOverhead = 12 + 4 + 16
	encPartialEvery = 250 * time.Millisecond // how often a growing last slot is re-sealed
)

var (
	// ErrEncrypted is returned when a segment is encrypted and no key, or another key, is held.
	ErrEncrypted = errors.New("capture: segment is encrypted to another key")
	errBadHeader = errors.New("capture: not an encrypted segment")
)

// CaptureKeyPurpose is the keyring purpose the agent derives the X25519 key from.
const CaptureKeyPurpose = "capture/v1"

// KeyFromSeed returns the X25519 private key for a 32-byte seed (from the keyring).
func KeyFromSeed(seed []byte) (*ecdh.PrivateKey, error) { return ecdh.X25519().NewPrivateKey(seed) }

// EncodePublic is how capd.json carries the recipient's public key.
func EncodePublic(k *ecdh.PublicKey) string { return base64.StdEncoding.EncodeToString(k.Bytes()) }

// ParsePublic reads capd.json's encrypt_to.
func ParsePublic(s string) (*ecdh.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("capture: encrypt_to: %w", err)
	}
	return ecdh.X25519().NewPublicKey(b)
}

func keyID(pub []byte) []byte {
	h := sha256.Sum256(pub)
	return h[:8]
}

func dataKey(shared, eph, recipient, fileID []byte) (cipher.AEAD, error) {
	info := append([]byte("gencore-ngfw capture/v1 segment"), eph...)
	info = append(info, recipient...)
	k, err := hkdf.Key(sha256.New, shared, fileID, string(info), 32)
	if err != nil {
		return nil, err
	}
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func slotAAD(hdr []byte, i uint64, n uint32) []byte {
	a := append([]byte{}, hdr...)
	a = binary.LittleEndian.AppendUint64(a, i)
	return binary.LittleEndian.AppendUint32(a, n)
}

func slotSize() int64 { return encChunk + encSlotOverhead }

// encWriter is an io.Writer that encrypts into f.
type encWriter struct {
	f        *os.File
	aead     cipher.AEAD
	hdr      []byte
	slot     uint64 // index of the slot buf goes to
	buf      []byte
	sealed   int // bytes of buf already sealed into the last slot
	lastSeal time.Time
	out      []byte
	now      func() time.Time
}

func newEncWriter(f *os.File, to *ecdh.PublicKey) (*encWriter, error) {
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	shared, err := eph.ECDH(to)
	if err != nil {
		return nil, err
	}
	fileID := make([]byte, 16)
	if _, err := rand.Read(fileID); err != nil {
		return nil, err
	}
	hdr := []byte(encMagic)
	hdr = binary.LittleEndian.AppendUint32(hdr, encChunk)
	hdr = append(hdr, keyID(to.Bytes())...)
	hdr = append(hdr, eph.PublicKey().Bytes()...)
	hdr = append(hdr, fileID...)
	aead, err := dataKey(shared, eph.PublicKey().Bytes(), to.Bytes(), fileID)
	if err != nil {
		return nil, err
	}
	if _, err := f.Write(hdr); err != nil {
		return nil, err
	}
	return &encWriter{f: f, aead: aead, hdr: hdr, buf: make([]byte, 0, encChunk), now: time.Now}, nil
}

func (w *encWriter) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		k := min(encChunk-len(w.buf), len(p))
		w.buf = append(w.buf, p[:k]...)
		p = p[k:]
		if len(w.buf) == encChunk {
			if err := w.seal(); err != nil {
				return n - len(p), err
			}
			w.slot++
			w.buf, w.sealed = w.buf[:0], 0
		}
	}
	return n, nil
}

// seal writes buf into its slot.
func (w *encWriter) seal() error {
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	o := append(w.out[:0], nonce...)
	o = binary.LittleEndian.AppendUint32(o, uint32(len(w.buf)))
	o = w.aead.Seal(o, nonce, w.buf, slotAAD(w.hdr, w.slot, uint32(len(w.buf))))
	w.out = o
	w.sealed, w.lastSeal = len(w.buf), w.now()
	_, err := w.f.WriteAt(o, encHdrSize+int64(w.slot)*slotSize())
	return err
}

// flush makes the bytes written so far readable: full slots are already on disk; a growing last
// slot is re-sealed when force or at most every encPartialEvery.
func (w *encWriter) flush(force bool) error {
	if len(w.buf) == w.sealed || (!force && w.now().Sub(w.lastSeal) < encPartialEvery) {
		return nil
	}
	return w.seal()
}

// encReader reads an encrypted segment's plaintext at any offset.
type encReader struct {
	f       *os.File
	aead    cipher.AEAD
	hdr     []byte
	size    int64 // readable plaintext
	slots   int64
	cached  int64
	plain   []byte
	scratch []byte
}

// isEncrypted reports whether f starts with the encrypted segment header.
func isEncrypted(f io.ReaderAt) bool {
	var m [8]byte
	n, _ := f.ReadAt(m[:], 0)
	return n == 8 && string(m[:]) == encMagic
}

// encPlainSize is the readable plaintext of an encrypted segment, from the slot lengths (in
// the clear, authenticated with the data). No key is needed (capd's crash recovery).
func encPlainSize(f *os.File) (int64, error) {
	fi, err := f.Stat()
	if err != nil {
		return 0, err
	}
	body := fi.Size() - encHdrSize
	if body < 0 {
		return 0, errBadHeader
	}
	full := body / slotSize()
	rest := body % slotSize()
	size := full * encChunk
	if rest >= encSlotOverhead {
		var l [4]byte
		if _, err := f.ReadAt(l[:], encHdrSize+full*slotSize()+12); err != nil {
			return 0, err
		}
		if n := int64(binary.LittleEndian.Uint32(l[:])); n+encSlotOverhead == rest {
			size += n
		}
	}
	return size, nil
}

func openEncReader(f *os.File, key *ecdh.PrivateKey) (*encReader, error) {
	hdr := make([]byte, encHdrSize)
	if _, err := f.ReadAt(hdr, 0); err != nil || string(hdr[:8]) != encMagic {
		return nil, errBadHeader
	}
	if binary.LittleEndian.Uint32(hdr[8:]) != encChunk {
		return nil, fmt.Errorf("capture: unsupported chunk size %d", binary.LittleEndian.Uint32(hdr[8:]))
	}
	if key == nil || !bytes.Equal(hdr[12:20], keyID(key.PublicKey().Bytes())) {
		return nil, ErrEncrypted
	}
	eph, err := ecdh.X25519().NewPublicKey(hdr[20:52])
	if err != nil {
		return nil, err
	}
	shared, err := key.ECDH(eph)
	if err != nil {
		return nil, err
	}
	aead, err := dataKey(shared, hdr[20:52], key.PublicKey().Bytes(), hdr[52:68])
	if err != nil {
		return nil, err
	}
	size, err := encPlainSize(f)
	if err != nil {
		return nil, err
	}
	return &encReader{f: f, aead: aead, hdr: hdr, size: size, slots: (size + encChunk - 1) / encChunk, cached: -1}, nil
}

// chunk decrypts slot i.
func (r *encReader) chunk(i int64) ([]byte, error) {
	if i == r.cached {
		return r.plain, nil
	}
	n := int64(encChunk)
	if i == r.slots-1 {
		n = r.size - i*encChunk
	}
	if cap(r.scratch) < int(n)+encSlotOverhead {
		r.scratch = make([]byte, n+encSlotOverhead)
	}
	s := r.scratch[:n+encSlotOverhead]
	if _, err := r.f.ReadAt(s, encHdrSize+i*slotSize()); err != nil {
		return nil, err
	}
	l := binary.LittleEndian.Uint32(s[12:])
	last := i == r.slots-1
	if int64(l) != n {
		if last {
			return nil, io.ErrUnexpectedEOF // capd re-sealed it since the size was read
		}
		return nil, fmt.Errorf("capture: slot %d holds %d bytes, expected %d", i, l, n)
	}
	p, err := r.aead.Open(r.plain[:0], s[:12], s[16:], slotAAD(r.hdr, uint64(i), l))
	if err != nil {
		r.cached = -1
		if last {
			return nil, io.ErrUnexpectedEOF // being rewritten, or torn by a crash
		}
		return nil, fmt.Errorf("capture: slot %d does not authenticate: %w", i, err)
	}
	r.plain, r.cached = p, i
	return p, nil
}

// ReadAt reads plaintext; past the readable size it returns io.EOF.
func (r *encReader) ReadAt(p []byte, off int64) (int, error) {
	n := 0
	for n < len(p) {
		if off >= r.size {
			return n, io.EOF
		}
		i := off / encChunk
		c, err := r.chunk(i)
		if err != nil {
			return n, err
		}
		k := copy(p[n:], c[off-i*encChunk:])
		n += k
		off += int64(k)
	}
	return n, nil
}

// pcapFile is a segment's pcapng opened for reading: plaintext or decrypted.
type pcapFile struct {
	io.ReaderAt
	f    *os.File
	size int64
	enc  bool
}

func (p *pcapFile) Close() error { return p.f.Close() }

// openPcap opens a segment's pcapng; key decrypts an encrypted one (nil: only plaintext).
func openPcap(base string, key *ecdh.PrivateKey) (*pcapFile, error) {
	f, err := os.Open(base + ".pcapng")
	if err != nil {
		return nil, err
	}
	if !isEncrypted(f) {
		fi, err := f.Stat()
		if err != nil {
			f.Close()
			return nil, err
		}
		return &pcapFile{ReaderAt: f, f: f, size: fi.Size()}, nil
	}
	r, err := openEncReader(f, key)
	if err != nil {
		f.Close()
		return nil, err
	}
	return &pcapFile{ReaderAt: r, f: f, size: r.size, enc: true}, nil
}

// pcapSize is a segment's readable pcapng size (plaintext bytes) without a key.
func pcapSize(base string) (int64, bool, error) {
	f, err := os.Open(base + ".pcapng")
	if err != nil {
		return 0, false, err
	}
	defer f.Close()
	if isEncrypted(f) {
		n, err := encPlainSize(f)
		return n, true, err
	}
	fi, err := f.Stat()
	if err != nil {
		return 0, false, err
	}
	return fi.Size(), false, nil
}
