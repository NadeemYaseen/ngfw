package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
)

// Target is the disk being written (a block device, or a file in tests).
type Target interface {
	io.WriterAt
	Sync() error
}

const block = 1 << 20

// ErrDamaged: the image on the media does not match its checksum.
var ErrDamaged = errors.New("the installation media is damaged (checksum mismatch); write it again and retry")

// Clear zeroes the first and last MiB of a disk of size bytes: old partition tables (the GPT's
// backup at the end) and file-system signatures go before the image is written.
func Clear(t Target, size int64) error {
	zero := make([]byte, block)
	if _, err := t.WriteAt(zero, 0); err != nil {
		return err
	}
	if size > 2*block {
		if _, err := t.WriteAt(zero, size-block); err != nil {
			return err
		}
	}
	return nil
}

// WriteImage writes the gzip-compressed disk image read from src to t, verifying the compressed
// file against wantSHA256 as it goes. Blocks of zeros are skipped (the disk was cleared at both
// ends; the rest is space the image leaves unused, such as the empty slot B). On a checksum
// mismatch the start of the disk is zeroed again, so a damaged image never boots. progress gets
// the bytes written so far. It returns the image's size.
func WriteImage(t Target, src io.Reader, wantSHA256 string, progress func(int64)) (int64, error) {
	h := sha256.New()
	zr, err := gzip.NewReader(io.TeeReader(src, h))
	if err != nil {
		return 0, fmt.Errorf("%w: %v", ErrDamaged, err)
	}
	buf := make([]byte, block)
	zero := make([]byte, block)
	var off int64
	for {
		n, err := io.ReadFull(zr, buf)
		if n > 0 {
			if !bytes.Equal(buf[:n], zero[:n]) {
				if _, werr := t.WriteAt(buf[:n], off); werr != nil {
					return off, werr
				}
			}
			off += int64(n)
			if progress != nil {
				progress(off)
			}
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			break
		}
		if err != nil {
			_ = Clear(t, 0)
			return off, fmt.Errorf("%w: %v", ErrDamaged, err)
		}
	}
	// The rest of the compressed file (gzip trailer) counts for the checksum.
	if _, err := io.Copy(io.Discard, io.TeeReader(src, h)); err != nil {
		return off, err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != wantSHA256 {
		_ = Clear(t, 0)
		return off, ErrDamaged
	}
	return off, t.Sync()
}

// SumFor reads a SHA256SUMS file and returns the checksum of name.
func SumFor(sums []byte, name string) (string, error) {
	for _, line := range bytes.Split(sums, []byte("\n")) {
		f := bytes.Fields(line)
		if len(f) == 2 && string(bytes.TrimPrefix(f[1], []byte("*"))) == name && len(f[0]) == 64 {
			return string(f[0]), nil
		}
	}
	return "", fmt.Errorf("no checksum for %s on the media", name)
}

// openTarget opens a disk for writing with O_SYNC off (Sync at the end) and O_EXCL, which a
// mounted disk refuses.
func openTarget(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_EXCL, 0)
}
