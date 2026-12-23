// Package urlcat builds and reads the URL category database (ADR-0089): domains from category
// lists (UT1) hashed with FNV-1a 64 and sorted, each with a mask of the categories that list it.
// gdpi (dataplane/plugins/gdpi/urlcat.c) maps the same file and looks flows' host names up in
// it; the agent reads it to put categories on flow records.
//
// File layout, little-endian:
//
//	0     magic "GURLCAT1"
//	8     u32 number of categories (at most 64)
//	12    u32 reserved, 0
//	16    u64 number of entries
//	24    64 names of 32 bytes, NUL-padded: bit i of a mask is names[i]
//	2072  entries: u64 hash, u64 mask, sorted by hash, hashes unique
package urlcat

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
)

const (
	Magic       = "GURLCAT1"
	MaxCats     = 64
	NameLen     = 32
	HeaderSize  = 24 + MaxCats*NameLen
	EntrySize   = 16
	MaxArchive  = 64 << 20  // a category's compressed archive
	MaxDomains  = 300 << 20 // its uncompressed domains file
	MaxEntries  = 20 << 20  // domains in one database
	maxNameSize = 253
)

// NameRe is a category name, as UT1 names its lists.
var NameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,30}$`)

// Hash is FNV-1a 64 of a normalised domain.
func Hash(s string) uint64 {
	h := uint64(14695981039346656037)
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= 1099511628211
	}
	return h
}

// Normalise returns a domain as the database holds it (lower case, no trailing dot), or "" when
// the line is not a host name: comments, IP addresses, names without a dot, invalid characters.
func Normalise(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > maxNameSize || !strings.Contains(s, ".") {
		return ""
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return ""
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 {
			return ""
		}
		for i := 0; i < len(label); i++ {
			if !nameChar(label[i]) {
				return ""
			}
		}
	}
	return s
}

// ScanDomains calls fn with each host name of a list, one per line; other lines are skipped.
func ScanDomains(r io.Reader, fn func(domain string)) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	for sc.Scan() {
		if d := Normalise(sc.Text()); d != "" {
			fn(d)
		}
	}
	return sc.Err()
}

func nameChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_'
}

// ReadDomains reads one domain per line; lines that are not host names are skipped.
func ReadDomains(r io.Reader) ([]string, error) {
	var out []string
	err := ScanDomains(r, func(d string) { out = append(out, d) })
	return out, err
}

// ErrNoDomains is returned for an archive without a <category>/domains file.
var ErrNoDomains = errors.New("no domains file in the archive")

// ScanUT1 calls fn with each domain of a UT1 category archive (<category>.tar.gz holding
// <category>/domains; some categories are links to another, e.g. porn to adult, so any
// */domains is accepted).
func ScanUT1(r io.Reader, fn func(domain string)) error {
	gz, err := gzip.NewReader(io.LimitReader(r, MaxArchive))
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return ErrNoDomains
		}
		if err != nil {
			return err
		}
		if h.Typeflag != tar.TypeReg || !strings.HasSuffix(h.Name, "/domains") || strings.Count(h.Name, "/") != 1 {
			continue
		}
		if h.Size > MaxDomains {
			return fmt.Errorf("domains file of %d bytes, more than %d", h.Size, MaxDomains)
		}
		return ScanDomains(tr, fn)
	}
}

// ReadUT1 reads the domains of a UT1 category archive.
func ReadUT1(r io.Reader) ([]string, error) {
	var out []string
	err := ScanUT1(r, func(d string) { out = append(out, d) })
	return out, err
}

// Category is one list for Build.
type Category struct {
	Name    string
	Domains []string // normalised
}

// Builder collects hashed domains by category: 16 bytes per domain while building, whatever the
// names' lengths.
type Builder struct {
	names   []string
	entries []entry
}

type entry struct{ hash, mask uint64 }

// AddCategory starts a category and returns its bit.
func (b *Builder) AddCategory(name string) (int, error) {
	if !NameRe.MatchString(name) {
		return 0, fmt.Errorf("invalid category name %q", name)
	}
	if len(b.names) == MaxCats {
		return 0, fmt.Errorf("more than %d categories", MaxCats)
	}
	b.names = append(b.names, name)
	return len(b.names) - 1, nil
}

// AddList adds a category from scan, which calls add with each domain. When scan fails, the
// category and its domains are taken out again.
func (b *Builder) AddList(name string, scan func(add func(domain string)) error) error {
	bit, err := b.AddCategory(name)
	if err != nil {
		return err
	}
	mark := len(b.entries)
	if err := scan(func(d string) { b.Add(bit, d) }); err != nil {
		b.entries = b.entries[:mark]
		b.names = b.names[:bit]
		return err
	}
	return nil
}

// Add puts a normalised domain in category bit.
func (b *Builder) Add(bit int, domain string) {
	b.entries = append(b.entries, entry{Hash(domain), 1 << bit})
}

// Write sorts and merges the entries and writes the database. It returns the number of domains.
func (b *Builder) Write(w io.Writer) (int, error) {
	es := b.entries
	slices.SortFunc(es, func(x, y entry) int {
		switch {
		case x.hash < y.hash:
			return -1
		case x.hash > y.hash:
			return 1
		}
		return 0
	})
	n := 0
	for _, e := range es {
		if n > 0 && es[n-1].hash == e.hash {
			es[n-1].mask |= e.mask
			continue
		}
		es[n] = e
		n++
	}
	es = es[:n]
	b.entries = es
	if n > MaxEntries {
		return 0, fmt.Errorf("%d domains, at most %d", n, MaxEntries)
	}
	bw := bufio.NewWriterSize(w, 1<<20)
	hdr := make([]byte, HeaderSize)
	copy(hdr, Magic)
	binary.LittleEndian.PutUint32(hdr[8:], uint32(len(b.names)))
	binary.LittleEndian.PutUint64(hdr[16:], uint64(n))
	for i, c := range b.names {
		copy(hdr[24+i*NameLen:], c)
	}
	if _, err := bw.Write(hdr); err != nil {
		return 0, err
	}
	var e [EntrySize]byte
	for _, x := range es {
		binary.LittleEndian.PutUint64(e[:], x.hash)
		binary.LittleEndian.PutUint64(e[8:], x.mask)
		if _, err := bw.Write(e[:]); err != nil {
			return 0, err
		}
	}
	return n, bw.Flush()
}

// Build writes the database of the categories, in the order given (bit i = cats[i]).
func Build(w io.Writer, cats []Category) error {
	var b Builder
	for _, c := range cats {
		bit, err := b.AddCategory(c.Name)
		if err != nil {
			return err
		}
		for _, d := range c.Domains {
			b.Add(bit, d)
		}
	}
	_, err := b.Write(w)
	return err
}

// DB is a database read into memory (the agent's copy, for flow records).
type DB struct {
	Names  []string
	hashes []uint64
	masks  []uint64
}

// Parse checks and reads a database file's contents.
func Parse(b []byte) (*DB, error) {
	if len(b) < HeaderSize || string(b[:8]) != Magic {
		return nil, errors.New("not a URL category database")
	}
	nc := binary.LittleEndian.Uint32(b[8:])
	n := binary.LittleEndian.Uint64(b[16:])
	if nc > MaxCats || n > MaxEntries || uint64(len(b)) != HeaderSize+n*EntrySize {
		return nil, errors.New("URL category database: bad header or size")
	}
	db := &DB{hashes: make([]uint64, n), masks: make([]uint64, n)}
	for i := 0; i < int(nc); i++ {
		db.Names = append(db.Names, string(bytes.TrimRight(b[24+i*NameLen:24+(i+1)*NameLen], "\x00")))
	}
	for i := uint64(0); i < n; i++ {
		o := HeaderSize + i*EntrySize
		db.hashes[i] = binary.LittleEndian.Uint64(b[o:])
		db.masks[i] = binary.LittleEndian.Uint64(b[o+8:])
		if i > 0 && db.hashes[i] <= db.hashes[i-1] {
			return nil, errors.New("URL category database: entries not sorted")
		}
	}
	return db, nil
}

// Len is the number of domains.
func (db *DB) Len() int { return len(db.hashes) }

// Lookup returns the category mask of a host name: its own and every parent domain's with at
// least two labels ("a.b.example.com" checks itself, "b.example.com", "example.com"). A port
// suffix is ignored. gdpi does the same.
func (db *DB) Lookup(host string) uint64 {
	if db == nil {
		return 0
	}
	var m uint64
	walkHost(host, func(h uint64) {
		if i := sort.Search(len(db.hashes), func(i int) bool { return db.hashes[i] >= h }); i < len(db.hashes) && db.hashes[i] == h {
			m |= db.masks[i]
		}
	})
	return m
}

// walkHost calls fn with the hash of a host name and of each parent domain of two or more
// labels, after removing a port and a trailing dot and lowering the case.
func walkHost(host string, fn func(uint64)) {
	if i := strings.LastIndexByte(host, ':'); i >= 0 && !strings.Contains(host[:i], ":") {
		host = host[:i]
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	for strings.Contains(host, ".") {
		fn(Hash(host))
		host = host[strings.IndexByte(host, '.')+1:]
	}
}

// Categories names the bits of a mask.
func (db *DB) Categories(m uint64) []string {
	var out []string
	for i, n := range db.Names {
		if m&(1<<i) != 0 {
			out = append(out, n)
		}
	}
	return out
}
