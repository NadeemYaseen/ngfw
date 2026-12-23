//go:build unix

package urlcat

import (
	"encoding/binary"
	"errors"
	"os"
	"sort"
	"syscall"
)

// Mapped is a database file mapped read-only: lookups without copying it into the heap (the
// agent categorises flow records with it, ADR-0089). Close unmaps it.
type Mapped struct {
	b     []byte
	names []string
	n     int
}

// Open maps and checks a database file.
func Open(path string) (*Mapped, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if st.Size() < HeaderSize {
		return nil, errors.New("not a URL category database")
	}
	b, err := syscall.Mmap(int(f.Fd()), 0, int(st.Size()), syscall.PROT_READ, syscall.MAP_SHARED)
	if err != nil {
		return nil, err
	}
	m := &Mapped{b: b}
	if err := m.check(); err != nil {
		_ = syscall.Munmap(b)
		return nil, err
	}
	return m, nil
}

func (m *Mapped) check() error {
	b := m.b
	if string(b[:8]) != Magic {
		return errors.New("not a URL category database")
	}
	nc := binary.LittleEndian.Uint32(b[8:])
	n := binary.LittleEndian.Uint64(b[16:])
	if nc > MaxCats || n > MaxEntries || uint64(len(b)) != HeaderSize+n*EntrySize {
		return errors.New("URL category database: bad header or size")
	}
	m.n = int(n)
	for i := 0; i < int(nc); i++ {
		name := b[24+i*NameLen : 24+(i+1)*NameLen]
		end := 0
		for end < len(name) && name[end] != 0 {
			end++
		}
		m.names = append(m.names, string(name[:end]))
	}
	for i := 1; i < m.n; i++ {
		if m.hash(i) <= m.hash(i-1) {
			return errors.New("URL category database: entries not sorted")
		}
	}
	return nil
}

func (m *Mapped) hash(i int) uint64 {
	return binary.LittleEndian.Uint64(m.b[HeaderSize+i*EntrySize:])
}

// Names are the categories, by bit.
func (m *Mapped) Names() []string { return m.names }

// Len is the number of domains.
func (m *Mapped) Len() int { return m.n }

func (m *Mapped) find(h uint64) uint64 {
	i := sort.Search(m.n, func(i int) bool { return m.hash(i) >= h })
	if i < m.n && m.hash(i) == h {
		return binary.LittleEndian.Uint64(m.b[HeaderSize+i*EntrySize+8:])
	}
	return 0
}

// Lookup returns the categories of a host name, as gdpi finds them (DB.Lookup).
func (m *Mapped) Lookup(host string) []string {
	if m == nil {
		return nil
	}
	var mask uint64
	walkHost(host, func(h uint64) { mask |= m.find(h) })
	var out []string
	for i, n := range m.names {
		if mask&(1<<i) != 0 {
			out = append(out, n)
		}
	}
	return out
}

// Close unmaps the file.
func (m *Mapped) Close() error {
	if m == nil || m.b == nil {
		return nil
	}
	err := syscall.Munmap(m.b)
	m.b = nil
	return err
}
