// Package capture writes and serves the packets gdpi captures (CAP-01..04, ADR-0060).
//
// gdpi copies the packets of captured flows into a shared-memory ring per VPP thread
// (/dev/shm/gencore-capture, dataplane/plugins/gdpi/capture.h). capd (Capd, run as
// `gencore-agent capd` in its own unit) drains the rings into pcapng segments with a sidecar
// index; the agent lists and serves sessions from those files (Store), sends the index to
// ClickHouse (Indexer) and asks gdpi to capture flows that IDS alerts name (Trigger).
package capture

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"sync/atomic"
	"syscall"
	"unsafe"
)

// Layout of the shared file; keep in step with capture.h.
const (
	ShmPath    = "/dev/shm/gencore-capture"
	shmMagic   = 0x474e4952504143 // "CAPRING"
	shmVersion = 1
	hdrSize    = 4096
	recPad     = 0x80000000
	recHdrSize = 40
)

// Triggers (GDPI_CAP_TRIGGER_*).
const (
	TriggerPolicy = 1 // the rule's profile captures its flows
	TriggerWindow = 2 // held before an alert, written when it came
	TriggerAlert  = 3 // after an alert
)

// TriggerName names a trigger for the index and the API.
func TriggerName(t uint8) string {
	switch t {
	case TriggerPolicy:
		return "policy"
	case TriggerWindow, TriggerAlert:
		return "alert"
	}
	return "unknown"
}

// Record is one captured packet as gdpi wrote it.
type Record struct {
	Caplen, Origlen uint32
	SwIfIndex       uint32
	TsNs            uint64
	SessionID       uint64
	Output          bool
	Trigger         uint8
	Profile         uint8
	Dir             uint8 // 0 from the initiator
	Data            []byte
}

// Rings is the mapped shared file.
type Rings struct {
	mem        []byte
	ino        uint64
	Generation uint64
	n          int
	size       uint64
	stride     uint64
}

// ErrNoRings means gdpi has not made the file (capture is off, or VPP is down).
var ErrNoRings = errors.New("capture rings not present")

// OpenRings maps the shared file. The header must be complete (its magic is written last).
func OpenRings(path string) (*Rings, error) {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNoRings
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if fi.Size() < hdrSize {
		return nil, ErrNoRings
	}
	mem, err := syscall.Mmap(int(f.Fd()), 0, int(fi.Size()), syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
	if err != nil {
		return nil, fmt.Errorf("mmap %s: %w", path, err)
	}
	r := &Rings{mem: mem}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		r.ino = st.Ino
	}
	if atomic.LoadUint64(r.u64(0)) != shmMagic {
		r.Close()
		return nil, ErrNoRings // being made
	}
	le := binary.LittleEndian
	version := le.Uint32(mem[8:])
	r.n = int(le.Uint32(mem[12:]))
	r.Generation = le.Uint64(mem[16:])
	r.size = le.Uint64(mem[24:])
	r.stride = le.Uint64(mem[32:])
	if version != shmVersion || r.size == 0 || r.stride < hdrSize+r.size || uint64(len(mem)) < hdrSize+uint64(r.n)*r.stride {
		r.Close()
		return nil, fmt.Errorf("%s: version %d, %d rings of %d bytes in %d bytes: not a layout this agent reads", path, version, r.n, r.size, len(mem))
	}
	return r, nil
}

// Close unmaps the file.
func (r *Rings) Close() {
	if r.mem != nil {
		_ = syscall.Munmap(r.mem)
		r.mem = nil
	}
}

// Stale reports whether the file at path is no longer the mapped one (gdpi remade or removed it).
func (r *Rings) Stale(path string) bool {
	fi, err := os.Stat(path)
	if err != nil {
		return true
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Ino != r.ino
}

// N is the number of rings (VPP threads).
func (r *Rings) N() int { return r.n }

func (r *Rings) u64(off uint64) *uint64 { return (*uint64)(unsafe.Pointer(&r.mem[off])) }

// Dropped returns the records ring i could not take.
func (r *Rings) Dropped(i int) uint64 {
	return atomic.LoadUint64(r.u64(hdrSize + uint64(i)*r.stride + 16))
}

// Drain calls fn for the records in ring i, at most max bytes of them, then frees their space.
// Record.Data points into the ring and is valid only during fn. It returns the records read.
func (r *Rings) Drain(i int, max uint64, fn func(*Record)) int {
	base := hdrSize + uint64(i)*r.stride
	head := atomic.LoadUint64(r.u64(base))
	tailp := r.u64(base + 64)
	tail := atomic.LoadUint64(tailp)
	data := r.mem[base+hdrSize : base+hdrSize+r.size]
	le := binary.LittleEndian
	n := 0
	start := tail
	for tail < head && tail-start < max {
		pos := tail % r.size
		l := le.Uint32(data[pos:])
		if l&recPad != 0 {
			tail += r.size - pos
			continue
		}
		if l < recHdrSize || uint64(l) > r.size-pos {
			// Not a record: the ring is corrupt. Skip to the head rather than loop.
			tail = head
			break
		}
		h := data[pos : pos+uint64(l)]
		rec := Record{
			Caplen: le.Uint32(h[4:]), Origlen: le.Uint32(h[8:]), SwIfIndex: le.Uint32(h[12:]),
			TsNs: le.Uint64(h[16:]), SessionID: le.Uint64(h[24:]),
			Output: h[32] != 0, Trigger: h[33], Profile: h[34], Dir: h[35],
		}
		if recHdrSize+uint64(rec.Caplen) <= uint64(l) {
			rec.Data = h[recHdrSize : recHdrSize+rec.Caplen]
			fn(&rec)
			n++
		}
		tail += uint64(l)
	}
	atomic.StoreUint64(tailp, tail)
	return n
}
