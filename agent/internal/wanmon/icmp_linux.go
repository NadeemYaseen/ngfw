package wanmon

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/gencore/ngfw/agent/internal/netns"
)

// NewICMPProber opens a raw ICMP socket in the namespace at nsPath for l: bound to the link's
// interface and address, so its echoes leave by the link (the address's source rule sends them
// to the link's table, ADR-0073 §2) and only the link's answers come back to it. The agent runs
// with CAP_NET_RAW (root).
func NewICMPProber(nsPath string, l Link) (Prober, error) {
	// Opened in the namespace (by privd once the agent runs without root, ADR-0158 B2); bound
	// and filtered here, which needs no privilege.
	fd, err := netns.Socket(context.Background(), nsPath, netns.ICMP4)
	if err != nil {
		return nil, fmt.Errorf("icmp socket: %w", err)
	}
	err = func() error {
		if err := unix.BindToDevice(fd, l.Dev); err != nil {
			_ = unix.Close(fd)
			return fmt.Errorf("bind to %s: %w", l.Dev, err)
		}
		if err := unix.Bind(fd, &unix.SockaddrInet4{Addr: l.Source.As4()}); err != nil {
			_ = unix.Close(fd)
			return fmt.Errorf("bind to %s: %w", l.Source, err)
		}
		// Only echo replies (type 0) reach the socket.
		if err := unix.SetsockoptInt(fd, unix.SOL_RAW, unix.ICMP_FILTER, ^(1 << 0)); err != nil {
			_ = unix.Close(fd)
			return err
		}
		return nil
	}()
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "icmp-"+l.Name)
	c, err := net.FilePacketConn(f)
	_ = f.Close() // FilePacketConn dups the descriptor
	if err != nil {
		return nil, err
	}
	p := &icmpProber{c: c, id: uint16(rand.Uint32()), waiting: map[uint16]chan time.Time{}}
	go p.read()
	return p, nil
}

type icmpProber struct {
	c  net.PacketConn
	id uint16
	// stale: the interface the socket is bound to is gone (ENODEV). A VPP restart recreates
	// the linux-cp interfaces with new indexes, and SO_BINDTODEVICE keeps the old one.
	stale atomic.Bool

	mu      sync.Mutex
	seq     uint16
	waiting map[uint16]chan time.Time // by sequence number
}

func (p *icmpProber) Close() error { return p.c.Close() }

// Stale implements Reopener.
func (p *icmpProber) Stale() bool { return p.stale.Load() }

// read hands each echo reply of this prober (its identifier) to the probe waiting for it.
func (p *icmpProber) read() {
	buf := make([]byte, 1500)
	for {
		n, _, err := p.c.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		at := time.Now()
		// A raw IPv4 socket returns the IP header.
		if n < 20 {
			continue
		}
		ihl := int(buf[0]&0x0f) * 4
		if n < ihl+8 || buf[ihl] != 0 || binary.BigEndian.Uint16(buf[ihl+4:]) != p.id {
			continue
		}
		seq := binary.BigEndian.Uint16(buf[ihl+6:])
		p.mu.Lock()
		ch := p.waiting[seq]
		delete(p.waiting, seq)
		p.mu.Unlock()
		if ch != nil {
			ch <- at
		}
	}
}

func (p *icmpProber) Round(ctx context.Context, targets []netip.Addr, timeout time.Duration) []time.Duration {
	out := make([]time.Duration, len(targets))
	type sent struct {
		seq uint16
		at  time.Time
		ch  chan time.Time
	}
	probes := make([]sent, len(targets))
	for i, t := range targets {
		p.mu.Lock()
		p.seq++
		s := sent{seq: p.seq, ch: make(chan time.Time, 1)}
		p.waiting[s.seq] = s.ch
		p.mu.Unlock()
		s.at = time.Now()
		if _, err := p.c.WriteTo(echo(p.id, s.seq), &net.IPAddr{IP: t.AsSlice()}); err != nil {
			s.ch = nil // lost
			if errors.Is(err, unix.ENODEV) || errors.Is(err, unix.ENXIO) {
				p.stale.Store(true)
			}
		}
		probes[i] = s
	}
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	expired := false
	for i, s := range probes {
		out[i] = -1
		if s.ch == nil {
			continue
		}
		if !expired {
			select {
			case at := <-s.ch:
				out[i] = at.Sub(s.at)
				continue
			case <-deadline.C:
				expired = true
			case <-ctx.Done():
				expired = true
			}
		}
		select { // answered before the deadline, read after it
		case at := <-s.ch:
			out[i] = at.Sub(s.at)
		default:
		}
	}
	p.mu.Lock()
	for _, s := range probes {
		delete(p.waiting, s.seq)
	}
	p.mu.Unlock()
	return out
}

// echo is an ICMP echo request with a small payload.
func echo(id, seq uint16) []byte {
	b := make([]byte, 8+16)
	b[0] = 8 // echo request
	binary.BigEndian.PutUint16(b[4:], id)
	binary.BigEndian.PutUint16(b[6:], seq)
	copy(b[8:], "gencore-wan-link")
	binary.BigEndian.PutUint16(b[2:], checksum(b))
	return b
}

func checksum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}
