package routers

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/gencore/ngfw/pkg/ipdr"
)

// longestDrop is how long an ongoing loss is collected into one interruption.
const longestDrop = 10 * time.Minute

// dropWatch notices datagrams the kernel threw away because its buffer was full. Syslog has no
// sequence numbers, so nothing else would tell.
type dropWatch struct {
	read  func() (uint64, error)
	count uint64    // as last read
	at    time.Time // when that was
	since time.Time // start of the current loss
	lost  uint64
}

// check reports a loss once it is over, or has lasted long.
func (d *dropWatch) check(now time.Time) (from, to time.Time, lost uint64) {
	n, err := d.read()
	if err != nil {
		return
	}
	more, before := n-d.count, d.at
	d.count, d.at = n, now
	if more > 0 {
		if d.lost == 0 {
			d.since = before
		}
		d.lost += more
	}
	if d.lost == 0 || (more > 0 && now.Sub(d.since) < longestDrop) {
		return
	}
	lost, d.lost = d.lost, 0
	return d.since, now, lost
}

// udpDrops reads a socket's drop counter.
func udpDrops(c *net.UDPConn) (func() (uint64, error), error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return nil, err
	}
	var st syscall.Stat_t
	if cerr := rc.Control(func(fd uintptr) { err = syscall.Fstat(int(fd), &st) }); cerr != nil || err != nil {
		return nil, fmt.Errorf("inode of the socket: %w", firstErr(cerr, err))
	}
	inode := strconv.FormatUint(st.Ino, 10)
	return func() (uint64, error) {
		for _, f := range []string{"/proc/net/udp6", "/proc/net/udp"} {
			b, err := os.ReadFile(f)
			if err != nil {
				continue // no IPv6
			}
			// sl local remote st queues timer retrnsmt uid timeout inode ref pointer drops
			for l := range strings.Lines(string(b)) {
				if x := strings.Fields(l); len(x) >= 13 && x[9] == inode {
					return strconv.ParseUint(x[12], 10, 64)
				}
			}
		}
		return 0, fmt.Errorf("socket %s is not in /proc/net/udp", inode)
	}, nil
}

func firstErr(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}

// noteDrops stores a loss as an interruption of every router that logs by syslog: whose
// messages they were is not known.
func (s *Service) noteDrops(d *dropWatch) {
	from, to, lost := d.check(s.cfg.Now())
	if lost == 0 {
		return
	}
	s.log.Warn("syslog messages were lost: the receive buffer was full; raise net.core.rmem_max to 33554432, or let the routers use TCP", "messages", lost)
	for id, r := range s.routers() {
		if r.enabled && sendsSyslog(r) {
			s.gap(id, ipdr.GapLost, from, to, 0, "Central was too busy to receive all syslog messages over UDP; some of this router's may be among the lost ones")
		}
	}
}
