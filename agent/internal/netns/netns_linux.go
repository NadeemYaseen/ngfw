// Package netns opens sockets inside a network namespace (the data-plane namespace of linux-cp).
package netns

import (
	"fmt"
	"net"
	"os"
	"runtime"

	"golang.org/x/sys/unix"
)

// ListenUDP binds a UDP socket inside the network namespace at path (for example
// /run/netns/dataplane, design 06 §3). The socket keeps its namespace after the thread switches
// back. The switch happens on a locked OS thread; if returning to the original namespace fails,
// the thread is left locked so the runtime discards it instead of reusing it in the wrong netns.
func ListenUDP(path, addr string) (*net.UDPConn, error) {
	type result struct {
		conn *net.UDPConn
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		runtime.LockOSThread()
		orig, err := os.Open(fmt.Sprintf("/proc/self/task/%d/ns/net", unix.Gettid()))
		if err != nil {
			runtime.UnlockOSThread()
			ch <- result{err: err}
			return
		}
		defer orig.Close()
		target, err := os.Open(path)
		if err != nil {
			runtime.UnlockOSThread()
			ch <- result{err: fmt.Errorf("netns: open netns %s: %w", path, err)}
			return
		}
		defer target.Close()
		if err := unix.Setns(int(target.Fd()), unix.CLONE_NEWNET); err != nil {
			runtime.UnlockOSThread()
			ch <- result{err: fmt.Errorf("netns: enter netns %s: %w", path, err)}
			return
		}
		udp, rerr := net.ResolveUDPAddr("udp", addr)
		var conn *net.UDPConn
		if rerr == nil {
			conn, rerr = net.ListenUDP("udp", udp)
		}
		if err := unix.Setns(int(orig.Fd()), unix.CLONE_NEWNET); err != nil {
			// Do not unlock: the goroutine exits and the runtime terminates this thread.
			if conn != nil {
				_ = conn.Close()
			}
			ch <- result{err: fmt.Errorf("netns: leave netns %s: %w", path, err)}
			return
		}
		runtime.UnlockOSThread()
		ch <- result{conn, rerr}
	}()
	r := <-ch
	return r.conn, r.err
}
