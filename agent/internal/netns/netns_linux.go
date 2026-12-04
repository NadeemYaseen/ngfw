// Package netns runs code inside a network namespace (the data-plane namespace of linux-cp).
package netns

import (
	"fmt"
	"net"
	"os"
	"runtime"

	"golang.org/x/sys/unix"
)

// Do runs fn on an OS thread inside the network namespace at path (for example
// /run/netns/dataplane, design 06 §3). Sockets fn opens keep the namespace after the thread
// switches back; files under /proc/thread-self/net show the namespace's view. The switch happens
// on a locked OS thread; if returning to the original namespace fails, the thread is left locked
// so the runtime discards it instead of reusing it in the wrong netns. fn must not start
// goroutines that expect the namespace: they run on other threads.
func Do(path string, fn func() error) error {
	ch := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		orig, err := os.Open(fmt.Sprintf("/proc/self/task/%d/ns/net", unix.Gettid()))
		if err != nil {
			runtime.UnlockOSThread()
			ch <- err
			return
		}
		defer orig.Close()
		target, err := os.Open(path)
		if err != nil {
			runtime.UnlockOSThread()
			ch <- fmt.Errorf("netns: open netns %s: %w", path, err)
			return
		}
		defer target.Close()
		if err := unix.Setns(int(target.Fd()), unix.CLONE_NEWNET); err != nil {
			runtime.UnlockOSThread()
			ch <- fmt.Errorf("netns: enter netns %s: %w", path, err)
			return
		}
		ferr := fn()
		if err := unix.Setns(int(orig.Fd()), unix.CLONE_NEWNET); err != nil {
			// Do not unlock: the goroutine exits and the runtime terminates this thread.
			ch <- fmt.Errorf("netns: leave netns %s: %w", path, err)
			return
		}
		runtime.UnlockOSThread()
		ch <- ferr
	}()
	return <-ch
}

// ListenUDP binds a UDP socket inside the network namespace at path.
func ListenUDP(path, addr string) (*net.UDPConn, error) {
	var conn *net.UDPConn
	err := Do(path, func() error {
		udp, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			return err
		}
		conn, err = net.ListenUDP("udp", udp)
		return err
	})
	if err != nil && conn != nil {
		_ = conn.Close() // opened, but the thread could not leave the namespace
		conn = nil
	}
	return conn, err
}
