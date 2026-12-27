package radv

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"

	"golang.org/x/sys/unix"

	"github.com/gencore/ngfw/agent/internal/netns"
)

var allNodes = net.ParseIP("ff02::1")
var allRouters = net.ParseIP("ff02::2")

// Open opens dev's ICMPv6 socket in the namespace at nsPath: bound to the device, in the
// all-routers group, passing only router solicitations, sending with hop limit 255 (RFC 4861
// §6.1.2 drops anything else). The agent runs with CAP_NET_RAW (root).
func Open(nsPath, dev string) (Conn, error) {
	// Opened in the namespace (by privd once the agent runs without root, ADR-0158 B2); the
	// interface is looked up through the socket, which answers for its own namespace.
	fd, err := netns.Socket(context.Background(), nsPath, netns.ICMP6)
	if err != nil {
		return nil, fmt.Errorf("icmpv6 socket: %w", err)
	}
	var ifi struct {
		Index        int
		HardwareAddr net.HardwareAddr
	}
	err = func() error {
		fail := func(what string, err error) error {
			_ = unix.Close(fd)
			return fmt.Errorf("%s on %s: %w", what, dev, err)
		}
		var err error
		if ifi.Index, err = netns.IfIndex(fd, dev); err != nil {
			return fail("index", err)
		}
		if ifi.HardwareAddr, err = netns.HardwareAddr(fd, dev); err != nil {
			return fail("address", err)
		}
		if err := unix.BindToDevice(fd, dev); err != nil {
			return fail("bind", err)
		}
		var f unix.ICMPv6Filter
		for i := range f.Data {
			f.Data[i] = ^uint32(0) // block all
		}
		f.Data[133>>5] &^= 1 << (133 & 31) // pass router solicitations
		if err := unix.SetsockoptICMPv6Filter(fd, unix.SOL_ICMPV6, unix.ICMPV6_FILTER, &f); err != nil {
			return fail("filter", err)
		}
		for _, o := range []int{unix.IPV6_MULTICAST_HOPS, unix.IPV6_UNICAST_HOPS} {
			if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, o, 255); err != nil {
				return fail("hop limit", err)
			}
		}
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_MULTICAST_LOOP, 0); err != nil {
			return fail("multicast loop", err)
		}
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_MULTICAST_IF, ifi.Index); err != nil {
			return fail("multicast interface", err)
		}
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_RECVHOPLIMIT, 1); err != nil {
			return fail("hop limit reports", err)
		}
		m := &unix.IPv6Mreq{Interface: uint32(ifi.Index)}
		copy(m.Multiaddr[:], allRouters)
		if err := unix.SetsockoptIPv6Mreq(fd, unix.IPPROTO_IPV6, unix.IPV6_JOIN_GROUP, m); err != nil {
			return fail("join ff02::2", err)
		}
		return nil
	}()
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "radv-"+dev)
	pc, err := net.FilePacketConn(f)
	_ = f.Close() // FilePacketConn dups the descriptor
	if err != nil {
		return nil, err
	}
	c := &conn{c: pc.(*net.IPConn), dev: dev, mac: ifi.HardwareAddr, rs: make(chan struct{}, 1)}
	go c.read()
	return c, nil
}

type conn struct {
	c   *net.IPConn
	dev string
	mac net.HardwareAddr
	rs  chan struct{}
}

func (c *conn) Solicitations() <-chan struct{} { return c.rs }
func (c *conn) MAC() net.HardwareAddr          { return c.mac }
func (c *conn) Close() error                   { return c.c.Close() }

func (c *conn) Send(b []byte) error {
	_, err := c.c.WriteToIP(b, &net.IPAddr{IP: allNodes, Zone: c.dev})
	return err
}

// read signals each valid solicitation: code 0 and hop limit 255 (RFC 4861 §6.1.1).
func (c *conn) read() {
	defer close(c.rs)
	buf := make([]byte, 1500)
	oob := make([]byte, 128)
	for {
		n, oobn, _, _, err := c.c.ReadMsgIP(buf, oob)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if n < 8 || buf[0] != 133 || buf[1] != 0 || hopLimit(oob[:oobn]) != 255 {
			continue
		}
		select {
		case c.rs <- struct{}{}:
		default:
		}
	}
}

func hopLimit(oob []byte) int {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return -1
	}
	for _, m := range msgs {
		if m.Header.Level == unix.IPPROTO_IPV6 && m.Header.Type == unix.IPV6_HOPLIMIT && len(m.Data) >= 4 {
			return int(int32(binary.NativeEndian.Uint32(m.Data)))
		}
	}
	return -1
}
