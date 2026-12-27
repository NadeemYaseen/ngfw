package netns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Kind is a socket the agent may have opened in a namespace (ADR-0158 B2). Opening it is the
// privileged part (entering the namespace; CAP_NET_RAW for the raw kinds); binding, options,
// listening and connecting are done on the descriptor afterwards and need no privilege beyond
// CAP_NET_BIND_SERVICE for low ports, which the agent keeps.
type Kind string

// The kinds.
const (
	UDP4  Kind = "udp4"
	UDP6  Kind = "udp6"
	TCP4  Kind = "tcp4"
	TCP6  Kind = "tcp6"
	ICMP4 Kind = "icmp4" // raw ICMP (the WAN monitor's echoes)
	ICMP6 Kind = "icmp6" // raw ICMPv6 (router advertisements)
	// XFRMEvents is a NETLINK_XFRM socket bound to the SA and expiry groups: the IPsec
	// service's notice that charon changed an SA. Joining the groups needs root, so it is
	// bound when opened; reading needs nothing.
	XFRMEvents Kind = "xfrm-events"
)

// xfrmGroups are XFRMNLGRP_SA (3) and XFRMNLGRP_EXPIRE (2) as a bind mask.
const xfrmGroups = 1<<(3-1) | 1<<(2-1)

// Params is the socket(2) triple of a kind.
func (k Kind) Params() (domain, typ, proto int, ok bool) {
	switch k {
	case UDP4:
		return unix.AF_INET, unix.SOCK_DGRAM, 0, true
	case UDP6:
		return unix.AF_INET6, unix.SOCK_DGRAM, 0, true
	case TCP4:
		return unix.AF_INET, unix.SOCK_STREAM, 0, true
	case TCP6:
		return unix.AF_INET6, unix.SOCK_STREAM, 0, true
	case ICMP4:
		return unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_ICMP, true
	case ICMP6:
		return unix.AF_INET6, unix.SOCK_RAW, unix.IPPROTO_ICMPV6, true
	case XFRMEvents:
		return unix.AF_NETLINK, unix.SOCK_RAW, unix.NETLINK_XFRM, true
	}
	return 0, 0, 0, false
}

// Opener opens a socket of kind in the namespace at path and returns its descriptor
// (non-blocking, close-on-exec), which the caller owns.
type Opener func(ctx context.Context, path string, kind Kind) (int, error)

var (
	openerMu sync.RWMutex
	opener   Opener = Local
)

// SetOpener routes every socket opened by this package through o (privd's client once the
// agent runs without root, ADR-0158); nil restores Local.
func SetOpener(o Opener) {
	openerMu.Lock()
	defer openerMu.Unlock()
	if o == nil {
		o = Local
	}
	opener = o
}

// Local opens the socket itself, entering the namespace (root, or CAP_SYS_ADMIN and for raw
// kinds CAP_NET_RAW).
func Local(_ context.Context, path string, kind Kind) (int, error) {
	domain, typ, proto, ok := kind.Params()
	if !ok {
		return -1, fmt.Errorf("netns: unknown socket kind %q", kind)
	}
	fd := -1
	err := Do(path, func() error {
		var err error
		fd, err = unix.Socket(domain, typ|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, proto)
		if err != nil || kind != XFRMEvents {
			return err
		}
		return unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: xfrmGroups})
	})
	if err != nil {
		if fd >= 0 {
			_ = unix.Close(fd) // opened, but the thread could not leave the namespace
		}
		return -1, fmt.Errorf("netns: %s socket in %s: %w", kind, path, err)
	}
	return fd, nil
}

// Socket opens a socket of kind in the namespace at path, through the current Opener.
func Socket(ctx context.Context, path string, kind Kind) (int, error) {
	openerMu.RLock()
	o := opener
	openerMu.RUnlock()
	return o(ctx, path, kind)
}

// sockaddr resolves addr (host:port, host an IP literal or empty) for network "udp" or "tcp":
// an empty host is the IPv6 wildcard with IPv4 mapped in, as net.Listen does.
func sockaddr(network, addr string) (Kind, unix.Sockaddr, bool, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", nil, false, err
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return "", nil, false, fmt.Errorf("netns: port %q: %w", port, err)
	}
	k4, k6 := UDP4, UDP6
	if network == "tcp" || network == "tcp4" || network == "tcp6" {
		k4, k6 = TCP4, TCP6
	}
	if host == "" {
		if network == "udp4" || network == "tcp4" {
			return k4, &unix.SockaddrInet4{Port: int(p)}, false, nil
		}
		return k6, &unix.SockaddrInet6{Port: int(p)}, true, nil
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return "", nil, false, fmt.Errorf("netns: %q is not an IP address", host)
	}
	if a.Is4() || a.Is4In6() {
		return k4, &unix.SockaddrInet4{Addr: a.Unmap().As4(), Port: int(p)}, false, nil
	}
	sa := &unix.SockaddrInet6{Addr: a.As16(), Port: int(p)}
	if z := a.Zone(); z != "" {
		if ifi, err := net.InterfaceByName(z); err == nil {
			sa.ZoneId = uint32(ifi.Index)
		}
	}
	return k6, sa, false, nil
}

// bound opens a socket for network and binds it to addr.
func bound(ctx context.Context, path, network, addr string) (int, error) {
	kind, sa, dual, err := sockaddr(network, addr)
	if err != nil {
		return -1, err
	}
	fd, err := Socket(ctx, path, kind)
	if err != nil {
		return -1, err
	}
	fail := func(what string, err error) (int, error) {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("netns: %s %s in %s: %w", what, addr, path, err)
	}
	if dual {
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 0); err != nil {
			return fail("dual-stack", err)
		}
	}
	if kind == TCP4 || kind == TCP6 {
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
			return fail("reuseaddr", err)
		}
	}
	if err := unix.Bind(fd, sa); err != nil {
		return fail("bind", err)
	}
	return fd, nil
}

// fileOf wraps fd as an *os.File for the net package's File* constructors, which dup it.
func fileOf(fd int, name string) *os.File { return os.NewFile(uintptr(fd), name) }

// ListenUDP binds a UDP socket inside the network namespace at path.
func ListenUDP(path, addr string) (*net.UDPConn, error) {
	return ListenUDPNetwork(context.Background(), path, "udp", addr)
}

// ListenUDPNetwork binds a UDP socket for network ("udp", "udp4" or "udp6") in the namespace.
func ListenUDPNetwork(ctx context.Context, path, network, addr string) (*net.UDPConn, error) {
	fd, err := bound(ctx, path, network, addr)
	if err != nil {
		return nil, err
	}
	f := fileOf(fd, "udp "+addr)
	defer f.Close()
	pc, err := net.FilePacketConn(f)
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}

// ListenTCP listens on a TCP socket for network ("tcp", "tcp4" or "tcp6") in the namespace.
func ListenTCP(ctx context.Context, path, network, addr string) (net.Listener, error) {
	fd, err := bound(ctx, path, network, addr)
	if err != nil {
		return nil, err
	}
	if err := unix.Listen(fd, unix.SOMAXCONN); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("netns: listen %s in %s: %w", addr, path, err)
	}
	f := fileOf(fd, "tcp "+addr)
	defer f.Close()
	return net.FileListener(f)
}

// DialTCP connects to addr (an IP literal and port) from the namespace.
func DialTCP(ctx context.Context, path, network, addr string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("netns: dial %s: only tcp", network)
	}
	if host, _, err := net.SplitHostPort(addr); err != nil || host == "" {
		return nil, fmt.Errorf("netns: dial %q: an IP address and port are needed", addr)
	}
	kind, sa, _, err := sockaddr("tcp", addr)
	if err != nil {
		return nil, err
	}
	fd, err := Socket(ctx, path, kind)
	if err != nil {
		return nil, err
	}
	if err := connect(ctx, fd, sa); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("netns: dial %s in %s: %w", addr, path, err)
	}
	f := fileOf(fd, "tcp "+addr)
	defer f.Close()
	return net.FileConn(f)
}

// connect runs a non-blocking connect to completion, or until ctx ends.
func connect(ctx context.Context, fd int, sa unix.Sockaddr) error {
	err := unix.Connect(fd, sa)
	if err == nil {
		return nil
	}
	if !errors.Is(err, unix.EINPROGRESS) {
		return err
	}
	for {
		wait := 200 * time.Millisecond
		if d, ok := ctx.Deadline(); ok {
			if left := time.Until(d); left <= 0 {
				return context.DeadlineExceeded
			} else if left < wait {
				wait = left
			}
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		pfd := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}
		n, err := unix.Poll(pfd, int(wait/time.Millisecond)+1)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if n == 0 {
			continue
		}
		soerr, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ERROR)
		if err != nil {
			return err
		}
		if soerr != 0 {
			return unix.Errno(soerr)
		}
		return nil
	}
}

// IfIndex returns the index of interface dev in the namespace of socket fd (SIOCGIFINDEX acts
// in the socket's namespace, not the caller's).
func IfIndex(fd int, dev string) (int, error) {
	ifr, err := unix.NewIfreq(dev)
	if err != nil {
		return 0, err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFINDEX, ifr); err != nil {
		return 0, fmt.Errorf("netns: interface %s: %w", dev, err)
	}
	return int(ifr.Uint32()), nil
}

// HardwareAddr returns interface dev's MAC in the namespace of socket fd.
func HardwareAddr(fd int, dev string) (net.HardwareAddr, error) {
	if len(dev) >= unix.IFNAMSIZ {
		return nil, fmt.Errorf("netns: interface name %q too long", dev)
	}
	// struct ifreq: the name, then ifr_hwaddr (a sockaddr: family, then the address).
	var ifr struct {
		name   [unix.IFNAMSIZ]byte
		family uint16
		data   [22]byte
	}
	copy(ifr.name[:], dev)
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCGIFHWADDR, uintptr(unsafe.Pointer(&ifr))); errno != 0 {
		return nil, fmt.Errorf("netns: interface %s: %w", dev, errno)
	}
	return net.HardwareAddr(append([]byte(nil), ifr.data[:6]...)), nil
}
