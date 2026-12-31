package tlsproxy

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// soOriginalDst is netfilter's SO_ORIGINAL_DST (linux/netfilter_ipv4.h); IPv6 has the same
// number at SOL_IPV6 (IP6T_SO_ORIGINAL_DST, linux/netfilter_ipv6/ip6_tables.h).
const soOriginalDst = 80

// OriginalDst returns the server a connection redirected by netfilter (nftables redirect or
// dnat, ADR-0181 §3 and addendum 2026-12-31) was sent to: conntrack's original destination. The
// local address is the proxy's own.
func OriginalDst(c net.Conn) (netip.AddrPort, error) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		if u, ok := c.(interface{ NetConn() net.Conn }); ok {
			return OriginalDst(u.NetConn())
		}
		return netip.AddrPort{}, errors.New("not a TCP connection")
	}
	rc, err := tc.SyscallConn()
	if err != nil {
		return netip.AddrPort{}, err
	}
	v6 := false
	if a, ok := tc.LocalAddr().(*net.TCPAddr); ok {
		v6 = a.AddrPort().Addr().Unmap().Is6()
	}
	var sa4 unix.RawSockaddrInet4
	var sa6 unix.RawSockaddrInet6
	var serr error
	err = rc.Control(func(fd uintptr) {
		level, p, l := uintptr(syscall.SOL_IP), unsafe.Pointer(&sa4), uint32(unsafe.Sizeof(sa4))
		if v6 {
			level, p, l = uintptr(syscall.SOL_IPV6), unsafe.Pointer(&sa6), uint32(unsafe.Sizeof(sa6))
		}
		_, _, e := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, level, soOriginalDst,
			uintptr(p), uintptr(unsafe.Pointer(&l)), 0)
		if e != 0 {
			serr = e
		}
	})
	if err == nil {
		err = serr
	}
	if err != nil {
		return netip.AddrPort{}, err
	}
	if v6 {
		port := binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&sa6.Port))[:])
		return netip.AddrPortFrom(netip.AddrFrom16(sa6.Addr), port), nil
	}
	port := binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&sa4.Port))[:])
	return netip.AddrPortFrom(netip.AddrFrom4(sa4.Addr), port), nil
}
