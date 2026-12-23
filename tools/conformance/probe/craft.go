package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// The packet crafter of the suite (FW-07): segments no socket would send, to check that the
// firewall drops out-of-state TCP (RFC 9293 state, conntrack/pf "no state" behaviour).

var flagBits = map[byte]byte{'F': 0x01, 'S': 0x02, 'R': 0x04, 'P': 0x08, 'A': 0x10}

func parseFlags(s string) (byte, error) {
	var f byte
	for i := 0; i < len(s); i++ {
		b, ok := flagBits[s[i]]
		if !ok {
			return 0, fmt.Errorf("unknown TCP flag %q", s[i])
		}
		f |= b
	}
	return f, nil
}

func flagString(f byte) string {
	var b strings.Builder
	for _, c := range "SAFRP" {
		if f&flagBits[byte(c)] != 0 {
			b.WriteRune(c)
		}
	}
	return b.String()
}

func hostPort(s string) (net.IP, int, error) {
	h, p, err := net.SplitHostPort(s)
	if err != nil {
		return nil, 0, err
	}
	ip := net.ParseIP(h).To4()
	port, err := strconv.Atoi(p)
	if ip == nil || err != nil || port <= 0 || port > 65535 {
		return nil, 0, fmt.Errorf("%q is not IPv4:port", s)
	}
	return ip, port, nil
}

// tcpSegment builds a 20-byte TCP header with its checksum over the IPv4 pseudo-header.
func tcpSegment(src, dst net.IP, sport, dport int, flags byte, seq, ack uint32) []byte {
	h := make([]byte, 20)
	binary.BigEndian.PutUint16(h[0:], uint16(sport))
	binary.BigEndian.PutUint16(h[2:], uint16(dport))
	binary.BigEndian.PutUint32(h[4:], seq)
	binary.BigEndian.PutUint32(h[8:], ack)
	h[12] = 5 << 4
	h[13] = flags
	binary.BigEndian.PutUint16(h[14:], 64240)
	pseudo := make([]byte, 0, 12+len(h))
	pseudo = append(pseudo, src...)
	pseudo = append(pseudo, dst...)
	pseudo = append(pseudo, 0, syscall.IPPROTO_TCP, 0, byte(len(h)))
	pseudo = append(pseudo, h...)
	binary.BigEndian.PutUint16(h[16:], checksum(pseudo))
	return h
}

func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

func craftTCP(from, to, flags string) string {
	src, sport, err := hostPort(from)
	if err != nil {
		return "error " + err.Error()
	}
	dst, dport, err := hostPort(to)
	if err != nil {
		return "error " + err.Error()
	}
	f, err := parseFlags(flags)
	if err != nil {
		return "error " + err.Error()
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_TCP)
	if err != nil {
		return "error " + err.Error()
	}
	defer syscall.Close(fd)
	var ack uint32
	if f&flagBits['A'] != 0 {
		ack = 0x1000
	}
	seg := tcpSegment(src, dst, sport, dport, f, 0x2000, ack)
	sa := &syscall.SockaddrInet4{}
	copy(sa.Addr[:], dst)
	if err := syscall.Sendto(fd, seg, 0, sa); err != nil {
		return "error " + err.Error()
	}
	return "sent"
}

// sniffTCP reads every TCP segment the host receives (a raw socket gets a copy) until one to port
// arrives with exactly the flags wanted, or the time is up.
func sniffTCP(port int, flags string, timeout time.Duration) string {
	want, err := parseFlags(flags)
	if err != nil {
		return "error " + err.Error()
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_TCP)
	if err != nil {
		return "error " + err.Error()
	}
	defer syscall.Close(fd)
	deadline := time.Now().Add(timeout)
	buf := make([]byte, 65536)
	for {
		left := time.Until(deadline)
		if left <= 0 {
			return "nothing"
		}
		tv := syscall.NsecToTimeval(left.Nanoseconds())
		_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			continue
		}
		pkt := buf[:n]
		if len(pkt) < 20 || pkt[0]>>4 != 4 {
			continue
		}
		ihl := int(pkt[0]&0x0f) * 4
		if len(pkt) < ihl+14 {
			continue
		}
		tcp := pkt[ihl:]
		if int(binary.BigEndian.Uint16(tcp[2:])) != port || tcp[13]&0x1f != want {
			continue
		}
		return fmt.Sprintf("seen %s from %s:%d", flagString(tcp[13]&0x1f), net.IP(pkt[12:16]), binary.BigEndian.Uint16(tcp[0:]))
	}
}
