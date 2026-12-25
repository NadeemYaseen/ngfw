// Command probe is the traffic tool of the firewall conformance suite (FW-07). It runs inside
// the test hosts' network namespaces and prints one line a test can assert on.
//
//	probe tcp-serve PORT            accept; send "from ADDR:PORT\n", echo lines back, and after
//	                                the client's FIN send "bye\n" (data after a half-close)
//	probe udp-serve PORT [ADDR]     answer each datagram with "from ADDR:PORT" (ADDR: bind
//	                                there, so answers leave from that address)
//	probe tcp HOST:PORT [MS] [SRC]  → "ok from …" | "refused" | "timeout" (SRC: local port)
//	probe halfclose HOST:PORT       send a line, then FIN; → "ok echo bye" when the server's
//	                                echo and its data after the FIN arrive
//	probe rst-reuse HOST:PORT SRC   connect from SRC, abort with RST, connect again from SRC
//	                                → "ok from …" (the second connection) | "refused" | "timeout"
//	probe udp HOST:PORT [SRC] [MS]  → "ok from …" | "unreachable" | "timeout" (SRC: local port)
//	probe hold HOST:PORT SECONDS    keep a TCP connection busy → "alive N" | "broken after N: ERR"
//	probe burst HOST:PORT N MS      open N TCP connections at once (each allowed 500 ms, so a
//	                                dropped SYN is not retried), hold them MS → "ok K of N""
//	probe craft-tcp SRC:PORT DST:PORT FLAGS
//	                                send one raw TCP segment (IPv4; FLAGS from S, A, F, R, P,
//	                                e.g. SA) with SRC as the address in the checksum → "sent"
//	probe sniff-tcp PORT FLAGS [MS] wait for a TCP segment to local PORT with exactly FLAGS
//	                                → "seen FLAGS from ADDR:PORT" | "nothing"
//
// It is a test tool: it never ships in the product.
package main

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: probe tcp-serve|udp-serve|tcp|udp|hold ...")
		os.Exit(2)
	}
	arg := func(i int, def string) string {
		if len(os.Args) > i {
			return os.Args[i]
		}
		return def
	}
	ms := func(s string) time.Duration { n, _ := strconv.Atoi(s); return time.Duration(n) * time.Millisecond }
	switch os.Args[1] {
	case "tcp-serve":
		tcpServe(os.Args[2])
	case "udp-serve":
		udpServe(os.Args[2], arg(3, ""))
	case "tcp":
		fmt.Println(tcpProbe(os.Args[2], ms(arg(3, "1500")), arg(4, "0")))
	case "halfclose":
		fmt.Println(halfClose(os.Args[2]))
	case "rst-reuse":
		fmt.Println(rstReuse(os.Args[2], arg(3, "0")))
	case "udp":
		fmt.Println(udpProbe(os.Args[2], arg(3, "0"), ms(arg(4, "1500"))))
	case "craft-tcp":
		fmt.Println(craftTCP(os.Args[2], arg(3, ""), arg(4, "S")))
	case "sniff-tcp":
		port, _ := strconv.Atoi(os.Args[2])
		fmt.Println(sniffTCP(port, arg(3, "S"), ms(arg(4, "1500"))))
	case "burst":
		n, _ := strconv.Atoi(arg(3, "10"))
		fmt.Println(burst(os.Args[2], n, ms(arg(4, "1000"))))
		return
	case "hold":
		secs, _ := strconv.Atoi(arg(3, "5"))
		fmt.Println(hold(os.Args[2], time.Duration(secs)*time.Second))
	default:
		fmt.Fprintln(os.Stderr, "unknown command", os.Args[1])
		os.Exit(2)
	}
}

func tcpServe(port string) {
	l, err := net.Listen("tcp", ":"+port)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	for {
		c, err := l.Accept()
		if err != nil {
			continue
		}
		go func(c net.Conn) {
			defer c.Close()
			fmt.Fprintf(c, "from %s\n", c.RemoteAddr())
			sc := bufio.NewScanner(c)
			for sc.Scan() {
				fmt.Fprintf(c, "%s\n", sc.Text())
			}
			// The client half-closed: the connection still carries data the other way.
			time.Sleep(200 * time.Millisecond)
			fmt.Fprintf(c, "bye\n")
		}(c)
	}
}

func udpServe(port, addr string) {
	c, err := net.ListenPacket("udp", net.JoinHostPort(addr, port))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	buf := make([]byte, 2048)
	for {
		_, from, err := c.ReadFrom(buf)
		if err != nil {
			continue
		}
		_, _ = c.WriteTo([]byte("from "+from.String()), from)
	}
}

// dialer binds src (a port, "0" = any) with SO_REUSEADDR, so a port can be reused while its
// previous connection is in TIME_WAIT.
func dialer(src string, timeout time.Duration) *net.Dialer {
	d := &net.Dialer{Timeout: timeout}
	if src != "0" {
		port, _ := strconv.Atoi(src)
		d.LocalAddr = &net.TCPAddr{Port: port}
		d.Control = func(_, _ string, rc syscall.RawConn) error {
			var serr error
			if err := rc.Control(func(fd uintptr) {
				serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
			}); err != nil {
				return err
			}
			return serr
		}
	}
	return d
}

func tcpProbe(addr string, timeout time.Duration, src string) string {
	c, err := dialer(src, timeout).Dial("tcp", addr)
	if err != nil {
		if errors.Is(err, syscall.ECONNREFUSED) {
			return "refused"
		}
		return "timeout"
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(timeout))
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return "timeout"
	}
	return "ok " + strings.TrimSpace(line)
}

func udpProbe(addr, src string, timeout time.Duration) string {
	raddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return "error " + err.Error()
	}
	var laddr *net.UDPAddr
	if src != "0" {
		laddr, _ = net.ResolveUDPAddr("udp", ":"+src)
	}
	c, err := net.DialUDP("udp", laddr, raddr)
	if err != nil {
		return "error " + err.Error()
	}
	defer c.Close()
	// A connected UDP socket reports an ICMP port unreachable as ECONNREFUSED on read: that is
	// how the suite sees ICMP errors (RFC 5508 through NAT, related traffic through the firewall).
	buf := make([]byte, 2048)
	for range 3 {
		_, _ = c.Write([]byte("x"))
		_ = c.SetReadDeadline(time.Now().Add(timeout / 3))
		n, err := c.Read(buf)
		if err == nil {
			return "ok " + string(buf[:n])
		}
		if errors.Is(err, syscall.ECONNREFUSED) {
			return "unreachable"
		}
	}
	return "timeout"
}

func burst(addr string, n int, hold time.Duration) string {
	ok := make(chan bool, n)
	for range n {
		go func() {
			c, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
			if err != nil {
				ok <- false
				return
			}
			defer c.Close()
			_ = c.SetReadDeadline(time.Now().Add(time.Second))
			_, err = bufio.NewReader(c).ReadString('\n') // the greeting
			ok <- err == nil
			time.Sleep(hold)
		}()
	}
	k := 0
	for range n {
		if <-ok {
			k++
		}
	}
	return fmt.Sprintf("ok %d of %d", k, n)
}

func hold(addr string, d time.Duration) string {
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return "broken after 0: " + err.Error()
	}
	defer c.Close()
	r := bufio.NewReader(c)
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := r.ReadString('\n'); err != nil { // the greeting
		return "broken after 0: " + err.Error()
	}
	n := 0
	for end := time.Now().Add(d); time.Now().Before(end); n++ {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := fmt.Fprintf(c, "%d\n", n); err != nil {
			return fmt.Sprintf("broken after %d: %v", n, err)
		}
		if _, err := r.ReadString('\n'); err != nil {
			return fmt.Sprintf("broken after %d: %v", n, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	return fmt.Sprintf("alive %d", n)
}

func halfClose(addr string) string {
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		if errors.Is(err, syscall.ECONNREFUSED) {
			return "refused"
		}
		return "timeout"
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	r := bufio.NewReader(c)
	if _, err := r.ReadString('\n'); err != nil { // the greeting
		return "timeout"
	}
	fmt.Fprintf(c, "echo\n")
	if err := c.(*net.TCPConn).CloseWrite(); err != nil {
		return "error " + err.Error()
	}
	var got []string
	for {
		line, err := r.ReadString('\n')
		if line = strings.TrimSpace(line); line != "" {
			got = append(got, line)
		}
		if err != nil {
			break
		}
	}
	if len(got) == 0 {
		return "timeout"
	}
	return "ok " + strings.Join(got, " ")
}

func rstReuse(addr, src string) string {
	c, err := dialer(src, 2*time.Second).Dial("tcp", addr)
	if err != nil {
		if errors.Is(err, syscall.ECONNREFUSED) {
			return "refused"
		}
		return "timeout"
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, _ = bufio.NewReader(c).ReadString('\n')
	_ = c.(*net.TCPConn).SetLinger(0) // close with RST: no TIME_WAIT on this side
	_ = c.Close()
	time.Sleep(200 * time.Millisecond)
	return tcpProbe(addr, 2*time.Second, src)
}
