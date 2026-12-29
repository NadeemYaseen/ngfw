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
//	probe idle HOST:PORT SECONDS    a TCP connection silent for SECONDS, then used → "alive" | "expired: ERR"
//	probe ftp-serve PORT            a minimal FTP server: 220, then PASV (227, one data
//	                                connection that receives "data") and PORT (200, connects
//	                                back and sends "data")
//	probe ftp-pasv HOST:PORT        PASV, then fetch from the data port → "ok data" | "timeout"
//	probe ftp-port HOST:PORT [ADDR] PORT naming this host (or ADDR), wait for the server's data
//	                                connection → "ok data" | "timeout"
//	probe burst HOST:PORT N MS      open N TCP connections at once (each allowed 500 ms, so a
//	                                dropped SYN is not retried), hold them MS → "ok K of N""
//	probe craft-tcp SRC:PORT DST:PORT FLAGS
//	                                send one raw TCP segment (IPv4; FLAGS from S, A, F, R, P,
//	                                e.g. SA) with SRC as the address in the checksum → "sent"
//	probe sniff-tcp PORT FLAGS [MS] wait for a TCP segment to local PORT with exactly FLAGS
//	                                → "seen FLAGS from ADDR:PORT" | "nothing"
//	probe udp-flows HOST:PORT N SRCS
//	                                one datagram from each of N local endpoints, spread over the
//	                                comma-separated addresses SRCS, each waiting for its answer
//	                                → "ok K of N" (many sessions at once, AGT-11 scale tests)
//
// It is a test tool: it never ships in the product.
package main

import (
	"bufio"
	"context"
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
	case "ftp-serve":
		ftpServe(os.Args[2])
		return
	case "ftp-pasv":
		fmt.Println(ftpPasv(os.Args[2]))
		return
	case "ftp-port":
		fmt.Println(ftpPort(os.Args[2], arg(3, "")))
		return
	case "burst":
		n, _ := strconv.Atoi(arg(3, "10"))
		fmt.Println(burst(os.Args[2], n, ms(arg(4, "1000"))))
		return
	case "hold":
		secs, _ := strconv.Atoi(arg(3, "5"))
		fmt.Println(hold(os.Args[2], time.Duration(secs)*time.Second))
	case "idle":
		secs, _ := strconv.Atoi(arg(3, "5"))
		fmt.Println(idle(os.Args[2], time.Duration(secs)*time.Second))
	case "udp-flows":
		n, _ := strconv.Atoi(arg(3, "1000"))
		fmt.Println(udpFlows(os.Args[2], n, strings.Split(arg(4, "0.0.0.0"), ",")))
	default:
		fmt.Fprintln(os.Stderr, "unknown command", os.Args[1])
		os.Exit(2)
	}
}

func tcpServe(port string) {
	// No keepalives: an idle connection must be able to time out in the firewall (FW-07).
	l, err := (&net.ListenConfig{KeepAlive: -1}).Listen(context.Background(), "tcp", ":"+port)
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

func ftpServe(port string) {
	l, err := net.Listen("tcp", ":"+port)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			fmt.Fprint(c, "220 probe ready\r\n")
			sc := bufio.NewScanner(c)
			for sc.Scan() {
				cmd := strings.TrimSpace(sc.Text())
				switch {
				case strings.EqualFold(cmd, "PASV"):
					local := c.LocalAddr().(*net.TCPAddr).IP.To4()
					dl, err := net.Listen("tcp", net.JoinHostPort(local.String(), "0"))
					if err != nil {
						fmt.Fprint(c, "425 no\r\n")
						continue
					}
					p := dl.Addr().(*net.TCPAddr).Port
					fmt.Fprintf(c, "227 Entering Passive Mode (%d,%d,%d,%d,%d,%d)\r\n", local[0], local[1], local[2], local[3], p>>8, p&255)
					go func() {
						defer dl.Close()
						_ = dl.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second))
						if d, err := dl.Accept(); err == nil {
							fmt.Fprint(d, "data\n")
							d.Close()
						}
					}()
				case len(cmd) > 5 && strings.EqualFold(cmd[:5], "PORT "):
					var h [6]int
					if _, err := fmt.Sscanf(cmd[5:], "%d,%d,%d,%d,%d,%d", &h[0], &h[1], &h[2], &h[3], &h[4], &h[5]); err != nil {
						fmt.Fprint(c, "501 no\r\n")
						continue
					}
					fmt.Fprint(c, "200 ok\r\n")
					go func() {
						to := fmt.Sprintf("%d.%d.%d.%d:%d", h[0], h[1], h[2], h[3], h[4]<<8|h[5])
						if d, err := net.DialTimeout("tcp", to, 3*time.Second); err == nil {
							fmt.Fprint(d, "data\n")
							d.Close()
						}
					}()
				case strings.EqualFold(cmd, "QUIT"):
					fmt.Fprint(c, "221 bye\r\n")
					return
				}
			}
		}()
	}
}

func ftpControl(addr string) (net.Conn, *bufio.Reader, error) {
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return nil, nil, err
	}
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	r := bufio.NewReader(c)
	if _, err := r.ReadString('\n'); err != nil { // 220
		c.Close()
		return nil, nil, err
	}
	return c, r, nil
}

func ftpPasv(addr string) string {
	c, r, err := ftpControl(addr)
	if err != nil {
		return "timeout"
	}
	defer c.Close()
	fmt.Fprint(c, "PASV\r\n")
	line, err := r.ReadString('\n')
	if err != nil {
		return "timeout"
	}
	var h [6]int
	i := strings.IndexByte(line, '(')
	if i < 0 {
		return "bad reply " + strings.TrimSpace(line)
	}
	if _, err := fmt.Sscanf(line[i+1:], "%d,%d,%d,%d,%d,%d", &h[0], &h[1], &h[2], &h[3], &h[4], &h[5]); err != nil {
		return "bad reply " + strings.TrimSpace(line)
	}
	d, err := net.DialTimeout("tcp", fmt.Sprintf("%d.%d.%d.%d:%d", h[0], h[1], h[2], h[3], h[4]<<8|h[5]), 2*time.Second)
	if err != nil {
		return "timeout"
	}
	defer d.Close()
	_ = d.SetReadDeadline(time.Now().Add(2 * time.Second))
	got, err := bufio.NewReader(d).ReadString('\n')
	if err != nil {
		return "timeout"
	}
	return "ok " + strings.TrimSpace(got)
}

func ftpPort(addr, announce string) string {
	c, r, err := ftpControl(addr)
	if err != nil {
		return "timeout"
	}
	defer c.Close()
	local := c.LocalAddr().(*net.TCPAddr).IP.To4()
	l, err := net.Listen("tcp", net.JoinHostPort(local.String(), "0"))
	if err != nil {
		return err.Error()
	}
	defer l.Close()
	if announce != "" {
		local = net.ParseIP(announce).To4()
	}
	p := l.Addr().(*net.TCPAddr).Port
	fmt.Fprintf(c, "PORT %d,%d,%d,%d,%d,%d\r\n", local[0], local[1], local[2], local[3], p>>8, p&255)
	if _, err := r.ReadString('\n'); err != nil {
		return "timeout"
	}
	_ = l.(*net.TCPListener).SetDeadline(time.Now().Add(4 * time.Second))
	d, err := l.Accept()
	if err != nil {
		return "timeout"
	}
	defer d.Close()
	_ = d.SetReadDeadline(time.Now().Add(2 * time.Second))
	got, err := bufio.NewReader(d).ReadString('\n')
	if err != nil {
		return "timeout"
	}
	return "ok " + strings.TrimSpace(got)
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

// idle opens a connection, exchanges a line, stays silent for d and exchanges another: "alive"
// when the firewall still holds the connection, "expired" when the second line gets no answer
// (its session timed out, FW-07).
func idle(addr string, d time.Duration) string {
	// No keepalives: Go sends them every 15 s by default, and the connection would never idle.
	c, err := (&net.Dialer{Timeout: 2 * time.Second, KeepAlive: -1}).Dial("tcp", addr)
	if err != nil {
		return "broken before: " + err.Error()
	}
	defer c.Close()
	r := bufio.NewReader(c)
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := r.ReadString('\n'); err != nil { // the greeting
		return "broken before: " + err.Error()
	}
	if _, err := fmt.Fprintf(c, "before\n"); err != nil {
		return "broken before: " + err.Error()
	}
	if _, err := r.ReadString('\n'); err != nil {
		return "broken before: " + err.Error()
	}
	time.Sleep(d)
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := fmt.Fprintf(c, "after\n"); err != nil {
		return "expired: " + err.Error()
	}
	if _, err := r.ReadString('\n'); err != nil {
		return "expired: " + err.Error()
	}
	return "alive"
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

// udpFlows sends one datagram from each of n local endpoints and counts the answers. Sockets
// are opened 2000 at a time, so the process stays within its file limit.
func udpFlows(hostport string, n int, srcs []string) string {
	dst, err := net.ResolveUDPAddr("udp", hostport)
	if err != nil {
		return "error: " + err.Error()
	}
	got := 0
	buf := make([]byte, 64)
	drain := func(cs []*net.UDPConn) {
		// One deadline for the batch: unanswered flows cost a second per batch, not per flow.
		until := time.Now().Add(time.Second)
		for _, c := range cs {
			_ = c.SetReadDeadline(until)
			if _, _, err := c.ReadFrom(buf); err == nil {
				got++
			}
			_ = c.Close()
		}
	}
	per := (n + len(srcs) - 1) / len(srcs)
	for _, s := range srcs {
		var open []*net.UDPConn
		for range per {
			c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(s)})
			if err != nil {
				break
			}
			_, _ = c.WriteTo([]byte("x"), dst)
			if open = append(open, c); len(open) == 2000 {
				drain(open)
				open = nil
			}
		}
		drain(open)
	}
	return fmt.Sprintf("ok %d of %d", got, n)
}
