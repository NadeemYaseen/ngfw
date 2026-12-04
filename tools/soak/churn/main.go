// Command churn generates connection churn through the appliance for the soak test (PERF-05)
// and serves the other end.
//
//	churn serve [-tcp 9000-9007] [-udp 9100]
//	churn load -target 10.2.0.10 [-rate 200] [-udp-rate 100] [-long 200] [-duration 72h]
//
// Load: new short TCP connections at -rate per second, spread over the server's TCP ports, each
// a request and a response of random size; one in ten ends with a reset instead of a FIN. New
// UDP flows at -udp-rate, each from a fresh source port, one to three datagrams echoed. -long
// connections stay open, send a request every 30 s and reconnect after 5 to 30 minutes, so
// established sessions live through the NAT and firewall timers. Every -interval a JSON line
// on stdout reports what succeeded, what failed and why, and latencies.
//
// The protocol: the client sends an 8-byte header (response size, request size, big endian)
// and the request; the server answers with the response and waits for the next header.
package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: churn serve|load [flags]")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(ctx, os.Args[2:])
	case "load":
		err = load(ctx, os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "churn:", err)
		os.Exit(1)
	}
}

// portRange parses "9000-9007" or "9000".
func portRange(s string) ([]int, error) {
	a, b, isRange := strings.Cut(s, "-")
	lo, err := strconv.Atoi(a)
	if err != nil {
		return nil, fmt.Errorf("bad port range %q", s)
	}
	hi := lo
	if isRange {
		if hi, err = strconv.Atoi(b); err != nil || hi < lo {
			return nil, fmt.Errorf("bad port range %q", s)
		}
	}
	var out []int
	for p := lo; p <= hi; p++ {
		out = append(out, p)
	}
	return out, nil
}

const maxSize = 64 << 10

func serve(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	tcpPorts := fs.String("tcp", "9000-9007", "TCP ports")
	udpPort := fs.Int("udp", 9100, "UDP echo port")
	_ = fs.Parse(args)
	ports, err := portRange(*tcpPorts)
	if err != nil {
		return err
	}
	for _, p := range ports {
		ln, err := net.Listen("tcp", ":"+strconv.Itoa(p))
		if err != nil {
			return err
		}
		go func() { <-ctx.Done(); ln.Close() }()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					if ctx.Err() != nil {
						return
					}
					time.Sleep(10 * time.Millisecond)
					continue
				}
				go serveConn(c)
			}
		}()
	}
	pc, err := net.ListenPacket("udp", ":"+strconv.Itoa(*udpPort))
	if err != nil {
		return err
	}
	go func() { <-ctx.Done(); pc.Close() }()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				continue
			}
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()
	fmt.Fprintf(os.Stderr, "churn: serving TCP %s, UDP %d\n", *tcpPorts, *udpPort)
	<-ctx.Done()
	return nil
}

var zeros = make([]byte, maxSize)

func serveConn(c net.Conn) {
	defer c.Close()
	var h [8]byte
	for {
		// Long-lived clients send a request every 30 s; anything idle for 5 minutes is gone.
		_ = c.SetDeadline(time.Now().Add(5 * time.Minute))
		if _, err := io.ReadFull(c, h[:]); err != nil {
			return
		}
		resp, req := binary.BigEndian.Uint32(h[:4]), binary.BigEndian.Uint32(h[4:])
		if resp > maxSize || req > maxSize {
			return
		}
		if _, err := io.CopyN(io.Discard, c, int64(req)); err != nil {
			return
		}
		if _, err := c.Write(zeros[:resp]); err != nil {
			return
		}
	}
}

// stats are one interval's counters; errors by kind.
type stats struct {
	mu        sync.Mutex
	TCPOK     int64            `json:"tcp_ok"`
	TCPReset  int64            `json:"tcp_reset"` // closed with a reset on purpose
	UDPOK     int64            `json:"udp_ok"`
	LongOK    int64            `json:"long_ok"`    // requests on long-lived connections
	LongRenew int64            `json:"long_renew"` // planned reconnects
	Skipped   int64            `json:"skipped"`    // not started: too many in flight
	Errors    map[string]int64 `json:"errors"`
	lat       []float64
}

func (s *stats) err(kind string) {
	s.mu.Lock()
	s.Errors[kind]++
	s.mu.Unlock()
}

func (s *stats) ok(field *int64, lat time.Duration) {
	s.mu.Lock()
	*field++
	if lat > 0 {
		s.lat = append(s.lat, float64(lat.Microseconds())/1000)
	}
	s.mu.Unlock()
}

// errKind names a network error for the report.
func errKind(op string, err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return op + ": refused"
	case errors.Is(err, syscall.ECONNRESET):
		return op + ": reset"
	case errors.Is(err, syscall.EADDRNOTAVAIL):
		return op + ": no local port"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return op + ": closed early"
	case errors.As(err, &ne) && ne.Timeout():
		return op + ": timeout"
	}
	return op + ": other"
}

func request(c net.Conn, rng *rand.Rand) error {
	var h [8]byte
	resp, req := uint32(64+rng.IntN(16<<10)), uint32(64+rng.IntN(4<<10))
	binary.BigEndian.PutUint32(h[:4], resp)
	binary.BigEndian.PutUint32(h[4:], req)
	if _, err := c.Write(append(h[:], zeros[:req]...)); err != nil {
		return err
	}
	_, err := io.CopyN(io.Discard, c, int64(resp))
	return err
}

func load(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("load", flag.ExitOnError)
	target := fs.String("target", "", "server address")
	tcpPorts := fs.String("tcp", "9000-9007", "server TCP ports")
	udpPort := fs.Int("udp", 9100, "server UDP port")
	rate := fs.Int("rate", 200, "new short TCP connections per second")
	udpRate := fs.Int("udp-rate", 100, "new UDP flows per second")
	long := fs.Int("long", 200, "long-lived TCP connections")
	conc := fs.Int("conc", 2000, "most short connections and flows in flight")
	interval := fs.Duration("interval", time.Minute, "report interval")
	duration := fs.Duration("duration", 72*time.Hour, "run time")
	_ = fs.Parse(args)
	if *target == "" {
		return errors.New("-target is required")
	}
	ports, err := portRange(*tcpPorts)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, *duration)
	defer cancel()

	cur := &stats{Errors: map[string]int64{}}
	var curMu sync.Mutex
	get := func() *stats { curMu.Lock(); defer curMu.Unlock(); return cur }
	var inflight, longActive atomic.Int64
	var wg sync.WaitGroup

	short := func(n int) {
		defer wg.Done()
		defer inflight.Add(-1)
		rng := rand.New(rand.NewPCG(uint64(time.Now().UnixNano()), uint64(n)))
		st := get()
		start := time.Now()
		addr := net.JoinHostPort(*target, strconv.Itoa(ports[n%len(ports)]))
		c, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err != nil {
			st.err(errKind("tcp connect", err))
			return
		}
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		if err := request(c, rng); err != nil {
			c.Close()
			st.err(errKind("tcp request", err))
			return
		}
		if rng.IntN(10) == 0 {
			_ = c.(*net.TCPConn).SetLinger(0) // reset instead of FIN
			c.Close()
			st.ok(&st.TCPReset, time.Since(start))
			return
		}
		c.Close()
		st.ok(&st.TCPOK, time.Since(start))
	}
	udp := func(n int) {
		defer wg.Done()
		defer inflight.Add(-1)
		st := get()
		start := time.Now()
		c, err := net.Dial("udp", net.JoinHostPort(*target, strconv.Itoa(*udpPort)))
		if err != nil {
			st.err(errKind("udp", err))
			return
		}
		defer c.Close()
		buf := make([]byte, 2048)
		for i := 0; i < 1+n%3; i++ {
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := c.Write(zeros[:64+n%1000]); err != nil {
				st.err(errKind("udp send", err))
				return
			}
			if _, err := c.Read(buf); err != nil {
				st.err(errKind("udp echo", err))
				return
			}
		}
		st.ok(&st.UDPOK, time.Since(start))
	}
	longConn := func(n int) {
		defer wg.Done()
		rng := rand.New(rand.NewPCG(uint64(time.Now().UnixNano()), uint64(n)+1<<32))
		// Spread the first connections over a minute.
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Duration(rng.IntN(60000)) * time.Millisecond):
		}
		for ctx.Err() == nil {
			addr := net.JoinHostPort(*target, strconv.Itoa(ports[rng.IntN(len(ports))]))
			c, err := net.DialTimeout("tcp", addr, 5*time.Second)
			if err != nil {
				get().err(errKind("long connect", err))
				time.Sleep(5 * time.Second)
				continue
			}
			longActive.Add(1)
			until := time.Now().Add(5*time.Minute + time.Duration(rng.IntN(25*60))*time.Second)
			for ctx.Err() == nil && time.Now().Before(until) {
				start := time.Now()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				if err := request(c, rng); err != nil {
					get().err(errKind("long request", err))
					break
				}
				st := get()
				st.ok(&st.LongOK, time.Since(start))
				select {
				case <-ctx.Done():
				case <-time.After(30 * time.Second):
				}
			}
			c.Close()
			longActive.Add(-1)
			if ctx.Err() == nil && !time.Now().Before(until) {
				st := get()
				st.ok(&st.LongRenew, 0)
			}
		}
	}

	for i := 0; i < *long; i++ {
		wg.Add(1)
		go longConn(i)
	}
	// Starters: one tick per new connection or flow.
	starter := func(perSec int, fn func(int)) {
		if perSec <= 0 {
			return
		}
		t := time.NewTicker(time.Second / time.Duration(perSec))
		defer t.Stop()
		for n := 0; ; n++ {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			if inflight.Load() >= int64(*conc) {
				st := get()
				st.mu.Lock()
				st.Skipped++
				st.mu.Unlock()
				continue
			}
			inflight.Add(1)
			wg.Add(1)
			go fn(n)
		}
	}
	go starter(*rate, short)
	go starter(*udpRate, udp)

	enc := json.NewEncoder(os.Stdout)
	tick := time.NewTicker(*interval)
	defer tick.Stop()
	report := func() {
		curMu.Lock()
		st := cur
		cur = &stats{Errors: map[string]int64{}}
		curMu.Unlock()
		st.mu.Lock()
		defer st.mu.Unlock()
		sort.Float64s(st.lat)
		pct := func(p float64) float64 {
			if len(st.lat) == 0 {
				return 0
			}
			return st.lat[int(p*float64(len(st.lat)-1))]
		}
		_ = enc.Encode(map[string]any{
			"ts": time.Now().UTC().Format(time.RFC3339), "tcp_ok": st.TCPOK, "tcp_reset": st.TCPReset,
			"udp_ok": st.UDPOK, "long_ok": st.LongOK, "long_renew": st.LongRenew, "long_active": longActive.Load(),
			"skipped": st.Skipped, "inflight": inflight.Load(), "errors": st.Errors,
			"p50_ms": pct(0.5), "p99_ms": pct(0.99), "max_ms": pct(1),
		})
	}
	for {
		select {
		case <-ctx.Done():
			report()
			wg.Wait()
			return nil
		case <-tick.C:
			report()
		}
	}
}
