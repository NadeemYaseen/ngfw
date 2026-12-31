// Command tlsload measures HTTPS through the appliance for the DPI-10 throughput check
// (tools/lab/tls-inspection-perf.sh, ADR-0181). It is a lab tool, not part of the product.
//
//	tlsload serve -addr 198.51.100.11:443 -cert a.pem,b.pem -key a.key,b.key
//	tlsload run -addr 198.51.100.11:443 -sni tls-test.lab -ca insp.pem -c 4 -d 20s -size 67108864
//	tlsload run ... -new -size 1024     # a new connection (TLS handshake) per request
//
// serve answers GET /bytes/<n> with n bytes, choosing the certificate by the server name. run
// keeps c workers busy for d and prints one JSON line: requests, bytes, errors, requests per
// second, megabits per second, and latency percentiles.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: tlsload serve|run [flags]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(os.Args[2:])
	case "run":
		err = run(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "tlsload:", err)
		os.Exit(1)
	}
}

// zeros is the body source: the bytes are not what is measured.
var zeros = make([]byte, 256<<10)

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	addr := fs.String("addr", ":443", "listen address")
	certs := fs.String("cert", "", "certificate files (PEM), comma-separated")
	keys := fs.String("key", "", "key files (PEM), comma-separated, in the order of -cert")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cs, ks := strings.Split(*certs, ","), strings.Split(*keys, ",")
	if *certs == "" || len(cs) != len(ks) {
		return errors.New("-cert and -key name the same number of files")
	}
	var pairs []tls.Certificate
	for i := range cs {
		c, err := tls.LoadX509KeyPair(cs[i], ks[i])
		if err != nil {
			return err
		}
		pairs = append(pairs, c)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /bytes/{n}", func(w http.ResponseWriter, r *http.Request) {
		n, err := strconv.ParseInt(r.PathValue("n"), 10, 64)
		if err != nil || n < 0 || n > 1<<34 {
			http.Error(w, "bad size", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
		for n > 0 {
			k := min(n, int64(len(zeros)))
			if _, err := w.Write(zeros[:k]); err != nil {
				return
			}
			n -= k
		}
	})
	// The certificate whose name matches the client's server name; the first one otherwise
	// (crypto/tls picks by SNI from Certificates).
	srv := &http.Server{Addr: *addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second,
		TLSConfig: &tls.Config{Certificates: pairs, MinVersion: tls.VersionTLS12}}
	return srv.ListenAndServeTLS("", "")
}

type result struct {
	Requests     int64   `json:"requests"`
	Errors       int64   `json:"errors"`
	Bytes        int64   `json:"bytes"`
	Seconds      float64 `json:"seconds"`
	RequestsPerS float64 `json:"requests_per_s"`
	Mbps         float64 `json:"mbit_per_s"`
	P50ms        float64 `json:"p50_ms"`
	P99ms        float64 `json:"p99_ms"`
	FirstError   string  `json:"first_error,omitempty"`
}

func run(args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	addr := fs.String("addr", "", "server address (host:port) to connect to")
	sni := fs.String("sni", "", "server name (SNI and Host)")
	caFile := fs.String("ca", "", "the only CA trusted (PEM)")
	workers := fs.Int("c", 4, "concurrent workers")
	dur := fs.Duration("d", 20*time.Second, "duration")
	size := fs.Int64("size", 1<<20, "response size in bytes")
	fresh := fs.Bool("new", false, "a new connection (and TLS handshake) per request")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pem, err := os.ReadFile(*caFile)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return errors.New("no certificate in -ca")
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, *addr)
		},
		TLSClientConfig:     &tls.Config{RootCAs: roots, ServerName: *sni, MinVersion: tls.VersionTLS12},
		DisableKeepAlives:   *fresh,
		MaxIdleConnsPerHost: *workers,
		ForceAttemptHTTP2:   false,
	}
	client := &http.Client{Transport: tr, Timeout: 5 * time.Minute}
	url := fmt.Sprintf("https://%s/bytes/%d", *sni, *size)
	var reqs, errs, total atomic.Int64
	var firstErr atomic.Value
	var mu sync.Mutex
	var lat []time.Duration
	ctx, cancel := context.WithTimeout(context.Background(), *dur)
	defer cancel()
	start := time.Now()
	var wg sync.WaitGroup
	for range *workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var mine []time.Duration
			for ctx.Err() == nil {
				t0 := time.Now()
				n, err := get(ctx, client, url)
				total.Add(n)
				if err != nil {
					if ctx.Err() == nil {
						errs.Add(1)
						firstErr.CompareAndSwap(nil, err.Error())
					}
					continue
				}
				reqs.Add(1)
				mine = append(mine, time.Since(t0))
			}
			mu.Lock()
			lat = append(lat, mine...)
			mu.Unlock()
		}()
	}
	wg.Wait()
	secs := time.Since(start).Seconds()
	slices.Sort(lat)
	pct := func(p float64) float64 {
		if len(lat) == 0 {
			return 0
		}
		return float64(lat[min(len(lat)-1, int(p*float64(len(lat))))].Microseconds()) / 1000
	}
	r := result{Requests: reqs.Load(), Errors: errs.Load(), Bytes: total.Load(), Seconds: secs,
		RequestsPerS: float64(reqs.Load()) / secs, Mbps: float64(total.Load()) * 8 / secs / 1e6, P50ms: pct(0.50), P99ms: pct(0.99)}
	if e, ok := firstErr.Load().(string); ok {
		r.FirstError = e
	}
	return json.NewEncoder(os.Stdout).Encode(r)
}

// get fetches url and returns the body bytes read (counted even when the deadline cuts it).
func get(ctx context.Context, c *http.Client, url string) (int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	n, err := io.Copy(io.Discard, resp.Body)
	if err == nil && resp.StatusCode != http.StatusOK {
		err = fmt.Errorf("status %d", resp.StatusCode)
	}
	return n, err
}
