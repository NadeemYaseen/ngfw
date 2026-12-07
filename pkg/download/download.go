// Package download is the agent's one way to fetch files over HTTP(S) (ADR-0061): rule feeds,
// GeoIP databases, update artefacts.
//
// A download is limited by progress, not by its total duration: connecting, the TLS handshake
// and the response headers each have a time limit, and the body is abandoned only when no byte
// has arrived for the stall timeout. A slow but working link (a branch office's DSL, a busy
// mirror) therefore always completes; a dead one fails within about a minute. A caller that
// also wants a total limit sets one on the request's context.
package download

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// StallTimeout is how long a response body may deliver nothing before the download is abandoned.
const StallTimeout = 60 * time.Second

// ErrStalled is returned (wrapped) by a body that delivered nothing for the stall timeout.
var ErrStalled = errors.New("download stalled")

// Client returns an HTTP client for downloads: the environment's proxy settings, time limits on
// connecting (30 s), the TLS handshake (30 s) and the response headers (60 s), and no limit on
// the whole request: use Do for the body.
func Client() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DialContext = (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	tr.TLSHandshakeTimeout = 30 * time.Second
	tr.ResponseHeaderTimeout = 60 * time.Second
	return &http.Client{Transport: tr}
}

var (
	defaultOnce   sync.Once
	defaultClient *http.Client
)

// Default is a shared Client, for callers that were given none.
func Default() *http.Client {
	defaultOnce.Do(func() { defaultClient = Client() })
	return defaultClient
}

// Do sends req with c and returns the response with its body guarded by the stall timeout
// (StallTimeout when stall is 0): the request is cancelled when the body delivers nothing for
// that long, and reading it then fails with an error wrapping ErrStalled. Close the body as
// usual. c's own Timeout, if any, still applies.
func Do(c *http.Client, req *http.Request, stall time.Duration) (*http.Response, error) {
	if stall <= 0 {
		stall = StallTimeout
	}
	ctx, cancel := context.WithCancel(req.Context())
	resp, err := c.Do(req.WithContext(ctx))
	if err != nil {
		cancel()
		return nil, err
	}
	b := &body{rc: resp.Body, stall: stall, cancel: cancel}
	b.timer = time.AfterFunc(stall, func() {
		b.stalled.Store(true)
		cancel()
	})
	resp.Body = b
	return resp, nil
}

type body struct {
	rc      io.ReadCloser
	stall   time.Duration
	cancel  context.CancelFunc
	timer   *time.Timer
	stalled atomic.Bool
}

func (b *body) Read(p []byte) (int, error) {
	n, err := b.rc.Read(p)
	if n > 0 && !b.stalled.Load() {
		b.timer.Reset(b.stall)
	}
	if err != nil && err != io.EOF && b.stalled.Load() {
		err = fmt.Errorf("no data for %s: %w", b.stall, ErrStalled)
	}
	return n, err
}

func (b *body) Close() error {
	b.timer.Stop()
	b.cancel()
	return b.rc.Close()
}
