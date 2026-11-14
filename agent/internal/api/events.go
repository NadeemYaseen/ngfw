package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/gencore/ngfw/agent/internal/events"
)

// Event types published on the bus and delivered to /api/v1/events subscribers. Configuration
// events carry a configstore.Event; "hello" carries HelloData.
const (
	EventHello = "hello"
)

// HelloData is the first message on an event stream.
type HelloData struct {
	Running    uint64    `json:"running"`
	Pending    bool      `json:"pending"`
	ServerTime time.Time `json:"server_time"`
	User       string    `json:"user"`
}

// EventMessage is the wire format of one event (documentation; the handler streams events.Event).
type EventMessage = events.Event

const (
	eventBuffer   = 64
	writeTimeout  = 10 * time.Second
	pingInterval  = 30 * time.Second
	maxConnStream = 1000
)

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	if s.opts.Bus.Subscribers() >= maxConnStream {
		return nil, errf(http.StatusServiceUnavailable, "events.too_many_streams", "too many event streams open")
	}
	// http.Server's ReadTimeout deadline would otherwise survive the hijack and kill the stream.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})
	// Same-origin only: Accept rejects a browser Origin that does not match Host. Non-browser
	// clients send no Origin and are admitted.
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{})
	if err != nil {
		// Accept has written the HTTP error response.
		s.log.Debug("websocket accept failed", "err", err)
		return responded, nil
	}
	defer func() { _ = c.CloseNow() }()
	c.SetReadLimit(4096)

	sub := s.opts.Bus.Subscribe(eventBuffer)
	defer sub.Close()

	// CloseRead discards client frames (we never read application data) and cancels ctx when the
	// peer closes or the connection fails.
	ctx := c.CloseRead(r.Context())

	_, _, pending := s.opts.Store.Pending()
	n := s.opts.Store.RunningMeta().N
	hello := events.Event{Type: EventHello, Time: s.opts.Now().UTC(), Data: HelloData{Running: n, Pending: pending, ServerTime: s.opts.Now().UTC(), User: p.User}}
	if err := writeEvent(ctx, c, hello); err != nil {
		return responded, nil
	}

	ping := time.NewTicker(pingInterval)
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			_ = c.Close(websocket.StatusNormalClosure, "")
			return responded, nil
		case <-ping.C:
			pctx, cancel := context.WithTimeout(ctx, writeTimeout)
			err := c.Ping(pctx)
			cancel()
			if err != nil {
				return responded, nil
			}
		case ev := <-sub.C():
			if sub.Lagged() {
				_ = c.Close(websocket.StatusTryAgainLater, "event stream lagging; reconnect")
				return responded, nil
			}
			if err := writeEvent(ctx, c, ev); err != nil {
				return responded, nil
			}
		}
	}
}

func writeEvent(ctx context.Context, c *websocket.Conn, ev events.Event) error {
	wctx, cancel := context.WithTimeout(ctx, writeTimeout)
	defer cancel()
	err := wsjson.Write(wctx, c, ev)
	if err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	return err
}
