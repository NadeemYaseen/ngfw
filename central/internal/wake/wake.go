// Package wake wakes the devices whose long-poll a Central replica holds when something they
// should fetch changes (AGT-07, ADR-0157). Database triggers (migration 027) notify channel
// Channel with a device id, or "*" for every device; Listen relays those notifications to a
// Hub, which the device listener's wait handler subscribes to.
package wake

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Channel is the PostgreSQL notification channel.
const Channel = "gencore_device_wake"

// All is the payload that wakes every device.
const All = "*"

// MaxPerDevice bounds the waits one device may hold at once; a further wait is refused.
const MaxPerDevice = 4

// Hub fans wake notifications out to waiting devices.
type Hub struct {
	mu   sync.Mutex
	subs map[string]map[chan struct{}]struct{}
}

// NewHub returns an empty hub.
func NewHub() *Hub { return &Hub{subs: map[string]map[chan struct{}]struct{}{}} }

// Subscribe registers a wait for device id. The channel is closed at the next wake; cancel
// removes the wait. ok is false when the device already holds MaxPerDevice waits.
func (h *Hub) Subscribe(id string) (wake <-chan struct{}, cancel func(), ok bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	set := h.subs[id]
	if len(set) >= MaxPerDevice {
		return nil, func() {}, false
	}
	if set == nil {
		set = map[chan struct{}]struct{}{}
		h.subs[id] = set
	}
	ch := make(chan struct{})
	set[ch] = struct{}{}
	return ch, func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if _, live := h.subs[id][ch]; live {
			delete(h.subs[id], ch)
			if len(h.subs[id]) == 0 {
				delete(h.subs, id)
			}
		}
	}, true
}

// Notify wakes the waits of device id, or of every device when id is All.
func (h *Hub) Notify(id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	wakeSet := func(id string) {
		for ch := range h.subs[id] {
			close(ch)
		}
		delete(h.subs, id)
	}
	if id == All {
		for id := range h.subs {
			wakeSet(id)
		}
		return
	}
	wakeSet(id)
}

// Waiting returns the number of waits held.
func (h *Hub) Waiting() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, set := range h.subs {
		n += len(set)
	}
	return n
}

// Listen relays notifications on Channel to h until ctx ends. It holds one pool connection,
// and reconnects after an error with backoff. Notifications sent while it was not listening
// are lost, so every (re)connection wakes every device: a wake costs a device one early
// heartbeat, a missed one costs it up to a heartbeat interval.
func Listen(ctx context.Context, pool *pgxpool.Pool, h *Hub, log *slog.Logger) {
	if log == nil {
		log = slog.Default()
	}
	backoff := time.Second
	for ctx.Err() == nil {
		start := time.Now()
		err := listenOnce(ctx, pool, h)
		if ctx.Err() != nil {
			return
		}
		if time.Since(start) > time.Minute {
			backoff = time.Second
		}
		log.Warn("device wake listener stopped; devices fall back to their heartbeat interval until it reconnects", "err", err, "retry_in", backoff)
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(2*backoff, time.Minute)
	}
}

func listenOnce(ctx context.Context, pool *pgxpool.Pool, h *Hub) error {
	pc, err := pool.Acquire(ctx)
	if err != nil {
		return err
	}
	// A connection that was LISTENing is not handed back to the pool: it would keep receiving.
	conn := pc.Hijack()
	defer conn.Close(context.WithoutCancel(ctx)) //nolint:errcheck // closing a dead or finished connection
	if _, err := conn.Exec(ctx, "LISTEN "+Channel); err != nil {
		return err
	}
	h.Notify(All)
	for {
		n, err := conn.WaitForNotification(ctx)
		if err != nil {
			return err
		}
		h.Notify(n.Payload)
	}
}
