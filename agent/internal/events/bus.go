// Package events is the in-process publish/subscribe bus behind the API's live event stream.
// Publishing never blocks: a subscriber that cannot keep up is marked as lagging and its
// consumer decides what to do (the WebSocket handler closes the connection).
package events

import (
	"sync"
	"sync/atomic"
	"time"
)

// Event is one message on the bus.
type Event struct {
	Type string    `json:"type"`
	Time time.Time `json:"ts"`
	Data any       `json:"data,omitempty"`
}

// Bus fans events out to subscribers.
type Bus struct {
	mu   sync.RWMutex
	subs map[*Subscriber]struct{}
	now  func() time.Time
}

// Subscriber receives events on C until Close.
type Subscriber struct {
	bus    *Bus
	ch     chan Event
	lagged atomic.Bool
	once   sync.Once
}

// New creates an empty bus.
func New() *Bus { return &Bus{subs: map[*Subscriber]struct{}{}, now: time.Now} }

// Publish sends an event to every subscriber without blocking.
func (b *Bus) Publish(typ string, data any) {
	ev := Event{Type: typ, Time: b.now().UTC(), Data: data}
	b.mu.RLock()
	defer b.mu.RUnlock()
	for s := range b.subs {
		select {
		case s.ch <- ev:
		default:
			s.lagged.Store(true)
		}
	}
}

// Subscribe registers a subscriber with the given buffer (min 1).
func (b *Bus) Subscribe(buffer int) *Subscriber {
	if buffer < 1 {
		buffer = 1
	}
	s := &Subscriber{bus: b, ch: make(chan Event, buffer)}
	b.mu.Lock()
	b.subs[s] = struct{}{}
	b.mu.Unlock()
	return s
}

// Subscribers returns the current subscriber count.
func (b *Bus) Subscribers() int { b.mu.RLock(); defer b.mu.RUnlock(); return len(b.subs) }

// C is the event channel. It is never closed; use Close and stop reading.
func (s *Subscriber) C() <-chan Event { return s.ch }

// Lagged reports whether an event was dropped because the buffer was full.
func (s *Subscriber) Lagged() bool { return s.lagged.Load() }

// Close unregisters the subscriber.
func (s *Subscriber) Close() {
	s.once.Do(func() {
		s.bus.mu.Lock()
		delete(s.bus.subs, s)
		s.bus.mu.Unlock()
	})
}
