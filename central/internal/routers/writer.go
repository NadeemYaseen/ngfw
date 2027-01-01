package routers

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"sync"
	"time"
)

// Writer inserts JSONEachRow rows into a ClickHouse table.
type Writer interface {
	Insert(ctx context.Context, table string, rows []byte) error
}

const (
	batchRows = 10000
	// maxBuffered is how many bytes wait per table while ClickHouse does not take them: at
	// 400 bytes a row, over a million connections.
	maxBuffered = 512 << 20
)

// buffer collects the rows of the tables and writes them in batches. A batch that fails is
// tried again; when too much waits, the oldest batch is given up and reported.
type buffer struct {
	w    Writer
	log  *slog.Logger
	lost func(from, to time.Time, rows int)

	mu     sync.Mutex
	tables map[string]*pending
	full   chan struct{} // a table has a full batch
}

type pending struct {
	cur     bytes.Buffer
	n       int
	since   time.Time
	batches []batch
	waiting int // bytes in batches
}

type batch struct {
	rows     []byte
	n        int
	from, to time.Time
}

func newBuffer(w Writer, log *slog.Logger) *buffer {
	return &buffer{w: w, log: log, tables: map[string]*pending{}, full: make(chan struct{}, 1)}
}

func (b *buffer) push(table string, row any) {
	j, err := json.Marshal(row)
	if err != nil {
		return
	}
	now := time.Now()
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.tables[table]
	if p == nil {
		p = &pending{}
		b.tables[table] = p
	}
	if p.n == 0 {
		p.since = now
	}
	p.cur.Write(j)
	p.cur.WriteByte('\n')
	if p.n++; p.n >= batchRows {
		b.cut(p, now)
		select {
		case b.full <- struct{}{}:
		default:
		}
	}
}

// cut closes the current batch.
func (b *buffer) cut(p *pending, now time.Time) {
	if p.n == 0 {
		return
	}
	p.batches = append(p.batches, batch{append([]byte(nil), p.cur.Bytes()...), p.n, p.since, now})
	p.waiting += p.cur.Len()
	p.cur.Reset()
	p.n = 0
}

// congested reports whether senders that can wait should.
func (b *buffer) congested() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, p := range b.tables {
		if p.waiting > maxBuffered/2 {
			return true
		}
	}
	return false
}

// run writes until ctx ends, then once more.
func (b *buffer) run(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	var hold time.Time // after a failure
	wait := time.Second
	for {
		select {
		case <-ctx.Done():
			c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
			b.flush(c)
			cancel()
			return
		case <-t.C:
		case <-b.full:
		}
		if time.Now().Before(hold) {
			b.shed()
			continue
		}
		if b.flush(ctx) {
			wait = time.Second
		} else {
			hold = time.Now().Add(wait)
			wait = min(2*wait, 30*time.Second)
		}
	}
}

func (b *buffer) flush(ctx context.Context) bool {
	b.mu.Lock()
	names := make([]string, 0, len(b.tables))
	for name, p := range b.tables {
		b.cut(p, time.Now())
		names = append(names, name)
	}
	b.mu.Unlock()
	ok := true
	for _, name := range names {
		for {
			b.mu.Lock()
			p := b.tables[name]
			if len(p.batches) == 0 {
				b.mu.Unlock()
				break
			}
			x := p.batches[0]
			b.mu.Unlock()
			c, cancel := context.WithTimeout(ctx, 60*time.Second)
			err := b.w.Insert(c, name, x.rows)
			cancel()
			if err != nil {
				b.log.Warn("router records wait: the database does not take them", "table", name, "err", err)
				ok = false
				break
			}
			b.mu.Lock()
			p.batches = p.batches[1:]
			p.waiting -= len(x.rows)
			b.mu.Unlock()
		}
	}
	b.shed()
	return ok
}

// shed gives up the oldest batches of a table that holds too much.
func (b *buffer) shed() {
	var gone []batch
	b.mu.Lock()
	for _, p := range b.tables {
		for p.waiting > maxBuffered && len(p.batches) > 0 {
			gone = append(gone, p.batches[0])
			p.waiting -= len(p.batches[0].rows)
			p.batches = p.batches[1:]
		}
	}
	b.mu.Unlock()
	for _, x := range gone {
		b.log.Error("router records were lost: the database did not take them for too long", "rows", x.n)
		if b.lost != nil {
			b.lost(x.from, x.to, x.n)
		}
	}
}
