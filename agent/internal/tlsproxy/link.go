package tlsproxy

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// The proxy process holds the CA but nothing else of the appliance: it asks the agent for a
// name's web categories and hands it the records, over a Unix socket of the proxy's group
// (ADR-0181 §5, as the captive portal, ADR-0112 §4).

// LinkRequest is one request on the agent's socket.
type LinkRequest struct {
	// Op is "categories" (Host) or "records" (Records).
	Op      string   `json:"op"`
	Host    string   `json:"host,omitempty"`
	Records []Record `json:"records,omitempty"`
}

// LinkReply answers it.
type LinkReply struct {
	Categories []string `json:"categories,omitempty"`
	Error      string   `json:"error,omitempty"`
}

// maxLinkRecords bounds one request's records (and the agent's read).
const maxLinkRecords = 1000

// ServeLink answers the proxy on the Unix socket path, made in a directory of group gid (-1:
// unchanged). lookup gives a name's categories; record takes the records.
func ServeLink(ctx context.Context, path string, gid int, lookup func(host string) []string, record func([]Record)) error {
	if err := os.MkdirAll(filepath.Dir(filepath.Dir(path)), 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	if gid >= 0 {
		_ = os.Chown(filepath.Dir(path), -1, gid)
	}
	_ = os.Remove(path)
	l, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	if err := os.Chmod(path, 0o660); err != nil {
		l.Close()
		return err
	}
	if gid >= 0 {
		if err := os.Chown(path, -1, gid); err != nil {
			l.Close()
			return err
		}
	}
	go func() { <-ctx.Done(); l.Close() }()
	sem := make(chan struct{}, 16)
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		sem <- struct{}{}
		go func() {
			defer func() { <-sem }()
			defer c.Close()
			serveLinkConn(c, lookup, record)
		}()
	}
}

// serveLinkConn answers requests on one connection until it closes or idles for a minute.
func serveLinkConn(c net.Conn, lookup func(string) []string, record func([]Record)) {
	dec, enc := json.NewDecoder(c), json.NewEncoder(c)
	for {
		_ = c.SetDeadline(time.Now().Add(time.Minute))
		var req LinkRequest
		if err := dec.Decode(&req); err != nil {
			return
		}
		var rep LinkReply
		switch req.Op {
		case "categories":
			if lookup != nil && req.Host != "" && len(req.Host) <= 253 {
				rep.Categories = lookup(req.Host)
			}
		case "records":
			if len(req.Records) > maxLinkRecords {
				req.Records = req.Records[:maxLinkRecords]
			}
			if record != nil {
				record(req.Records)
			}
		default:
			rep.Error = "unknown op"
		}
		if err := enc.Encode(rep); err != nil {
			return
		}
	}
}

// Link is the proxy's side: categories cached, records sent in batches. Lost records (the
// agent away, the queue full) are counted, not waited for: inspection must not stall on its log.
type Link struct {
	Path   string
	Logger *slog.Logger
	// CacheFor is how long a name's categories are kept (default 10 minutes).
	CacheFor time.Duration

	once    sync.Once
	mu      sync.Mutex
	conn    net.Conn
	dec     *json.Decoder
	cache   map[string]cached
	queue   chan Record
	Dropped int64
}

type cached struct {
	cats []string
	at   time.Time
}

const maxCache = 20000

func (l *Link) init() {
	l.once.Do(func() {
		if l.CacheFor == 0 {
			l.CacheFor = 10 * time.Minute
		}
		if l.Logger == nil {
			l.Logger = slog.New(slog.DiscardHandler)
		}
		l.cache = map[string]cached{}
		l.queue = make(chan Record, 4*maxLinkRecords)
	})
}

// ask sends one request on the kept connection, dialling it again once if it broke.
func (l *Link) ask(req LinkRequest) (LinkReply, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for try := 0; ; try++ {
		if l.conn == nil {
			c, err := net.DialTimeout("unix", l.Path, 2*time.Second)
			if err != nil {
				return LinkReply{}, err
			}
			l.conn, l.dec = c, json.NewDecoder(c)
		}
		_ = l.conn.SetDeadline(time.Now().Add(5 * time.Second))
		var rep LinkReply
		err := json.NewEncoder(l.conn).Encode(req)
		if err == nil {
			err = l.dec.Decode(&rep)
		}
		if err == nil {
			if rep.Error != "" {
				return rep, errors.New(rep.Error)
			}
			return rep, nil
		}
		l.conn.Close()
		l.conn = nil
		if try > 0 {
			return LinkReply{}, err
		}
	}
}

// Categories returns host's web categories; with the agent away, none (the connection is
// decrypted unless a bypass domain matches, and the failure is logged).
func (l *Link) Categories(host string) []string {
	l.init()
	l.mu.Lock()
	c, ok := l.cache[host]
	l.mu.Unlock()
	if ok && time.Since(c.at) < l.CacheFor {
		return c.cats
	}
	rep, err := l.ask(LinkRequest{Op: "categories", Host: host})
	if err != nil {
		l.Logger.Warn("web categories unavailable", "host", host, "error", err)
		return nil
	}
	l.mu.Lock()
	if len(l.cache) >= maxCache {
		clear(l.cache)
	}
	l.cache[host] = cached{cats: rep.Categories, at: time.Now()}
	l.mu.Unlock()
	return rep.Categories
}

// Record queues r for the agent.
func (l *Link) Record(r Record) {
	l.init()
	select {
	case l.queue <- r:
	default:
		l.mu.Lock()
		l.Dropped++
		l.mu.Unlock()
	}
}

// Run sends the queued records every second until ctx ends.
func (l *Link) Run(ctx context.Context) {
	l.init()
	t := time.NewTicker(time.Second)
	defer t.Stop()
	var batch []Record
	for {
		select {
		case <-ctx.Done():
			return
		case r := <-l.queue:
			batch = append(batch, r)
			if len(batch) < maxLinkRecords {
				continue
			}
		case <-t.C:
		}
		if len(batch) == 0 {
			continue
		}
		if _, err := l.ask(LinkRequest{Op: "records", Records: batch}); err != nil {
			l.mu.Lock()
			l.Dropped += int64(len(batch))
			l.mu.Unlock()
			l.Logger.Warn("records lost: the agent is not answering", "records", len(batch), "error", err)
		}
		batch = batch[:0]
	}
}
