package eve

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/gencore/ngfw/agent/internal/telemetry"
)

// Table names written by the consumer.
const (
	TableAlerts = "ids_alerts"
	TableDNS    = "dns_events"
	TableTLS    = "tls_events"
	TableHTTP   = "http_events"
	TableEmail  = "email_events"
	TableFiles  = "file_events"
)

// Options configures the consumer.
type Options struct {
	// Socket is the unix stream socket Suricata connects to (default /run/gencore/suricata-eve.sock).
	Socket string
	// SocketMode is applied to the socket file (default 0660; group = suricata).
	SocketMode os.FileMode
	// MaxLine bounds one EVE record (default 1 MiB); longer lines are discarded and counted.
	MaxLine int
	// MaxConns bounds concurrent Suricata connections (default 8: one per eve-log output).
	MaxConns   int
	Logger     *slog.Logger
	Registerer prometheus.Registerer
	Now        func() time.Time
	// AlertPolicy / EventPolicy for the tables (alerts evict-oldest, protocol events drop-newest).
	AlertPolicy telemetry.Policy
	EventPolicy telemetry.Policy
	// OnAlert is called for every alert record (SIEM forwarding); it must not block.
	OnAlert func(*Event)
	// LogURLs reports whether TLS inspection records full URLs (security.tls_inspection.log_urls):
	// otherwise the decrypted copy's records keep only host names (ADR-0182 §4). nil: never.
	LogURLs func() bool
	// AlertDir is Suricata's EVE spool (ADR-0036): rotated files the consumer reads from a cursor
	// kept in CursorFile (default AlertDir/.cursor), so records written while the agent is down
	// are not lost. Empty: EVE comes over the socket only.
	AlertDir   string
	CursorFile string
	// SpoolMaxBytes bounds the unread spool (default 1 GiB); SpoolPoll is the read interval
	// (default 250 ms).
	SpoolMaxBytes int64
	SpoolPoll     time.Duration
}

// Consumer is a telemetry.Source reading Suricata EVE over a unix socket.
type Consumer struct {
	opts Options
	log  *slog.Logger

	mLines  *prometheus.CounterVec
	mErrors *prometheus.CounterVec
	mConns  prometheus.Gauge
}

// New creates a consumer.
func New(opts Options) *Consumer {
	if opts.Socket == "" {
		opts.Socket = "/run/gencore/suricata-eve.sock"
	}
	if opts.SocketMode == 0 {
		opts.SocketMode = 0o660
	}
	if opts.MaxLine <= 0 {
		opts.MaxLine = 1 << 20
	}
	if opts.MaxConns <= 0 {
		opts.MaxConns = 8
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.CursorFile == "" && opts.AlertDir != "" {
		opts.CursorFile = filepath.Join(opts.AlertDir, ".cursor")
	}
	if opts.SpoolMaxBytes <= 0 {
		opts.SpoolMaxBytes = 1 << 30 // every EVE type: about 30 minutes at 1,000 records/s
	}
	if opts.SpoolPoll <= 0 {
		opts.SpoolPoll = 250 * time.Millisecond
	}
	if opts.AlertPolicy.MaxRows == 0 {
		opts.AlertPolicy = telemetry.Policy{MaxRows: 2000, FlushEvery: time.Second, DropNewest: false}
	}
	if opts.EventPolicy.MaxRows == 0 {
		opts.EventPolicy = telemetry.Policy{MaxRows: 10000, FlushEvery: 2 * time.Second, DropNewest: true}
	}
	c := &Consumer{opts: opts, log: opts.Logger.With("component", "eve", "socket", opts.Socket)}
	c.mLines = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "gencore_eve_events_total", Help: "EVE records by event_type (alert, dns, tls, http, smtp, other)."}, []string{"type"})
	c.mErrors = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "gencore_eve_errors_total", Help: "EVE problems by reason (parse, too_long, push, conn_limit, spool, spool_dropped, partial, cursor)."}, []string{"reason"})
	c.mConns = prometheus.NewGauge(prometheus.GaugeOpts{Name: "gencore_eve_connections", Help: "Open Suricata EVE connections."})
	if opts.Registerer != nil {
		opts.Registerer.MustRegister(c.mLines, c.mErrors, c.mConns)
	}
	return c
}

// Name implements telemetry.Source.
func (c *Consumer) Name() string { return "eve" }

type tables struct {
	alerts, dns, tls, http, email, files *telemetry.Table
}

func (c *Consumer) tables(p *telemetry.Pipeline) (*tables, error) {
	var t tables
	var err error
	if t.alerts, err = p.Table(TableAlerts, c.opts.AlertPolicy); err != nil {
		return nil, err
	}
	if t.dns, err = p.Table(TableDNS, c.opts.EventPolicy); err != nil {
		return nil, err
	}
	if t.tls, err = p.Table(TableTLS, c.opts.EventPolicy); err != nil {
		return nil, err
	}
	if t.http, err = p.Table(TableHTTP, c.opts.EventPolicy); err != nil {
		return nil, err
	}
	if t.email, err = p.Table(TableEmail, c.opts.EventPolicy); err != nil {
		return nil, err
	}
	if t.files, err = p.Table(TableFiles, c.opts.EventPolicy); err != nil {
		return nil, err
	}
	return &t, nil
}

// Run implements telemetry.Source: listen, accept Suricata connections, map lines to rows.
func (c *Consumer) Run(ctx context.Context, p *telemetry.Pipeline) error {
	tb, err := c.tables(p)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(c.opts.Socket), 0o750); err != nil {
		return fmt.Errorf("eve: create socket dir: %w", err)
	}
	// A stale socket from a previous run blocks bind; remove it only if it is a socket.
	if fi, err := os.Lstat(c.opts.Socket); err == nil && fi.Mode()&os.ModeSocket != 0 {
		_ = os.Remove(c.opts.Socket)
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: c.opts.Socket, Net: "unix"})
	if err != nil {
		return fmt.Errorf("eve: listen %s: %w", c.opts.Socket, err)
	}
	ln.SetUnlinkOnClose(true)
	if err := os.Chmod(c.opts.Socket, c.opts.SocketMode); err != nil {
		_ = ln.Close()
		return fmt.Errorf("eve: chmod socket: %w", err)
	}
	c.log.Info("eve consumer listening")
	var spool sync.WaitGroup
	defer spool.Wait()
	if c.opts.AlertDir != "" {
		if err := os.MkdirAll(c.opts.AlertDir, 0o750); err != nil {
			_ = ln.Close()
			return fmt.Errorf("eve: create alert spool: %w", err)
		}
		spool.Add(1)
		go func() {
			defer spool.Done()
			c.runSpool(ctx, tb, p.DeviceID())
		}()
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	sem := make(chan struct{}, c.opts.MaxConns)
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		conn, err := ln.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("eve: accept: %w", err)
		}
		select {
		case sem <- struct{}{}:
		default:
			c.mErrors.WithLabelValues("conn_limit").Inc()
			_ = conn.Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			c.serve(ctx, conn, tb, p.DeviceID())
		}()
	}
}

func (c *Consumer) serve(ctx context.Context, conn net.Conn, tb *tables, device string) {
	c.mConns.Inc()
	defer c.mConns.Dec()
	defer conn.Close()
	go func() {
		<-ctx.Done()
		_ = conn.Close()
	}()
	c.log.Debug("suricata connected")
	if err := c.Consume(conn, tb, device); err != nil && ctx.Err() == nil {
		c.log.Warn("eve connection ended with error", "err", err)
	}
}

// Consume reads newline-delimited EVE records from r until EOF (exported for tests and file
// replay).
func (c *Consumer) Consume(r io.Reader, tb *tables, device string) error {
	br := bufio.NewReaderSize(r, 64<<10)
	for {
		line, err := readLine(br, c.opts.MaxLine)
		if errors.Is(err, errTooLong) {
			c.mErrors.WithLabelValues("too_long").Inc()
			continue
		}
		if len(line) > 0 {
			c.handle(line, tb, device)
		}
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
	}
}

var errTooLong = errors.New("eve: line too long")

// readLine returns one line without its newline. Lines over max are skipped entirely and
// reported as errTooLong.
func readLine(br *bufio.Reader, max int) ([]byte, error) {
	var buf []byte
	tooLong := false
	for {
		chunk, err := br.ReadSlice('\n')
		if !tooLong {
			if len(buf)+len(chunk) > max {
				tooLong, buf = true, nil
			} else {
				buf = append(buf, chunk...)
			}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if tooLong {
			if err != nil {
				return nil, err
			}
			return nil, errTooLong
		}
		if n := len(buf); n > 0 && buf[n-1] == '\n' {
			buf = buf[:n-1]
		}
		return buf, err
	}
}

func (c *Consumer) handle(line []byte, tb *tables, device string) {
	var ev Event
	if err := json.Unmarshal(line, &ev); err != nil {
		c.mErrors.WithLabelValues("parse").Inc()
		return
	}
	if ev.InIface == TLSCopyIf {
		var keep bool
		if line, keep = fromTLSCopy(&ev, line, c.opts.LogURLs != nil && c.opts.LogURLs()); !keep {
			c.mLines.WithLabelValues("other").Inc()
			return
		}
	}
	now := c.opts.Now()
	push := func(t *telemetry.Table, row any) {
		if err := t.Push(row); err != nil {
			c.mErrors.WithLabelValues("push").Inc()
		}
	}
	switch {
	case ev.EventType == "alert" && ev.Alert != nil:
		c.mLines.WithLabelValues("alert").Inc()
		push(tb.alerts, alertRow(&ev, line, device, now))
		if c.opts.OnAlert != nil {
			c.opts.OnAlert(&ev)
		}
	case ev.EventType == "dns" && ev.DNS != nil:
		c.mLines.WithLabelValues("dns").Inc()
		for _, r := range dnsRows(&ev, device, now) {
			push(tb.dns, r)
		}
	case ev.EventType == "tls" && ev.TLS != nil:
		c.mLines.WithLabelValues("tls").Inc()
		push(tb.tls, tlsRow(&ev, device, now))
	case ev.EventType == "http" && ev.HTTP != nil:
		c.mLines.WithLabelValues("http").Inc()
		push(tb.http, httpRow(&ev, device, now))
	case ev.EventType == "smtp" && (ev.SMTP != nil || ev.Email != nil):
		c.mLines.WithLabelValues("smtp").Inc()
		push(tb.email, emailRow(&ev, device, now))
	case ev.EventType == "fileinfo" && ev.FileInfo != nil:
		c.mLines.WithLabelValues("fileinfo").Inc()
		push(tb.files, fileRow(&ev, device, now))
	default:
		// flow/netflow come from IPFIX; stats and anomaly have no table.
		c.mLines.WithLabelValues("other").Inc()
	}
}
