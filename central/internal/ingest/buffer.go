package ingest

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/prometheus/client_golang/prometheus"
)

// A NATS JetStream buffer between the gateway and ClickHouse for large fleets (CEN-06,
// ADR-0164). Without it a device's batch waits on ClickHouse; with it the gateway answers once
// JetStream stored the batch, and writers on every replica fetch from one shared consumer,
// join the messages of a table into larger inserts, and retry while ClickHouse is down. A full
// stream refuses new batches (devices keep them and retry), so nothing is dropped.

// BufferConfig selects the JetStream server and sizes the stream.
type BufferConfig struct {
	URL string
	// CredsFile is a NATS credentials file (JWT and NKey seed), or "".
	CredsFile string
	// Stream is the stream's name (default GENCORE_INGEST); its subjects are <Stream>.<table>.
	Stream string
	// MaxBytes bounds the stream (default 10 GiB); MaxAge drops what ClickHouse never took
	// (default 72 h). Replicas is the JetStream replica count (default 1; 3 for a NATS cluster).
	MaxBytes int64
	MaxAge   time.Duration
	Replicas int
	// BatchBytes is the uncompressed size a writer joins messages of one table up to (default
	// 16 MiB); BatchWait how long it waits for more (default 1 s).
	BatchBytes int
	BatchWait  time.Duration
	Logger     *slog.Logger
}

const (
	bufferConsumer = "clickhouse-writer"
	hdrTable       = "Gencore-Table"
	hdrRows        = "Gencore-Rows"
	// retryDelay is how long a batch waits after ClickHouse was unavailable.
	retryDelay = 5 * time.Second
)

type buffer struct {
	cfg        BufferConfig
	nc         *nats.Conn
	js         jetstream.JetStream
	stream     jetstream.Stream
	maxPayload int
	log        *slog.Logger

	mPublished *prometheus.CounterVec
	mWritten   *prometheus.CounterVec
	mRetried   prometheus.Counter
	mDropped   prometheus.Counter
}

// EnableBuffer connects the gateway to JetStream and creates or updates its stream and the
// writers' consumer. Batches from devices go to the stream from then on; RunWriter moves them
// to ClickHouse.
func (g *Gateway) EnableBuffer(ctx context.Context, cfg BufferConfig) error {
	if cfg.Stream == "" {
		cfg.Stream = "GENCORE_INGEST"
	}
	if cfg.MaxBytes <= 0 {
		cfg.MaxBytes = 10 << 30
	}
	if cfg.MaxAge <= 0 {
		cfg.MaxAge = 72 * time.Hour
	}
	if cfg.Replicas <= 0 {
		cfg.Replicas = 1
	}
	if cfg.BatchBytes <= 0 {
		cfg.BatchBytes = 16 << 20
	}
	if cfg.BatchWait <= 0 {
		cfg.BatchWait = time.Second
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	opts := []nats.Option{nats.Name("gencore-central ingest"), nats.MaxReconnects(-1)}
	if cfg.CredsFile != "" {
		opts = append(opts, nats.UserCredentials(cfg.CredsFile))
	}
	nc, err := nats.Connect(cfg.URL, opts...)
	if err != nil {
		return fmt.Errorf("ingest: nats %s: %w", cfg.URL, err)
	}
	js, err := jetstream.New(nc)
	if err != nil {
		nc.Close()
		return err
	}
	st, err := js.CreateOrUpdateStream(ctx, jetstream.StreamConfig{
		Name:        cfg.Stream,
		Description: "Gencore Central telemetry batches on their way to ClickHouse (ADR-0164)",
		Subjects:    []string{cfg.Stream + ".>"},
		Retention:   jetstream.WorkQueuePolicy,
		Discard:     jetstream.DiscardNew,
		Storage:     jetstream.FileStorage,
		MaxBytes:    cfg.MaxBytes,
		MaxAge:      cfg.MaxAge,
		Replicas:    cfg.Replicas,
		Duplicates:  2 * time.Minute,
	})
	if err != nil {
		nc.Close()
		return fmt.Errorf("ingest: stream %s: %w", cfg.Stream, err)
	}
	if _, err := st.CreateOrUpdateConsumer(ctx, jetstream.ConsumerConfig{
		Durable:       bufferConsumer,
		Description:   "Central replicas writing to ClickHouse",
		AckPolicy:     jetstream.AckExplicitPolicy,
		AckWait:       2 * time.Minute,
		MaxDeliver:    -1,
		MaxAckPending: 10000,
	}); err != nil {
		nc.Close()
		return fmt.Errorf("ingest: consumer: %w", err)
	}
	b := &buffer{cfg: cfg, nc: nc, js: js, stream: st, maxPayload: int(nc.MaxPayload()), log: cfg.Logger}
	b.mPublished = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "gencore_central_ingest_buffer_published_total", Help: "Messages stored in the JetStream buffer, by table."}, []string{"table"})
	b.mWritten = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "gencore_central_ingest_buffer_written_total", Help: "Messages written from the buffer to ClickHouse, by table."}, []string{"table"})
	b.mRetried = prometheus.NewCounter(prometheus.CounterOpts{Name: "gencore_central_ingest_buffer_retried_total", Help: "Messages put back because ClickHouse was unavailable."})
	b.mDropped = prometheus.NewCounter(prometheus.CounterOpts{Name: "gencore_central_ingest_buffer_rejected_total", Help: "Messages ClickHouse rejected, removed from the buffer."})
	if g.cfg.Registerer != nil {
		g.cfg.Registerer.MustRegister(b.mPublished, b.mWritten, b.mRetried, b.mDropped)
	}
	g.buf = b
	return nil
}

// Close disconnects from JetStream.
func (g *Gateway) Close() {
	if g.buf != nil {
		g.buf.nc.Close()
	}
}

func gz(rows []byte) []byte {
	var out bytes.Buffer
	zw := gzip.NewWriter(&out)
	_, _ = zw.Write(rows)
	_ = zw.Close()
	return out.Bytes()
}

// chunks splits JSONEachRow rows at line ends into gzip parts that fit a NATS message.
func (b *buffer) chunks(rows []byte) [][]byte {
	limit := b.maxPayload - 1024 // headers
	var out [][]byte
	var split func(part []byte)
	split = func(part []byte) {
		z := gz(part)
		if len(z) <= limit {
			out = append(out, z)
			return
		}
		mid := bytes.LastIndexByte(part[:len(part)/2], '\n')
		if mid < 0 { // one row larger than a message even compressed: MaxRow keeps it below 1 MiB
			mid = bytes.IndexByte(part, '\n')
			if mid < 0 || mid == len(part)-1 {
				out = append(out, z)
				return
			}
		}
		split(part[:mid+1])
		split(part[mid+1:])
	}
	split(rows)
	return out
}

// publish stores a stamped batch. A device retrying a batch sends the same rows, which have
// the same message ids, so JetStream keeps one copy within its duplicate window.
func (b *buffer) publish(ctx context.Context, deviceID, table string, rows []byte, n int) error {
	parts := b.chunks(rows)
	for i, part := range parts {
		sum := sha256.Sum256(append([]byte(deviceID+"\x00"+table+"\x00"), part...))
		m := nats.NewMsg(b.cfg.Stream + "." + table)
		m.Header.Set(hdrTable, table)
		if len(parts) == 1 {
			m.Header.Set(hdrRows, fmt.Sprint(n))
		}
		m.Data = part
		if _, err := b.js.PublishMsg(ctx, m, jetstream.WithMsgID(fmt.Sprintf("%s-%d", hex.EncodeToString(sum[:16]), i))); err != nil {
			return fmt.Errorf("%w: buffer: %v", ErrUnavailable, err)
		}
	}
	b.mPublished.WithLabelValues(table).Add(float64(len(parts)))
	return nil
}

func gunzip(data []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	return io.ReadAll(io.LimitReader(zr, MaxUncompressed+1))
}

// RunWriter moves buffered batches to ClickHouse until ctx ends. Every replica runs one; the
// shared consumer gives each message to one of them.
func (g *Gateway) RunWriter(ctx context.Context) {
	b := g.buf
	if b == nil {
		return
	}
	c, err := b.stream.Consumer(ctx, bufferConsumer)
	for err != nil {
		b.log.Warn("ingest buffer: consumer", "err", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(retryDelay):
		}
		c, err = b.stream.Consumer(ctx, bufferConsumer)
	}
	for ctx.Err() == nil {
		batch, err := c.FetchBytes(b.cfg.BatchBytes/4, jetstream.FetchMaxWait(b.cfg.BatchWait))
		if err != nil {
			if ctx.Err() == nil {
				b.log.Warn("ingest buffer: fetch", "err", err)
				time.Sleep(time.Second)
			}
			continue
		}
		var msgs []jetstream.Msg
		for m := range batch.Messages() {
			msgs = append(msgs, m)
		}
		if err := batch.Error(); err != nil && !errors.Is(err, nats.ErrTimeout) && ctx.Err() == nil && len(msgs) == 0 {
			b.log.Debug("ingest buffer: fetch", "err", err)
		}
		g.writeMessages(ctx, msgs)
	}
}

// writeMessages writes fetched messages grouped by table, up to BatchBytes per insert.
func (g *Gateway) writeMessages(ctx context.Context, msgs []jetstream.Msg) {
	b := g.buf
	byTable := map[string][]jetstream.Msg{}
	for _, m := range msgs {
		t := m.Headers().Get(hdrTable)
		if !Tables[t] {
			b.log.Error("ingest buffer: message for an unknown table, removed", "table", t, "subject", m.Subject())
			_ = m.Term()
			b.mDropped.Inc()
			continue
		}
		byTable[t] = append(byTable[t], m)
	}
	tables := make([]string, 0, len(byTable))
	for t := range byTable {
		tables = append(tables, t)
	}
	sort.Strings(tables)
	for _, t := range tables {
		group := byTable[t]
		for len(group) > 0 {
			var rows []byte
			var take []jetstream.Msg
			for len(group) > 0 && (len(take) == 0 || len(rows) < b.cfg.BatchBytes) {
				m := group[0]
				group = group[1:]
				data, err := gunzip(m.Data())
				if err != nil {
					b.log.Error("ingest buffer: undecodable message, removed", "table", t, "err", err)
					_ = m.Term()
					b.mDropped.Inc()
					continue
				}
				rows = append(rows, data...)
				take = append(take, m)
			}
			if len(take) > 0 {
				g.writeGroup(ctx, t, rows, take)
			}
		}
	}
}

// dedupToken names an insert by its messages' ids, which hash their content, so ClickHouse can
// drop a repeated insert of the same messages after a writer died before its acks (tables with
// deduplication on; ADR-0164). Stream sequences would not do: they restart with a new stream.
func dedupToken(msgs []jetstream.Msg) string {
	h := sha256.New()
	for _, m := range msgs {
		fmt.Fprintf(h, "%s,", m.Headers().Get(jetstream.MsgIDHeader))
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

func (g *Gateway) writeGroup(ctx context.Context, table string, rows []byte, msgs []jetstream.Msg) {
	b := g.buf
	err := g.forwardToken(ctx, table, rows, dedupToken(msgs))
	switch {
	case err == nil:
		for _, m := range msgs {
			_ = m.Ack()
		}
		b.mWritten.WithLabelValues(table).Add(float64(len(msgs)))
		g.mRows.WithLabelValues(table).Add(float64(bytes.Count(rows, []byte{'\n'})))
	case errors.Is(err, ErrUnavailable):
		b.log.Warn("ingest buffer: ClickHouse unavailable, retrying", "table", table, "messages", len(msgs), "err", err)
		for _, m := range msgs {
			_ = m.NakWithDelay(retryDelay)
		}
		b.mRetried.Add(float64(len(msgs)))
	case len(msgs) > 1:
		// One message may be bad: write them one by one, so the others are kept.
		for _, m := range msgs {
			data, _ := gunzip(m.Data())
			g.writeGroup(ctx, table, data, []jetstream.Msg{m})
		}
	default:
		b.log.Error("ingest buffer: ClickHouse rejected a batch, removed", "table", table, "err", strings.TrimSpace(err.Error()))
		_ = msgs[0].Term()
		b.mDropped.Inc()
	}
}

// BufferPending is the number of buffered messages not yet written, for /readyz-style checks
// and tests.
func (g *Gateway) BufferPending(ctx context.Context) (uint64, error) {
	if g.buf == nil {
		return 0, nil
	}
	info, err := g.buf.stream.Info(ctx)
	if err != nil {
		return 0, err
	}
	return info.State.Msgs, nil
}
