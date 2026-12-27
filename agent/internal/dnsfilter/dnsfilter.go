// Package dnsfilter records what the appliance's resolver blocked (ADR-0153): it follows
// Unbound's journal, parses the rpz-log lines ("rpz: applied [feed:kids] *.bad.example.
// rpz-nxdomain 10.0.1.20@43459 x.bad.example. A IN") and writes dns_blocks rows.
package dnsfilter

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/gencore/ngfw/agent/internal/render"
	"github.com/gencore/ngfw/agent/internal/telemetry"
)

// Table is the ClickHouse table of blocks (migration 019).
const Table = "dns_blocks"

// Row is one blocked lookup.
type Row struct {
	TS       string `json:"ts"`
	DeviceID string `json:"device_id"`
	Client   string `json:"client"`
	QName    string `json:"qname"`
	QType    string `json:"qtype"`
	ListKind string `json:"list_kind"` // feed, category
	List     string `json:"list"`
	Rule     string `json:"rule"`
	Action   string `json:"action"`
}

// Block is one parsed rpz-log line.
type Block struct {
	Client   netip.Addr
	QName    string
	QType    string
	ListKind string
	List     string
	Rule     string
	Action   string
}

const marker = "rpz: applied "

// ErrNotBlock is a line that is not an rpz-log line.
var ErrNotBlock = errors.New("not an rpz log line")

// Parse reads an rpz-log line of Unbound 1.26:
// "[pid:tid] info: rpz: applied [<log name>] <rule> rpz-<action> <client>@<port> <qname> <type> <class>".
func Parse(line string) (Block, error) {
	i := strings.Index(line, marker)
	if i < 0 {
		return Block{}, ErrNotBlock
	}
	rest := line[i+len(marker):]
	var b Block
	if strings.HasPrefix(rest, "[") {
		j := strings.IndexByte(rest, ']')
		if j < 0 {
			return Block{}, errors.New("rpz log: unterminated name")
		}
		name := rest[1:j]
		switch {
		case strings.HasPrefix(name, render.RPZLogFeed):
			b.ListKind, b.List = "feed", strings.TrimPrefix(name, render.RPZLogFeed)
		case strings.HasPrefix(name, render.RPZLogCategory):
			b.ListKind, b.List = "category", strings.TrimPrefix(name, render.RPZLogCategory)
		default:
			b.ListKind, b.List = "feed", name // a name from before ADR-0153
		}
		rest = rest[j+1:]
	}
	f := strings.Fields(rest)
	if len(f) < 5 {
		return Block{}, errors.New("rpz log: too few fields")
	}
	b.Rule, b.Action = strings.TrimSuffix(f[0], "."), strings.TrimPrefix(f[1], "rpz-")
	host := f[2]
	if k := strings.LastIndexByte(host, '@'); k > 0 {
		host = host[:k]
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return Block{}, errors.New("rpz log: bad client address")
	}
	b.Client = a.Unmap()
	b.QName = strings.ToLower(strings.TrimSuffix(f[3], "."))
	b.QType = f[4]
	if b.QName == "" || len(b.QName) > 253 || len(b.QType) > 16 {
		return Block{}, errors.New("rpz log: bad question")
	}
	return b, nil
}

// RowOf is the dns_blocks row of a block.
func RowOf(b Block, at time.Time, device string) Row {
	c := b.Client
	if c.Is4() {
		c = netip.AddrFrom16(c.As16())
	}
	return Row{TS: at.UTC().Format("2006-01-02 15:04:05.000"), DeviceID: device, Client: c.String(), QName: b.QName, QType: b.QType,
		ListKind: b.ListKind, List: b.List, Rule: b.Rule, Action: b.Action}
}

// Options configure the source.
type Options struct {
	// Command follows the journal and prints one JSON object per line (journalctl --output=json);
	// default: Unbound's unit.
	Command []string
	// Retry is the pause before journalctl is started again (default 10 s).
	Retry      time.Duration
	Logger     *slog.Logger
	Registerer prometheus.Registerer
}

// DefaultCommand follows Unbound's journal from now on.
var DefaultCommand = []string{"journalctl", "--follow", "--lines=0", "--output=json", "--unit=unbound.service"}

// Source is the telemetry source of dns_blocks.
type Source struct {
	o        Options
	mBlocks  prometheus.Counter
	mUnparse prometheus.Counter
}

// New creates the source.
func New(o Options) *Source {
	if len(o.Command) == 0 {
		o.Command = DefaultCommand
	}
	if o.Retry <= 0 {
		o.Retry = 10 * time.Second
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	s := &Source{o: o,
		mBlocks:  prometheus.NewCounter(prometheus.CounterOpts{Name: "gencore_dns_blocks_total", Help: "Lookups the resolver blocked (RPZ log lines)."}),
		mUnparse: prometheus.NewCounter(prometheus.CounterOpts{Name: "gencore_dns_block_lines_unparsed_total", Help: "RPZ log lines that did not parse."}),
	}
	if o.Registerer != nil {
		o.Registerer.MustRegister(s.mBlocks, s.mUnparse)
	}
	return s
}

// Name implements telemetry.Source.
func (s *Source) Name() string { return "dnsfilter" }

// Run implements telemetry.Source: follow the journal until ctx ends, restarting journalctl.
func (s *Source) Run(ctx context.Context, p *telemetry.Pipeline) error {
	t, err := p.Table(Table, telemetry.Policy{MaxRows: 20000, FlushEvery: 5 * time.Second})
	if err != nil {
		return err
	}
	for {
		err := s.follow(ctx, func(b Block, at time.Time) { _ = t.Push(RowOf(b, at, p.DeviceID())) })
		if ctx.Err() != nil {
			return nil
		}
		s.o.Logger.Warn("DNS filter log: journal reader stopped; restarting", "err", err)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(s.o.Retry):
		}
	}
}

// journal is the part of a journalctl JSON entry that is read.
type journal struct {
	Message  json.RawMessage `json:"MESSAGE"`
	Realtime string          `json:"__REALTIME_TIMESTAMP"` // µs since the epoch
}

// message is MESSAGE as text (journalctl writes non-UTF-8 messages as byte arrays).
func (j journal) message() string {
	var s string
	if json.Unmarshal(j.Message, &s) == nil {
		return s
	}
	var bs []byte
	if json.Unmarshal(j.Message, &bs) == nil {
		return string(bs)
	}
	return ""
}

func (s *Source) follow(ctx context.Context, emit func(Block, time.Time)) error {
	cmd := exec.CommandContext(ctx, s.o.Command[0], s.o.Command[1:]...) //nolint:gosec // fixed command, or a test's
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	scanErr := s.scan(out, emit)
	_ = out.Close()
	werr := cmd.Wait()
	if scanErr != nil {
		return scanErr
	}
	if werr == nil {
		return errors.New("journalctl exited")
	}
	return werr
}

// scan reads journal entries and emits the blocks.
func (s *Source) scan(r io.Reader, emit func(Block, time.Time)) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var j journal
		if json.Unmarshal(sc.Bytes(), &j) != nil {
			continue
		}
		msg := j.message()
		b, err := Parse(msg)
		if errors.Is(err, ErrNotBlock) {
			continue
		}
		if err != nil {
			s.mUnparse.Inc()
			continue
		}
		at := time.Now()
		if us, err := strconv.ParseInt(j.Realtime, 10, 64); err == nil {
			at = time.UnixMicro(us)
		}
		s.mBlocks.Inc()
		emit(b, at)
	}
	return sc.Err()
}
