package tlsproxy

import (
	"context"
	"net/netip"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/gencore/ngfw/agent/internal/telemetry"
)

// WebTable is the ClickHouse table of the proxy's records (migration 021).
const WebTable = "web_requests"

// WebRow is one web_requests row.
type WebRow struct {
	TS         string `json:"ts"`
	DeviceID   string `json:"device_id"`
	Client     string `json:"client"`
	ClientPort uint16 `json:"client_port"`
	Server     string `json:"server"`
	ServerPort uint16 `json:"server_port"`
	SNI        string `json:"sni"`
	Action     string `json:"action"`
	Reason     string `json:"reason"`
	Category   string `json:"category"`
	Method     string `json:"method"`
	URL        string `json:"url"`
	Status     uint16 `json:"status"`
	Bytes      uint64 `json:"bytes"`
}

func v6(a netip.Addr) string {
	if !a.IsValid() {
		return "::"
	}
	if a.Is4() {
		a = netip.AddrFrom16(a.As16())
	}
	return a.String()
}

// RowOf is the web_requests row of a record.
func RowOf(r Record, device string) WebRow {
	at := r.Time
	if at.IsZero() {
		at = time.Now()
	}
	row := WebRow{TS: at.UTC().Format("2006-01-02 15:04:05.000"), DeviceID: device,
		Client: v6(r.Client.Addr()), ClientPort: r.Client.Port(), Server: v6(r.Server.Addr()), ServerPort: r.Server.Port(),
		SNI: r.SNI, Action: r.Action.String(), Reason: r.Reason, Category: r.Category, Method: r.Method, URL: r.URL}
	if r.Status > 0 && r.Status < 1000 {
		row.Status = uint16(r.Status)
	}
	if r.Bytes > 0 {
		row.Bytes = uint64(r.Bytes)
	}
	return row
}

// WebLog is the telemetry source of web_requests: the agent hands it the records the proxy
// sends (Push); a full queue drops them, counted.
type WebLog struct {
	queue    chan []Record
	mRecords prometheus.Counter
	mDropped prometheus.Counter
}

// NewWebLog creates the source.
func NewWebLog(reg prometheus.Registerer) *WebLog {
	w := &WebLog{queue: make(chan []Record, 64),
		mRecords: prometheus.NewCounter(prometheus.CounterOpts{Name: "gencore_tls_inspection_records_total", Help: "Records of the TLS inspection proxy written."}),
		mDropped: prometheus.NewCounter(prometheus.CounterOpts{Name: "gencore_tls_inspection_records_dropped_total", Help: "Records of the TLS inspection proxy dropped (queue full)."}),
	}
	if reg != nil {
		reg.MustRegister(w.mRecords, w.mDropped)
	}
	return w
}

// Push queues records.
func (w *WebLog) Push(rs []Record) {
	select {
	case w.queue <- rs:
	default:
		w.mDropped.Add(float64(len(rs)))
	}
}

// Name implements telemetry.Source.
func (w *WebLog) Name() string { return "tlsproxy" }

// Run implements telemetry.Source.
func (w *WebLog) Run(ctx context.Context, p *telemetry.Pipeline) error {
	t, err := p.Table(WebTable, telemetry.Policy{MaxRows: 20000, FlushEvery: 5 * time.Second})
	if err != nil {
		return err
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case rs := <-w.queue:
			for _, r := range rs {
				if t.Push(RowOf(r, p.DeviceID())) == nil {
					w.mRecords.Inc()
				} else {
					w.mDropped.Inc()
				}
			}
		}
	}
}
