package capture

import (
	"context"
	"crypto/sha1"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/gencore/ngfw/agent/internal/telemetry"
)

// IndexRow is a gencore.capture_index row: one session in one closed segment.
type IndexRow struct {
	DeviceID  string `json:"device_id"`
	Profile   string `json:"profile"`
	FileID    string `json:"file_id"`
	FilePath  string `json:"file_path"`
	Seq       uint64 `json:"seq"`
	FirstTS   string `json:"first_ts"`
	LastTS    string `json:"last_ts"`
	SessionID uint64 `json:"session_id"`
	Offset    uint64 `json:"offset"`
	Packets   uint32 `json:"packets"`
	Bytes     uint64 `json:"bytes"`
	Trigger   string `json:"trigger"`
}

const (
	indexedFile = "indexed" // the start of the last segment sent, unix ns
	indexEvery  = 30 * time.Second
	indexTable  = "capture_index"
	tsLayout    = "2006-01-02 15:04:05.000000"
)

// Indexer sends the sessions of closed segments to ClickHouse (ADR-0060 §5). It is a telemetry
// source of the agent, so capd needs no ClickHouse or Central credentials.
type Indexer struct {
	Store *Store
	// ProfileName names a profile index (the running configuration's).
	ProfileName func(uint8) string
	Policy      telemetry.Policy
}

// Name implements telemetry.Source.
func (x *Indexer) Name() string { return indexTable }

// Run implements telemetry.Source.
func (x *Indexer) Run(ctx context.Context, p *telemetry.Pipeline) error {
	t, err := p.Table(indexTable, x.Policy)
	if err != nil {
		return err
	}
	tick := time.NewTicker(indexEvery)
	defer tick.Stop()
	for {
		x.once(t, p.DeviceID())
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}

func (x *Indexer) once(t *telemetry.Table, device string) {
	mark := filepath.Join(x.Store.Dir, indexedFile)
	var last int64
	if b, err := os.ReadFile(mark); err == nil {
		last, _ = strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	}
	bases, err := segments(x.Store.Dir)
	if err != nil {
		return
	}
	sent := last
	for _, b := range bases {
		start := baseStart(b)
		if start <= last {
			continue
		}
		sum, closed, err := x.Store.summary(b)
		if err != nil || !closed {
			break // in order: wait for this one
		}
		for _, r := range Rows(device, b, sum, x.ProfileName) {
			_ = t.Push(r) // the table counts what it drops
		}
		sent = start
	}
	if sent != last {
		_ = os.WriteFile(mark, []byte(strconv.FormatInt(sent, 10)), 0o600)
	}
}

// Rows returns the index rows of a closed segment.
func Rows(device, base string, sum *Summary, profileName func(uint8) string) []IndexRow {
	h := sha1.Sum([]byte(device + "/" + base))
	h[6] = h[6]&0x0f | 0x50 // a name-based (v5-style) UUID
	h[8] = h[8]&0x3f | 0x80
	id := fmt.Sprintf("%x-%x-%x-%x-%x", h[0:4], h[4:6], h[6:8], h[8:10], h[10:16])
	out := make([]IndexRow, 0, len(sum.Sessions))
	for _, s := range sum.Sessions {
		name := s.ProfileName
		if name == "" && profileName != nil {
			name = profileName(s.Profile) // a segment from before names were recorded
		}
		out = append(out, IndexRow{DeviceID: device, Profile: name, FileID: id, FilePath: base + ".pcapng", Seq: uint64(baseStart(base)),
			FirstTS: s.First.UTC().Format(tsLayout), LastTS: s.Last.UTC().Format(tsLayout), SessionID: s.SessionID,
			Offset: s.Offset, Packets: uint32(min(s.Packets, 1<<32-1)), Bytes: s.Bytes, Trigger: s.Trigger})
	}
	return out
}
