package eve

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Alert spool (ADR-0036): Suricata writes alerts to time-rotated files in a directory
// (eve-log filetype regular, rotate-interval), named so that they sort by time. The consumer
// reads them in order from a persisted cursor and deletes each file once it is complete, so
// alerts written while the agent is down or restarting are read when it is back. Delivery is
// at least once: records after the last saved cursor may be read twice after a crash.

// SpoolPattern is the file name pattern render.Suricata configures (strftime, sorted); the
// spool carries every EVE type since the industry-practice review (ADR-0036 addendum). Files of
// the earlier alerts-only spool (legacyPattern) are still read, in time order.
const (
	SpoolPattern  = "eve-*.json"
	legacyPattern = "alerts-*.json"
)

// spoolKey sorts spool files by their timestamp, whatever their prefix.
func spoolKey(name string) string {
	if i := strings.IndexByte(name, '-'); i >= 0 {
		return name[i+1:]
	}
	return name
}

type spoolCursor struct {
	File   string `json:"file"`
	Offset int64  `json:"offset"`
}

func (c *Consumer) loadCursor() spoolCursor {
	var cur spoolCursor
	if b, err := os.ReadFile(c.opts.CursorFile); err == nil {
		_ = json.Unmarshal(b, &cur)
	}
	return cur
}

func (c *Consumer) saveCursor(cur spoolCursor) {
	b, _ := json.Marshal(cur)
	tmp := c.opts.CursorFile + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		c.mErrors.WithLabelValues("cursor").Inc()
		return
	}
	if err := os.Rename(tmp, c.opts.CursorFile); err != nil {
		c.mErrors.WithLabelValues("cursor").Inc()
	}
}

func (c *Consumer) spoolFiles() []string {
	var names []string
	for _, pat := range []string{legacyPattern, SpoolPattern} {
		paths, _ := filepath.Glob(filepath.Join(c.opts.AlertDir, pat))
		for _, p := range paths {
			names = append(names, filepath.Base(p))
		}
	}
	slices.SortFunc(names, func(a, b string) int { return strings.Compare(spoolKey(a), spoolKey(b)) })
	return names
}

// runSpool tails the alert spool until ctx ends.
func (c *Consumer) runSpool(ctx context.Context, tb *tables, device string) {
	cur := c.loadCursor()
	saved := cur
	var stableSize int64 = -1 // size of the current file at the last poll, once at its end
	t := time.NewTicker(c.opts.SpoolPoll)
	defer t.Stop()
	for {
		files := c.spoolFiles()
		c.trimSpool(files, cur.File)
		files = c.spoolFiles()
		if len(files) > 0 && !slices.Contains(files, cur.File) {
			// First run, or the file was dropped: continue with the next file after the cursor.
			i, _ := slices.BinarySearchFunc(files, cur.File, func(a, b string) int { return strings.Compare(spoolKey(a), spoolKey(b)) })
			if i >= len(files) {
				i = len(files) - 1
			}
			cur, stableSize = spoolCursor{File: files[i]}, -1
		}
		if cur.File != "" {
			n, size, err := c.readSpool(cur, tb, device)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				c.mErrors.WithLabelValues("spool").Inc()
			}
			cur.Offset += n
			i := slices.Index(files, cur.File)
			switch {
			case i < 0 || !c.newerWithData(files[i+1:]):
				// Suricata still writes this file. An empty newer file is not a rotation: a
				// validation run (suricata -T) or a start that never wrote may have made it.
				stableSize = -1
			case stableSize != size:
				// Suricata has opened the next file; wait one poll for this one to stop growing.
				stableSize = size
			default:
				if cur.Offset < size { // a last line Suricata never finished (killed mid-write)
					c.mErrors.WithLabelValues("partial").Inc()
				}
				_ = os.Remove(filepath.Join(c.opts.AlertDir, cur.File))
				// Empty files between this one and the next with data are strays: skip them too.
				next := i + 1
				for next+1 < len(files) && c.size(files[next]) == 0 {
					_ = os.Remove(filepath.Join(c.opts.AlertDir, files[next]))
					next++
				}
				cur, stableSize = spoolCursor{File: files[next]}, -1
				continue
			}
		}
		if cur != saved {
			c.saveCursor(cur)
			saved = cur
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (c *Consumer) size(name string) int64 {
	fi, err := os.Stat(filepath.Join(c.opts.AlertDir, name))
	if err != nil {
		return 0
	}
	return fi.Size()
}

// newerWithData reports whether any of the files has data: Suricata only writes to the file it
// opened last, so the current file is complete.
func (c *Consumer) newerWithData(files []string) bool {
	for _, n := range files {
		if fi, err := os.Stat(filepath.Join(c.opts.AlertDir, n)); err == nil && fi.Size() > 0 {
			return true
		}
	}
	return false
}

// readSpool handles the complete lines of one file after the cursor. It returns the bytes it
// consumed (a trailing partial line waits for the next poll) and the file size.
func (c *Consumer) readSpool(cur spoolCursor, tb *tables, device string) (int64, int64, error) {
	f, err := os.Open(filepath.Join(c.opts.AlertDir, cur.File))
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return 0, 0, err
	}
	if fi.Size() < cur.Offset { // truncated by someone else: start over
		cur.Offset = 0
	}
	if _, err := f.Seek(cur.Offset, io.SeekStart); err != nil {
		return 0, fi.Size(), err
	}
	var consumed int64
	buf := make([]byte, 256<<10)
	var pending []byte
	for {
		k, rerr := f.Read(buf)
		pending = append(pending, buf[:k]...)
		for {
			nl := bytes.IndexByte(pending, '\n')
			if nl < 0 {
				break
			}
			line := pending[:nl]
			consumed += int64(nl + 1)
			pending = pending[nl+1:]
			switch {
			case len(line) > c.opts.MaxLine:
				c.mErrors.WithLabelValues("too_long").Inc()
			case len(bytes.TrimSpace(line)) > 0:
				c.handle(line, tb, device)
			}
		}
		if len(pending) > c.opts.MaxLine { // a line that never ends: skip what is there
			c.mErrors.WithLabelValues("too_long").Inc()
			consumed += int64(len(pending))
			pending = nil
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				rerr = nil
			}
			return consumed, fi.Size(), rerr
		}
	}
}

// trimSpool bounds the spool: while the files not yet read exceed SpoolMaxBytes, the oldest of
// them are deleted (counted as spool_dropped). The newest file, which Suricata writes, stays.
func (c *Consumer) trimSpool(files []string, current string) {
	var total int64
	sizes := make([]int64, len(files))
	for i, n := range files {
		if fi, err := os.Stat(filepath.Join(c.opts.AlertDir, n)); err == nil {
			sizes[i] = fi.Size()
			if strings.Compare(spoolKey(n), spoolKey(current)) >= 0 {
				total += fi.Size()
			}
		}
	}
	for i := 0; i < len(files)-1 && total > c.opts.SpoolMaxBytes; i++ {
		if spoolKey(files[i]) < spoolKey(current) {
			continue
		}
		if err := os.Remove(filepath.Join(c.opts.AlertDir, files[i])); err == nil {
			total -= sizes[i]
			c.mErrors.WithLabelValues("spool_dropped").Inc()
			c.log.Warn("alert spool over its limit: oldest unread file dropped", "file", files[i])
		}
	}
}
