package capture

import (
	"context"
	"crypto/ecdh"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

// capd's limits (ADR-0060 §5).
const (
	SegmentMaxBytes   = 64 << 20
	SegmentMaxAge     = 5 * time.Minute
	pollBusy          = time.Millisecond
	pollIdle          = 50 * time.Millisecond
	drainChunk        = 4 << 20 // bytes per ring per pass, so one busy ring does not starve the rest
	housekeepingEvery = time.Minute
	statusEvery       = 5 * time.Second
	reattachEvery     = time.Second
	DefaultDiskPct    = 20
	DefaultDays       = 7
)

// Files in the capture directory besides the day directories.
const (
	ConfigFile = "capd.json"   // written by the agent
	StatusFile = "status.json" // written by capd
)

// ProfileConfig is what capd needs of a capture profile.
type ProfileConfig struct {
	Name        string `json:"name"`
	MaxMBPerDay int    `json:"max_mb_per_day,omitempty"` // 0: no daily limit
}

// Config is capd.json: the agent writes it when the configuration or the interfaces change.
type Config struct {
	Profiles    map[string]ProfileConfig `json:"profiles"`   // by profile index
	Interfaces  map[string]string        `json:"interfaces"` // sw_if_index → name
	Days        int                      `json:"captures_days"`
	DiskPercent int                      `json:"disk_percent"`
	// EncryptTo is the agent's X25519 public key (base64) when security.capture_encrypt is on:
	// new segments are encrypted to it (SEC-05, ADR-0124). capd holds no key that decrypts.
	EncryptTo string `json:"encrypt_to,omitempty"`
}

// WriteConfig writes capd.json atomically; it returns whether it changed.
func WriteConfig(dir string, c Config) (bool, error) {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return false, err
	}
	p := filepath.Join(dir, ConfigFile)
	if old, err := os.ReadFile(p); err == nil && string(old) == string(b) {
		return false, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return false, err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return false, err
	}
	return true, os.Rename(tmp, p)
}

// Status is status.json.
type Status struct {
	Updated     time.Time         `json:"updated"`
	Attached    bool              `json:"attached"`
	Generation  uint64            `json:"generation,omitempty"`
	Rings       int               `json:"rings"`
	Packets     uint64            `json:"packets"`      // written since capd started
	Bytes       uint64            `json:"bytes"`        // pcapng bytes written since capd started
	OverBudget  uint64            `json:"over_budget"`  // packets dropped: a profile's daily limit
	RingDropped uint64            `json:"ring_dropped"` // records gdpi could not put in a ring (capd too slow)
	Segments    int               `json:"segments"`     // on disk
	DiskBytes   int64             `json:"disk_bytes"`   // used by segments
	DiskLimit   int64             `json:"disk_limit"`   // disk_percent of the filesystem
	Removed     uint64            `json:"removed"`      // segments retention removed since capd started
	TodayMB     map[string]uint64 `json:"today_mb"`     // by profile name
	Encrypting  bool              `json:"encrypting"`   // new segments are encrypted (capd.json encrypt_to)
	// NotEncrypted counts packets dropped because encryption is on and encrypt_to is unusable
	// (capd does not fall back to plaintext).
	NotEncrypted uint64 `json:"not_encrypted,omitempty"`
	Error        string `json:"error,omitempty"`
}

// ReadStatus reads status.json.
func ReadStatus(dir string) (*Status, error) {
	b, err := os.ReadFile(filepath.Join(dir, StatusFile))
	if err != nil {
		return nil, err
	}
	var s Status
	return &s, json.Unmarshal(b, &s)
}

// Capd drains gdpi's rings into segments.
type Capd struct {
	Dir     string
	ShmPath string
	Logger  *slog.Logger
	Now     func() time.Time

	cfg    Config
	cfgMod time.Time
	to     *ecdh.PublicKey // from cfg.EncryptTo
	toErr  error
	rings  *Rings
	seg    *segWriter
	st     Status
	day    string
	today  map[uint8]uint64 // stored bytes by profile index, this UTC day
	statfs func(string) (total int64, err error)
}

func (c *Capd) defaults() {
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.ShmPath == "" {
		c.ShmPath = ShmPath
	}
	if c.Dir == "" {
		c.Dir = DefaultDir
	}
	if c.statfs == nil {
		c.statfs = fsSize
	}
}

func fsSize(dir string) (int64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return int64(st.Blocks) * st.Bsize, nil
}

// Run drains until ctx ends, then closes the open segment.
func (c *Capd) Run(ctx context.Context) error {
	c.defaults()
	if err := os.MkdirAll(c.Dir, 0o700); err != nil {
		return err
	}
	c.loadConfig()
	c.recover()
	c.countToday()
	c.housekeeping()
	var lastHouse, lastStatus, lastAttach time.Time
	wait := pollIdle
	for {
		select {
		case <-ctx.Done():
			c.closeSegment()
			if c.rings != nil {
				c.rings.Close()
			}
			c.st.Attached = false
			c.writeStatus()
			return nil
		case <-time.After(wait):
		}
		now := c.Now()
		if now.Sub(lastAttach) >= reattachEvery {
			lastAttach = now
			c.loadConfig()
			c.attach()
		}
		n := c.pass(now)
		if n > 0 {
			wait = pollBusy
		} else {
			wait = min(wait*2, pollIdle)
		}
		if c.seg != nil && (c.seg.off >= SegmentMaxBytes || now.Sub(c.seg.start) >= SegmentMaxAge) {
			c.closeSegment()
		}
		if now.Sub(lastHouse) >= housekeepingEvery {
			lastHouse = now
			c.housekeeping()
		}
		if now.Sub(lastStatus) >= statusEvery {
			lastStatus = now
			c.writeStatus()
		}
	}
}

func (c *Capd) loadConfig() {
	p := filepath.Join(c.Dir, ConfigFile)
	fi, err := os.Stat(p)
	if err != nil || fi.ModTime().Equal(c.cfgMod) {
		return
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return
	}
	var cfg Config
	if err := json.Unmarshal(b, &cfg); err != nil {
		c.Logger.Warn("capd.json not read", "err", err)
		return
	}
	c.cfg, c.cfgMod = cfg, fi.ModTime()
	c.to, c.toErr = nil, nil
	if cfg.EncryptTo != "" {
		if c.to, c.toErr = ParsePublic(cfg.EncryptTo); c.toErr != nil {
			c.Logger.Error("capture encryption is on but its key is unusable: packets are dropped, not stored in the clear", "err", c.toErr)
		}
	}
	c.st.Encrypting = cfg.EncryptTo != ""
	// A segment keeps the form it was opened in; the next one follows the new setting.
	if c.seg != nil && (c.seg.enc != nil) != (c.to != nil) {
		c.closeSegment()
	}
}

func (c *Capd) attach() {
	if c.rings != nil && !c.rings.Stale(c.ShmPath) {
		return
	}
	if c.rings != nil {
		c.Logger.Info("capture rings gone or remade; re-attaching", "generation", c.rings.Generation)
		c.rings.Close()
		c.rings = nil
		c.st.Attached, c.st.Rings = false, 0
	}
	r, err := OpenRings(c.ShmPath)
	if err != nil {
		if !errors.Is(err, ErrNoRings) {
			c.st.Error = err.Error()
		}
		return
	}
	c.rings = r
	c.st.Attached, c.st.Generation, c.st.Rings, c.st.Error = true, r.Generation, r.N(), ""
	c.Logger.Info("attached to the capture rings", "rings", r.N(), "generation", r.Generation)
}

func (c *Capd) ifName(sw uint32) string {
	if n := c.cfg.Interfaces[strconv.FormatUint(uint64(sw), 10)]; n != "" {
		return n
	}
	return fmt.Sprintf("if%d", sw)
}

func (c *Capd) profile(i uint8) ProfileConfig {
	return c.cfg.Profiles[strconv.Itoa(int(i))]
}

// pass drains every ring once; it returns the records read.
func (c *Capd) pass(now time.Time) int {
	if c.rings == nil {
		return 0
	}
	if d := now.UTC().Format("2006-01-02"); d != c.day {
		c.day, c.today = d, map[uint8]uint64{}
		c.closeSegment() // a segment stays within its day's directory
	}
	total := 0
	var dropped uint64
	for i := 0; i < c.rings.N(); i++ {
		total += c.rings.Drain(i, drainChunk, func(r *Record) {
			limit := uint64(c.profile(r.Profile).MaxMBPerDay) << 20
			if limit > 0 && c.today[r.Profile]+uint64(r.Caplen) > limit {
				c.st.OverBudget++
				return
			}
			if c.toErr != nil {
				c.st.NotEncrypted++
				c.st.Error = "capture encryption: " + c.toErr.Error()
				return
			}
			if c.seg == nil {
				s, err := openSegment(c.Dir, now, c.ifName, func(i uint8) string { return c.profile(i).Name }, c.to)
				if err != nil {
					c.st.Error = err.Error()
					c.st.OverBudget++ // not written
					return
				}
				c.seg = s
			}
			c.st.Bytes += uint64(c.seg.write(r))
			c.st.Packets++
			c.today[r.Profile] += uint64(r.Caplen)
		})
		dropped += c.rings.Dropped(i)
	}
	c.st.RingDropped = dropped
	if total > 0 && c.seg != nil {
		if err := c.seg.flush(); err != nil {
			c.st.Error = err.Error()
		}
	}
	return total
}

func (c *Capd) closeSegment() {
	if c.seg == nil {
		return
	}
	if err := c.seg.close(c.Now()); err != nil {
		c.Logger.Warn("capture segment not closed cleanly", "segment", c.seg.base, "err", err)
	}
	c.seg = nil
}

// recover closes segments a crash left open: their summary from the index.
func (c *Capd) recover() {
	bases, err := segments(c.Dir)
	if err != nil {
		c.Logger.Warn("capture directory not read", "err", err)
		return
	}
	for _, b := range bases {
		if _, err := os.Stat(b + ".sum.json"); err == nil {
			continue
		}
		sum, err := summarize(b)
		if err == nil {
			err = writeSummary(b, sum)
		}
		if err != nil {
			c.Logger.Warn("capture segment not recovered", "segment", b, "err", err)
		}
	}
}

// countToday sums what each profile stored today, so a restart keeps the daily limits.
func (c *Capd) countToday() {
	c.day, c.today = c.Now().UTC().Format("2006-01-02"), map[uint8]uint64{}
	bases, _ := segments(filepath.Join(c.Dir))
	s := NewStore(c.Dir)
	for _, b := range bases {
		if filepath.Base(filepath.Dir(b)) != c.day {
			continue
		}
		if sum, _, err := s.summary(b); err == nil {
			for _, x := range sum.Sessions {
				c.today[x.Profile] += x.Stored
			}
		}
	}
}

// housekeeping removes segments past the retention days and, oldest first, beyond the disk
// share.
func (c *Capd) housekeeping() {
	days := c.cfg.Days
	if days <= 0 {
		days = DefaultDays
	}
	pct := c.cfg.DiskPercent
	if pct <= 0 {
		pct = DefaultDiskPct
	}
	bases, err := segments(c.Dir)
	if err != nil {
		c.st.Error = err.Error()
		return
	}
	cutoff := c.Now().Add(-time.Duration(days) * 24 * time.Hour).UnixNano()
	type seg struct {
		base string
		size int64
	}
	var keep []seg
	var used int64
	for _, b := range bases {
		if c.seg != nil && b == c.seg.base {
			continue
		}
		var size int64
		for _, ext := range []string{".pcapng", ".idx", ".sum.json"} {
			if fi, err := os.Stat(b + ext); err == nil {
				size += fi.Size()
			}
		}
		// A segment is at most SegmentMaxAge long: it ended before the cutoff when it started
		// that much earlier.
		if baseStart(b)+int64(SegmentMaxAge) < cutoff {
			c.remove(b)
			continue
		}
		keep = append(keep, seg{b, size})
		used += size
	}
	total, err := c.statfs(c.Dir)
	if err != nil {
		c.st.Error = err.Error()
		return
	}
	limit := total * int64(pct) / 100
	for len(keep) > 0 && used > limit {
		c.remove(keep[0].base)
		used -= keep[0].size
		keep = keep[1:]
	}
	c.st.Segments, c.st.DiskBytes, c.st.DiskLimit = len(keep), used, limit
	if c.seg != nil {
		c.st.Segments++
		c.st.DiskBytes += c.seg.off
	}
}

func (c *Capd) remove(base string) {
	if err := removeSegment(base); err != nil {
		c.Logger.Warn("capture segment not removed", "segment", base, "err", err)
		return
	}
	c.st.Removed++
}

func (c *Capd) writeStatus() {
	c.st.Updated = c.Now().UTC()
	c.st.TodayMB = map[string]uint64{}
	for i, b := range c.today {
		name := c.profile(i).Name
		if name == "" {
			name = strconv.Itoa(int(i))
		}
		c.st.TodayMB[name] = b >> 20
	}
	b, err := json.Marshal(c.st)
	if err != nil {
		return
	}
	p := filepath.Join(c.Dir, StatusFile)
	if err := os.WriteFile(p+".tmp", b, 0o600); err == nil {
		_ = os.Rename(p+".tmp", p)
	}
}
