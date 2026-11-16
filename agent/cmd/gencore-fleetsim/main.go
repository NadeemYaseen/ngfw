// Command gencore-fleetsim simulates a fleet of appliances against Gencore Central (CEN-10). Each
// simulated device enrols with the real agent client, heartbeats, applies configuration pushes
// (in memory) and optionally streams flow records through the ingest gateway. It reports
// enrolment time, heartbeat latency, group push time and telemetry throughput.
//
//	gencore-fleetsim -api http://127.0.0.1:8080 -device-url https://127.0.0.1:8443 -token gct_… -devices 200
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gencore/ngfw/agent/internal/central"
	"github.com/gencore/ngfw/agent/internal/deviceid"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/enroll"
)

type opts struct {
	api, deviceURL, token string
	devices, concurrency  int
	heartbeat             time.Duration
	flowsPerSec           int
	duration              time.Duration
	push                  bool
	dir                   string
}

// memApplier stands in for the appliance config store.
type memApplier struct {
	mu      sync.Mutex
	hash    string
	pending uint64
	n       uint64
}

func (m *memApplier) RunningContentHash() string { m.mu.Lock(); defer m.mu.Unlock(); return m.hash }

func (m *memApplier) Apply(_ context.Context, doc *appconfig.Config, _, _ string) (uint64, error) {
	h, err := appconfig.ContentHash(doc)
	if err != nil {
		return 0, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.n++
	m.hash, m.pending = h, m.n
	return m.n, nil
}

func (m *memApplier) Confirm(n uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pending != n {
		return errors.New("not pending")
	}
	m.pending = 0
	return nil
}

type stats struct {
	mu        sync.Mutex
	heartbeat []time.Duration
	errors    atomic.Int64
	rows      atomic.Int64
}

func (s *stats) addHB(d time.Duration) {
	s.mu.Lock()
	s.heartbeat = append(s.heartbeat, d)
	s.mu.Unlock()
}

func percentile(ds []time.Duration, p float64) time.Duration {
	if len(ds) == 0 {
		return 0
	}
	c := append([]time.Duration(nil), ds...)
	sort.Slice(c, func(i, j int) bool { return c[i] < c[j] })
	return c[int(float64(len(c)-1)*p)]
}

func apiCall(o opts, method, path, body string, out any) (int, error) {
	req, _ := http.NewRequest(method, o.api+path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+o.token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if out != nil {
		_ = json.Unmarshal(b, out)
	}
	if resp.StatusCode/100 != 2 {
		return resp.StatusCode, fmt.Errorf("%s %s: %d %s", method, path, resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return resp.StatusCode, nil
}

func main() {
	var o opts
	flag.StringVar(&o.api, "api", "http://127.0.0.1:8080", "Central operator API")
	flag.StringVar(&o.deviceURL, "device-url", "https://127.0.0.1:8443", "Central device listener")
	flag.StringVar(&o.token, "token", os.Getenv("GENCORE_FLEETSIM_TOKEN"), "admin API token (gct_…)")
	flag.IntVar(&o.devices, "devices", 100, "simulated devices")
	flag.IntVar(&o.concurrency, "concurrency", 32, "parallel enrolments")
	flag.DurationVar(&o.heartbeat, "heartbeat", 5*time.Second, "heartbeat interval (agents use Central's 60 s; shorter here)")
	flag.IntVar(&o.flowsPerSec, "flows-per-sec", 0, "flow rows per second per device through the ingest gateway (0 = off)")
	flag.DurationVar(&o.duration, "duration", 30*time.Second, "how long to run after enrolment")
	flag.BoolVar(&o.push, "push", true, "deploy a config to all simulated devices and measure push time")
	flag.StringVar(&o.dir, "dir", "", "state directory (default: a temp dir)")
	flag.Parse()
	if o.token == "" {
		fmt.Fprintln(os.Stderr, "-token is required")
		os.Exit(2)
	}
	if err := run(o); err != nil {
		fmt.Fprintln(os.Stderr, "fleetsim:", err)
		os.Exit(1)
	}
}

type device struct {
	id      string
	client  *central.Client
	applier *memApplier
}

func run(o opts) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	quiet := slog.New(slog.DiscardHandler)
	if o.dir == "" {
		d, err := os.MkdirTemp("", "fleetsim-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(d)
		o.dir = d
	}
	var ca struct {
		Fingerprint string `json:"fingerprint"`
	}
	if _, err := apiCall(o, "GET", "/api/v1/ca", "", &ca); err != nil {
		return err
	}
	var group struct{ ID string }
	name := fmt.Sprintf("fleetsim-%d", time.Now().Unix())
	if _, err := apiCall(o, "POST", "/api/v1/groups", `{"name":"`+name+`"}`, &group); err != nil {
		return err
	}
	var tok struct{ Secret string }
	if _, err := apiCall(o, "POST", "/api/v1/enrollment-tokens", fmt.Sprintf(`{"name":"%s","group_id":"%s","ttl_hours":1,"max_uses":%d,"auto_approve":true}`, name, group.ID, o.devices), &tok); err != nil {
		return err
	}

	// Enrol.
	start := time.Now()
	devs := make([]*device, o.devices)
	sem := make(chan struct{}, o.concurrency)
	var wg sync.WaitGroup
	var enrollErr atomic.Value
	for i := range devs {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			dir := fmt.Sprintf("%s/d%05d", o.dir, i)
			id := deviceid.New()
			err := central.Enroll(ctx, central.EnrollOptions{DataDir: dir, URL: o.deviceURL, Token: tok.Secret, CAFingerprint: ca.Fingerprint,
				DeviceID: id, Name: fmt.Sprintf("%s-%05d", name, i), Version: "fleetsim", Logger: quiet})
			if err != nil {
				enrollErr.Store(err)
				return
			}
			c, err := central.Open(dir, quiet)
			if err != nil {
				enrollErr.Store(err)
				return
			}
			d := &device{id: id, client: c, applier: &memApplier{}}
			c.SetApplier(d.applier)
			devs[i] = d
		}(i)
	}
	wg.Wait()
	if err, ok := enrollErr.Load().(error); ok {
		return fmt.Errorf("enrolment: %w", err)
	}
	enrolled := time.Since(start)
	fmt.Printf("enrolled %d devices in %s (%.1f/s)\n", o.devices, enrolled.Round(time.Millisecond), float64(o.devices)/enrolled.Seconds())

	// Heartbeats and telemetry.
	st := &stats{}
	runCtx, stop := context.WithTimeout(ctx, o.duration)
	defer stop()
	for _, d := range devs {
		wg.Add(1)
		go func(d *device) {
			defer wg.Done()
			t := time.NewTicker(o.heartbeat)
			defer t.Stop()
			for {
				t0 := time.Now()
				reply, err := d.client.Heartbeat(runCtx, enroll.Heartbeat{AgentVersion: "fleetsim", Healthy: true, RunningHash: d.applier.RunningContentHash(), AppliedVersion: d.client.AppliedVersion()})
				if err == nil {
					st.addHB(time.Since(t0))
					if err := d.client.Sync(runCtx, reply); err != nil && runCtx.Err() == nil {
						st.errors.Add(1)
					}
				} else if runCtx.Err() == nil {
					st.errors.Add(1)
				}
				select {
				case <-runCtx.Done():
					return
				case <-t.C:
				}
			}
		}(d)
		if o.flowsPerSec > 0 {
			wg.Add(1)
			go func(d *device) {
				defer wg.Done()
				sink := d.client.TelemetrySink()
				t := time.NewTicker(time.Second)
				defer t.Stop()
				for {
					select {
					case <-runCtx.Done():
						return
					case <-t.C:
					}
					var b strings.Builder
					now := time.Now().UTC().Format("2006-01-02 15:04:05.000")
					for i := 0; i < o.flowsPerSec; i++ {
						fmt.Fprintf(&b, `{"ts":"%s","flow_start":"%s","flow_end":"%s","direction":"fwd","ip_version":4,"proto":6,"src_addr":"::ffff:10.0.%d.%d","dst_addr":"::ffff:1.1.1.1","src_port":%d,"dst_port":443,"nat_src_addr":"::","nat_dst_addr":"::","packets":10,"bytes":1500,"verdict":"allow","exporter":"fleetsim"}`+"\n",
							now, now, now, i/250, i%250, 10000+i)
					}
					if err := sink.Write(runCtx, "flows", []byte(b.String()), o.flowsPerSec); err != nil {
						if runCtx.Err() == nil {
							st.errors.Add(1)
						}
						continue
					}
					st.rows.Add(int64(o.flowsPerSec))
				}
			}(d)
		}
	}

	// Push: a template for the group, deployed to every device; wait until all applied.
	if o.push {
		b, _ := json.Marshal(appconfig.Factory())
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		m["system"].(map[string]any)["hostname"] = "sim"
		m["system"].(map[string]any)["domain"] = "${site}.example.com"
		doc, _ := json.Marshal(m)
		var tpl struct{ ID string }
		if _, err := apiCall(o, "POST", "/api/v1/templates", `{"name":"`+name+`","document":`+string(doc)+`,"defaults":{"site":"sim"}}`, &tpl); err != nil {
			return err
		}
		if _, err := apiCall(o, "PUT", "/api/v1/groups/"+group.ID+"/config", `{"template_id":"`+tpl.ID+`","package_id":null,"variables":{}}`, nil); err != nil {
			return err
		}
		t0 := time.Now()
		var results []struct{ Error string }
		if _, err := apiCall(o, "POST", "/api/v1/groups/"+group.ID+"/config/deploy", `{"message":"fleetsim push"}`, &results); err != nil {
			return err
		}
		deployed := time.Since(t0)
		failed := 0
		for _, r := range results {
			if r.Error != "" {
				failed++
			}
		}
		fmt.Printf("group deploy compiled and stored %d versions in %s (%d failed)\n", len(results), deployed.Round(time.Millisecond), failed)
		var applied time.Duration
		for runCtx.Err() == nil {
			var list []struct {
				Config struct{ Status string } `json:"config"`
			}
			if _, err := apiCall(o, "GET", "/api/v1/devices?group_id="+group.ID, "", &list); err == nil {
				n := 0
				for _, d := range list {
					if d.Config.Status == "applied" {
						n++
					}
				}
				if n == len(list) && n == o.devices {
					applied = time.Since(t0)
					break
				}
			}
			time.Sleep(500 * time.Millisecond)
		}
		if applied > 0 {
			fmt.Printf("push applied and confirmed on all %d devices in %s (heartbeat %s)\n", o.devices, applied.Round(time.Millisecond), o.heartbeat)
		} else {
			fmt.Printf("push did not complete on all devices within %s\n", o.duration)
		}
	}
	wg.Wait()
	st.mu.Lock()
	hb := st.heartbeat
	st.mu.Unlock()
	fmt.Printf("heartbeats: %d, p50 %s, p99 %s, errors %d\n", len(hb), percentile(hb, 0.5).Round(time.Microsecond*10), percentile(hb, 0.99).Round(time.Microsecond*10), st.errors.Load())
	if o.flowsPerSec > 0 {
		fmt.Printf("telemetry: %d flow rows through the gateway (%.0f rows/s)\n", st.rows.Load(), float64(st.rows.Load())/o.duration.Seconds())
	}
	return nil
}
