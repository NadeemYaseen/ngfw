// Package support builds the support bundle (OS-08): a tar.gz with everything an engineer needs
// to diagnose an appliance, redacted so it can leave the site. Every item is collected
// best-effort; failures are recorded in manifest.json instead of aborting the bundle.
//
// Redaction rules: configuration documents have every secret-bearing field replaced unless it is
// a secret:// reference (references carry no value); engine files have password lines rewritten;
// the strongSwan file (PSKs) and the secret store are never included.
package support

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime/pprof"
	"sort"
	"strings"
	"time"
)

// Redacted replaces secret values.
const Redacted = "<redacted>"

// Runner executes diagnostic commands (render.ExecRunner satisfies it).
type Runner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// Item is one file of the bundle produced by a collector.
type Item struct {
	Name string
	Data func(ctx context.Context) ([]byte, error)
}

// JSONItem wraps a value producer as an indented JSON file.
func JSONItem(name string, f func(ctx context.Context) (any, error)) Item {
	return Item{Name: name, Data: func(ctx context.Context) ([]byte, error) {
		v, err := f(ctx)
		if err != nil {
			return nil, err
		}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false) // keep <redacted> readable
		enc.SetIndent("", "  ")
		err = enc.Encode(v)
		return buf.Bytes(), err
	}}
}

// FileItem reads a file, optionally transforming it (redaction).
func FileItem(name, path string, transform func([]byte) []byte) Item {
	return Item{Name: name, Data: func(context.Context) ([]byte, error) {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if transform != nil {
			b = transform(b)
		}
		return b, nil
	}}
}

// CommandItem runs a diagnostic command (no shell) and stores its output.
func CommandItem(name string, run Runner, cmd string, args ...string) Item {
	return Item{Name: name, Data: func(ctx context.Context) ([]byte, error) {
		cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		out, err := run.Run(cctx, cmd, args...)
		if err != nil {
			return out, fmt.Errorf("%s: %w", cmd, err)
		}
		return out, nil
	}}
}

// Manifest describes the bundle.
type Manifest struct {
	CreatedAt time.Time         `json:"created_at"`
	Hostname  string            `json:"hostname"`
	DeviceID  string            `json:"device_id"`
	Version   string            `json:"agent_version"`
	Files     []string          `json:"files"`
	Errors    map[string]string `json:"errors,omitempty"`
	Redaction string            `json:"redaction"`
}

// Options configures Write.
type Options struct {
	Hostname, DeviceID, Version string
	Items                       []Item
	Now                         func() time.Time
	// MaxItemBytes caps one file (default 16 MiB); larger output is truncated with a marker.
	MaxItemBytes int
}

// Write streams the bundle as tar.gz to w and returns its manifest.
func Write(ctx context.Context, w io.Writer, opts Options) (Manifest, error) {
	now := time.Now
	if opts.Now != nil {
		now = opts.Now
	}
	maxBytes := opts.MaxItemBytes
	if maxBytes <= 0 {
		maxBytes = 16 << 20
	}
	created := now().UTC()
	root := fmt.Sprintf("gencore-support-%s-%s", sanitize(opts.Hostname), created.Format("20060102-150405"))
	m := Manifest{CreatedAt: created, Hostname: opts.Hostname, DeviceID: opts.DeviceID, Version: opts.Version, Errors: map[string]string{},
		Redaction: "secret-bearing configuration fields and engine password lines replaced with " + Redacted + "; secret store and strongSwan secrets excluded"}
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	add := func(name string, data []byte) error {
		hdr := &tar.Header{Name: root + "/" + name, Mode: 0o644, Size: int64(len(data)), ModTime: created, Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}
	for _, it := range opts.Items {
		if ctx.Err() != nil {
			return m, ctx.Err()
		}
		data, err := it.Data(ctx)
		if err != nil {
			m.Errors[it.Name] = err.Error()
			if len(data) == 0 {
				continue
			}
		}
		if len(data) > maxBytes {
			data = append(data[:maxBytes:maxBytes], []byte("\n[truncated by support bundle]\n")...)
		}
		if err := add(it.Name, data); err != nil {
			return m, err
		}
		m.Files = append(m.Files, it.Name)
	}
	sort.Strings(m.Files)
	if len(m.Errors) == 0 {
		m.Errors = nil
	}
	mb, _ := json.MarshalIndent(m, "", "  ")
	if err := add("manifest.json", append(mb, '\n')); err != nil {
		return m, err
	}
	if err := tw.Close(); err != nil {
		return m, err
	}
	return m, gz.Close()
}

var reUnsafe = regexp.MustCompile(`[^A-Za-z0-9._-]`)

func sanitize(s string) string {
	if s == "" {
		return "appliance"
	}
	return reUnsafe.ReplaceAllString(s, "_")
}

// secretKeys are JSON keys whose string values are secrets unless they are secret:// references.
var secretKeys = map[string]bool{
	"password": true, "password_hash": true, "psk": true, "private_key": true, "preshared_key": true,
	"secret": true, "token": true, "api_key": true, "community": true, "key": true,
}

// RedactJSON walks a decoded JSON value and replaces secret values in place.
func RedactJSON(v any) any {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if s, ok := val.(string); ok && secretKeys[strings.ToLower(k)] && s != "" && !strings.HasPrefix(s, "secret://") {
				x[k] = Redacted
				continue
			}
			x[k] = RedactJSON(val)
		}
		return x
	case []any:
		for i := range x {
			x[i] = RedactJSON(x[i])
		}
		return x
	default:
		return v
	}
}

// RedactDocument marshals doc to JSON and redacts it.
func RedactDocument(doc any) (any, error) {
	b, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	return RedactJSON(v), nil
}

var rePasswordLine = regexp.MustCompile(`(?m)^(\s*(?:neighbor\s+\S+\s+)?password\s+)\S.*$`)

// RedactFRR hides neighbor/MD5 passwords in frr.conf.
func RedactFRR(b []byte) []byte { return rePasswordLine.ReplaceAll(b, []byte("${1}"+Redacted)) }

// EngineFiles lists the engine configs included (never the strongSwan secrets file).
func EngineFiles(root string) []Item {
	return []Item{
		FileItem("engines/frr.conf", filepath.Join(root, "etc/frr/frr.conf"), RedactFRR),
		FileItem("engines/kea-dhcp4.conf", filepath.Join(root, "etc/kea/kea-dhcp4.conf"), nil),
		FileItem("engines/kea-dhcp6.conf", filepath.Join(root, "etc/kea/kea-dhcp6.conf"), nil),
		FileItem("engines/unbound.conf", filepath.Join(root, "etc/unbound/unbound.conf"), nil),
	}
}

// SystemFiles lists host facts that are safe to share.
func SystemFiles() []Item {
	return []Item{
		FileItem("system/os-release", "/etc/os-release", nil),
		FileItem("system/proc-version", "/proc/version", nil),
		FileItem("system/meminfo", "/proc/meminfo", nil),
		FileItem("system/loadavg", "/proc/loadavg", nil),
		FileItem("system/uptime", "/proc/uptime", nil),
		FileItem("system/cmdline", "/proc/cmdline", nil),
	}
}

// AgentRuntime is the agent's own heap profile and goroutine stacks (pprof formats: `go tool
// pprof agent/heap.pprof`), for memory growth and stuck work. They hold code locations and
// allocation sizes, no configuration or traffic data.
func AgentRuntime() []Item {
	return []Item{
		{Name: "agent/heap.pprof", Data: func(context.Context) ([]byte, error) {
			var b bytes.Buffer
			err := pprof.Lookup("heap").WriteTo(&b, 0)
			return b.Bytes(), err
		}},
		{Name: "agent/goroutines.txt", Data: func(context.Context) ([]byte, error) {
			var b bytes.Buffer
			err := pprof.Lookup("goroutine").WriteTo(&b, 1)
			return b.Bytes(), err
		}},
	}
}

// Commands lists diagnostic commands (missing tools are recorded as errors, not fatal).
func Commands(run Runner) []Item {
	return []Item{
		CommandItem("logs/gencore-agent.log", run, "journalctl", "-u", "gencore-agent", "-n", "5000", "--no-pager", "-o", "short-iso"),
		CommandItem("logs/engines.log", run, "journalctl", "-u", "frr", "-u", "kea-dhcp4-server", "-u", "kea-dhcp6-server", "-u", "unbound", "-u", "strongswan", "-u", "suricata", "-u", "snmpd", "-n", "5000", "--no-pager", "-o", "short-iso"),
		CommandItem("vpp/show-version.txt", run, "vppctl", "show", "version", "verbose"),
		CommandItem("vpp/show-interface.txt", run, "vppctl", "show", "interface"),
		CommandItem("vpp/show-hardware.txt", run, "vppctl", "show", "hardware-interfaces"),
		CommandItem("vpp/show-errors.txt", run, "vppctl", "show", "errors"),
		CommandItem("vpp/show-runtime.txt", run, "vppctl", "show", "runtime"),
		CommandItem("vpp/show-buffers.txt", run, "vppctl", "show", "buffers"),
		CommandItem("system/df.txt", run, "df", "-h"),
		CommandItem("system/ip-addr.txt", run, "ip", "-br", "addr"),
		// The data-plane namespace filter with its counters (ADR-0068), and what listens there.
		CommandItem("dataplane/nft-ruleset.txt", run, "ip", "netns", "exec", "dataplane", "nft", "list", "ruleset"),
		// The host's management filter (ADR-0070) and what listens on the host.
		CommandItem("system/nft-ruleset.txt", run, "nft", "list", "ruleset"),
		CommandItem("system/listeners.txt", run, "ss", "-lntupH"),
		CommandItem("dataplane/listeners.txt", run, "ip", "netns", "exec", "dataplane", "ss", "-lntupH"),
		CommandItem("logs/gencore-dp-filter.log", run, "journalctl", "-u", "gencore-dp-filter", "-n", "200", "--no-pager", "-o", "short-iso"),
	}
}
