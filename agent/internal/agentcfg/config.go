// Package agentcfg loads the gencore-agent process configuration.
//
// Precedence (lowest to highest): built-in defaults, JSON config file, GENCORE_AGENT_* environment
// variables. This is the *process* configuration only; the appliance (network/policy) configuration
// lives in the transactional config store (AGT-02) under DataDir.
package agentcfg

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/gencore/ngfw/agent/internal/ctlsock"
	"net"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Duration is a time.Duration that (un)marshals as a Go duration string in JSON.
type Duration time.Duration

// UnmarshalJSON accepts "30s" style strings or integer nanoseconds.
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		v, err := time.ParseDuration(s)
		if err != nil {
			return fmt.Errorf("invalid duration %q: %w", s, err)
		}
		*d = Duration(v)
		return nil
	}
	var n int64
	if err := json.Unmarshal(b, &n); err != nil {
		return errors.New("duration must be a string like \"5s\" or integer nanoseconds")
	}
	*d = Duration(n)
	return nil
}

// MarshalJSON renders the duration as a string.
func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(time.Duration(d).String()) }

// Std returns the standard library duration.
func (d Duration) Std() time.Duration { return time.Duration(d) }

// VPP holds data-plane connection settings.
type VPP struct {
	APISocket    string   `json:"api_socket"`
	StatsSocket  string   `json:"stats_socket"`
	ReconnectMin Duration `json:"reconnect_min"`
	ReconnectMax Duration `json:"reconnect_max"`
}

// API holds the local management API settings (AGT-06). Appliance-level policy (allowed source
// prefixes, session lifetime, users) lives in the appliance configuration (system.api); these are
// process-level knobs.
type API struct {
	// Disabled turns the management API off (tests, headless builds).
	Disabled bool `json:"disabled"`
	// ListenAddr is the HTTPS listener (default ":443"; needs CAP_NET_BIND_SERVICE).
	ListenAddr string `json:"listen_addr"`
	// TLSCertFile/TLSKeyFile hold the PEM pair; empty = <data_dir>/tls/api.{crt,key}, generated
	// self-signed when missing.
	TLSCertFile string `json:"tls_cert_file"`
	TLSKeyFile  string `json:"tls_key_file"`
	// InsecureHTTP serves plaintext HTTP; only accepted for loopback listen addresses.
	InsecureHTTP bool `json:"insecure_http"`
	// HostFilter "off" turns off the filter of the host's own services (ADR-0070), for hosts
	// that run services the configuration cannot know; "" or "on" keeps it.
	HostFilter string `json:"host_filter"`
	// SSHPorts are the host's SSH ports the filter keeps open (the installer reads sshd's);
	// empty means 22. [0] means none.
	SSHPorts []int `json:"ssh_ports"`
	// SessionTTL is the default absolute session lifetime; system.api.session_ttl overrides it.
	SessionTTL Duration `json:"session_ttl"`
	// IdleTimeout ends sessions after inactivity (0 disables).
	IdleTimeout Duration `json:"idle_timeout"`
	// LockoutThreshold failed logins lock an account for LockoutDuration.
	LockoutThreshold int      `json:"lockout_threshold"`
	LockoutDuration  Duration `json:"lockout_duration"`
	// MaxBodyBytes bounds request bodies.
	MaxBodyBytes int64 `json:"max_body_bytes"`
}

// Telemetry holds the ClickHouse writer settings (AGT-05, ADR-0010). Retention is appliance
// configuration (telemetry.retention); these are process-level knobs.
type Telemetry struct {
	Disabled bool `json:"disabled"`
	// ClickHouseURL is the HTTP interface of the local or Central ClickHouse.
	ClickHouseURL string `json:"clickhouse_url"`
	Database      string `json:"database"`
	Username      string `json:"username"`
	// PasswordFile holds the ClickHouse password (0600); empty = no authentication.
	PasswordFile string `json:"password_file"`
	// FlushInterval / BatchRows / BatchBytes bound the in-memory batches.
	FlushInterval Duration `json:"flush_interval"`
	BatchRows     int      `json:"batch_rows"`
	BatchBytes    int      `json:"batch_bytes"`
	// DiskQuotaBytes bounds the spill buffer under <data_dir>/telemetry (0 disables spilling).
	DiskQuotaBytes int64 `json:"disk_quota_bytes"`
	// HealthInterval is the device_health sampling period.
	HealthInterval Duration `json:"health_interval"`
	// IPFIXListen is the UDP address of the embedded IPFIX collector ("" disables it).
	IPFIXListen string `json:"ipfix_listen"`
	// IPFIXPEN is the enterprise number of the Gencore IEs (0 = lab placeholder 0xFFFF).
	IPFIXPEN uint32 `json:"ipfix_pen"`
	// EVESocket is the unix socket Suricata's eve-log (filetype unix_stream) connects to
	// ("" disables the EVE consumer).
	EVESocket string `json:"eve_socket"`
	// Correlate runs the session correlation engine against this ClickHouse (TEL-06). Turn it
	// off when Central correlates for the appliance.
	Correlate bool `json:"correlate"`
	// ViaCentral sends telemetry through Central's ingest gateway over the device channel
	// (ADR-0020) once the appliance is enrolled; ClickHouse settings, correlation and the local
	// analytics API are then unused.
	ViaCentral bool `json:"via_central"`
	// GeoIPCountryFile and GeoIPASNFile are DB-IP Lite CSV files (optionally gzip) used to add
	// country and ASN to flow records (TEL-08); empty or missing files disable enrichment.
	GeoIPCountryFile string `json:"geoip_country_file"`
	GeoIPASNFile     string `json:"geoip_asn_file"`
}

// Renderers controls the engine renderer pipeline (AGT-04, ADR-0011).
type Renderers struct {
	// Enabled makes commits write engine configs and reload their units. Off by default so a
	// development agent never touches /etc; the GencoreOS image enables it.
	Enabled bool `json:"enabled"`
	// Root prefixes every written path (default "/").
	Root string `json:"root"`
	// Strict turns a missing validator binary into a commit error (default true).
	Strict bool `json:"strict"`
	// KeaHookDir overrides the Kea hook library directory (architecture-specific).
	KeaHookDir string `json:"kea_hook_dir"`
	// Privsep sends the engines' file writes and unit actions to gencore-privd instead of doing
	// them in the agent (OS-06 step B, ADR-0158). Off in this default; the installer turns it on
	// and runs the agent as PrivdUser (AGENT_PRIVSEP, B4, ADR-0165).
	Privsep bool `json:"privsep,omitempty"`
	// PrivdSocket is privd's socket (default /run/gencore/privd.sock).
	PrivdSocket string `json:"privd_socket,omitempty"`
	// PrivdUser is the only user privd serves (default gencore-agent, the agent's user from B4;
	// root for an agent that runs as root with privsep, as tools/lab/privsep-check.sh does).
	PrivdUser string `json:"privd_user,omitempty"`
}

// DataplanePort binds a logical interface to a NIC (ADR-0026 §2): Device names a VPP device
// created by startup.conf (default: the logical name), Host makes the agent create an af_packet
// interface on a kernel interface (VMs and the virtual lab).
type DataplanePort struct {
	Device string `json:"device,omitempty"`
	Host   string `json:"host,omitempty"`
	// Driver is how VPP takes a host port: af_packet (default; VMs, lab) or af_xdp (machines
	// without an IOMMU, such as cloud instances: ADR-0172).
	Driver string `json:"driver,omitempty"`
}

// Dataplane controls the VPP renderer (AGT-03, ADR-0026).
type Dataplane struct {
	// Enabled makes commits program VPP. Off by default so a development agent without VPP
	// can still commit; the GencoreOS image enables it.
	Enabled bool `json:"enabled"`
	// Ports maps logical interface names to NICs; hardware, so not in the configuration document.
	Ports map[string]DataplanePort `json:"ports"`
	// DriftInterval is how often VPP is compared with the configuration (default 60 s).
	DriftInterval Duration `json:"drift_interval"`
	// Netns is the network namespace of linux-cp and of the flow-export link (default dataplane).
	Netns string `json:"netns"`
	// NetnsPath is where the agent opens that namespace (default /run/netns/<netns>); set it when
	// VPP runs in a container whose /run/netns the agent sees elsewhere.
	NetnsPath string `json:"netns_path,omitempty"`
	// CharonSocket is strongSwan's VICI socket (default /run/charon.vici, ADR-0077).
	CharonSocket string `json:"charon_socket,omitempty"`
	// Flows exports VPP flowprobe records to the agent's IPFIX collector (ADR-0029).
	Flows DataplaneFlows `json:"flows"`
	// IPS is how gsteer reaches Suricata (ADR-0035, IDS-03).
	IPS DataplaneIPS `json:"ips"`
}

// DataplaneIPS selects gsteer's transport to Suricata. "tap" (default): a kernel TAP pair and
// af-packet. "memif": a shared-memory interface and Suricata's DPDK capture (net_memif), with a
// dedicated CPU per Suricata packet thread, each with its own memif queue (ADR-0099).
type DataplaneIPS struct {
	Transport string `json:"transport"`
	// WorkerCPUs are the CPUs of Suricata's packet threads, one thread and memif queue each
	// (memif; default the last two). As many as VPP has workers is the match: VPP sends on the
	// queue of the worker that owns the flow.
	WorkerCPUs []int `json:"worker_cpus,omitempty"`
	// ManagementCPU runs Suricata's management threads (memif; default 0).
	ManagementCPU int `json:"management_cpu,omitempty"`
}

// DataplaneFlows sets the flowprobe timers (design 06 §6; defaults are the Virtual tier).
type DataplaneFlows struct {
	Disabled bool     `json:"disabled"`
	Active   Duration `json:"active"`
	Passive  Duration `json:"passive"`
}

// Updates configures the updater (AGT-08, ADR-0022 §6). It runs when the device is enrolled in
// Central and the seed root exists.
type Updates struct {
	Disabled bool `json:"disabled"`
	// SeedRoot is the TUF root shipped in the image.
	SeedRoot string `json:"seed_root"`
	// RAUCCommand and RAUCSystemConf locate RAUC; OS bundles are refused when RAUC is absent.
	RAUCCommand    string `json:"rauc_command"`
	RAUCSystemConf string `json:"rauc_system_conf"`
	// Compatible overrides the compatible string read from RAUCSystemConf.
	Compatible string `json:"compatible"`
	// RebootCommand runs after an OS install when the rollout allows a reboot.
	RebootCommand []string `json:"reboot_command"`
}

// Config is the agent process configuration.
type Config struct {
	ListenAddr string    `json:"listen_addr"`
	DataDir    string    `json:"data_dir"`
	LogLevel   string    `json:"log_level"`
	LogFormat  string    `json:"log_format"`
	VPP        VPP       `json:"vpp"`
	API        API       `json:"api"`
	Telemetry  Telemetry `json:"telemetry"`
	Renderers  Renderers `json:"renderers"`
	Dataplane  Dataplane `json:"dataplane"`
	Updates    Updates   `json:"updates"`
	// KeyProtection is how the key-encryption key under <data_dir>/keys is kept (SEC-05,
	// ADR-0124): "" or "auto" (sealed to the TPM 2.0 when present, else a root-only file),
	// "tpm" (refuse to start without a TPM) or "file".
	KeyProtection string `json:"key_protection,omitempty"`
	// LicenseDevKeysFile names development licence-signing public keys (labs and tests;
	// DOC-04, ADR-0132 §7). Honoured only while no production key is compiled in or in a
	// development build.
	LicenseDevKeysFile string `json:"license_dev_keys_file,omitempty"`
}

var reNetns = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$`)

// Default returns the built-in defaults.
func Default() Config {
	return Config{
		ListenAddr: "127.0.0.1:9100",
		DataDir:    "/data/gencore",
		LogLevel:   "info",
		LogFormat:  "json",
		VPP: VPP{
			APISocket:    "/run/vpp/api.sock",
			StatsSocket:  "/run/vpp/stats.sock",
			ReconnectMin: Duration(500 * time.Millisecond),
			ReconnectMax: Duration(30 * time.Second),
		},
		API: API{
			ListenAddr:       ":443",
			SessionTTL:       Duration(12 * time.Hour),
			IdleTimeout:      Duration(30 * time.Minute),
			LockoutThreshold: 5,
			LockoutDuration:  Duration(15 * time.Minute),
			MaxBodyBytes:     4 << 20,
		},
		Telemetry: Telemetry{
			ClickHouseURL:    "http://127.0.0.1:8123",
			Database:         "gencore",
			FlushInterval:    Duration(2 * time.Second),
			BatchRows:        10000,
			BatchBytes:       4 << 20,
			DiskQuotaBytes:   512 << 20,
			HealthInterval:   Duration(10 * time.Second),
			IPFIXListen:      "127.0.0.1:4739",
			EVESocket:        "/run/gencore/suricata-eve.sock",
			GeoIPCountryFile: "/var/lib/gencore/geoip/dbip-country-lite.csv.gz",
			GeoIPASNFile:     "/var/lib/gencore/geoip/dbip-asn-lite.csv.gz",
			Correlate:        true,
		},
		Renderers: Renderers{Root: "/", Strict: true, PrivdSocket: "/run/gencore/privd.sock", PrivdUser: "gencore-agent"},
		Dataplane: Dataplane{DriftInterval: Duration(time.Minute), Netns: "dataplane", CharonSocket: ctlsock.Charon,
			Flows: DataplaneFlows{Active: Duration(time.Minute), Passive: Duration(5 * time.Minute)}},
		Updates: Updates{
			SeedRoot:       "/usr/share/gencore/tuf/root.json",
			RAUCCommand:    "rauc",
			RAUCSystemConf: "/etc/rauc/system.conf",
			RebootCommand:  []string{"systemctl", "reboot"},
		},
	}
}

// EnvPrefix is the prefix for environment overrides.
const EnvPrefix = "GENCORE_AGENT_"

// Load reads the config file at path (if path is empty or the file does not exist, defaults are
// used), applies environment overrides and validates the result.
func Load(path string) (Config, error) {
	cfg := Default()
	if path != "" {
		b, err := os.ReadFile(path)
		switch {
		case err == nil:
			dec := json.NewDecoder(bytes.NewReader(b))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&cfg); err != nil {
				return cfg, fmt.Errorf("parse %s: %w", path, err)
			}
		case errors.Is(err, os.ErrNotExist):
			// keep defaults
		default:
			return cfg, fmt.Errorf("read %s: %w", path, err)
		}
	}
	if err := cfg.applyEnv(os.LookupEnv); err != nil {
		return cfg, err
	}
	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func (c *Config) applyEnv(lookup func(string) (string, bool)) error {
	str := func(key string, dst *string) {
		if v, ok := lookup(EnvPrefix + key); ok {
			*dst = v
		}
	}
	dur := func(key string, dst *Duration) error {
		v, ok := lookup(EnvPrefix + key)
		if !ok {
			return nil
		}
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("%s%s: %w", EnvPrefix, key, err)
		}
		*dst = Duration(d)
		return nil
	}
	str("LISTEN_ADDR", &c.ListenAddr)
	str("DATA_DIR", &c.DataDir)
	str("LOG_LEVEL", &c.LogLevel)
	str("LOG_FORMAT", &c.LogFormat)
	str("KEY_PROTECTION", &c.KeyProtection)
	str("LICENSE_DEV_KEYS_FILE", &c.LicenseDevKeysFile)
	str("VPP_API_SOCKET", &c.VPP.APISocket)
	str("VPP_STATS_SOCKET", &c.VPP.StatsSocket)
	if err := dur("VPP_RECONNECT_MIN", &c.VPP.ReconnectMin); err != nil {
		return err
	}
	if err := dur("VPP_RECONNECT_MAX", &c.VPP.ReconnectMax); err != nil {
		return err
	}
	str("API_LISTEN_ADDR", &c.API.ListenAddr)
	str("API_TLS_CERT_FILE", &c.API.TLSCertFile)
	str("API_TLS_KEY_FILE", &c.API.TLSKeyFile)
	if v, ok := lookup(EnvPrefix + "API_INSECURE_HTTP"); ok {
		c.API.InsecureHTTP = v == "1" || strings.EqualFold(v, "true")
	}
	if v, ok := lookup(EnvPrefix + "API_DISABLED"); ok {
		c.API.Disabled = v == "1" || strings.EqualFold(v, "true")
	}
	if err := dur("API_SESSION_TTL", &c.API.SessionTTL); err != nil {
		return err
	}
	str("TELEMETRY_CLICKHOUSE_URL", &c.Telemetry.ClickHouseURL)
	str("TELEMETRY_DATABASE", &c.Telemetry.Database)
	str("TELEMETRY_USERNAME", &c.Telemetry.Username)
	str("TELEMETRY_PASSWORD_FILE", &c.Telemetry.PasswordFile)
	str("TELEMETRY_IPFIX_LISTEN", &c.Telemetry.IPFIXListen)
	str("TELEMETRY_EVE_SOCKET", &c.Telemetry.EVESocket)
	if v, ok := lookup(EnvPrefix + "RENDERERS_ENABLED"); ok {
		c.Renderers.Enabled = v == "1" || strings.EqualFold(v, "true")
	}
	str("RENDERERS_ROOT", &c.Renderers.Root)
	if v, ok := lookup(EnvPrefix + "TELEMETRY_DISABLED"); ok {
		c.Telemetry.Disabled = v == "1" || strings.EqualFold(v, "true")
	}
	return nil
}

// isLoopbackListen reports whether addr binds only to a loopback interface.
func isLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

// HostFilterPorts are the ports the management filter keeps open for the API and SSH
// (ADR-0070): the API's port unless it is disabled or listens on loopback only, and the SSH
// ports (22 when unset, none for [0]).
func (c *Config) HostFilterPorts() (api uint16, ssh []uint16) {
	if !c.API.Disabled && !isLoopbackListen(c.API.ListenAddr) {
		if _, p, err := net.SplitHostPort(c.API.ListenAddr); err == nil {
			if n, err := strconv.Atoi(p); err == nil && n > 0 && n < 65536 {
				api = uint16(n)
			}
		}
	}
	switch {
	case len(c.API.SSHPorts) == 0:
		ssh = []uint16{22}
	case len(c.API.SSHPorts) == 1 && c.API.SSHPorts[0] == 0:
	default:
		for _, p := range c.API.SSHPorts {
			ssh = append(ssh, uint16(p))
		}
	}
	return api, ssh
}

// Validate checks the configuration for consistency.
func (c *Config) Validate() error {
	var errs []error
	if c.ListenAddr == "" {
		errs = append(errs, errors.New("listen_addr must not be empty"))
	}
	if c.DataDir == "" {
		errs = append(errs, errors.New("data_dir must not be empty"))
	}
	switch strings.ToLower(c.LogLevel) {
	case "debug", "info", "warn", "error":
	default:
		errs = append(errs, fmt.Errorf("log_level %q must be one of debug, info, warn, error", c.LogLevel))
	}
	switch strings.ToLower(c.LogFormat) {
	case "json", "text":
	default:
		errs = append(errs, fmt.Errorf("log_format %q must be json or text", c.LogFormat))
	}
	switch c.KeyProtection {
	case "", "auto", "tpm", "file":
	default:
		errs = append(errs, fmt.Errorf("key_protection %q must be auto, tpm or file", c.KeyProtection))
	}
	if c.VPP.APISocket == "" {
		errs = append(errs, errors.New("vpp.api_socket must not be empty"))
	}
	if c.VPP.ReconnectMin <= 0 {
		errs = append(errs, errors.New("vpp.reconnect_min must be > 0"))
	}
	if c.VPP.ReconnectMax < c.VPP.ReconnectMin {
		errs = append(errs, errors.New("vpp.reconnect_max must be >= vpp.reconnect_min"))
	}
	if f := c.Dataplane.Flows; c.Dataplane.Enabled && !f.Disabled && (f.Active < Duration(time.Second) || f.Passive <= f.Active) {
		errs = append(errs, errors.New("dataplane.flows: active must be at least 1s and passive greater than active"))
	}
	switch c.Dataplane.IPS.Transport {
	case "", "tap", "memif":
	default:
		errs = append(errs, fmt.Errorf("dataplane.ips.transport %q must be tap or memif", c.Dataplane.IPS.Transport))
	}
	if n := len(c.Dataplane.IPS.WorkerCPUs); n > 64 {
		errs = append(errs, fmt.Errorf("dataplane.ips.worker_cpus names %d CPUs; at most 64 (one memif queue each)", n))
	}
	if slices.Contains(c.Dataplane.IPS.WorkerCPUs, c.Dataplane.IPS.ManagementCPU) && len(c.Dataplane.IPS.WorkerCPUs) > 0 {
		// Packet threads are pinned one per CPU; a management thread there takes its time.
		errs = append(errs, fmt.Errorf("dataplane.ips.management_cpu %d is also a worker CPU", c.Dataplane.IPS.ManagementCPU))
	}
	for _, cpu := range append(slices.Clone(c.Dataplane.IPS.WorkerCPUs), c.Dataplane.IPS.ManagementCPU) {
		if cpu < 0 || cpu > 4095 {
			errs = append(errs, fmt.Errorf("dataplane.ips: CPU %d out of range", cpu))
		}
	}
	if c.Dataplane.Enabled && !reNetns.MatchString(c.Dataplane.Netns) {
		errs = append(errs, fmt.Errorf("dataplane.netns %q is not a valid namespace name", c.Dataplane.Netns))
	}
	if c.Dataplane.Enabled && c.Dataplane.DriftInterval < Duration(5*time.Second) {
		errs = append(errs, errors.New("dataplane.drift_interval must be at least 5s"))
	}
	for name, p := range c.Dataplane.Ports {
		if p.Device != "" && p.Host != "" {
			errs = append(errs, fmt.Errorf("dataplane.ports.%s: set device or host, not both", name))
		}
		switch {
		case p.Driver != "" && p.Driver != "af_packet" && p.Driver != "af_xdp":
			errs = append(errs, fmt.Errorf("dataplane.ports.%s: driver must be af_packet or af_xdp, got %q", name, p.Driver))
		case p.Driver != "" && p.Host == "":
			errs = append(errs, fmt.Errorf("dataplane.ports.%s: driver applies to a host port", name))
		}
	}
	if !c.API.Disabled {
		if c.API.ListenAddr == "" {
			errs = append(errs, errors.New("api.listen_addr must not be empty (or set api.disabled)"))
		}
		if c.API.InsecureHTTP && !isLoopbackListen(c.API.ListenAddr) {
			errs = append(errs, fmt.Errorf("api.insecure_http is only allowed with a loopback api.listen_addr, got %q", c.API.ListenAddr))
		}
		switch c.API.HostFilter {
		case "", "on", "off":
		default:
			errs = append(errs, fmt.Errorf("api.host_filter must be on or off, got %q", c.API.HostFilter))
		}
		for _, p := range c.API.SSHPorts {
			if p < 0 || p > 65535 || (p == 0 && len(c.API.SSHPorts) > 1) {
				errs = append(errs, fmt.Errorf("api.ssh_ports: %d is not a port ([0] alone means none)", p))
			}
		}
		if (c.API.TLSCertFile == "") != (c.API.TLSKeyFile == "") {
			errs = append(errs, errors.New("api.tls_cert_file and api.tls_key_file must be set together"))
		}
		if c.API.SessionTTL <= 0 {
			errs = append(errs, errors.New("api.session_ttl must be > 0"))
		}
		if c.API.IdleTimeout < 0 {
			errs = append(errs, errors.New("api.idle_timeout must be >= 0"))
		}
		if c.API.LockoutThreshold <= 0 || c.API.LockoutDuration <= 0 {
			errs = append(errs, errors.New("api.lockout_threshold and api.lockout_duration must be > 0"))
		}
		if c.API.MaxBodyBytes < 64*1024 {
			errs = append(errs, errors.New("api.max_body_bytes must be at least 65536"))
		}
	}
	if !c.Updates.Disabled && !strings.HasPrefix(c.Updates.SeedRoot, "/") {
		errs = append(errs, fmt.Errorf("updates.seed_root must be an absolute path, got %q", c.Updates.SeedRoot))
	}
	if c.Renderers.Enabled && !strings.HasPrefix(c.Renderers.Root, "/") {
		errs = append(errs, fmt.Errorf("renderers.root must be an absolute path, got %q", c.Renderers.Root))
	}
	if !c.Telemetry.Disabled {
		if u, err := url.Parse(c.Telemetry.ClickHouseURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			errs = append(errs, fmt.Errorf("telemetry.clickhouse_url must be http(s)://host:port, got %q", c.Telemetry.ClickHouseURL))
		}
		if c.Telemetry.Database == "" {
			errs = append(errs, errors.New("telemetry.database must not be empty"))
		}
		if c.Telemetry.FlushInterval <= 0 || c.Telemetry.BatchRows <= 0 || c.Telemetry.BatchBytes <= 0 {
			errs = append(errs, errors.New("telemetry.flush_interval, batch_rows and batch_bytes must be > 0"))
		}
		if c.Telemetry.DiskQuotaBytes < 0 {
			errs = append(errs, errors.New("telemetry.disk_quota_bytes must be >= 0"))
		}
		if c.Telemetry.HealthInterval <= 0 {
			errs = append(errs, errors.New("telemetry.health_interval must be > 0"))
		}
		if c.Telemetry.EVESocket != "" && (!strings.HasPrefix(c.Telemetry.EVESocket, "/") || len(c.Telemetry.EVESocket) > 100) {
			errs = append(errs, fmt.Errorf("telemetry.eve_socket must be an absolute path of at most 100 bytes, got %q", c.Telemetry.EVESocket))
		}
		if c.Telemetry.IPFIXListen != "" {
			if _, _, err := net.SplitHostPort(c.Telemetry.IPFIXListen); err != nil {
				errs = append(errs, fmt.Errorf("telemetry.ipfix_listen must be host:port, got %q", c.Telemetry.IPFIXListen))
			}
		}
	}
	return errors.Join(errs...)
}
