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
	"os"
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

// Config is the agent process configuration.
type Config struct {
	ListenAddr string `json:"listen_addr"`
	DataDir    string `json:"data_dir"`
	LogLevel   string `json:"log_level"`
	LogFormat  string `json:"log_format"`
	VPP        VPP    `json:"vpp"`
}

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
	str("VPP_API_SOCKET", &c.VPP.APISocket)
	str("VPP_STATS_SOCKET", &c.VPP.StatsSocket)
	if err := dur("VPP_RECONNECT_MIN", &c.VPP.ReconnectMin); err != nil {
		return err
	}
	return dur("VPP_RECONNECT_MAX", &c.VPP.ReconnectMax)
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
	if c.VPP.APISocket == "" {
		errs = append(errs, errors.New("vpp.api_socket must not be empty"))
	}
	if c.VPP.ReconnectMin <= 0 {
		errs = append(errs, errors.New("vpp.reconnect_min must be > 0"))
	}
	if c.VPP.ReconnectMax < c.VPP.ReconnectMin {
		errs = append(errs, errors.New("vpp.reconnect_max must be >= vpp.reconnect_min"))
	}
	return errors.Join(errs...)
}
