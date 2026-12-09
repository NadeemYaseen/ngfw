package agentcfg

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestLoadDefaultsWhenFileMissing(t *testing.T) {
	cfg, err := Load(filepath.Join(t.TempDir(), "nope.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg, Default()) {
		t.Fatalf("expected defaults, got %+v", cfg)
	}
}

func TestLoadFileAndEnvOverride(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "agent.json")
	body := `{"listen_addr":"0.0.0.0:9200","log_level":"debug","vpp":{"reconnect_min":"1s","reconnect_max":"5s"}}`
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(EnvPrefix+"LOG_LEVEL", "warn")
	t.Setenv(EnvPrefix+"VPP_API_SOCKET", "/tmp/api.sock")
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ListenAddr != "0.0.0.0:9200" {
		t.Errorf("listen_addr = %q", cfg.ListenAddr)
	}
	if cfg.LogLevel != "warn" {
		t.Errorf("env override failed: log_level = %q", cfg.LogLevel)
	}
	if cfg.VPP.APISocket != "/tmp/api.sock" {
		t.Errorf("env override failed: api_socket = %q", cfg.VPP.APISocket)
	}
	if cfg.VPP.ReconnectMin.Std() != time.Second || cfg.VPP.ReconnectMax.Std() != 5*time.Second {
		t.Errorf("durations not parsed: %+v", cfg.VPP)
	}
	if cfg.DataDir != "/data/gencore" {
		t.Errorf("default not kept: %q", cfg.DataDir)
	}
}

func TestLoadRejectsUnknownFieldAndBadValues(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "agent.json")
	if err := os.WriteFile(p, []byte(`{"bogus":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "bogus") {
		t.Fatalf("expected unknown field error, got %v", err)
	}
	t.Setenv(EnvPrefix+"VPP_RECONNECT_MIN", "banana")
	if _, err := Load(""); err == nil {
		t.Fatal("expected duration parse error")
	}
}

func TestDurationJSONRoundTrip(t *testing.T) {
	var d Duration
	if err := d.UnmarshalJSON([]byte(`"1m30s"`)); err != nil || d.Std() != 90*time.Second {
		t.Fatalf("string form: %v %v", d, err)
	}
	if err := d.UnmarshalJSON([]byte(`1000`)); err != nil || d.Std() != time.Microsecond {
		t.Fatalf("int form: %v %v", d, err)
	}
	if err := d.UnmarshalJSON([]byte(`true`)); err == nil {
		t.Fatal("expected error for bool")
	}
	b, err := Duration(2 * time.Second).MarshalJSON()
	if err != nil || string(b) != `"2s"` {
		t.Fatalf("marshal: %s %v", b, err)
	}
}

func TestValidate(t *testing.T) {
	cfg := Default()
	cfg.LogLevel = "loud"
	cfg.VPP.ReconnectMax = cfg.VPP.ReconnectMin / 2
	cfg.ListenAddr = ""
	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected error")
	}
	for _, want := range []string{"log_level", "reconnect_max", "listen_addr"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q should mention %s", err, want)
		}
	}
}

func TestAPIValidation(t *testing.T) {
	cfg := Default()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("defaults invalid: %v", err)
	}
	cfg.API.InsecureHTTP = true
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "insecure_http") {
		t.Fatalf("insecure_http on :443 accepted: %v", err)
	}
	cfg.API.ListenAddr = "127.0.0.1:8080"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("loopback insecure rejected: %v", err)
	}
	cfg.API.ListenAddr = "[::1]:8080"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("ipv6 loopback insecure rejected: %v", err)
	}
	cfg.API.TLSCertFile = "/x.crt"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "together") {
		t.Fatalf("cert without key accepted: %v", err)
	}
	cfg = Default()
	cfg.API.Disabled = true
	cfg.API.ListenAddr = ""
	if err := cfg.Validate(); err != nil {
		t.Fatalf("disabled api should skip checks: %v", err)
	}
	cfg = Default()
	if err := cfg.applyEnv(func(k string) (string, bool) {
		switch k {
		case EnvPrefix + "API_LISTEN_ADDR":
			return "127.0.0.1:9443", true
		case EnvPrefix + "API_INSECURE_HTTP":
			return "true", true
		case EnvPrefix + "API_SESSION_TTL":
			return "1h", true
		}
		return "", false
	}); err != nil {
		t.Fatal(err)
	}
	if cfg.API.ListenAddr != "127.0.0.1:9443" || !cfg.API.InsecureHTTP || cfg.API.SessionTTL.Std() != time.Hour {
		t.Fatalf("env overrides not applied: %+v", cfg.API)
	}
}

func TestTelemetryValidation(t *testing.T) {
	cfg := Default()
	cfg.Telemetry.ClickHouseURL = "localhost:8123"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "clickhouse_url") {
		t.Fatalf("bad url accepted: %v", err)
	}
	cfg.Telemetry.Disabled = true
	if err := cfg.Validate(); err != nil {
		t.Fatalf("disabled telemetry should skip checks: %v", err)
	}
	cfg = Default()
	if err := cfg.applyEnv(func(k string) (string, bool) {
		if k == EnvPrefix+"TELEMETRY_CLICKHOUSE_URL" {
			return "https://central.example:8443", true
		}
		return "", false
	}); err != nil {
		t.Fatal(err)
	}
	if cfg.Telemetry.ClickHouseURL != "https://central.example:8443" {
		t.Fatalf("env override not applied: %+v", cfg.Telemetry)
	}
}

func TestHostFilterPorts(t *testing.T) {
	for _, c := range []struct {
		listen   string
		disabled bool
		ssh      []int
		api      uint16
		sshWant  []uint16
	}{
		{":443", false, nil, 443, []uint16{22}},
		{"0.0.0.0:8443", false, []int{2222, 22}, 8443, []uint16{2222, 22}},
		{"127.0.0.1:443", false, []int{0}, 0, nil},
		{":443", true, nil, 0, []uint16{22}},
	} {
		cfg := Default()
		cfg.API.ListenAddr, cfg.API.Disabled, cfg.API.SSHPorts = c.listen, c.disabled, c.ssh
		api, ssh := cfg.HostFilterPorts()
		if api != c.api || !slices.Equal(ssh, c.sshWant) {
			t.Errorf("%+v: api %d ssh %v", c, api, ssh)
		}
	}
	cfg := Default()
	cfg.API.HostFilter = "maybe"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "host_filter") {
		t.Errorf("host_filter maybe: %v", err)
	}
}
