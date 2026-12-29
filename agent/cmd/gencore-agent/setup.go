package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gencore/ngfw/agent/internal/agentcfg"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/chschema"
)

// runSetup holds the installer's helpers (tools/install/install.sh), so that the appliance needs
// no Python (SEC-07, docs/security/triage-2026-12-29-image-scan.md):
//
//	setup clickhouse-schema -url URL FILE...   apply ClickHouse schema files, a statement a request
//	setup agent-config [flags]                  print /etc/gencore/agent.json
//	setup initial-config [flags]                print the first configuration, or with -api apply it
func runSetup(args []string, stdout, stderr *os.File) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "setup: clickhouse-schema, agent-config or initial-config")
		return exitConfig
	}
	switch args[0] {
	case "clickhouse-schema":
		return runSetupClickHouse(args[1:], stderr)
	case "agent-config":
		return runSetupAgentConfig(args[1:], stdout, stderr)
	case "initial-config":
		return runSetupInitialConfig(args[1:], stdout, stderr)
	}
	fmt.Fprintf(stderr, "setup: unknown command %q\n", args[0])
	return exitConfig
}

// runSetupClickHouse applies schema files over ClickHouse's HTTP interface, one statement a
// request (it runs a single query), split as Central's migrator does. A statement whose object
// already exists is not an error: the schema is applied again on every upgrade.
func runSetupClickHouse(args []string, stderr *os.File) int {
	fs := flag.NewFlagSet("setup clickhouse-schema", flag.ContinueOnError)
	fs.SetOutput(stderr)
	base := fs.String("url", "", "ClickHouse HTTP URL, e.g. http://127.0.0.1:8123")
	if err := fs.Parse(args); err != nil || *base == "" || fs.NArg() == 0 {
		fmt.Fprintln(stderr, "setup clickhouse-schema: -url and at least one file are required")
		return exitConfig
	}
	c := &http.Client{Timeout: 60 * time.Second}
	for _, f := range fs.Args() {
		b, err := os.ReadFile(f)
		if err != nil {
			fmt.Fprintln(stderr, "setup clickhouse-schema:", err)
			return 1
		}
		for _, stmt := range chschema.Statements(string(b)) {
			if err := clickhouseExec(c, *base, stmt); err != nil {
				fmt.Fprintf(stderr, "schema %s: %v\n", f, err)
				return 1
			}
		}
	}
	return exitOK
}

func clickhouseExec(c *http.Client, base, stmt string) error {
	resp, err := c.Post(strings.TrimSuffix(base, "/")+"/", "text/plain", strings.NewReader(stmt))
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode == http.StatusOK || strings.Contains(string(body), "already exists") {
		return nil
	}
	return fmt.Errorf("%s: %.400s", resp.Status, body)
}

// listFlag collects a repeated flag.
type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

// setupAgentConfig is what install.sh knows when it writes agent.json.
type setupAgentConfig struct {
	DataDir, MgmtListen, MgmtFilter string
	SSHPorts                        []int
	// Ports: name=kernel interface (AF_XDP; empty: none was found) or name (DPDK).
	Ports                    []string
	XDP                      bool
	FlowActive, FlowIdle     string
	Renderers, Privsep       bool
	ClickHouseURL, EVESocket string
	TelemetryOff             bool
}

func (s setupAgentConfig) build() (map[string]any, error) {
	ports := map[string]any{}
	for _, p := range s.Ports {
		name, host, _ := strings.Cut(p, "=")
		if name == "" {
			return nil, fmt.Errorf("port %q: no name", p)
		}
		if s.XDP {
			ports[name] = map[string]any{"host": host, "driver": "af_xdp"}
		} else {
			ports[name] = map[string]any{"device": name}
		}
	}
	ssh := s.SSHPorts
	if ssh == nil {
		ssh = []int{}
	}
	cfg := map[string]any{
		"data_dir": s.DataDir, "listen_addr": "127.0.0.1:9090", "log_format": "text",
		"vpp": map[string]any{"api_socket": "/run/vpp/api.sock", "stats_socket": "/run/vpp/stats.sock"},
		"api": map[string]any{"listen_addr": s.MgmtListen, "host_filter": s.MgmtFilter, "ssh_ports": ssh},
		"dataplane": map[string]any{"enabled": true, "netns": "dataplane", "ports": ports,
			// Flow records leave the data plane after FLOW_ACTIVE for long connections and
			// FLOW_IDLE after the last packet: connection history lags by about that much.
			"flows": map[string]any{"active": s.FlowActive, "passive": s.FlowIdle},
			"ips":   map[string]any{"transport": "tap"}},
		"renderers": map[string]any{"enabled": s.Renderers, "privsep": s.Privsep, "privd_user": "gencore-agent"},
		"telemetry": map[string]any{"disabled": s.TelemetryOff, "clickhouse_url": s.ClickHouseURL, "eve_socket": s.EVESocket},
		"updates":   map[string]any{"disabled": true},
	}
	// The agent must accept what it is given: decoded as it decodes its file, and validated.
	b, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	c := agentcfg.Default()
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("agent config: %w", err)
	}
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("agent config: %w", err)
	}
	return cfg, nil
}

func runSetupAgentConfig(args []string, stdout, stderr *os.File) int {
	fs := flag.NewFlagSet("setup agent-config", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var s setupAgentConfig
	var ports listFlag
	fs.StringVar(&s.DataDir, "data-dir", "/var/lib/gencore", "the agent's data directory")
	fs.StringVar(&s.MgmtListen, "mgmt-listen", "", "the management API's listen address")
	fs.StringVar(&s.MgmtFilter, "mgmt-filter", "on", "the management filter (on or off)")
	ssh := fs.String("ssh-ports", "0", "sshd's ports, comma-separated (0: no SSH server)")
	fs.Var(&ports, "port", "a data port: name=kernel interface (repeat)")
	fs.BoolVar(&s.XDP, "xdp", false, "the ports use AF_XDP")
	fs.StringVar(&s.FlowActive, "flow-active", "", "flow record active timeout")
	fs.StringVar(&s.FlowIdle, "flow-idle", "", "flow record idle timeout")
	fs.BoolVar(&s.Renderers, "renderers", false, "engine renderers on (an IDS is installed)")
	fs.BoolVar(&s.Privsep, "privsep", false, "the agent runs unprivileged with privd")
	fs.StringVar(&s.ClickHouseURL, "clickhouse-url", "", "ClickHouse HTTP URL")
	fs.StringVar(&s.EVESocket, "eve-socket", "", "Suricata's EVE socket")
	fs.BoolVar(&s.TelemetryOff, "telemetry-off", false, "no ClickHouse")
	if err := fs.Parse(args); err != nil {
		return exitConfig
	}
	s.Ports = ports
	for _, p := range strings.Split(*ssh, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(p))
		if err != nil || n < 0 || n > 65535 {
			fmt.Fprintf(stderr, "setup agent-config: ssh port %q\n", p)
			return exitConfig
		}
		s.SSHPorts = append(s.SSHPorts, n)
	}
	cfg, err := s.build()
	if err != nil {
		fmt.Fprintln(stderr, "setup agent-config:", err)
		return exitConfig
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(cfg); err != nil {
		return 1
	}
	return exitOK
}

// setupInitial is the installer's answers that make the first configuration.
type setupInitial struct {
	Hostname, Timezone, NTP, DNS string
	Port                         int
	LAN, WAN, Gateway            string
	DMZ                          bool
	DMZAddress                   string
	IDS                          bool
	IPSMode                      string
	ETOpen                       bool
	FlowRetentionDays            int
}

// doc is the first configuration: LAN and WAN (and a DMZ), a zone each, LAN to Internet allowed
// with masquerade, inter-zone deny, the admin user; with an IDS and an IPS mode, a default
// profile on the rule and, if asked, the ET Open rules.
func (s setupInitial) doc() (map[string]any, error) {
	ifaces := []any{map[string]any{"name": "lan", "description": "LAN", "addresses": []string{s.LAN}}}
	w := map[string]any{"name": "wan", "description": "Internet"}
	if s.WAN == "dhcp" {
		w["dhcp_client"] = true
	} else {
		w["addresses"] = []string{s.WAN}
	}
	ifaces = append(ifaces, w)
	zones := []any{map[string]any{"name": "lan", "interfaces": []string{"lan"}}, map[string]any{"name": "wan", "interfaces": []string{"wan"}}}
	if s.DMZ {
		ifaces = append(ifaces, map[string]any{"name": "dmz", "description": "DMZ", "addresses": []string{s.DMZAddress}})
		zones = append(zones, map[string]any{"name": "dmz", "interfaces": []string{"dmz"}})
	}
	inspect := s.IDS && s.IPSMode != "off"
	rule := map[string]any{"id": "0f0e0d0c-0b0a-4908-8706-050403020101", "name": "LAN to Internet", "enabled": true,
		"from": []string{"lan"}, "to": []string{"wan"}, "action": "allow"}
	security := map[string]any{"dpi": map[string]any{}}
	if inspect {
		rule["ips_profile"] = "default"
		profile := map[string]any{"name": "default", "mode": s.IPSMode}
		if s.IPSMode == "ips" {
			profile["drop_on_severity"] = 1
		}
		security["ips_profiles"] = []any{profile}
		if s.ETOpen {
			security["feeds"] = []any{map[string]any{"name": "et-open", "type": "suricata-rules",
				"url": "https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz"}}
		}
	}
	routes := []any{}
	if s.Gateway != "" {
		routes = append(routes, map[string]any{"prefix": "0.0.0.0/0", "next_hop": s.Gateway, "description": "default route"})
	}
	dnsClient := map[string]any{}
	if s.DNS != "" {
		dnsClient["servers"] = strings.Fields(s.DNS)
	}
	ntp := strings.Fields(s.NTP)
	if ntp == nil {
		ntp = []string{}
	}
	doc := map[string]any{
		"schema_version": 1,
		"system": map[string]any{"hostname": s.Hostname, "timezone": s.Timezone, "ntp": map[string]any{"servers": ntp},
			"dns_client": dnsClient, "api": map[string]any{"https_port": s.Port}, "logging": map[string]any{},
			"admin_users": []any{map[string]any{"name": "admin", "role": "admin", "password_hash": "secret://admin-password"}}},
		"network": map[string]any{"interfaces": ifaces, "static_routes": routes, "routing": map[string]any{}, "dhcp": map[string]any{}, "dns": map[string]any{}},
		"policy": map[string]any{"schema_version": 1, "zones": zones, "rules": []any{rule},
			"nat_rules": []any{map[string]any{"id": "0f0e0d0c-0b0a-4908-8706-050403020102", "name": "LAN to Internet (masquerade)", "enabled": true,
				"type": "snat", "match": map[string]any{"from_zone": "lan", "to_zone": "wan"}, "translate": map[string]any{"interface": "wan"}}},
			"defaults": map[string]any{"inter_zone_action": "deny"}},
		"vpn": map[string]any{}, "ha": map[string]any{"mode": "standalone"},
		"security": security,
		"telemetry": map[string]any{"flows": map[string]any{}, "central": map[string]any{},
			"retention": map[string]any{"flows_days": s.FlowRetentionDays, "alerts_days": 90, "captures_days": 7}},
	}
	// The document must parse as the appliance's configuration; the agent validates the rest
	// when it is put as the candidate.
	b, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	var c appconfig.Config
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("initial configuration: %w", err)
	}
	return doc, nil
}

func runSetupInitialConfig(args []string, stdout, stderr *os.File) int {
	fs := flag.NewFlagSet("setup initial-config", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var s setupInitial
	fs.StringVar(&s.Hostname, "hostname", "", "host name")
	fs.StringVar(&s.Timezone, "timezone", "UTC", "time zone")
	fs.StringVar(&s.NTP, "ntp", "", "NTP servers, space-separated")
	fs.StringVar(&s.DNS, "dns", "", "DNS servers, space-separated")
	fs.IntVar(&s.Port, "https-port", 443, "the management API's HTTPS port")
	fs.StringVar(&s.LAN, "lan", "", "LAN address (prefix)")
	fs.StringVar(&s.WAN, "wan", "", "WAN address (prefix) or dhcp")
	fs.StringVar(&s.Gateway, "gateway", "", "WAN default gateway")
	fs.BoolVar(&s.DMZ, "dmz", false, "a DMZ port")
	fs.StringVar(&s.DMZAddress, "dmz-address", "", "DMZ address (prefix)")
	fs.BoolVar(&s.IDS, "ids", false, "Suricata is installed")
	fs.StringVar(&s.IPSMode, "ips-mode", "off", "IPS mode: off, ids or ips")
	fs.BoolVar(&s.ETOpen, "et-open", false, "subscribe to the ET Open rules")
	fs.IntVar(&s.FlowRetentionDays, "flow-retention-days", 30, "days flow records are kept")
	api := fs.String("api", "", "apply it through this agent API (https://127.0.0.1:PORT) unless the appliance has a configuration")
	pwFile := fs.String("password-file", "", "the admin password, for -api")
	message := fs.String("message", "installer: initial network and policy", "the commit message")
	if err := fs.Parse(args); err != nil {
		return exitConfig
	}
	doc, err := s.doc()
	if err != nil {
		fmt.Fprintln(stderr, "setup initial-config:", err)
		return exitConfig
	}
	if *api == "" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(doc); err != nil {
			return 1
		}
		return exitOK
	}
	pw, err := os.ReadFile(*pwFile)
	if err != nil {
		fmt.Fprintln(stderr, "setup initial-config:", err)
		return exitConfig
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	msg, err := applyInitial(ctx, *api, strings.TrimRight(string(pw), "\r\n"), doc, *message)
	if err != nil {
		fmt.Fprintln(stderr, "setup initial-config:", err)
		return 1
	}
	fmt.Fprintln(stdout, msg)
	return exitOK
}

// applyInitial logs in as admin and, if the running configuration is still the factory one
// (seed or reset), puts doc as the candidate and commits it. The API is the agent's own on the
// loopback interface, with its self-signed certificate, so only a loopback address is accepted.
// apiWait bounds how long applyInitial waits for the agent's API to listen.
var apiWait = 90 * time.Second

func applyInitial(ctx context.Context, base, password string, doc map[string]any, message string) (string, error) {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" {
		return "", fmt.Errorf("-api %q: an https URL", base)
	}
	if ip := net.ParseIP(u.Hostname()); ip == nil || !ip.IsLoopback() {
		return "", fmt.Errorf("-api %q: only the agent's own API on the loopback interface", base)
	}
	c := &http.Client{Timeout: 4 * time.Minute, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} // #nosec G402 -- loopback, the agent's self-signed certificate
	call := func(method, path, token string, in, out any) error {
		var body io.Reader
		if in != nil {
			b, err := json.Marshal(in)
			if err != nil {
				return err
			}
			body = bytes.NewReader(b)
		}
		req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(base, "/")+path, body)
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := c.Do(req)
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("%s %s: %s: %.600s", method, path, resp.Status, b)
		}
		if out != nil {
			return json.Unmarshal(b, out)
		}
		return nil
	}
	var login struct {
		Token string `json:"token"`
	}
	// The agent answers its health check before its API listens: wait for the API, retrying
	// only while it cannot be reached (an answer, such as a refused password, is final).
	deadline := time.Now().Add(apiWait)
	for {
		err := call(http.MethodPost, "/api/v1/auth/login", "", map[string]string{"username": "admin", "password": password}, &login)
		if err == nil {
			break
		}
		var ue *url.Error
		if !errors.As(err, &ue) || time.Now().After(deadline) || ctx.Err() != nil {
			return "", fmt.Errorf("cannot log in to the agent API: %w", err)
		}
		time.Sleep(time.Second)
	}
	if login.Token == "" {
		return "", errors.New("cannot log in to the agent API: no token")
	}
	// The installer's session ends with it.
	defer func() { _ = call(http.MethodPost, "/api/v1/auth/logout", login.Token, nil, nil) }()
	var st struct {
		Running struct {
			Kind string `json:"kind"`
			N    int    `json:"n"`
		} `json:"running"`
	}
	if err := call(http.MethodGet, "/api/v1/config/status", login.Token, nil, &st); err != nil {
		return "", err
	}
	if k := st.Running.Kind; k != "seed" && k != "reset" {
		return fmt.Sprintf("the appliance already has a configuration (version %d): not overwritten", st.Running.N), nil
	}
	if err := call(http.MethodPut, "/api/v1/config/candidate", login.Token, doc, nil); err != nil {
		return "", fmt.Errorf("the initial configuration was refused: %w", err)
	}
	if err := call(http.MethodPost, "/api/v1/config/commit", login.Token, map[string]string{"message": message}, nil); err != nil {
		return "", fmt.Errorf("committing the initial configuration failed: %w", err)
	}
	return "committed", nil
}
