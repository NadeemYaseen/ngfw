package render

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"slices"
	"strings"
)

// Runner executes external commands; tests substitute a fake.
type Runner interface {
	// Run executes name with args and returns combined output. A missing binary returns an error
	// wrapping exec.ErrNotFound.
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// ExecRunner runs real commands (no shell; arguments are passed verbatim).
type ExecRunner struct{}

// Run implements Runner.
func (ExecRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	path, err := exec.LookPath(name)
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, path, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err = cmd.Run()
	return out.Bytes(), err
}

// runValidator executes a validator and maps a missing binary to ErrValidatorMissing and a
// failure to an error carrying the tool's output.
func runValidator(ctx context.Context, run Runner, name string, args ...string) error {
	out, err := run.Run(ctx, name, args...)
	if err == nil {
		return nil
	}
	if errors.Is(err, exec.ErrNotFound) {
		return fmt.Errorf("%w: %s", ErrValidatorMissing, name)
	}
	if len(bytes.TrimSpace(out)) > 0 {
		return fmt.Errorf("%s: %s", name, bytes.TrimSpace(out))
	}
	return fmt.Errorf("%s: %w", name, err)
}

// nftCheck checks an nftables ruleset file with nft -c. nft opens a netlink socket even to
// check, which needs CAP_NET_ADMIN: the agent without root (OS-06 B4, ADR-0165) has none, so a
// refused check is repeated in a user and network namespace of its own (unshare -rn), where it
// has that capability over an empty namespace and nothing else. The rulesets name no
// interface but lo and include no file, so the empty namespace checks the same ruleset.
func nftCheck(ctx context.Context, run Runner, file string) error {
	err := runValidator(ctx, run, "nft", "-c", "-f", file)
	if err == nil || !strings.Contains(err.Error(), "Operation not permitted") {
		return err
	}
	if uerr := runValidator(ctx, run, "unshare", "--user", "--map-root-user", "--net", "nft", "-c", "-f", file); !errors.Is(uerr, ErrValidatorMissing) {
		return uerr
	}
	return err
}

// ServiceManager controls engine units.
type ServiceManager interface {
	ReloadOrRestart(ctx context.Context, unit string) error
	// Restart stops and starts a unit (starting it if stopped).
	Restart(ctx context.Context, unit string) error
	Start(ctx context.Context, unit string) error
	Stop(ctx context.Context, unit string) error
}

var reUnit = regexp.MustCompile(`^[A-Za-z0-9@._-]{1,128}\.service$`)

// Systemd controls units through systemctl.
type Systemd struct{ Runner Runner }

func (s Systemd) do(ctx context.Context, verb, unit string) error {
	if !reUnit.MatchString(unit) {
		return fmt.Errorf("render: invalid unit name %q", unit)
	}
	out, err := s.Runner.Run(ctx, "systemctl", verb, unit)
	if err != nil {
		return fmt.Errorf("systemctl %s %s: %w: %s", verb, unit, err, bytes.TrimSpace(out))
	}
	return nil
}

// ReloadOrRestart implements ServiceManager (also starts a stopped unit).
func (s Systemd) ReloadOrRestart(ctx context.Context, unit string) error {
	return s.do(ctx, "reload-or-restart", unit)
}

// Restart implements ServiceManager.
func (s Systemd) Restart(ctx context.Context, unit string) error { return s.do(ctx, "restart", unit) }

// TryRestart restarts a unit that is running and leaves a stopped one alone.
func (s Systemd) TryRestart(ctx context.Context, unit string) error {
	return s.do(ctx, "try-restart", unit)
}

// Start implements ServiceManager.
func (s Systemd) Start(ctx context.Context, unit string) error { return s.do(ctx, "start", unit) }

// Stop implements ServiceManager. A unit that is not installed counts as stopped: an appliance
// without an engine's package (the lab, a model without that feature) can still commit a
// configuration that leaves the engine off.
func (s Systemd) Stop(ctx context.Context, unit string) error {
	err := s.do(ctx, "stop", unit)
	var ec interface{ ExitCode() int }
	if errors.As(err, &ec) && ec.ExitCode() == systemctlNotLoaded {
		return nil
	}
	return err
}

// systemctlNotLoaded is systemctl's exit status for an unknown unit (LSB "program is not
// installed").
const systemctlNotLoaded = 5

// netnsScript creates a dummy interface for each argument before "--", then runs the rest.
const netnsScript = `for i do [ "$i" = -- ] && break; ip link add "$i" type dummy || exit 1; ip link set "$i" up; shift; done; shift; exec "$@"`

// netnsCheck runs a validator in the network namespace netns, where the interfaces it looks up
// exist. When the agent may not enter it (under privd it has no CAP_SYS_ADMIN, ADR-0158 B4:
// "setting the network namespace ... failed: Operation not permitted"), the validator runs in a
// namespace of its own instead, as mapped root, with dummy interfaces of the names ifaces: it
// checks the configuration, and it only looks the interfaces up by name (Kea's -t).
func netnsCheck(ctx context.Context, run Runner, netns string, ifaces []string, argv ...string) error {
	err := runValidator(ctx, run, "ip", append([]string{"netns", "exec", netns}, argv...)...)
	if err == nil || !strings.Contains(err.Error(), "Operation not permitted") {
		return err
	}
	args := append([]string{"--user", "--map-root-user", "--net", "sh", "-c", netnsScript, "sh"}, ifaces...)
	args = append(append(args, "--"), argv...)
	if uerr := runValidator(ctx, run, "unshare", args...); !errors.Is(uerr, ErrValidatorMissing) {
		return uerr
	}
	return err
}

// keaInterfaces are the interface names of a rendered Kea configuration (interfaces-config),
// without an address suffix ("eth0/192.0.2.1").
func keaInterfaces(out *Output, top string) []string {
	if out == nil || len(out.Files) == 0 {
		return nil
	}
	var doc map[string]struct {
		InterfacesConfig struct {
			Interfaces []string `json:"interfaces"`
		} `json:"interfaces-config"`
	}
	if json.Unmarshal(out.Files[0].Content, &doc) != nil {
		return nil
	}
	var names []string
	for _, i := range doc[top].InterfacesConfig.Interfaces {
		if n, _, _ := strings.Cut(i, "/"); n != "" && n != "*" && !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	return names
}
