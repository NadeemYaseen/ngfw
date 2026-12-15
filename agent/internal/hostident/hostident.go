// Package hostident applies the appliance's hostname and time zone (system.hostname,
// system.timezone) to the host on commit (ENG-06, ADR-0076 addendum). The installer sets both at
// install time; later changes in the configuration took effect only inside the agent until now.
package hostident

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// Runner runs a command and returns its combined output.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// Exec runs commands on the host.
func Exec(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

// Applier implements configstore.Applier.
type Applier struct {
	Run    Runner
	Logger *slog.Logger
}

var (
	reHostname = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	reZone     = regexp.MustCompile(`^[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+)*$`)
)

// DryRun has nothing to check beyond validation.
func (Applier) DryRun(context.Context, *appconfig.Config) (appconfig.Problems, error) {
	return nil, nil
}

// Apply sets the hostname and time zone where they differ from the host's. A host without
// hostnamectl or timedatectl (a container) is logged, not failed.
func (a Applier) Apply(ctx context.Context, desired, _ *appconfig.Config) error {
	if desired == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if h := desired.System.Hostname; h != "" {
		if !reHostname.MatchString(h) {
			return fmt.Errorf("hostname %q is not valid", h)
		}
		if err := a.set(ctx, "hostnamectl", []string{"hostname"}, h, []string{"set-hostname", h}); err != nil {
			return err
		}
	}
	if z := desired.System.Timezone; z != "" {
		if !reZone.MatchString(z) {
			return fmt.Errorf("time zone %q is not valid", z)
		}
		if err := a.set(ctx, "timedatectl", []string{"show", "-p", "Timezone", "--value"}, z, []string{"set-timezone", z}); err != nil {
			return err
		}
	}
	return nil
}

func (a Applier) set(ctx context.Context, tool string, get []string, want string, set []string) error {
	out, err := a.Run(ctx, tool, get...)
	if errors.Is(err, exec.ErrNotFound) {
		a.log().Warn("cannot apply host setting: tool not installed", "tool", tool)
		return nil
	}
	if err == nil && strings.TrimSpace(string(out)) == want {
		return nil
	}
	if out, err := a.Run(ctx, tool, set...); err != nil {
		return fmt.Errorf("%s %s: %w: %s", tool, strings.Join(set, " "), err, bytes.TrimSpace(out))
	}
	a.log().Info("host setting applied", "tool", tool, "value", want)
	return nil
}

func (a Applier) log() *slog.Logger {
	if a.Logger != nil {
		return a.Logger
	}
	return slog.Default()
}
