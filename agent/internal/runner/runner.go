// Package runner runs the agent's external commands: here with os/exec, or through
// gencore-privd once the agent runs without root (ADR-0158 B3). privd.Client implements
// Runner; privd runs only commands that match its compiled-in templates.
package runner

import (
	"context"
	"errors"
	"os/exec"
)

// Runner runs a command. Output returns standard output; CombinedOutput returns standard output
// and error together. On a non-zero exit both return the output and an error with ExitCode().
type Runner interface {
	Output(ctx context.Context, name string, args ...string) ([]byte, error)
	CombinedOutput(ctx context.Context, name string, args ...string) ([]byte, error)
}

// Local runs commands in this process with os/exec.
type Local struct{}

// Output implements Runner.
func (Local) Output(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).Output()
}

// CombinedOutput implements Runner.
func (Local) CombinedOutput(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

// Or is r, or Local when r is nil.
func Or(r Runner) Runner {
	if r == nil {
		return Local{}
	}
	return r
}

// Exited reports whether err is a command's non-zero exit (from os/exec or from privd), as
// opposed to a command that could not run.
func Exited(err error) bool {
	var ec interface{ ExitCode() int }
	if !errors.As(err, &ec) {
		return false
	}
	return ec.ExitCode() != 0
}
