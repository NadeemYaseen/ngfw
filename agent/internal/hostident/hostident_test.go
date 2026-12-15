package hostident

import (
	"context"
	"os/exec"
	"strings"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
)

type fake struct {
	state map[string]string // tool → current value
	calls []string
	gone  map[string]bool
}

func (f *fake) run(_ context.Context, name string, args ...string) ([]byte, error) {
	if f.gone[name] {
		return nil, &exec.Error{Name: name, Err: exec.ErrNotFound}
	}
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	if strings.HasPrefix(args[0], "set-") {
		f.state[name] = args[1]
		return nil, nil
	}
	return []byte(f.state[name] + "\n"), nil
}

func TestApply(t *testing.T) {
	f := &fake{state: map[string]string{"hostnamectl": "debian", "timedatectl": "Etc/UTC"}}
	a := Applier{Run: f.run}
	c := &appconfig.Config{}
	c.System.Hostname, c.System.Timezone = "bo-fw-01", "Asia/Karachi"
	if err := a.Apply(context.Background(), c, nil); err != nil {
		t.Fatal(err)
	}
	if f.state["hostnamectl"] != "bo-fw-01" || f.state["timedatectl"] != "Asia/Karachi" {
		t.Fatalf("state %v calls %v", f.state, f.calls)
	}
	// Unchanged: only reads.
	f.calls = nil
	if err := a.Apply(context.Background(), c, nil); err != nil {
		t.Fatal(err)
	}
	for _, call := range f.calls {
		if strings.Contains(call, "set-") {
			t.Fatalf("set again: %v", f.calls)
		}
	}
	// Values that could smuggle arguments are refused.
	c.System.Hostname = "-x"
	if err := a.Apply(context.Background(), c, nil); err == nil {
		t.Fatal("bad hostname accepted")
	}
	c.System.Hostname, c.System.Timezone = "fw", "../etc/passwd"
	if err := a.Apply(context.Background(), c, nil); err == nil {
		t.Fatal("bad zone accepted")
	}
	// No tools (a container): not an error.
	g := &fake{gone: map[string]bool{"hostnamectl": true, "timedatectl": true}}
	c.System.Timezone = "UTC"
	if err := (Applier{Run: g.run}).Apply(context.Background(), c, nil); err != nil {
		t.Fatal(err)
	}
}
