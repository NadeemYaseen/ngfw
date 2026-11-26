package vpprender

import (
	"errors"
	"fmt"
	"testing"

	"go.fd.io/govpp/adapter"
)

func TestDumpOptional(t *testing.T) {
	unknown := &adapter.UnknownMsgError{MsgName: "af_packet_dump", MsgCrc: "51077d14"}
	if r, err := dumpOptional(func() ([]int, error) { return nil, unknown }); err != nil || r != nil {
		t.Errorf("plugin not loaded: got %v, %v; want no entries and no error", r, err)
	}
	if _, err := dumpOptional(func() ([]int, error) { return nil, fmt.Errorf("wrapped: %w", unknown) }); err != nil {
		t.Errorf("wrapped unknown message: %v", err)
	}
	boom := errors.New("socket closed")
	if _, err := dumpOptional(func() ([]int, error) { return nil, boom }); !errors.Is(err, boom) {
		t.Errorf("other errors must pass through, got %v", err)
	}
	if r, _ := dumpOptional(func() ([]int, error) { return []int{1}, nil }); len(r) != 1 {
		t.Errorf("results must pass through, got %v", r)
	}
}
