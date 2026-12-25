package vpprender

import (
	"errors"
	"io"
	"slices"
	"testing"

	"go.fd.io/govpp/api"
)

type pagedReply struct{ cursor uint32 }

// TestPagedResumes reads a cursor-paged dump that VPP cut short: the first call stops with
// EAGAIN and a cursor (VPP's REPLY_AND_DETAILS_MACRO under load), the second resumes there. The
// lab appliance's commit failed on this ("lcp_itf_pair_get: Retry stream call with cursor").
func TestPagedResumes(t *testing.T) {
	items := []uint32{10, 11, 12, 13, 14}
	var calls []uint32
	open := func(cursor uint32) (func() (*uint32, *pagedReply, error), error) {
		calls = append(calls, cursor)
		start := 0
		if cursor != noInterface {
			start = int(cursor)
		}
		k := start
		return func() (*uint32, *pagedReply, error) {
			if k == 3 && start == 0 { // a busy VPP stops after three
				return nil, &pagedReply{cursor: 3}, errRetryCursor
			}
			if k == len(items) {
				return nil, &pagedReply{cursor: noInterface}, io.EOF
			}
			k++
			return &items[k-1], nil, nil
		}, nil
	}
	var got []uint32
	if err := paged(open, func(r *pagedReply) uint32 { return r.cursor }, func(d *uint32) { got = append(got, *d) }); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, items) || !slices.Equal(calls, []uint32{noInterface, 3}) {
		t.Fatalf("got %v, calls at %v", got, calls)
	}
	// Any other error ends the dump.
	fail := func(uint32) (func() (*uint32, *pagedReply, error), error) {
		return func() (*uint32, *pagedReply, error) { return nil, &pagedReply{}, api.VPPApiError(-1) }, nil
	}
	if err := paged(fail, func(r *pagedReply) uint32 { return r.cursor }, func(*uint32) {}); !errors.Is(err, api.VPPApiError(-1)) {
		t.Fatalf("error %v", err)
	}
}
