package vpprender

import (
	"encoding/binary"
	"testing"
)

// An idle capture is an empty pcap file that readers accept: the global header only.
func TestEmptyPcap(t *testing.T) {
	h := emptyPcap()
	if len(h) != 24 || binary.LittleEndian.Uint32(h) != 0xa1b2c3d4 || binary.LittleEndian.Uint16(h[4:]) != 2 ||
		binary.LittleEndian.Uint16(h[6:]) != 4 || binary.LittleEndian.Uint32(h[16:]) != 65536 || binary.LittleEndian.Uint32(h[20:]) != 1 {
		t.Fatalf("header % x", h)
	}
}
