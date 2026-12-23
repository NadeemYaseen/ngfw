package main

import (
	"net"
	"testing"
)

func TestTCPSegment(t *testing.T) {
	src, dst := net.ParseIP("10.0.1.2").To4(), net.ParseIP("10.0.2.2").To4()
	seg := tcpSegment(src, dst, 42000, 5002, 0x12, 1, 2)
	// The checksum verifies: summing the pseudo-header and the segment gives 0xffff.
	pseudo := append(append(append([]byte{}, src...), dst...), 0, 6, 0, 20)
	if c := checksum(append(pseudo, seg...)); c != 0 {
		t.Fatalf("checksum does not verify: %#x", c)
	}
	if f, _ := parseFlags("SA"); f != 0x12 || flagString(f) != "SA" {
		t.Fatalf("flags %#x %s", f, flagString(f))
	}
	if _, err := parseFlags("X"); err == nil {
		t.Fatal("unknown flag accepted")
	}
}
