package capture

import "testing"

// FuzzFlowOf: capd reads the 5-tuple of captured packets, which an attacker chooses (SEC-08).
func FuzzFlowOf(f *testing.F) {
	f.Add(ipv4Packet("10.0.0.2", "198.51.100.7", 40000, 53, 10), uint8(0))
	f.Add([]byte{0x40}, uint8(1))
	f.Add([]byte{0x4f, 0, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0}, uint8(1))
	f.Fuzz(func(t *testing.T, data []byte, dir uint8) {
		src, dst, sport, dport, proto := flowOf(data, dir)
		if len(data) < 20 && (src != [4]byte{} || dst != [4]byte{} || sport != 0 || dport != 0 || proto != 0) {
			t.Fatal("tuple from a short packet")
		}
	})
}
