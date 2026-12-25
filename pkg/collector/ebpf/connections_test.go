package ebpf

import (
	"encoding/binary"
	"testing"
)

func TestSizeConnections(t *testing.T) {
	if s := SizeConnections(0, DefaultConnectionFloodPPS); s != (ConnectionSizing{}) || s.EstimatedBytes() != 0 {
		t.Errorf("off: %+v", s)
	}
	tests := []struct {
		connections, pps, buckets uint32
	}{
		{MinScrubConnections, 0, 2048},
		{MinScrubConnections, DefaultConnectionFloodPPS, 1 << 19},
		{262144, DefaultConnectionFloodPPS, 1 << 19},
		{262144, 20_000_000, 1 << 22},
		{262145, DefaultConnectionFloodPPS, 1 << 20},
		{MaxScrubConnections, MaxConnectionFloodPPS, 1 << 25},
	}
	for _, tt := range tests {
		s := SizeConnections(tt.connections, tt.pps)
		if s.Connections != tt.connections || s.SeenBuckets != tt.buckets {
			t.Errorf("SizeConnections(%d, %d) = %+v, want %d buckets", tt.connections, tt.pps, s, tt.buckets)
		}
		if s.SeenPackets() < max(uint64(tt.connections)*seenPerConnection, uint64(tt.pps)) {
			t.Errorf("SizeConnections(%d) remembers %d packets", tt.connections, s.SeenPackets())
		}
	}
}

// The unestablished flag took the place of the padding byte.
func TestFingerprintKeyLayout(t *testing.T) {
	if got := binary.Size(FingerprintKey{}); got != 32 {
		t.Errorf("binary.Size = %d, want 32", got)
	}
}
