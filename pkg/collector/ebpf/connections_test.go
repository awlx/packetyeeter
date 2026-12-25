package ebpf

import (
	"encoding/binary"
	"testing"
)

func TestSizeConnections(t *testing.T) {
	if s := SizeConnections(0); s != (ConnectionSizing{}) || s.EstimatedBytes() != 0 {
		t.Errorf("off: %+v", s)
	}
	tests := []struct {
		connections, buckets uint32
	}{
		{MinScrubConnections, 2048},
		{262144, 1 << 19},
		{262145, 1 << 20},
		{MaxScrubConnections, 1 << 25},
	}
	for _, tt := range tests {
		s := SizeConnections(tt.connections)
		if s.Connections != tt.connections || s.SeenBuckets != tt.buckets {
			t.Errorf("SizeConnections(%d) = %+v, want %d buckets", tt.connections, s, tt.buckets)
		}
		if s.SeenPackets() < uint64(tt.connections)*seenPerConnection {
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
