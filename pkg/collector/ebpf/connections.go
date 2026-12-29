package ebpf

import (
	"errors"
	"fmt"
	"math/bits"

	"github.com/cilium/ebpf"
)

// Mirrors of the connection tracking in protector.bpf.c.
const (
	// seenBucketCells is SEEN_CELLS: packets per scrub_seen element.
	seenBucketCells = 8
	seenBucketBytes = seenBucketCells * 8
	// seenPerConnection sizes scrub_seen, together with the largest flood to
	// withstand. A flood overwrites a remembered packet after about cells/pps
	// seconds, and a connection that was open before is only admitted if its
	// retransmission, a round trip plus 200 ms or more later, still finds the
	// first packet. So there is at least one cell per packet of one second.
	seenPerConnection = 16

	// Approximate preallocated bytes per LRU entry, bucket heads included.
	connEntryBytesV4 = 88
	connEntryBytesV6 = 112

	MinScrubConnections = 1024
	MaxScrubConnections = 16 << 20

	DefaultConnectionFloodPPS = 4_000_000
	MaxConnectionFloodPPS     = 256 << 20 // 2 GiB of remembered packets
)

// ConnectionSizing is the layout of the connection maps chosen at load time;
// zero while connections are not tracked.
type ConnectionSizing struct {
	Connections uint32 // per family
	SeenBuckets uint32 // a power of two
}

// SizeConnections sizes the maps for this many connections per family, and for
// floods of up to floodPPS packets per second.
func SizeConnections(connections, floodPPS uint32) ConnectionSizing {
	if connections == 0 {
		return ConnectionSizing{}
	}
	cells := max(uint64(connections)*seenPerConnection, uint64(floodPPS))
	return ConnectionSizing{
		Connections: connections,
		SeenBuckets: 1 << bits.Len64((cells-1)/seenBucketCells),
	}
}

// SeenPackets is how many single packets are remembered.
func (s ConnectionSizing) SeenPackets() uint64 { return uint64(s.SeenBuckets) * seenBucketCells }

// EstimatedBytes approximates the memory the maps preallocate.
func (s ConnectionSizing) EstimatedBytes() uint64 {
	return uint64(s.Connections)*(connEntryBytesV4+connEntryBytesV6) + uint64(s.SeenBuckets)*seenBucketBytes
}

// ConnectionEventNames is indexed like CONN_EV_* in protector.bpf.c.
var ConnectionEventNames = [...]string{"known", "admitted", "unestablished"}

// ConnectionStats is scrub_conn_stats summed over CPUs, [family][event].
type ConnectionStats [2][len(ConnectionEventNames)]uint64

func (m *Maps) ReadConnectionStats() (ConnectionStats, error) {
	var out ConnectionStats
	if m.ScrubConnStats == nil {
		return out, errors.New("scrub_conn_stats map not loaded")
	}
	for f := range out {
		for ev := range out[f] {
			var perCPU []uint64
			idx := uint32(f*len(ConnectionEventNames) + ev)
			if err := m.ScrubConnStats.Lookup(idx, &perCPU); err != nil {
				return out, fmt.Errorf("read scrub_conn_stats[%d]: %w", idx, err)
			}
			for _, v := range perCPU {
				out[f][ev] += v
			}
		}
	}
	return out, nil
}

// configureConnections sizes the maps and switches the tracking on. Without
// connections the verifier removes the code and the maps stay at one entry.
func configureConnections(spec *ebpf.CollectionSpec, s ConnectionSizing, seed uint64) error {
	if s.Connections == 0 {
		return nil
	}
	for name, n := range map[string]uint32{
		"scrub_seen": s.SeenBuckets, "scrub_conns": s.Connections, "scrub_conns_v6": s.Connections,
	} {
		m, ok := spec.Maps[name]
		if !ok {
			return fmt.Errorf("BPF object has no %s map", name)
		}
		m.MaxEntries = n
	}
	for name, v := range map[string]any{"scrub_seen_mask": s.SeenBuckets - 1, "scrub_seen_seed": seed} {
		sv, ok := spec.Variables[name]
		if !ok {
			return fmt.Errorf("BPF object has no %s variable", name)
		}
		if err := sv.Set(v); err != nil {
			return fmt.Errorf("set %s: %w", name, err)
		}
	}
	return nil
}
