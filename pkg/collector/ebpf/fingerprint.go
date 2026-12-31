package ebpf

import (
	"errors"
	"fmt"
	"net"

	"github.com/cilium/ebpf"
)

// Mirrors of the fingerprint layout in protector.bpf.c.
const (
	FingerprintMapSize          = 65536
	FingerprintRestSize         = 16384
	fingerprintLevels           = 3 // values of FingerprintDetail
	configKeyFingerprint uint32 = 6
	fingerprintBatch            = 4096
)

// FingerprintKey mirrors struct fp_key.
type FingerprintKey struct {
	Dst        [16]byte // IPv4 in the first 4 bytes
	SrcNet     [8]byte  // source /24 or /48
	DstPort    uint16   // 0 when not TCP/UDP or a later fragment
	Proto      uint8
	SizeBucket uint8
	TTLBucket  uint8 // TTL / 32
	Dropped    uint8
	Family     uint8 // 0 IPv4, 1 IPv6
	// A *_UNESTABLISHED rule found no connection for the packets.
	Unestablished uint8
}

// DstIP returns the destination as a 4- or 16-byte address.
func (k FingerprintKey) DstIP() net.IP {
	if k.Family == 0 {
		return append(net.IP(nil), k.Dst[:4]...)
	}
	return append(net.IP(nil), k.Dst[:]...)
}

// SrcNetIP returns the source network address, 4 or 16 bytes long.
func (k FingerprintKey) SrcNetIP() net.IP {
	if k.Family == 0 {
		return append(net.IP(nil), k.SrcNet[:4]...)
	}
	ip := make(net.IP, net.IPv6len)
	copy(ip, k.SrcNet[:])
	return ip
}

// FingerprintDetail says which parts of a FingerprintKey are set. A packet is
// counted in one bucket, the most detailed one there was room for. All but
// FingerprintFull need LoaderConfig.FingerprintExactTotals.
type FingerprintDetail uint8

const (
	FingerprintFull     FingerprintDetail = iota
	FingerprintNoSource                   // from any source: SrcNet is not set
	FingerprintTotal                      // only Dst, Family and Dropped are set
)

// Fingerprint is one bucket summed over CPUs.
type Fingerprint struct {
	Key     FingerprintKey
	Packets uint64
	Bytes   uint64
	Syns    uint64 // TCP SYNs without ACK, included in Packets
	Sample  uint32 // one in N packets was counted, and the counts scaled up by N
	Detail  FingerprintDetail
}

// fpCounter mirrors struct fp_counter.
type fpCounter struct {
	Packets     uint32
	Syns        uint32
	BytesSample uint64 // low 48 bits: bytes; high 16: sample
}

// fpOverflow mirrors struct fp_overflow.
type fpOverflow struct {
	Packets uint64
	FullGen [fingerprintLevels]uint32
	Pad     uint32
}

// FingerprintSizeBucket and the helpers below are the BPF bucket math, so
// tests and consumers can compute the bucket a packet lands in.
func FingerprintSizeBucket(ipTotalLen uint16) uint8 {
	switch {
	case ipTotalLen < 128:
		return 0
	case ipTotalLen < 256:
		return 1
	case ipTotalLen < 512:
		return 2
	case ipTotalLen < 1024:
		return 3
	}
	return 4
}

func FingerprintTTLBucket(ttl uint8) uint8 { return ttl >> 5 }

// FingerprintSrcNet returns the /24 (IPv4) or /48 (IPv6) network of src.
func FingerprintSrcNet(src net.IP) net.IP {
	if v4 := src.To4(); v4 != nil {
		return v4.Mask(net.CIDRMask(24, 32))
	}
	return src.To16().Mask(net.CIDRMask(48, 128))
}

// fingerprintMaps returns the maps XDP fills while gen is active, by
// FingerprintDetail. All but the first are nil without exact totals.
func (m *Maps) fingerprintMaps(gen uint32) [fingerprintLevels]*ebpf.Map {
	if gen&1 == 1 {
		return [...]*ebpf.Map{m.FingerprintsA, m.FingerprintsNoSrcA, m.FingerprintsDstA}
	}
	return [...]*ebpf.Map{m.FingerprintsB, m.FingerprintsNoSrcB, m.FingerprintsDstB}
}

// SetFingerprintGeneration makes XDP count into the maps selected by gen's
// parity (odd: fingerprints_a); 0 turns fingerprinting off.
func (m *Maps) SetFingerprintGeneration(gen uint32) error {
	if m.ConfigMap == nil {
		return errors.New("config_map not loaded")
	}
	return m.ConfigMap.Put(configKeyFingerprint, gen)
}

// DrainFingerprints reads and deletes every entry of the maps gen selects.
// After an error in one of them, the entries of the others are still returned.
// The caller must have moved XDP to another generation first.
func (m *Maps) DrainFingerprints(gen uint32) ([]Fingerprint, error) {
	cpus, err := ebpf.PossibleCPU()
	if err != nil {
		return nil, err
	}
	buf := newDrainBuffer(cpus)
	var out []Fingerprint
	var errs []error
	for detail, fm := range m.fingerprintMaps(gen) {
		if fm == nil && detail > 0 {
			break
		}
		if fm == nil {
			return nil, errors.New("fingerprint maps not loaded")
		}
		fps, err := drainFingerprints(ciliumDrainMap{fm}, buf)
		for i := range fps {
			fps[i].Detail = FingerprintDetail(detail)
		}
		if out == nil {
			out = fps // can be large, so it is not copied
		} else {
			out = append(out, fps...)
		}
		errs = append(errs, err)
	}
	return out, errors.Join(errs...)
}

type drainMap interface {
	BatchLookupAndDelete(cursor *ebpf.MapBatchCursor, keysOut, valuesOut any, opts *ebpf.BatchOptions) (int, error)
	Delete(key any) error
	iterate() entryIterator
	String() string
}

type ciliumDrainMap struct{ *ebpf.Map }

func (m ciliumDrainMap) iterate() entryIterator { return m.Map.Iterate() }

// drainBuffer holds one batch; with many CPUs it takes megabytes.
type drainBuffer struct {
	keys []FingerprintKey
	vals []fpCounter
	cpus int
}

func newDrainBuffer(cpus int) drainBuffer {
	return drainBuffer{make([]FingerprintKey, fingerprintBatch), make([]fpCounter, fingerprintBatch*cpus), cpus}
}

func drainFingerprints(fm drainMap, buf drainBuffer) ([]Fingerprint, error) {
	var out []Fingerprint
	var cursor ebpf.MapBatchCursor
	for first := true; ; first = false {
		n, err := fm.BatchLookupAndDelete(&cursor, buf.keys, buf.vals, nil)
		if first && errors.Is(err, ebpf.ErrNotSupported) {
			// Batch map ops need Linux 5.6+.
			return drainFingerprintsIter(fm)
		}
		out = append(out, sumFingerprints(buf.keys[:n], buf.vals[:n*buf.cpus], buf.cpus)...)
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return out, nil
		}
		if err != nil {
			return out, fmt.Errorf("drain %s: %w", fm, err)
		}
	}
}

// drainFingerprintsIter reads every entry, then deletes the keys it read:
// deleting during iteration can make the iterator restart or skip keys.
func drainFingerprintsIter(fm drainMap) ([]Fingerprint, error) {
	var (
		k      FingerprintKey
		perCPU []fpCounter
		keys   []FingerprintKey
		out    []Fingerprint
	)
	it := fm.iterate()
	for it.Next(&k, &perCPU) {
		keys = append(keys, k)
		out = append(out, sumFingerprints([]FingerprintKey{k}, perCPU, len(perCPU))...)
	}
	// Delete what was read even if iteration failed: those entries are
	// returned now and must not be reported again. The caller retries the
	// rest before XDP writes to this map again.
	var iterErr, delErr error
	if err := it.Err(); err != nil {
		iterErr = fmt.Errorf("iterate %s: %w", fm, err)
	}
	for i := range keys {
		if err := fm.Delete(&keys[i]); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) && delErr == nil {
			delErr = fmt.Errorf("delete from %s: %w", fm, err)
		}
	}
	return out, errors.Join(iterErr, delErr)
}

// sumFingerprints folds per-CPU values (cpus consecutive values per key).
func sumFingerprints(keys []FingerprintKey, perCPU []fpCounter, cpus int) []Fingerprint {
	out := make([]Fingerprint, 0, len(keys))
	for i, k := range keys {
		fp := Fingerprint{Key: k}
		for _, v := range perCPU[i*cpus : (i+1)*cpus] {
			fp.Packets += uint64(v.Packets)
			fp.Bytes += v.BytesSample & (1<<48 - 1)
			fp.Syns += uint64(v.Syns)
			// Each CPU has the rate of its last packet. They differ if a rule
			// changed it meanwhile, if a counting rule judges only a part of
			// the packets but every SYN, or in having seen no packet (0).
			fp.Sample = max(fp.Sample, uint32(v.BytesSample>>48))
		}
		if fp.Packets > 0 {
			out = append(out, fp)
		}
	}
	return out
}

// FingerprintOverflow returns the packets not fingerprinted because the
// active maps or their buckets were full (or an insert failed), summed over CPUs.
func (m *Maps) FingerprintOverflow() (uint64, error) {
	if m.FPOverflow == nil {
		return 0, errors.New("fingerprint_overflow map not loaded")
	}
	var perCPU []fpOverflow
	if err := m.FPOverflow.Lookup(uint32(0), &perCPU); err != nil {
		return 0, fmt.Errorf("read fingerprint_overflow: %w", err)
	}
	var total uint64
	for _, v := range perCPU {
		total += v.Packets
	}
	return total, nil
}
