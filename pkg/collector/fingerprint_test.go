package collector

import (
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	apiv1 "PacketYeeter/api/proto/v1"
	"PacketYeeter/pkg/collector/ebpf"

	"github.com/sirupsen/logrus"
)

// fakeFPStore models the two maps and the XDP side's generation choice.
type fakeFPStore struct {
	gen     uint32
	maps    [2][]ebpf.Fingerprint
	drained []uint32
	setErr  error
	events  []string
	// drainFail makes the next drain return only the first entry and an
	// error, keeping the rest in the map.
	drainFail bool
	missed    uint64
}

func (s *fakeFPStore) FingerprintOverflow() (uint64, error) { return s.missed, nil }

func (s *fakeFPStore) SetFingerprintGeneration(gen uint32) error {
	if s.setErr != nil {
		return s.setErr
	}
	s.gen = gen
	s.events = append(s.events, "set")
	return nil
}

func (s *fakeFPStore) DrainFingerprints(gen uint32) ([]ebpf.Fingerprint, error) {
	if gen&1 == s.gen&1 {
		return nil, errors.New("drained the map XDP is writing to")
	}
	s.events = append(s.events, "drain")
	s.drained = append(s.drained, gen)
	if s.drainFail && len(s.maps[gen&1]) > 1 {
		s.drainFail = false
		out := s.maps[gen&1][:1]
		s.maps[gen&1] = s.maps[gen&1][1:]
		return out, errors.New("iteration aborted")
	}
	out := s.maps[gen&1]
	s.maps[gen&1] = nil
	return out, nil
}

// packet records like XDP: into the map the current generation selects.
func (s *fakeFPStore) packet(fp ebpf.Fingerprint) {
	s.maps[s.gen&1] = append(s.maps[s.gen&1], fp)
}

func TestFingerprinterFlip(t *testing.T) {
	store := &fakeFPStore{}
	f := newFingerprinter(store)
	clock := time.Unix(1000, 0)
	f.now = func() time.Time { return clock }
	var slept time.Duration
	f.sleep = func(d time.Duration) {
		slept += d
		store.events = append(store.events, "sleep")
	}

	if err := f.start(); err != nil || store.gen != 1 {
		t.Fatalf("start: gen %d, err %v", store.gen, err)
	}
	store.packet(ebpf.Fingerprint{Packets: 1})
	clock = clock.Add(10 * time.Second)
	fps, elapsed, err := f.flip()
	if err != nil || len(fps) != 1 || elapsed != 10*time.Second {
		t.Fatalf("flip 1: %d fps, elapsed %s, err %v", len(fps), elapsed, err)
	}
	if store.gen != 2 || slept != fingerprintSettle {
		t.Errorf("after flip 1: gen %d, slept %s", store.gen, slept)
	}
	if got := store.events; len(got) != 4 || got[1] != "set" || got[2] != "sleep" || got[3] != "drain" {
		t.Errorf("events = %v, want set, set, sleep, drain", got)
	}

	// Packets after the flip land in the other map and are not lost.
	store.packet(ebpf.Fingerprint{Packets: 2})
	store.packet(ebpf.Fingerprint{Packets: 3})
	fps, _, err = f.flip()
	if err != nil || len(fps) != 2 {
		t.Fatalf("flip 2: %d fps, err %v", len(fps), err)
	}
	if store.drained[0] != 1 || store.drained[1] != 2 {
		t.Errorf("drained generations %v, want [1 2]", store.drained)
	}

	store.setErr = errors.New("boom")
	if _, _, err := f.flip(); err == nil || f.gen != 3 {
		t.Errorf("failed switch: err %v, gen %d; want an error and the generation kept", err, f.gen)
	}
}

func TestFingerprinterRetriesPartialDrain(t *testing.T) {
	store := &fakeFPStore{}
	f := newFingerprinter(store)
	f.sleep = func(time.Duration) {}
	if err := f.start(); err != nil {
		t.Fatal(err)
	}
	store.packet(ebpf.Fingerprint{Packets: 1})
	store.packet(ebpf.Fingerprint{Packets: 2})
	store.drainFail = true
	fps, _, err := f.flip()
	if err == nil || len(fps) != 1 || f.retry != 1 {
		t.Fatalf("flip 1: %d fps, err %v, retry %d; want 1 fp, an error and gen 1 to retry", len(fps), err, f.retry)
	}

	// The leftover of map 1 is drained before XDP switches back to it.
	store.packet(ebpf.Fingerprint{Packets: 3})
	fps, _, err = f.flip()
	if err != nil || len(fps) != 2 || f.retry != 0 {
		t.Fatalf("flip 2: %d fps, err %v, retry %d; want the leftover and the new fp", len(fps), err, f.retry)
	}
	if fps[0].Packets != 2 || fps[1].Packets != 3 {
		t.Errorf("flip 2 fps = %+v, want 2 then 3 packets", fps)
	}
	if len(store.maps[1]) != 0 {
		t.Errorf("map 1 still holds %d entries after XDP switched back", len(store.maps[1]))
	}
}

func TestNextGenerationAlternatesAcrossWrap(t *testing.T) {
	for _, gen := range []uint32{1, 2, 0xFFFFFFFE, 0xFFFFFFFF} {
		next := nextGeneration(gen)
		if next == 0 || next&1 == gen&1 {
			t.Errorf("nextGeneration(%#x) = %#x: must be non-zero with the other parity", gen, next)
		}
	}
}

func fpFor(dst string, port uint16, packets uint64) ebpf.Fingerprint {
	var k ebpf.FingerprintKey
	ip := net.ParseIP(dst)
	if v4 := ip.To4(); v4 != nil {
		copy(k.Dst[:], v4)
	} else {
		copy(k.Dst[:], ip)
		k.Family = 1
	}
	k.DstPort = port
	return ebpf.Fingerprint{Key: k, Packets: packets, Bytes: packets * 100}
}

func TestSelectTopFingerprints(t *testing.T) {
	var fps []ebpf.Fingerprint
	// a: 5 buckets, 15 packets; b: 2 buckets, 100 packets; c: 1 bucket, 1 packet.
	for i := range 5 {
		fps = append(fps, fpFor("192.0.2.1", uint16(i), uint64(i+1)))
	}
	fps = append(fps, fpFor("2001:db8::1", 1, 60), fpFor("2001:db8::1", 2, 40), fpFor("192.0.2.3", 1, 1))

	kept, cut := selectTopFingerprints(fps, 3, 2)
	if cut.destinations != 1 || cut.buckets != 1+2 {
		t.Errorf("cut = %+v, want 1 destination and 3 buckets", cut)
	}
	if len(kept) != 5 {
		t.Fatalf("kept %d buckets, want 5: %+v", len(kept), kept)
	}
	// Busiest destination first, buckets by packets within it.
	want := []uint64{60, 40, 5, 4, 3}
	for i, fp := range kept {
		if fp.Packets != want[i] {
			t.Errorf("kept[%d] = %d packets, want %d", i, fp.Packets, want[i])
		}
	}
	if !kept[0].Key.DstIP().Equal(net.ParseIP("2001:db8::1")) {
		t.Errorf("first destination = %s", kept[0].Key.DstIP())
	}

	kept, cut = selectTopFingerprints(fps, 32, 256)
	if len(kept) != len(fps) || cut != (fingerprintCut{}) {
		t.Errorf("under the caps: kept %d of %d, cut %+v", len(kept), len(fps), cut)
	}
	if kept, cut := selectTopFingerprints(nil, 32, 256); len(kept) != 0 || cut != (fingerprintCut{}) {
		t.Errorf("empty input: kept %d, cut %+v", len(kept), cut)
	}
}

// An IPv4 and an IPv6 destination with the same leading bytes stay apart.
func TestSelectTopFingerprintsFamilies(t *testing.T) {
	a := fpFor("192.0.2.1", 1, 1)
	b := a
	b.Key.Family = 1
	kept, cut := selectTopFingerprints([]ebpf.Fingerprint{a, b}, 1, 256)
	if len(kept) != 2 || cut.buckets != 0 {
		t.Errorf("kept %d, cut %+v; want both families kept", len(kept), cut)
	}
}

func TestFingerprintSignal(t *testing.T) {
	fp := fpFor("192.0.2.1", 5410, 7)
	fp.Key.Proto = 17
	fp.Key.SizeBucket = 2
	fp.Key.TTLBucket = 2
	fp.Key.Dropped = 1
	copy(fp.Key.SrcNet[:], net.ParseIP("198.51.100.0").To4())
	now := time.Unix(1700000000, 0)
	sig := fingerprintSignal("scrub-1", fp, 9600*time.Millisecond, now, 3)

	if sig.Type != apiv1.SignalType_SIGNAL_SCRUB_FINGERPRINT || sig.Source != apiv1.SignalSource_SOURCE_EBPF {
		t.Errorf("type/source = %s/%s", sig.Type, sig.Source)
	}
	if len(sig.Ip) != 0 {
		t.Errorf("Ip = %v, want empty so older analyzers drop it", sig.Ip)
	}
	f := sig.Fingerprint
	if f.CollectorId != "scrub-1" || f.Protocol != 17 || f.DstPort != 5410 || f.SizeBucket != 2 || f.TtlBucket != 2 ||
		!f.Dropped || f.Packets != 7 || f.Bytes != 700 || f.IntervalSeconds != 10 {
		t.Errorf("fingerprint = %+v", f)
	}
	if !net.IP(f.DstIp).Equal(net.ParseIP("192.0.2.1")) || len(f.DstIp) != 4 {
		t.Errorf("dst_ip = %v", f.DstIp)
	}
	if !net.IP(f.SrcNet).Equal(net.ParseIP("198.51.100.0")) || len(f.SrcNet) != 4 {
		t.Errorf("src_net = %v", f.SrcNet)
	}
	if s := fingerprintSignal("x", fp, 100*time.Millisecond, now, 0); s.Fingerprint.IntervalSeconds != 1 {
		t.Errorf("sub-second interval reported as %d s, want 1", s.Fingerprint.IntervalSeconds)
	}
}

func TestDestinationTotals(t *testing.T) {
	fps := []ebpf.Fingerprint{fpFor("192.0.2.1", 1, 10), fpFor("192.0.2.1", 2, 20), fpFor("192.0.2.1", 3, 30), fpFor("2001:db8::1", 4, 100)}
	fps[1].Key.Dropped = 1
	fps[1].Syns = 20
	fps[2].Syns = 25 // shares its bucket with other packets

	got := destinationTotals(fps, 0, 1400*time.Millisecond, 10)
	if len(got) != 2 || !net.IP(got[0].DstIp).Equal(net.ParseIP("2001:db8::1")) || got[0].Packets != 100 || got[0].SynPackets != 0 {
		t.Fatalf("totals = %v, want the IPv6 destination first", got)
	}
	if d := got[1]; d.Packets != 60 || d.DroppedPackets != 20 || d.SynPackets != 45 || d.IntervalMs != 1400 || len(d.DstIp) != 4 {
		t.Errorf("totals = %v", d)
	}
	if got := destinationTotals(fps, 0, time.Second, 1); len(got) != 1 {
		t.Errorf("limit 1 kept %d destinations", len(got))
	}
}

// Packets without a bucket go to the destinations that fill the map.
func TestDestinationTotalsSplitsOverflow(t *testing.T) {
	var fps []ebpf.Fingerprint
	for i := range 995 {
		fp := fpFor("192.0.2.1", uint16(i), 1)
		fp.Syns = 1
		fps = append(fps, fp)
	}
	for i := range 5 {
		fps = append(fps, fpFor("192.0.2.2", uint16(i), uint64(1000+i)))
	}
	got := destinationTotals(fps, 100000, 10*time.Second, 10)
	if len(got) != 2 || got[0].Packets != 100495 || got[0].SynPackets != 100495 || got[0].DroppedPackets != 0 {
		t.Errorf("flooded destination = %v, want 995 plus 99.5%% of the overflow", got)
	}
	if got[1].Packets != 5510 {
		t.Errorf("busy destination with few buckets = %v, want its own and 0.5%% of the overflow", got[1])
	}
}

// A flood over many addresses fills the map too; each gets its part.
func TestDestinationTotalsManyTargets(t *testing.T) {
	var fps []ebpf.Fingerprint
	for i := range 2000 {
		fps = append(fps, fpFor(fmt.Sprintf("192.0.2.%d", i%200), uint16(i), 1))
	}
	for _, d := range destinationTotals(fps, 200000, 10*time.Second, 256) {
		if d.Packets != 1010 {
			t.Fatalf("%v, want 10 plus a 200th of the overflow", d)
		}
	}
}

// A flood whose drops are sampled opens fewer buckets per packet, which must not
// push its share of the overflow to other destinations.
func TestDestinationTotalsWeighsSampledBuckets(t *testing.T) {
	var fps []ebpf.Fingerprint
	for i := range 100 {
		flood := fpFor("192.0.2.1", uint16(i), 16)
		flood.Key.Dropped, flood.Sample = 1, 16
		fps = append(fps, flood, fpFor("192.0.2.2", uint16(i), uint64(1+i%2)))
	}
	got := destinationTotals(fps, 17000, 10*time.Second, 10)
	if len(got) != 2 || got[0].Packets != 1600+16000 || got[0].DroppedPackets != 17600 || got[1].Packets != 150+1000 {
		t.Errorf("totals = %v, want the overflow split 16 to 1", got)
	}
}

// The weight of a bucket is its recorded sampling rate, whatever its count looks
// like: even counts need not be sampled, and sampled ones can be multiples of more
// than the rate.
func TestDestinationTotalsDoesNotGuessSampling(t *testing.T) {
	for _, tc := range []struct {
		name           string
		sample         uint32
		packets        uint64
		busy, busyMiss uint64 // packets of the other destination, unsampled, and its share
	}{
		{"unsampled even counts", 1, 1024, 3, 50000},
		{"both even", 1, 2, 4096, 50000},
		{"sampled, multiples of more than the rate", 4, 64, 3, 20000},
		{"sampled, multiples of the highest rate", 16, 1024, 1, 5882},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var fps []ebpf.Fingerprint
			for i := range 10 {
				a, b := fpFor("192.0.2.1", uint16(i), tc.packets), fpFor("192.0.2.2", uint16(i), tc.busy)
				a.Sample, b.Sample = tc.sample, 1
				a.Syns = a.Packets
				fps = append(fps, a, b)
			}
			for _, d := range destinationTotals(fps, 100000, 10*time.Second, 10) {
				want, syns := 10*tc.busy+tc.busyMiss, uint64(0)
				if d.DstIp[3] == 1 {
					want = 10*tc.packets + 100000 - tc.busyMiss
					syns = want
				}
				// Shares are rounded down.
				if d.Packets+1 < want || d.Packets > want || d.SynPackets+1 < syns || d.SynPackets > syns {
					t.Errorf("%v: %d packets, %d SYNs; want %d and %d", net.IP(d.DstIp), d.Packets, d.SynPackets, want, syns)
				}
			}
		})
	}
}

// Packets counted with less detail belong to the totals, but only those without
// their source network are reported as a bucket.
func TestFingerprintsWithLessDetail(t *testing.T) {
	full, noSource, total := fpFor("192.0.2.1", 53, 10), fpFor("192.0.2.1", 53, 500), fpFor("192.0.2.1", 0, 3000)
	copy(full.Key.SrcNet[:], net.ParseIP("198.51.100.0").To4())
	noSource.Detail, noSource.Key.Dropped, noSource.Syns = ebpf.FingerprintNoSource, 1, 400
	total.Detail, total.Key.Dropped = ebpf.FingerprintTotal, 1
	fps := []ebpf.Fingerprint{full, noSource, total, fpFor("192.0.2.2", 53, 2000)}

	got := destinationTotals(fps, 0, time.Second, 10)
	if len(got) != 2 || got[0].Packets != 3510 || got[0].DroppedPackets != 3500 || got[0].SynPackets != 400 || got[1].Packets != 2000 {
		t.Errorf("totals = %v, want every bucket counted", got)
	}

	// The total makes the flooded destination the busiest.
	kept, cut := selectTopFingerprints(fps, 32, 1)
	if len(kept) != 2 || kept[0] != noSource || kept[1] != full || cut != (fingerprintCut{buckets: 1, destinations: 1}) {
		t.Errorf("kept %+v, cut %+v; want the two buckets of the flooded destination", kept, cut)
	}
	if s := fingerprintSignal("x", noSource, time.Second, time.Now(), 0).Fingerprint; len(s.SrcNet) != 0 || s.DstPort != 53 || s.Unestablished {
		t.Errorf("fingerprint = %v, want no source network", s)
	}
}

// Rates that cover more than their interval must not look like a flood.
func TestFlushSkipsTotalsAfterFailure(t *testing.T) {
	store := &fakeFPStore{}
	c := &Collector{signalQueue: make(chan *apiv1.Signal, 100), Logger: logrus.New(), Config: Config{FingerprintTop: 32}}
	c.fingerprints = newFingerprinter(store)
	c.fingerprints.sleep = func(time.Duration) {}
	c.connected.Store(true)
	if err := c.fingerprints.start(); err != nil {
		t.Fatal(err)
	}
	for i, want := range []bool{true, false, false, true} {
		store.packet(fpFor("192.0.2.1", 1, 1))
		store.packet(fpFor("192.0.2.1", 2, 1))
		store.drainFail = i == 1
		c.flushFingerprints()
		totals := 0
		for len(c.signalQueue) > 0 {
			if sig := <-c.signalQueue; sig.Type == apiv1.SignalType_SIGNAL_SCRUB_DESTINATION {
				totals++
			}
		}
		if (totals == 1) != want {
			t.Errorf("flush %d: %d totals, want them sent: %v", i, totals, want)
		}
	}
}

func TestFingerprinterOverflowIsPerInterval(t *testing.T) {
	store := &fakeFPStore{missed: 5}
	f := newFingerprinter(store)
	for _, want := range []uint64{5, 0} {
		if got, err := f.overflow(); err != nil || got != want {
			t.Errorf("overflow = %d, %v; want %d", got, err, want)
		}
	}
}

// The overflow is split among the destinations seen only while the totals are
// estimates.
func TestFlushOverflowWithExactTotals(t *testing.T) {
	for exact, want := range map[bool]uint64{false: 101, true: 1} {
		store := &fakeFPStore{missed: 100}
		c := &Collector{signalQueue: make(chan *apiv1.Signal, 100), Logger: logrus.New(), Config: Config{FingerprintTop: 32, FingerprintExactTotals: exact}}
		c.fingerprints = newFingerprinter(store)
		c.fingerprints.sleep = func(time.Duration) {}
		c.connected.Store(true)
		if err := c.fingerprints.start(); err != nil {
			t.Fatal(err)
		}
		store.packet(fpFor("192.0.2.1", 1, 1))
		c.flushFingerprints()
		if d := (<-c.signalQueue).ScrubDestination; d.GetPackets() != want {
			t.Errorf("exact totals %v: %v, want %d packets", exact, d, want)
		}
	}
}

// offerSignal must never block or evict what is already queued.
func TestOfferSignalDoesNotEvict(t *testing.T) {
	c := &Collector{signalQueue: make(chan *apiv1.Signal, 1), Logger: logrus.New()}
	first := &apiv1.Signal{Id: "detection"}
	c.signalQueue <- first
	c.offerSignal(&apiv1.Signal{Id: "fingerprint"})
	if got := <-c.signalQueue; got != first {
		t.Errorf("queue head = %s, want the detection signal", got.Id)
	}
}
