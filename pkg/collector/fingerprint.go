package collector

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"slices"
	"time"

	apiv1 "PacketYeeter/api/proto/v1"
	"PacketYeeter/pkg/collector/ebpf"
	"PacketYeeter/pkg/metrics"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/sirupsen/logrus"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	DefaultFingerprintInterval = 10 * time.Second
	DefaultFingerprintTop      = 32
	// fingerprintMaxDestinations bounds the signals per interval to
	// top × this, well under the default signal queue size.
	fingerprintMaxDestinations = 256
	// fingerprintSettle lets packets that read the old generation finish
	// their map update before the map is drained.
	fingerprintSettle = 50 * time.Millisecond
)

type fingerprintStore interface {
	SetFingerprintGeneration(gen uint32) error
	DrainFingerprints(gen uint32) ([]ebpf.Fingerprint, error)
	FingerprintOverflow() (uint64, error)
}

// fingerprinter alternates XDP between the two fingerprint maps, so one is
// only read once XDP has stopped writing to it.
type fingerprinter struct {
	store  fingerprintStore
	gen    uint32
	retry  uint32 // generation whose map was not fully drained; 0 = none
	since  time.Time
	missed uint64 // overflow counter at the last flip
	failed bool   // the last flush was incomplete, so this one covers more than its interval
	settle time.Duration
	sleep  func(time.Duration)
	now    func() time.Time
}

func newFingerprinter(store fingerprintStore) *fingerprinter {
	return &fingerprinter{store: store, settle: fingerprintSettle, sleep: time.Sleep, now: time.Now}
}

func (f *fingerprinter) start() error {
	if err := f.store.SetFingerprintGeneration(1); err != nil {
		return err
	}
	f.gen = 1
	f.since = f.now()
	return nil
}

// nextGeneration skips 0 (off) and keeps the parity alternating across the
// wrap, so the next generation always selects the other map.
func nextGeneration(gen uint32) uint32 {
	next := gen + 1
	if next == 0 {
		next = 2
	}
	return next
}

// flip switches XDP to the other map and returns what the previous one
// collected, and over how long.
func (f *fingerprinter) flip() ([]ebpf.Fingerprint, time.Duration, error) {
	old := f.gen
	next := nextGeneration(old)
	// A map left partly drained is idle until XDP switches back to it:
	// finish draining it first, so stale entries are not mixed into the
	// new interval. Its leftovers are reported with this interval.
	var leftover []ebpf.Fingerprint
	var retryErr error
	if f.retry != 0 {
		leftover, retryErr = f.store.DrainFingerprints(f.retry)
		if retryErr != nil {
			retryErr = fmt.Errorf("retry fingerprint drain: %w", retryErr)
		}
		f.retry = 0
	}
	if err := f.store.SetFingerprintGeneration(next); err != nil {
		return leftover, 0, errors.Join(retryErr, fmt.Errorf("switch fingerprint map: %w", err))
	}
	f.gen = next
	now := f.now()
	elapsed := now.Sub(f.since)
	f.since = now
	f.sleep(f.settle)
	fps, err := f.store.DrainFingerprints(old)
	if err != nil {
		f.retry = old
	}
	return append(leftover, fps...), elapsed, errors.Join(retryErr, err)
}

// overflow returns how many packets found no room in a map since the last call.
func (f *fingerprinter) overflow() (uint64, error) {
	total, err := f.store.FingerprintOverflow()
	if err != nil {
		return 0, err
	}
	n := total - f.missed
	f.missed = total
	return n, nil
}

type fingerprintCut struct {
	buckets      int
	destinations int
}

type fpDest struct {
	key     [17]byte // family + address
	packets uint64
	buckets []ebpf.Fingerprint
}

// selectTopFingerprints keeps the top buckets by packets for each of the
// busiest maxDst destinations. Buckets of dropped destinations count as cut
// buckets too.
func selectTopFingerprints(fps []ebpf.Fingerprint, top, maxDst int) ([]ebpf.Fingerprint, fingerprintCut) {
	byDst := map[[17]byte]*fpDest{}
	var dests []*fpDest
	for _, fp := range fps {
		var k [17]byte
		k[0] = fp.Key.Family
		copy(k[1:], fp.Key.Dst[:])
		d := byDst[k]
		if d == nil {
			d = &fpDest{key: k}
			byDst[k] = d
			dests = append(dests, d)
		}
		d.packets += fp.Packets
		d.buckets = append(d.buckets, fp)
	}
	// Ties are broken on the key so the result does not depend on map order.
	slices.SortFunc(dests, func(a, b *fpDest) int {
		if c := cmp.Compare(b.packets, a.packets); c != 0 {
			return c
		}
		return bytes.Compare(a.key[:], b.key[:])
	})

	var cut fingerprintCut
	if len(dests) > maxDst {
		for _, d := range dests[maxDst:] {
			cut.buckets += len(d.buckets)
		}
		cut.destinations = len(dests) - maxDst
		dests = dests[:maxDst]
	}
	var kept []ebpf.Fingerprint
	for _, d := range dests {
		slices.SortFunc(d.buckets, compareFingerprints)
		if len(d.buckets) > top {
			cut.buckets += len(d.buckets) - top
			d.buckets = d.buckets[:top]
		}
		kept = append(kept, d.buckets...)
	}
	return kept, cut
}

func compareFingerprints(a, b ebpf.Fingerprint) int {
	if c := cmp.Compare(b.Packets, a.Packets); c != 0 {
		return c
	}
	if c := cmp.Compare(b.Bytes, a.Bytes); c != 0 {
		return c
	}
	ka, kb := a.Key, b.Key
	return cmp.Or(
		bytes.Compare(ka.SrcNet[:], kb.SrcNet[:]),
		cmp.Compare(ka.Proto, kb.Proto),
		cmp.Compare(ka.DstPort, kb.DstPort),
		cmp.Compare(ka.SizeBucket, kb.SizeBucket),
		cmp.Compare(ka.TTLSyn, kb.TTLSyn),
		cmp.Compare(ka.Dropped, kb.Dropped),
	)
}

func fingerprintSignal(collectorID string, fp ebpf.Fingerprint, interval time.Duration, now time.Time, seq int) *apiv1.Signal {
	secs := intervalSeconds(interval)
	return &apiv1.Signal{
		Id:        fmt.Sprintf("fingerprint-%d-%d", now.UnixNano(), seq),
		Timestamp: timestamppb.New(now),
		Type:      apiv1.SignalType_SIGNAL_SCRUB_FINGERPRINT,
		Source:    apiv1.SignalSource_SOURCE_EBPF,
		// Ip stays empty: analyzers without fingerprint support drop such
		// signals instead of scoring them.
		Fingerprint: &apiv1.ScrubFingerprint{
			CollectorId:     collectorID,
			DstIp:           fp.Key.DstIP(),
			Protocol:        uint32(fp.Key.Proto),
			DstPort:         uint32(fp.Key.DstPort),
			SizeBucket:      uint32(fp.Key.SizeBucket),
			TtlBucket:       uint32(fp.Key.TTLBucket()),
			SrcNet:          fp.Key.SrcNetIP(),
			Dropped:         fp.Key.Dropped != 0,
			Packets:         fp.Packets,
			Bytes:           fp.Bytes,
			IntervalSeconds: secs,
			TcpSyn:          fp.Key.Syn(),
		},
	}
}

// overflowMinShare is the share of all buckets (1/N) a destination needs to be
// credited with packets that found no room in the map.
const overflowMinShare = 100

// destinationTotals sums the buckets of each destination and returns the
// busiest limit ones. A flood from random sources fills the map with buckets of
// its own, and most of its packets are then only counted in missed. They are
// split by the number of buckets, not of packets, since only traffic that keeps
// opening new buckets misses any. A bucket of traffic sampled at one in N stands
// for N of them.
func destinationTotals(fps []ebpf.Fingerprint, missed uint64, interval time.Duration, limit int) []*apiv1.ScrubDestination {
	type total struct {
		*apiv1.ScrubDestination
		// By whether the packets were dropped, which decides the sampling.
		sides [2]struct{ buckets, syn, bits, sample uint64 }
	}
	secs := intervalSeconds(interval)
	byDst := map[[17]byte]*total{}
	for _, fp := range fps {
		var k [17]byte
		k[0] = fp.Key.Family
		copy(k[1:], fp.Key.Dst[:])
		d := byDst[k]
		if d == nil {
			d = &total{ScrubDestination: &apiv1.ScrubDestination{DstIp: fp.Key.DstIP(), IntervalSeconds: secs}}
			byDst[k] = d
		}
		d.Packets += fp.Packets
		side := &d.sides[0]
		if fp.Key.Dropped != 0 {
			d.DroppedPackets += fp.Packets
			side = &d.sides[1]
		}
		side.buckets++
		side.bits |= fp.Packets
		if fp.Key.Syn() {
			d.SynPackets += fp.Packets
			side.syn++
		}
	}
	out := make([]*apiv1.ScrubDestination, 0, len(byDst))
	var all uint64
	for _, d := range byDst {
		for i := range d.sides {
			side := &d.sides[i]
			// Counts are scaled up by N, a power of two: the lowest bit set in
			// any of them.
			side.sample = min(side.bits&-side.bits, ebpf.MaxSample)
			all += side.buckets * side.sample
		}
	}
	for _, d := range byDst {
		forwarded, dropped := d.sides[0].buckets*d.sides[0].sample, d.sides[1].buckets*d.sides[1].sample
		if missed > 0 && (forwarded+dropped)*overflowMinShare >= all {
			share := func(buckets uint64) uint64 {
				return uint64(float64(missed) * float64(buckets) / float64(all))
			}
			d.Packets += share(forwarded + dropped)
			d.DroppedPackets += share(dropped)
			d.SynPackets += share(d.sides[0].syn*d.sides[0].sample + d.sides[1].syn*d.sides[1].sample)
		}
		out = append(out, d.ScrubDestination)
	}
	slices.SortFunc(out, func(a, b *apiv1.ScrubDestination) int {
		return cmp.Or(cmp.Compare(b.Packets, a.Packets), bytes.Compare(a.DstIp, b.DstIp))
	})
	return out[:min(len(out), limit)]
}

func intervalSeconds(d time.Duration) uint32 {
	secs := uint32(d.Round(time.Second) / time.Second)
	if secs == 0 {
		return 1
	}
	return secs
}

func (c *Collector) runFingerprints() {
	defer c.wg.Done()
	ticker := time.NewTicker(c.Config.FingerprintInterval)
	defer ticker.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-ticker.C:
			c.flushFingerprints()
		}
	}
}

func (c *Collector) flushFingerprints() {
	fps, elapsed, err := c.fingerprints.flip()
	if err != nil {
		// A partial drain still yields what it read; the rest is reported
		// with a later interval.
		metrics.ScrubFingerprintDrainErrors.Inc()
		c.Logger.WithError(err).Warn("Failed to read scrub fingerprints")
	}
	missed, overflowErr := c.fingerprints.overflow()
	if overflowErr != nil {
		c.Logger.WithError(overflowErr).Warn("Failed to read the fingerprint overflow counter")
	}
	// After a failure, the next flush has some of this one's packets too. Rates
	// from either could show a flood that does not exist.
	failed := err != nil || overflowErr != nil
	wrongRates := failed || c.fingerprints.failed
	c.fingerprints.failed = failed
	if err != nil && len(fps) == 0 {
		return
	}
	metrics.ScrubFingerprintBuckets.Set(float64(len(fps)))
	var totals []*apiv1.ScrubDestination
	if !wrongRates {
		totals = destinationTotals(fps, missed, elapsed, fingerprintMaxDestinations)
	}
	kept, cut := selectTopFingerprints(fps, c.Config.FingerprintTop, fingerprintMaxDestinations)
	metrics.ScrubFingerprintCapped.WithLabelValues("bucket").Add(float64(cut.buckets))
	metrics.ScrubFingerprintCapped.WithLabelValues("destination").Add(float64(cut.destinations))
	// The sender discards signals while disconnected anyway.
	if !c.connected.Load() {
		return
	}
	now := time.Now()
	// First, so that a nearly full queue drops buckets rather than totals.
	for i, d := range totals {
		c.offerSignal(&apiv1.Signal{
			Id:        fmt.Sprintf("destination-%d-%d", now.UnixNano(), i),
			Timestamp: timestamppb.New(now),
			Type:      apiv1.SignalType_SIGNAL_SCRUB_DESTINATION,
			Source:    apiv1.SignalSource_SOURCE_EBPF,
			// Ip stays empty, as for fingerprints.
			ScrubDestination: d,
		})
	}
	for i, fp := range kept {
		c.offerSignal(fingerprintSignal(c.collectorID, fp, elapsed, now, i))
	}
}

// offerSignal enqueues without evicting older signals: a burst of telemetry
// must not push detection signals out of a full queue.
func (c *Collector) offerSignal(signal *apiv1.Signal) {
	select {
	case c.signalQueue <- signal:
		c.recordSignalQueued()
	default:
		c.recordSignalDrop()
	}
}

// fingerprintOverflowMetric reads the kernel counter at scrape time.
type fingerprintOverflowMetric struct {
	read   func() (uint64, error)
	logger *logrus.Logger
}

func (m *fingerprintOverflowMetric) Describe(ch chan<- *prometheus.Desc) {
	ch <- metrics.ScrubFingerprintOverflowDesc
}

func (m *fingerprintOverflowMetric) Collect(ch chan<- prometheus.Metric) {
	n, err := m.read()
	if err != nil {
		m.logger.WithError(err).Warn("Failed to read fingerprint overflow counter")
		return
	}
	ch <- prometheus.MustNewConstMetric(metrics.ScrubFingerprintOverflowDesc, prometheus.CounterValue, float64(n))
}
