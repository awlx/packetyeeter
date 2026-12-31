package collector

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"net/netip"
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

// fingerprinter alternates XDP between the two sets of fingerprint maps, so one is
// only read once XDP has stopped writing to it.
type fingerprinter struct {
	store  fingerprintStore
	gen    uint32
	retry  uint32 // generation whose maps were not fully drained; 0 = none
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
// wrap, so the next generation always selects the other maps.
func nextGeneration(gen uint32) uint32 {
	next := gen + 1
	if next == 0 {
		next = 2
	}
	return next
}

// flip switches XDP to the other maps and returns what the previous ones
// collected, and over how long.
func (f *fingerprinter) flip() ([]ebpf.Fingerprint, time.Duration, error) {
	old := f.gen
	next := nextGeneration(old)
	// Maps left partly drained are idle until XDP switches back to them:
	// finish draining them first, so stale entries are not mixed into the
	// new interval. Their leftovers are reported with this interval.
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
// buckets too. FingerprintTotal buckets only count for the order of the
// destinations: they describe no traffic a controller could filter.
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
		if fp.Detail != ebpf.FingerprintTotal {
			d.buckets = append(d.buckets, fp)
		}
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
		cmp.Compare(a.Detail, b.Detail),
		bytes.Compare(ka.SrcNet[:], kb.SrcNet[:]),
		cmp.Compare(ka.Proto, kb.Proto),
		cmp.Compare(ka.DstPort, kb.DstPort),
		cmp.Compare(ka.SizeBucket, kb.SizeBucket),
		cmp.Compare(ka.TTLBucket, kb.TTLBucket),
		cmp.Compare(ka.Dropped, kb.Dropped),
		cmp.Compare(ka.Unestablished, kb.Unestablished),
	)
}

func fingerprintSignal(collectorID string, fp ebpf.Fingerprint, interval time.Duration, now time.Time, seq int) *apiv1.Signal {
	secs := uint32(interval.Round(time.Second) / time.Second)
	if secs == 0 {
		secs = 1
	}
	srcNet := fp.Key.SrcNetIP()
	if fp.Key.Unestablished != 0 || fp.Detail != ebpf.FingerprintFull {
		srcNet = nil // counted for all sources together
	}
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
			TtlBucket:       uint32(fp.Key.TTLBucket),
			SrcNet:          srcNet,
			Dropped:         fp.Key.Dropped != 0,
			Packets:         fp.Packets,
			Bytes:           fp.Bytes,
			IntervalSeconds: secs,
			Unestablished:   fp.Key.Unestablished != 0,
		},
	}
}

// destinationTotals sums the buckets of each destination and returns the
// busiest limit ones. A flood from random sources fills the map with buckets of
// its own, and most of its packets are then only counted in missed. They are
// split by the number of buckets, not of packets, since only traffic that keeps
// opening new buckets misses any. A bucket of traffic sampled at one in N stands
// for N of them. With exact totals, what is missed belongs to destinations that no
// map had room for, so the caller passes 0.
func destinationTotals(fps []ebpf.Fingerprint, missed uint64, interval time.Duration, limit int) []*apiv1.ScrubDestination {
	type total struct {
		*apiv1.ScrubDestination
		// Buckets, each counted N times if its traffic was sampled at one in N.
		buckets, dropped, syn float64
	}
	ms := uint32(max(int(interval.Milliseconds()), 1))
	byDst := map[[17]byte]*total{}
	var all float64
	for _, fp := range fps {
		var k [17]byte
		k[0] = fp.Key.Family
		copy(k[1:], fp.Key.Dst[:])
		d := byDst[k]
		if d == nil {
			d = &total{ScrubDestination: &apiv1.ScrubDestination{DstIp: fp.Key.DstIP(), IntervalMs: ms}}
			byDst[k] = d
		}
		d.Packets += fp.Packets
		d.SynPackets += fp.Syns
		weight := float64(max(int(fp.Sample), 1))
		all += weight
		d.buckets += weight
		d.syn += weight * float64(fp.Syns) / float64(max(int(fp.Packets), 1))
		if fp.Key.Dropped != 0 {
			d.DroppedPackets += fp.Packets
			d.dropped += weight
		}
	}
	out := make([]*apiv1.ScrubDestination, 0, len(byDst))
	for _, d := range byDst {
		if missed > 0 {
			share := func(buckets float64) uint64 { return uint64(float64(missed) * buckets / all) }
			d.Packets += share(d.buckets)
			d.DroppedPackets += share(d.dropped)
			d.SynPackets += share(d.syn)
		}
		out = append(out, d.ScrubDestination)
	}
	slices.SortFunc(out, func(a, b *apiv1.ScrubDestination) int {
		return cmp.Or(cmp.Compare(b.Packets, a.Packets), bytes.Compare(a.DstIp, b.DstIp))
	})
	return out[:min(len(out), limit)]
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
	// Taken even if nothing is sent, or the next interval would get them too.
	var hw map[netip.Addr]uint64
	if c.hw != nil {
		hw = c.hw.TakeDestinations()
	}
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
	if c.Config.FingerprintExactTotals {
		// What is missing now belongs to destinations that no map had room for.
		missed = 0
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
		totals = destinationTotals(fps, missed, elapsed, len(fps))
		totals = addHardwareDrops(totals, hw, elapsed, fingerprintMaxDestinations)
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
