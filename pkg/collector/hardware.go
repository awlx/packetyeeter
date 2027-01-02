package collector

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"

	apiv1 "PacketYeeter/api/proto/v1"
	"PacketYeeter/pkg/collector/ebpf"
	"PacketYeeter/pkg/collector/hwdrop"
	"PacketYeeter/pkg/metrics"
	"PacketYeeter/pkg/scrubrules"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/sirupsen/logrus"
)

// hardwareDrops connects the rule engine to the network card. The engine calls
// it under its own lock.
type hardwareDrops struct {
	manager *hwdrop.Manager
	minPPS  uint64
	// dropped returns all the packets that XDP dropped.
	dropped    func() (uint64, error)
	localAddrs func() ([]netip.Addr, error)
	now        func() time.Time
	logger     *logrus.Logger

	local     []netip.Addr // the last ones known
	last      uint64       // of dropped
	lastAt    time.Time
	lastError string
}

// report logs an error when it changes, not every second.
func (h *hardwareDrops) report(err error, msg string) {
	text := ""
	if err != nil {
		text = msg + err.Error()
	}
	if err != nil && text != h.lastError {
		h.logger.WithError(err).Warn(msg)
	}
	h.lastError = text
}

// retain takes out what does not fit next. Unless rules just expire, it returns an
// error if the card still drops packets that next lets through and old does not.
func (h *hardwareDrops) retain(old, next map[string]*scrubrules.Rule, expiry bool) error {
	if local, err := h.localAddrs(); err == nil {
		h.local = local
	}
	active := slices.Collect(maps.Values(next))
	h.manager.Retain(active, h.local)
	if expiry {
		return nil
	}
	return h.manager.Overruled(slices.Collect(maps.Values(old)), active)
}

func (h *hardwareDrops) counts() map[string]hwdrop.Counts {
	if h == nil {
		return nil
	}
	return h.manager.Counts()
}

// flooded reports whether any rule can have dropped minPPS since the last call.
func (h *hardwareDrops) flooded(now time.Time) (bool, error) {
	total, err := h.dropped()
	if err != nil {
		return false, err
	}
	elapsed := now.Sub(h.lastAt).Seconds()
	busy := elapsed > 0 && total >= h.last && float64(total-h.last) >= float64(h.minPPS)*elapsed
	h.last, h.lastAt = total, now
	return busy, nil
}

// tickHardware reads the card's counters and moves rules in and out.
func (e *ruleEngine) tickHardware() {
	e.mu.Lock()
	if e.hw == nil {
		e.mu.Unlock()
		return
	}
	read := e.hw.manager.Reader()
	e.mu.Unlock()
	reading := read()

	e.mu.Lock()
	defer e.mu.Unlock()
	h := e.hw
	if h == nil {
		return // stopped meanwhile
	}
	now := h.now()
	drops, err := e.busyDrops(now)
	local, addrErr := h.localAddrs()
	if addrErr == nil {
		h.local = local
	}
	h.report(errors.Join(err, addrErr), "No further rules move into the network card")
	h.manager.Hold = e.unsure || err != nil || addrErr != nil
	h.manager.Tick(now, reading, slices.Collect(maps.Values(e.rules)), h.local, drops)
}

// busyDrops returns the packets that XDP dropped by rule, or nothing if no rule
// can be busy enough for the card, as reading thousands of counters takes time.
func (e *ruleEngine) busyDrops(now time.Time) (map[string]uint64, error) {
	if e.hw.minPPS == 0 {
		return nil, nil
	}
	if flooded, err := e.hw.flooded(now); err != nil || !flooded {
		return nil, err
	}
	out := map[string]uint64{}
	for id, ir := range e.installed {
		if ir.body.Action != ebpf.RuleActionDrop {
			continue
		}
		n, err := e.maps.ReadRuleCounter(ir.slot)
		if err != nil {
			return nil, fmt.Errorf("count of rule %q: %w", id, err)
		}
		out[id] = n.DroppedPackets
	}
	return out, nil
}

func nodeAddrs() ([]netip.Addr, error) {
	ips, err := nodeIPs()
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if a, ok := netip.AddrFromSlice(ip); ok {
			out = append(out, a.Unmap())
		}
	}
	return out, nil
}

// removeStaleHardwareDrops removes filters that a killed run left in the card,
// where they go on dropping without any rule. It comes before everything that can
// fail at start-up.
func (c *Collector) removeStaleHardwareDrops() {
	n, err := hwdrop.RemoveStale(c.Config.Interface)
	if n > 0 {
		c.Logger.WithField("filters", n).Warn("Removed drop filters that an earlier run left in the network card")
	}
	var clean *hwdrop.CleanError
	if errors.As(err, &clean) {
		c.Logger.WithError(err).Warn("A filter of an earlier run is left in the network card. It drops nothing, but hw-tc-offload cannot be turned off")
	} else if err != nil {
		c.Logger.WithError(err).Error("Failed to check the network card for drop filters of an earlier run. Any that are left still drop; list them with: tc filter show dev " + c.Config.Interface + " ingress")
	}
}

// openCard is replaced in tests.
var openCard = hwdrop.OpenTC

func (c *Collector) startHardwareDrops() {
	if !c.Config.ScrubHWPredrop {
		return
	}
	if c.Config.DryRun {
		c.Logger.Info("-dry-run: dropping nothing in the network card")
		return
	}
	c.hw = hwdrop.NewManager(hwdrop.Config{
		MinPPS:       c.Config.ScrubHWPredropMinPPS,
		Open:         func() (hwdrop.Card, error) { return openCard(c.Config.Interface) },
		Destinations: c.fingerprints != nil,
		Delay:        hwdrop.CountDelay,
		Logger:       c.Logger,
	}, time.Now())
	c.rules.hw = &hardwareDrops{
		manager: c.hw, minPPS: c.Config.ScrubHWPredropMinPPS, logger: c.Logger,
		dropped:    c.scrubDropped,
		localAddrs: nodeAddrs,
		now:        time.Now,
	}
}

func (c *Collector) scrubDropped() (uint64, error) {
	st, err := c.Maps.ReadScrubStats()
	if err != nil {
		return 0, err
	}
	n := uint64(0)
	for _, family := range st.Verdicts[scrubVerdictDrop] {
		n += family.Packets
	}
	return n, nil
}

// stopHardwareDrops takes all rules out of the card and keeps them out.
func (c *Collector) stopHardwareDrops() {
	if c.hw == nil {
		return
	}
	c.rules.mu.Lock()
	defer c.rules.mu.Unlock()
	c.rules.hw = nil
	if err := c.hw.Close(); err != nil {
		c.Logger.WithError(err).Errorf("The network card may still drop packets; see: tc filter show dev %s ingress", c.Config.Interface)
	}
	if err := hwdrop.RemoveQdisc(c.Config.Interface); err != nil {
		c.Logger.WithError(err).Warnf("Failed to remove the empty clsact qdisc from %s; it does no harm", c.Config.Interface)
	}
}

// addHardwareDrops adds what the card dropped to the totals of each destination,
// since no fingerprint has those packets, and returns the busiest limit ones.
func addHardwareDrops(totals []*apiv1.ScrubDestination, hw map[netip.Addr]uint64, interval time.Duration, limit int) []*apiv1.ScrubDestination {
	if len(hw) == 0 {
		return totals[:min(len(totals), limit)] // sorted already
	}
	byDst := make(map[string]*apiv1.ScrubDestination, len(totals))
	for _, d := range totals {
		byDst[string(d.DstIp)] = d
	}
	for addr, packets := range hw {
		ip := addr.AsSlice()
		d := byDst[string(ip)]
		if d == nil {
			d = &apiv1.ScrubDestination{DstIp: ip, IntervalMs: uint32(max(int(interval.Milliseconds()), 1))}
			totals = append(totals, d)
		}
		d.Packets += packets
		d.DroppedPackets += packets
		d.HardwarePackets = packets
	}
	slices.SortFunc(totals, func(a, b *apiv1.ScrubDestination) int {
		return cmp.Or(cmp.Compare(b.Packets, a.Packets), bytes.Compare(a.DstIp, b.DstIp))
	})
	return totals[:min(len(totals), limit)]
}

type hardwareCounts interface {
	Totals() [2]hwdrop.Counts
	Status() hwdrop.Status
}

func describeHardware(ch chan<- *prometheus.Desc) {
	ch <- metrics.ScrubHWUpDesc
	ch <- metrics.ScrubHWPacketsDesc
	ch <- metrics.ScrubHWBytesDesc
	ch <- metrics.ScrubHWRulesDesc
	ch <- metrics.ScrubHWFiltersDesc
	ch <- metrics.ScrubHWStuckDesc
	ch <- metrics.ScrubHWSkippedDesc
	ch <- metrics.ScrubHWErrorsDesc
}

func collectHardware(ch chan<- prometheus.Metric, totals [2]hwdrop.Counts, st hwdrop.Status) {
	send := func(d *prometheus.Desc, t prometheus.ValueType, v float64, labels ...string) {
		ch <- prometheus.MustNewConstMetric(d, t, v, labels...)
	}
	up := 0.0
	if st.Up {
		up = 1
	}
	send(metrics.ScrubHWUpDesc, prometheus.GaugeValue, up)
	for f, n := range totals {
		send(metrics.ScrubHWPacketsDesc, prometheus.CounterValue, float64(n.Packets), ebpf.ScrubFamilyNames[f])
		send(metrics.ScrubHWBytesDesc, prometheus.CounterValue, float64(n.FrameBytes), ebpf.ScrubFamilyNames[f])
	}
	send(metrics.ScrubHWRulesDesc, prometheus.GaugeValue, float64(st.Rules))
	send(metrics.ScrubHWFiltersDesc, prometheus.GaugeValue, float64(st.Filters))
	send(metrics.ScrubHWStuckDesc, prometheus.GaugeValue, float64(st.Stuck))
	for _, reason := range hwdrop.SkipReasons {
		send(metrics.ScrubHWSkippedDesc, prometheus.GaugeValue, float64(st.Skipped[reason]), reason)
	}
	for _, op := range hwdrop.ErrorOps {
		send(metrics.ScrubHWErrorsDesc, prometheus.CounterValue, float64(st.Errors[op]), op)
	}
}
