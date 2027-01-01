package collector

import (
	"errors"
	"io"
	"maps"
	"net/netip"
	"strings"
	"testing"
	"time"

	apiv1 "PacketYeeter/api/proto/v1"
	"PacketYeeter/pkg/collector/ebpf"
	"PacketYeeter/pkg/collector/hwdrop"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/sirupsen/logrus"
)

// fakeCard keeps the order of what happens to it and to XDP's rules in log.
type fakeCard struct {
	filters map[uint32]hwdrop.Match
	stats   map[uint32]hwdrop.Counts
	log     *[]string
	closed  bool
}

func (c *fakeCard) Install(h uint32, m hwdrop.Match) error {
	c.filters[h] = m
	*c.log = append(*c.log, "install "+m.Dst.String())
	return nil
}

func (c *fakeCard) Remove(h uint32) error {
	*c.log = append(*c.log, "remove "+c.filters[h].Dst.String())
	delete(c.filters, h)
	return nil
}

func (c *fakeCard) Read() (map[uint32]hwdrop.Sample, error) {
	out := map[uint32]hwdrop.Sample{}
	for h := range c.filters {
		out[h] = hwdrop.Sample{Counts: c.stats[h]}
	}
	return out, nil
}

func (c *fakeCard) Check() error { return nil }

func (c *fakeCard) Close() error { c.closed = true; return nil }

type hwBench struct {
	*Collector
	now  time.Time
	card *fakeCard
	xdp  *fakeRuleMaps
	log  []string
	// total is what XDP dropped for all rules.
	total uint64
}

func (b *hwBench) tick() {
	b.now = b.now.Add(time.Second)
	b.rules.tickHardware()
}

// newHWBench has an engine that moves every rule into the card at each tick.
func newHWBench(t *testing.T) *hwBench {
	logger := logrus.New()
	logger.SetOutput(io.Discard)
	b := &hwBench{xdp: newFakeRuleMaps(), now: ruleT0}
	b.card = &fakeCard{filters: map[uint32]hwdrop.Match{}, stats: map[uint32]hwdrop.Counts{}, log: &b.log}
	b.xdp.swapFail = func(fam, _ int) error {
		if fam == 0 {
			b.log = append(b.log, "swap")
		}
		return nil
	}
	m := hwdrop.NewManager(hwdrop.Config{
		Destinations: true, Logger: logger, Open: func() (hwdrop.Card, error) { return b.card, nil },
	}, ruleT0)
	e := newRuleEngine(b.xdp)
	e.hw = &hardwareDrops{
		manager: m, logger: logger,
		dropped:    func() (uint64, error) { return b.total, nil },
		now:        func() time.Time { return b.now },
		localAddrs: func() ([]netip.Addr, error) { return nil, nil },
	}
	b.Collector = &Collector{Logger: logger, rules: e, hw: m}
	return b
}

func (b *hwBench) took(t *testing.T, want ...string) {
	t.Helper()
	if got := strings.Join(b.log, ", "); got != strings.Join(want, ", ") {
		t.Errorf("got %q, want %q", got, strings.Join(want, ", "))
	}
	b.log = nil
}

func TestHardwareFollowsRules(t *testing.T) {
	b := newHWBench(t)
	mustApply(t, b.rules, upsert(testRule("a", "192.0.2.1/32", 5)), ruleT0)
	b.took(t, "swap")
	b.tick()
	b.took(t, "install 192.0.2.1/32")

	pass := func(r *apiv1.Rule) { r.Action = apiv1.RuleAction_RULE_ACTION_PASS }
	mustApply(t, b.rules, upsert(testRule("p", "192.0.2.0/24", 1, pass)), ruleT0)
	b.took(t, "remove 192.0.2.1/32", "swap")
	b.tick()
	b.took(t)

	mustApply(t, b.rules, &apiv1.RuleSetDelta{Remove: []string{"p"}}, ruleT0)
	b.tick()
	b.took(t, "swap", "install 192.0.2.1/32")

	// XDP refuses the change: the rule stays, and returns to the card.
	b.xdp.swapErr[0] = errors.New("no memory")
	if _, err := b.rules.Apply(&apiv1.RuleSetDelta{Remove: []string{"a"}}, ruleT0); err == nil {
		t.Fatal("no error")
	}
	b.took(t, "remove 192.0.2.1/32", "swap")
	b.tick()
	b.took(t, "install 192.0.2.1/32")

	if _, err := b.rules.Expire(ruleT0.Add(100 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	b.took(t, "remove 192.0.2.1/32", "swap")
}

func TestHardwareStaysEmptyAfterStop(t *testing.T) {
	b := newHWBench(t)
	mustApply(t, b.rules, upsert(testRule("a", "192.0.2.1/32", 5)), ruleT0)
	b.tick()
	b.stopHardwareDrops()
	mustApply(t, b.rules, upsert(testRule("b", "192.0.2.2/32", 5)), ruleT0)
	b.tick()
	if len(b.card.filters) != 0 || !b.card.closed {
		t.Errorf("after the stop: %v, closed %v", b.card.filters, b.card.closed)
	}
}

func TestHardwareAddressErrorKeepsTheLastOnes(t *testing.T) {
	b := newHWBench(t)
	own := []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	b.rules.hw.localAddrs = func() ([]netip.Addr, error) { return own, nil }
	mustApply(t, b.rules, upsert(testRule("a", "192.0.2.0/24", 5)), ruleT0)
	b.rules.hw.localAddrs = func() ([]netip.Addr, error) { return nil, errors.New("netlink") }
	mustApply(t, b.rules, upsert(testRule("b", "198.51.100.1/32", 5)), ruleT0)
	b.tick()
	if len(b.card.filters) != 0 {
		t.Error("the card drops traffic to the node")
	}
}

type fixedHardware struct{}

func (fixedHardware) Totals() [2]hwdrop.Counts {
	return [2]hwdrop.Counts{{Packets: 10, FrameBytes: 640}, {Packets: 1, FrameBytes: 100}}
}

func (fixedHardware) Status() hwdrop.Status {
	return hwdrop.Status{Up: true, Skipped: map[string]int{hwdrop.SkipOverlap: 2}}
}

func TestHardwareDropsAreInTheDropCounters(t *testing.T) {
	var st ebpf.ScrubStats
	st.Verdicts[scrubVerdictDrop][0] = ebpf.ScrubCounter{Packets: 7, Bytes: 700}
	if ebpf.ScrubVerdictNames[scrubVerdictDrop] != "drop" {
		t.Fatal("scrubVerdictDrop is another verdict")
	}
	m := &scrubMetrics{
		stats:       func() (ebpf.ScrubStats, error) { return st, nil },
		ready:       func() error { return nil },
		ruleMatches: func() (map[uint8]uint64, error) { return map[uint8]uint64{ebpf.RuleActionDrop: 5}, nil },
		hardware:    fixedHardware{},
		logger:      logrus.New(),
	}
	reg := prometheus.NewRegistry()
	reg.MustRegister(m)
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]float64{}
	for _, f := range families {
		for _, m := range f.GetMetric() {
			name := strings.TrimPrefix(f.GetName(), "packetyeeter_scrub_")
			for _, l := range m.GetLabel() {
				name += " " + l.GetValue()
			}
			got[name] = m.GetCounter().GetValue() + m.GetGauge().GetValue()
		}
	}
	for name, want := range map[string]float64{
		"packets_total ipv4 drop":      17,
		"packets_total ipv6 drop":      1,
		"bytes_total ipv4 drop":        1340,
		"rule_matches_total drop":      16,
		"rule_matches_total pass":      0,
		"hw_packets_total ipv4":        10,
		"hw_skipped_rules overlap":     2,
		"hw_skipped_rules local":       0,
		"hw_errors_total install":      0,
		"hw_up":                        1,
		"packets_total ipv4 slow_path": 0,
	} {
		if v, ok := got[name]; !ok || v != want {
			t.Errorf("%s = %v (exported: %v), want %v", name, v, ok, want)
		}
	}
}

func TestAddHardwareDrops(t *testing.T) {
	a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")
	totals := []*apiv1.ScrubDestination{
		{DstIp: []byte{192, 0, 2, 9}, Packets: 50},
		{DstIp: a.AsSlice(), Packets: 20, DroppedPackets: 5, SynPackets: 3},
	}
	got := addHardwareDrops(totals, map[netip.Addr]uint64{a: 100, b: 60}, 2*time.Second, 2)
	if len(got) != 2 {
		t.Fatalf("%d destinations", len(got))
	}
	if d := got[0]; d.Packets != 120 || d.DroppedPackets != 105 || d.HardwarePackets != 100 || d.SynPackets != 3 {
		t.Errorf("known destination: %v", d)
	}
	if d := got[1]; string(d.DstIp) != string(b.AsSlice()) || d.Packets != 60 || d.DroppedPackets != 60 || d.IntervalMs != 2000 {
		t.Errorf("destination only the card saw: %v", d)
	}
}

// The card's drops come on top of the totals, estimated (packets are missed) or
// exact (the caller passes none as missed), and get no part of the estimate.
func TestHardwareDropsOnEstimatedTotals(t *testing.T) {
	bucket := func(host, dropped byte, packets uint64) ebpf.Fingerprint {
		fp := ebpf.Fingerprint{Packets: packets}
		fp.Key.Family, fp.Key.Dropped = 0, dropped
		copy(fp.Key.Dst[:], []byte{192, 0, 2, host})
		return fp
	}
	a := netip.MustParseAddr("192.0.2.1")
	for missed, want := range map[uint64][2]uint64{0: {30, 10}, 100: {130, 60}} {
		totals := destinationTotals([]ebpf.Fingerprint{bucket(1, 0, 20), bucket(1, 1, 10)}, missed, time.Second, 2)
		got := addHardwareDrops(totals, map[netip.Addr]uint64{a: 1000}, time.Second, 1)
		if len(got) != 1 || got[0].Packets != want[0]+1000 || got[0].DroppedPackets != want[1]+1000 || got[0].HardwarePackets != 1000 {
			t.Errorf("%d missed: %v", missed, got)
		}
	}
}

func TestHardwareDestinationsAreTakenOnce(t *testing.T) {
	b := newHWBench(t)
	mustApply(t, b.rules, upsert(testRule("a", "192.0.2.1/32", 5), testRule("net", "198.51.100.0/24", 5)), ruleT0)
	b.tick()
	for h := range b.card.filters {
		b.card.stats[h] = hwdrop.Counts{Packets: 4, FrameBytes: 256}
	}
	b.tick()
	want := map[netip.Addr]uint64{netip.MustParseAddr("192.0.2.1"): 4}
	if got := b.hw.TakeDestinations(); !maps.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if got := b.hw.TakeDestinations(); len(got) != 0 {
		t.Errorf("again: %v", got)
	}
}

func TestHardwareDropsAreInTheRuleCounters(t *testing.T) {
	b := newHWBench(t)
	mustApply(t, b.rules, upsert(testRule("a", "192.0.2.1/32", 5)), ruleT0)
	b.tick()
	b.xdp.counts = map[uint16]ebpf.RuleCounter{slotOf(t, b.rules, "a"): {Packets: 3, Bytes: 150, DroppedPackets: 3, DroppedBytes: 150}}
	for h := range b.card.filters {
		b.card.stats[h] = hwdrop.Counts{Packets: 10, FrameBytes: 640}
	}
	b.tick()
	want := ebpf.RuleCounter{Packets: 13, Bytes: 650, DroppedPackets: 13, DroppedBytes: 650}
	active, _, err := b.rules.Counters()
	if err != nil || len(active) != 1 || active[0].RuleCounter != want || active[0].hardware != 10 {
		t.Errorf("active %+v, %v", active, err)
	}

	// Another destination under the same id is a new rule for the counters: the old
	// one gets a last count with the card's part, the new one starts at 0.
	mustApply(t, b.rules, upsert(testRule("a", "192.0.2.2/32", 5)), ruleT0)
	if active, _, _ = b.rules.Counters(); active[0].Packets != 0 || active[0].hardware != 0 {
		t.Errorf("after a new destination: %+v", active)
	}
	mustApply(t, b.rules, &apiv1.RuleSetDelta{Remove: []string{"a"}}, ruleT0)
	if _, err := b.rules.Expire(ruleT0.Add(2 * slotGrace)); err != nil {
		t.Fatal(err)
	}
	_, removed, _ := b.rules.Counters()
	if len(removed) != 2 || removed[0].RuleCounter != want || removed[0].hardware != 10 || removed[1].hardware != 0 {
		t.Errorf("removed %+v", removed)
	}
	if n := b.hw.Counts(); len(n) != 0 {
		t.Errorf("the card's counts outlive the rule: %v", n)
	}
}

func TestOnlyBusyRulesMove(t *testing.T) {
	b := newHWBench(t)
	b.rules.hw.minPPS = 1000
	mustApply(t, b.rules, upsert(testRule("a", "192.0.2.1/32", 5), testRule("b", "192.0.2.2/32", 5)), ruleT0)
	count := func(n uint64) map[uint16]ebpf.RuleCounter {
		return map[uint16]ebpf.RuleCounter{slotOf(t, b.rules, "a"): {DroppedPackets: n}, slotOf(t, b.rules, "b"): {DroppedPackets: 7}}
	}
	b.tick()
	if drops, err := b.rules.busyDrops(b.now); drops != nil || err != nil {
		t.Errorf("read each rule without a flood: %v, %v", drops, err)
	}
	b.total, b.xdp.counts = 5000, count(4993)
	b.now = b.now.Add(time.Second)
	if drops, err := b.rules.busyDrops(b.now); drops["a"] != 4993 || drops["b"] != 7 || err != nil {
		t.Errorf("flood: %v, %v", drops, err)
	}
}

func TestHardwareHoldsAfterAFailedRestore(t *testing.T) {
	b := newHWBench(t)
	mustApply(t, b.rules, upsert(testRule("a", "192.0.2.1/32", 5)), ruleT0)
	calls := 0
	b.xdp.swapFail = func(fam, _ int) error {
		if calls++; calls > 1 { // the new IPv4 rules go in, IPv6 and the way back fail
			return errors.New("no memory")
		}
		return nil
	}
	pass := func(r *apiv1.Rule) { r.Action = apiv1.RuleAction_RULE_ACTION_PASS }
	if _, err := b.rules.Apply(upsert(testRule("p", "192.0.2.1/32", 1, pass)), ruleT0); err == nil {
		t.Fatal("no error")
	}
	b.tick()
	if len(b.card.filters) != 0 {
		t.Error("the card drops what XDP may let pass")
	}
	b.xdp.swapFail = nil
	mustApply(t, b.rules, &apiv1.RuleSetDelta{}, ruleT0)
	b.tick()
	if len(b.card.filters) != 1 {
		t.Error("no way back into the card")
	}
}
