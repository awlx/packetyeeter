package collector

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	apiv1 "PacketYeeter/api/proto/v1"
	"PacketYeeter/pkg/collector/ebpf"
	"PacketYeeter/pkg/collector/hwdrop"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/sirupsen/logrus"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// fakeCard keeps the order of what happens to it and to XDP's rules in log.
type fakeCard struct {
	filters map[uint32]hwdrop.Match
	stats   map[uint32]hwdrop.Counts
	log     *[]string
	closed  bool
	// fail is asked before filters are removed or read.
	fail func(op string) error
	// overrules has the filters with which the manager let a change through.
	overrules map[uint32]bool
}

func (c *fakeCard) failed(op string) error {
	if c.fail == nil {
		return nil
	}
	return c.fail(op)
}

// open removes what is left, as OpenTC does.
func (c *fakeCard) open() (hwdrop.Card, error) {
	left := &hwdrop.LeftoverError{}
	for h := range c.filters {
		if err := c.Remove(h); err != nil {
			left.Handles, left.Err = append(left.Handles, h), err
		}
	}
	if left.Err != nil {
		return nil, left
	}
	return c, nil
}

func (c *fakeCard) Install(h uint32, m hwdrop.Match) error {
	c.filters[h] = m
	*c.log = append(*c.log, "install "+m.Dst.String())
	return nil
}

func (c *fakeCard) Remove(h uint32) error {
	if err := c.failed("remove"); err != nil {
		return err
	}
	*c.log = append(*c.log, "remove "+c.filters[h].Dst.String())
	delete(c.filters, h)
	return nil
}

func (c *fakeCard) Read() (map[uint32]hwdrop.Sample, error) {
	if err := c.failed("read"); err != nil {
		return nil, err
	}
	out := map[uint32]hwdrop.Sample{}
	for h := range c.filters {
		out[h] = hwdrop.Sample{Counts: c.stats[h]}
	}
	return out, nil
}

func (c *fakeCard) Check() error { return nil }

func (c *fakeCard) Close() error { c.closed = true; return nil }

// Levels and Fire make it a hook for what the manager logs.
func (c *fakeCard) Levels() []logrus.Level { return []logrus.Level{logrus.WarnLevel} }

func (c *fakeCard) Fire(e *logrus.Entry) error {
	if strings.Contains(e.Message, "overrules the new rules") {
		for h := range c.filters {
			c.overrules[h] = true
		}
	}
	return nil
}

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
	b.card = &fakeCard{overrules: map[uint32]bool{}, filters: map[uint32]hwdrop.Match{}, stats: map[uint32]hwdrop.Counts{}, log: &b.log}
	logger.AddHook(b.card)
	b.xdp.swapFail = func(fam, _ int) error {
		if fam == 0 {
			b.log = append(b.log, "swap")
		}
		return nil
	}
	e := newRuleEngine(b.xdp)
	b.Collector = &Collector{Logger: logger, rules: e}
	e.hw = b.newHW()
	b.restart()
	return b
}

func (b *hwBench) newHW() *hardwareDrops {
	return &hardwareDrops{
		logger:     b.Logger,
		dropped:    func() (uint64, error) { return b.total, nil },
		now:        func() time.Time { return b.now },
		localAddrs: func() ([]netip.Addr, error) { return nil, nil },
	}
}

// restart opens the card like a new collector.
func (b *hwBench) restart() {
	b.hw = hwdrop.NewManager(hwdrop.Config{
		Destinations: true, Logger: b.Logger, Open: b.card.open, Now: b.rules.hw.now,
	}, b.now)
	b.rules.hw.manager = b.hw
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
	b.fingerprints = newFingerprinter(&fakeFPStore{})
	b.fingerprints.sleep = func(time.Duration) {}
	b.signalQueue = make(chan *apiv1.Signal, 10)
	b.Config.FingerprintTop = 32
	b.connected.Store(true)
	if err := b.fingerprints.start(); err != nil {
		t.Fatal(err)
	}
	b.flushFingerprints()
	if len(b.signalQueue) != 1 {
		t.Fatalf("%d signals", len(b.signalQueue))
	}
	if d := (<-b.signalQueue).ScrubDestination; d.GetPackets() != 4 || d.GetDroppedPackets() != 4 || d.GetHardwarePackets() != 4 {
		t.Errorf("signal %v", d)
	}

	for h := range b.card.filters {
		b.card.stats[h] = hwdrop.Counts{Packets: 8, FrameBytes: 512}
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

// The flag, the timer and the stop, without the engine's test clock.
func TestHardwareFromStartToStop(t *testing.T) {
	defer func(f func(string) (hwdrop.Card, error)) { openCard = f }(openCard)
	for _, tt := range []struct{ flag, dryRun, opens bool }{{true, false, true}, {true, true, false}, {false, false, false}} {
		b := newHWBench(t)
		opened := false
		openCard = func(string) (hwdrop.Card, error) { opened = true; return b.card.open() }
		c := &Collector{Logger: b.Logger, rules: newRuleEngine(b.xdp), Config: Config{Interface: "no-such-port", ScrubHWPredrop: tt.flag, DryRun: tt.dryRun}}
		c.ctx, c.cancel = context.WithCancel(context.Background())
		mustApply(t, c.rules, upsert(testRule("a", "192.0.2.1/32", 5, func(r *apiv1.Rule) { r.ExpiresAt = timestamppb.New(time.Now().Add(time.Hour)) })), time.Now())
		c.startHardwareDrops()
		if opened != tt.opens {
			t.Fatalf("%+v: opened %v", tt, opened)
		}
		if !tt.opens {
			c.cancel()
			continue
		}
		c.wg.Add(1)
		go c.runRuleExpiry()
		for deadline := time.Now().Add(20 * time.Second); c.hw.Status().Rules == 0; time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("the rule did not move into the card")
			}
		}
		c.Stop()
		if len(b.card.filters) != 0 || !b.card.closed {
			t.Errorf("after the stop: %v, closed %v", b.card.filters, b.card.closed)
		}
	}
}

func TestHardwareAfterAFailedStart(t *testing.T) {
	b := newHWBench(t)
	mustApply(t, b.rules, upsert(testRule("a", "192.0.2.1/32", 5)), ruleT0)
	b.tick()
	b.Config.Interface, b.Config.SocketPath = "no-such-port", t.TempDir()+"/missing/socket"
	if err := b.startManagement(); err == nil {
		t.Fatal("no error")
	}
	if len(b.card.filters) != 0 || !b.card.closed {
		t.Errorf("filters %v, closed %v", b.card.filters, b.card.closed)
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
	if r := b.ruleCounterSignal(active, false).RuleCounters.Rules[0]; r.HardwarePackets != 10 || r.DroppedPackets != 13 {
		t.Errorf("signal %v", r)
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

// liveDrops reports whether the rules that XDP has right now drop a packet.
func (b *hwBench) liveDrops(t *testing.T, dst netip.Addr, proto uint8) bool {
	fam := 0
	if dst.Is6() {
		fam = 1
	}
	best, slots := -1, []uint16(nil)
	for p, s := range b.xdp.tries[fam] {
		if p.Contains(dst) && p.Bits() > best {
			best, slots = p.Bits(), s
		}
	}
	for _, slot := range slots {
		r := b.xdp.bodies[slot]
		if r.AnyProto == 0 && r.ProtoBits[proto/64]>>(proto%64)&1 == 0 {
			continue
		}
		switch r.Action {
		case ebpf.RuleActionDrop:
			return true
		case ebpf.RuleActionPass:
			return false
		default:
			t.Fatalf("action %d is not in the model", r.Action)
		}
	}
	return false
}

// checkCard fails if the card drops anything that XDP would let through, except
// where the manager has given up waiting.
func (b *hwBench) checkCard(t *testing.T, when string) {
	t.Helper()
	for h, m := range b.card.filters {
		if b.card.overrules[h] {
			continue
		}
		for _, dst := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.200", "2001:db8::1", "2001:db8::2", "2001:db8::f00"} {
			for _, proto := range []uint8{6, 17} {
				a := netip.MustParseAddr(dst)
				if m.Dst.Contains(a) && (m.AnyProto || m.Proto == proto) && !b.liveDrops(t, a, proto) {
					t.Fatalf("%s: the card drops protocol %d to %s, which XDP lets through", when, proto, a)
				}
			}
		}
	}
}

// A rule change can fail before XDP has any of it, after IPv4 with IPv4 put back,
// and with that failing too. In each case an earlier PASS rule is removed, without
// which the DROP rule fits into the card.
func TestHardwareAfterAFailedRemovalOfAPassRule(t *testing.T) {
	pass := func(r *apiv1.Rule) { r.Action = apiv1.RuleAction_RULE_ACTION_PASS }
	for _, v := range []struct{ name, net, host string }{
		{"IPv4 rules", "192.0.2.0/24", "192.0.2.1/32"},
		{"IPv6 rules", "2001:db8::/32", "2001:db8::1/128"},
	} {
		for name, fails := range map[string]map[string]bool{
			"IPv4 swap":                 {"4 first": true},
			"IPv6 swap":                 {"6 first": true},
			"IPv6 swap and the restore": {"6 first": true, "4 second": true},
		} {
			t.Run(v.name+", failed "+name, func(t *testing.T) {
				b := newHWBench(t)
				mustApply(t, b.rules, upsert(testRule("p", v.net, 1, pass), testRule("a", v.host, 5)), ruleT0)
				b.tick()
				if len(b.card.filters) != 0 {
					t.Fatal("a rule behind a PASS rule is in the card")
				}
				calls := [2]int{}
				b.xdp.swapFail = func(fam, _ int) error {
					calls[fam]++
					if fails[[]string{"4", "6"}[fam]+[]string{" first", " second"}[calls[fam]-1]] {
						return errors.New("no memory")
					}
					return nil
				}
				if _, err := b.rules.Apply(&apiv1.RuleSetDelta{Remove: []string{"p"}}, b.now); err == nil {
					t.Fatal("no error")
				}
				for range 40 {
					b.checkCard(t, "after the failure")
					b.tick()
				}
				if len(b.card.filters) != 0 {
					t.Error("the rule moved in although the removal failed")
				}
				b.xdp.swapFail = nil
				mustApply(t, b.rules, &apiv1.RuleSetDelta{Remove: []string{"p"}}, b.now)
				b.tick()
				if b.checkCard(t, "after the removal"); len(b.card.filters) != 1 {
					t.Error("the rule does not move in after the removal")
				}
			})
		}
	}
}

// XDP must not get a PASS rule while the card still drops what it lets through.
func TestHardwareThatKeepsAFilter(t *testing.T) {
	for _, givenUp := range []bool{false, true} {
		t.Run(fmt.Sprint("given up ", givenUp), func(t *testing.T) {
			b := newHWBench(t)
			mustApply(t, b.rules, upsert(testRule("a", "192.0.2.1/32", 5)), b.now)
			b.tick()
			busy := errors.New("busy")
			b.card.fail = func(op string) error {
				if op == "remove" || givenUp {
					return busy
				}
				return nil
			}
			if givenUp {
				for range 3 {
					b.tick()
				}
			}
			pass := func(r *apiv1.Rule) { r.Action = apiv1.RuleAction_RULE_ACTION_PASS }
			p := upsert(testRule("p", "192.0.2.0/24", 1, pass))
			b.log = nil
			free := len(b.rules.free)
			for range 3 {
				if _, err := b.rules.Apply(p, b.now); err == nil || !strings.Contains(err.Error(), "does not let go of 1 filters") {
					t.Fatalf("error %v", err)
				}
				if _, err := b.rules.Apply(&apiv1.RuleSetDelta{Remove: []string{"a"}}, b.now); err == nil {
					t.Fatal("a removed rule goes on in the card, and nobody is told")
				}
				b.tick()
				b.checkCard(t, "while the card keeps the filter")
			}
			if b.took(t); len(b.rules.free) != free {
				t.Errorf("%d free slots, had %d", len(b.rules.free), free)
			}
			// Nothing more goes into such a card, but XDP takes other rules.
			mustApply(t, b.rules, upsert(testRule("b", "192.0.2.2/32", 5)), b.now)
			b.tick()
			b.took(t, "swap")

			// A card that stays like this does not keep new rules out for good.
			for range 30 {
				b.tick()
			}
			mustApply(t, b.rules, p, b.now)
			b.took(t, "swap")

			b.card.fail = nil
			for range 40 {
				b.tick()
			}
			b.checkCard(t, "with the card back")
			if len(b.card.filters) != 0 {
				t.Errorf("filters %v", b.card.filters)
			}
		})
	}

	// Rules expire all the same.
	b := newHWBench(t)
	mustApply(t, b.rules, upsert(testRule("a", "192.0.2.1/32", 5)), b.now)
	b.tick()
	b.card.fail = func(string) error { return errors.New("busy") }
	if ids, err := b.rules.Expire(ruleT0.Add(100 * time.Hour)); err != nil || len(ids) != 1 {
		t.Fatal(ids, err)
	}
	mustApply(t, b.rules, upsert(testRule("b", "192.0.2.2/32", 5)), b.now)
}

// What XDP drops now must not reach it as passed while a filter in the card still
// drops it, whichever rule or run the filter is from.
func TestHardwareFilterWithoutItsRule(t *testing.T) {
	pass := func(r *apiv1.Rule) { r.Action = apiv1.RuleAction_RULE_ACTION_PASS }
	for _, v := range []struct{ name, net, half, host string }{
		{"IPv4", "192.0.2.0/24", "192.0.2.0/25", "192.0.2.1/32"},
		{"IPv6", "2001:db8::/32", "2001:db8::/33", "2001:db8::1/128"},
	} {
		// How the filter for the host stays in the card while nothing but a broader
		// DROP rule is left.
		for name, prepare := range map[string]func(*hwBench){
			"expired": func(b *hwBench) {
				short := testRule("host", v.host, 5)
				short.ExpiresAt = timestamppb.New(b.now.Add(time.Minute))
				mustApply(t, b.rules, upsert(short, testRule("net", v.net, 6)), b.now)
				b.tick()
				b.card.fail = failing("remove")
				if ids, err := b.rules.Expire(b.now.Add(2 * time.Minute)); err != nil || len(ids) != 1 {
					t.Fatal(ids, err)
				}
			},
			"expired, card given up": func(b *hwBench) {
				short := testRule("host", v.host, 5)
				short.ExpiresAt = timestamppb.New(b.now.Add(time.Minute))
				mustApply(t, b.rules, upsert(short, testRule("net", v.net, 6)), b.now)
				b.tick()
				b.card.fail = failing("remove", "read")
				for range 4 {
					b.tick()
				}
				if ids, err := b.rules.Expire(b.now.Add(2 * time.Minute)); err != nil || len(ids) != 1 {
					t.Fatal(ids, err)
				}
			},
			"of an earlier run": func(b *hwBench) {
				b.card.filters[7] = hwdrop.Match{Dst: netip.MustParsePrefix(v.host), AnyProto: true}
				b.card.fail = failing("remove")
				b.restart()
				// The first rules come in all the same.
				mustApply(t, b.rules, upsert(testRule("net", v.net, 6)), b.now)
			},
		} {
			for change, d := range map[string]*apiv1.RuleSetDelta{
				"swapped for PASS":    upsert(testRule("net", v.net, 6, pass)),
				"PASS in front":       upsert(testRule("p", v.half, 1, pass)),
				"replaced by PASS":    {Replace: true, Upsert: []*apiv1.Rule{testRule("p", v.net, 1, pass)}},
				"removed, other PASS": {Remove: []string{"net"}, Upsert: []*apiv1.Rule{testRule("p", v.host, 1, pass)}},
			} {
				t.Run(v.name+" "+name+", "+change, func(t *testing.T) {
					b := newHWBench(t)
					prepare(b)
					for range 3 {
						if _, err := b.rules.Apply(d, b.now); err == nil {
							t.Fatal("XDP passes what the card drops")
						}
						b.checkCard(t, "after the refusal")
						b.tick()
					}
					// What lets nothing new pass goes in.
					mustApply(t, b.rules, upsert(testRule("more", v.half, 3)), b.now)
					b.card.fail = nil
					for range 40 {
						b.tick()
					}
					mustApply(t, b.rules, d, b.now)
					b.tick()
					b.checkCard(t, "with the card back")
				})
			}
		}
	}
}

func failing(ops ...string) func(string) error {
	return func(op string) error {
		if slices.Contains(ops, op) {
			return errors.New("busy")
		}
		return nil
	}
}

// A controller sends all its rules every minute, and each time the card refuses to
// let go of another filter. Renewals and new rules must get through.
func TestFaultyCardDoesNotKeepRulesOut(t *testing.T) {
	for _, tries := range []int{1, 1000} { // how often each removal fails
		b := newHWBench(t)
		set := func(from int) *apiv1.RuleSetDelta {
			d := &apiv1.RuleSetDelta{Replace: true}
			for i := from; i < from+10; i++ {
				d.Upsert = append(d.Upsert, testRule(fmt.Sprint("r", i), fmt.Sprintf("192.0.2.%d/32", i), 5))
			}
			return d
		}
		mustApply(t, b.rules, set(0), b.now)
		b.tick()
		failed, refused := 0, 0
		b.card.fail = func(op string) error {
			if op == "remove" {
				if failed++; failed <= tries {
					return errors.New("busy")
				}
			}
			return nil
		}
		for minute := 1; minute <= 20; minute++ {
			failed = 0
			if _, err := b.rules.Apply(set(minute), b.now); err != nil {
				refused++
			}
			for range 60 {
				b.tick()
			}
		}
		if refused != 1 {
			t.Errorf("each removal fails %d times: %d of 20 changes refused", tries, refused)
		}
	}
}

// Without the card, too: XDP keeps the new IPv4 rules if they cannot be taken
// back, and later changes must not write over them.
func TestSlotsStayWhileXDPUsesThem(t *testing.T) {
	f := newFakeRuleMaps()
	e := newRuleEngine(f)
	pass := func(r *apiv1.Rule) { r.Action = apiv1.RuleAction_RULE_ACTION_PASS }
	fail := true
	f.swapFail = func(fam, call int) error {
		if fail && (fam == 1 || call > 1) {
			return errors.New("no memory")
		}
		return nil
	}
	if _, err := e.Apply(upsert(testRule("a", "192.0.2.1/32", 5)), ruleT0); err == nil {
		t.Fatal("no error")
	}
	slot := f.tries[0][netip.MustParsePrefix("192.0.2.1/32")][0]
	for i := range 5 {
		now := ruleT0.Add(time.Duration(i+1) * 10 * slotGrace)
		if _, err := e.Apply(upsert(testRule("b", "192.0.2.1/32", 5, pass)), now); err == nil {
			t.Fatal("no error")
		}
		if f.bodies[slot].Action != ebpf.RuleActionDrop {
			t.Fatal("a rule that XDP uses was written over")
		}
	}
	fail = false
	now := ruleT0.Add(time.Minute)
	mustApply(t, e, upsert(testRule("b", "192.0.2.1/32", 5, pass)), now)
	if f.bodies[slot].Action != ebpf.RuleActionDrop {
		t.Error("written over before the grace period")
	}
	if _, err := e.Expire(now.Add(2 * slotGrace)); err != nil {
		t.Fatal(err)
	}
	if len(e.free) != ebpf.RuleSlots-1 {
		t.Errorf("%d of %d slots are free", len(e.free), ebpf.RuleSlots-1)
	}
}

// With many rules, a new set only finds enough slots once those are released.
func TestLargeRuleSetAfterAFailedRestore(t *testing.T) {
	f := newFakeRuleMaps()
	e := newRuleEngine(f)
	set := func(prio uint32, mods ...func(*apiv1.Rule)) *apiv1.RuleSetDelta {
		d := &apiv1.RuleSetDelta{Replace: true}
		for i := range 3000 {
			d.Upsert = append(d.Upsert,
				testRule(fmt.Sprintf("v4-%d", i), fmt.Sprintf("192.%d.%d.1/32", i>>8, i&255), prio, mods...),
				testRule(fmt.Sprintf("v6-%d", i), fmt.Sprintf("2001:db8::%x/128", i+1), prio, mods...))
		}
		return d
	}
	mustApply(t, e, set(5), ruleT0)
	first := f.calls[0]
	f.swapFail = func(fam, call int) error {
		if fam == 1 || call > first+1 {
			return errors.New("no memory")
		}
		return nil
	}
	pass := func(r *apiv1.Rule) { r.Action = apiv1.RuleAction_RULE_ACTION_PASS }
	if _, err := e.Apply(set(5, pass), ruleT0); err == nil {
		t.Fatal("no error")
	}
	if _, err := e.Apply(set(5, pass), ruleT0); err == nil || !strings.Contains(err.Error(), "no memory") {
		t.Errorf("the error does not say why there are no slots: %v", err)
	}
	f.swapFail = nil
	now, err := ruleT0, error(nil)
	for range 2 {
		now = now.Add(2 * slotGrace)
		_, err = e.Apply(set(5, pass), now)
	}
	if err != nil {
		t.Errorf("no way to install the rules any more: %v", err)
	}
}

// The card must never drop what XDP lets through, whatever rule changes fail.
func TestHardwareNeverDropsMoreThanXDP(t *testing.T) {
	filters, failures := 0, 0
	for seed := range int64(300) {
		r := rand.New(rand.NewSource(seed))
		b := newHWBench(t)
		b.xdp.swapFail = func(int, int) error {
			if r.Intn(3) == 0 {
				return errors.New("no memory")
			}
			return nil
		}
		if seed%2 == 1 {
			b.card.fail = func(op string) error {
				if r.Intn(3) == 0 {
					return errors.New("busy")
				}
				return nil
			}
		}
		dsts := []string{"192.0.2.0/24", "192.0.2.1/32", "192.0.2.2/32", "2001:db8::/32", "2001:db8::1/128", "2001:db8::2/128"}
		for step := range 60 {
			d := &apiv1.RuleSetDelta{Replace: r.Intn(8) == 0}
			for _, id := range []string{"a", "b", "c", "d"} {
				switch r.Intn(5) {
				case 0:
					d.Remove = append(d.Remove, id)
				case 1:
					d.Upsert = append(d.Upsert, testRule(id, dsts[r.Intn(len(dsts))], uint32(r.Intn(3)), func(p *apiv1.Rule) {
						if r.Intn(3) == 0 {
							p.Action = apiv1.RuleAction_RULE_ACTION_PASS
						}
						if n := r.Intn(3); n > 0 {
							p.Protocols = []uint32{[]uint32{6, 17}[n-1]}
						}
					}))
				}
			}
			if _, err := b.rules.Apply(d, b.now); err != nil {
				failures++
			}
			b.checkCard(t, fmt.Sprintf("seed %d, step %d, after the change", seed, step))
			for range r.Intn(3) {
				b.tick()
				b.checkCard(t, fmt.Sprintf("seed %d, step %d, after a tick", seed, step))
			}
			filters += len(b.card.filters)
		}
	}
	t.Logf("%d filters and %d failed changes", filters, failures)
	if filters < 1000 || failures < 1000 {
		t.Error("too few for the test to mean anything")
	}
}

// With rules that expire and filters of earlier runs, a filter can overrule XDP
// without any change. But no change may let packets through that the card goes on
// dropping, until the time for that is up.
func TestNoChangePassesWhatTheCardDrops(t *testing.T) {
	hosts := []netip.Addr{}
	for _, a := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.200", "2001:db8::1", "2001:db8::2", "2001:db8::f00"} {
		hosts = append(hosts, netip.MustParseAddr(a))
	}
	dsts := []string{"192.0.2.0/24", "192.0.2.1/32", "192.0.2.2/32", "2001:db8::/32", "2001:db8::1/128", "2001:db8::2/128"}
	refused, alone, late := 0, 0, 0
	for seed := range int64(400) {
		r := rand.New(rand.NewSource(seed))
		b := newHWBench(t)
		b.card.fail = func(op string) error {
			if op == "remove" && r.Intn(4) > 0 || op == "read" && r.Intn(4) == 0 {
				return errors.New("busy")
			}
			return nil
		}
		dropped := func() map[string]bool { // by both the card and XDP
			out := map[string]bool{}
			for h, m := range b.card.filters {
				for _, a := range hosts {
					for _, proto := range []uint8{6, 17} {
						if m.Dst.Contains(a) && (m.AnyProto || m.Proto == proto) {
							out[fmt.Sprint(h, " ", a, " ", proto)] = b.liveDrops(t, a, proto)
						}
					}
				}
			}
			return out
		}
		for step := range 60 {
			d := &apiv1.RuleSetDelta{Replace: r.Intn(8) == 0}
			for _, id := range []string{"a", "b", "c", "d"} {
				switch r.Intn(5) {
				case 0:
					d.Remove = append(d.Remove, id)
				case 1:
					d.Upsert = append(d.Upsert, testRule(id, dsts[r.Intn(len(dsts))], uint32(r.Intn(3)), func(p *apiv1.Rule) {
						p.ExpiresAt = timestamppb.New(b.now.Add(time.Duration(2+r.Intn(20)) * time.Second))
						if r.Intn(3) == 0 {
							p.Action = apiv1.RuleAction_RULE_ACTION_PASS
						}
						if n := r.Intn(3); n > 0 {
							p.Protocols = []uint32{[]uint32{6, 17}[n-1]}
						}
					}))
				}
			}
			before := dropped()
			clear(b.card.overrules)
			if _, err := b.rules.Apply(d, b.now); err != nil {
				refused++
			}
			after := dropped()
			for k, xdp := range after {
				if was, ok := before[k]; ok && was && !xdp {
					if len(b.card.overrules) == 0 {
						t.Fatalf("seed %d, step %d: %s (filter, address, protocol) passes XDP now, but not the card", seed, step, k)
					}
					late++
				}
				if !xdp {
					alone++
				}
			}
			if r.Intn(10) == 0 { // killed
				b.rules = newRuleEngine(b.xdp)
				b.xdp.tries = newFakeRuleMaps().tries
				b.rules.hw = b.newHW()
				b.restart()
			}
			for range r.Intn(4) {
				b.tick()
				if _, err := b.rules.Expire(b.now); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	t.Logf("%d changes refused, %d times a filter dropped alone, %d times let through after the limit", refused, alone, late)
	if refused < 1000 || alone < 1000 {
		t.Error("the test hardly tests")
	}
}
