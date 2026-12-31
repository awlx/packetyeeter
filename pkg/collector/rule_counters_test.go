package collector

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "PacketYeeter/api/proto/v1"
	"PacketYeeter/pkg/collector/ebpf"
)

func countsOf(t *testing.T, e *ruleEngine) (active, removed map[string]ruleCount) {
	t.Helper()
	a, r, err := e.Counters()
	if err != nil {
		t.Fatalf("Counters: %v", err)
	}
	index := func(counts []ruleCount) map[string]ruleCount {
		out := map[string]ruleCount{}
		for _, c := range counts {
			out[c.id] = c
		}
		return out
	}
	return index(a), index(r)
}

func TestRuleCountersFollowTheRule(t *testing.T) {
	f := newFakeRuleMaps()
	e := newRuleEngine(f)
	mustApply(t, e, upsert(testRule("a", "203.0.113.1/32", 0), testRule("b", "203.0.113.2/32", 0)), ruleT0)
	slotA, slotB := slotOf(t, e, "a"), slotOf(t, e, "b")
	countA := ebpf.RuleCounter{Packets: 5, Bytes: 500, DroppedPackets: 4, DroppedBytes: 400}
	f.counts[slotA] = countA
	f.counts[slotB] = ebpf.RuleCounter{Packets: 7}

	// Another rule changes, and "a" only its expiry and priority.
	t1 := ruleT0.Add(time.Minute)
	mustApply(t, e, upsert(
		testRule("a", "203.0.113.1/32", 9),
		testRule("b", "203.0.113.2/32", 0, func(r *apiv1.Rule) { r.Protocols = []uint32{17} }),
	), t1)
	active, removed := countsOf(t, e)
	if got := active["a"]; got.RuleCounter != countA || !got.since.Equal(ruleT0) {
		t.Errorf("unchanged rule = %+v, want its counter to go on", got)
	}
	if got := active["b"]; got.Packets != 0 || !got.since.Equal(t1) {
		t.Errorf("changed rule = %+v, want a new counter", got)
	}
	if len(removed) != 0 {
		t.Errorf("last counts %v before the slot is released", removed)
	}

	// Packets of the old rules still count until the slot is released.
	f.counts[slotB] = ebpf.RuleCounter{Packets: 8}
	if _, err := e.Expire(t1.Add(slotGrace)); err != nil {
		t.Fatal(err)
	}
	_, removed = countsOf(t, e)
	if got := removed["b"]; len(removed) != 1 || got.Packets != 8 || !got.since.Equal(ruleT0) {
		t.Errorf("last counts = %+v, want 8 packets of the old b", removed)
	}
	if _, removed = countsOf(t, e); len(removed) != 0 {
		t.Errorf("last counts returned twice: %v", removed)
	}

	// The next rule gets the released slot, and starts at zero.
	mustApply(t, e, upsert(testRule("c", "203.0.113.3/32", 0)), t1.Add(2*slotGrace))
	if slotOf(t, e, "c") != slotB {
		t.Fatal("the slot was not reused; the test needs it to be")
	}
	if active, _ = countsOf(t, e); active["c"].RuleCounter != (ebpf.RuleCounter{}) {
		t.Errorf("rule in a reused slot starts at %+v", active["c"])
	}
}

// The destination is not part of the rule's body in the kernel, but a rule that
// moves to another one must not take the old one's counts along.
func TestRuleCountersRestartForAnotherDestination(t *testing.T) {
	f := newFakeRuleMaps()
	e := newRuleEngine(f)
	mustApply(t, e, upsert(testRule("a", "203.0.113.1/32", 0)), ruleT0)
	f.counts[slotOf(t, e, "a")] = ebpf.RuleCounter{Packets: 5}
	for i, dst := range []string{"203.0.113.2/32", "203.0.113.0/24", "2001:db8::1/128"} {
		at := ruleT0.Add(time.Duration(i+1) * time.Minute)
		mustApply(t, e, upsert(testRule("a", dst, 0)), at)
		if _, err := e.Expire(at.Add(slotGrace)); err != nil {
			t.Fatal(err)
		}
		active, removed := countsOf(t, e)
		if got := active["a"]; got.Packets != 0 || !got.since.Equal(at) {
			t.Errorf("%s: %+v, want a new counter", dst, got)
		}
		if got := removed["a"]; got.Packets != uint64(5+i) {
			t.Errorf("%s: last count %+v, want %d packets", dst, got, 5+i)
		}
		f.counts[slotOf(t, e, "a")] = ebpf.RuleCounter{Packets: uint64(6 + i)}
	}
}

func TestRemovedCountsAreBounded(t *testing.T) {
	e := newRuleEngine(newFakeRuleMaps())
	e.addRemoved(ruleCount{id: "newest"})
	e.keepRemoved(slices.Repeat([]ruleCount{{id: "old"}}, maxRemovedCounts+3))
	_, removed, _ := e.Counters()
	if len(removed) != maxRemovedCounts || removed[len(removed)-1].id != "newest" {
		t.Errorf("%d kept, want %d ending with the newest", len(removed), maxRemovedCounts)
	}
}

func TestReportRuleCounters(t *testing.T) {
	f := newFakeRuleMaps()
	c := &Collector{
		Logger: logrus.New(), ruleReports: make(chan *apiv1.Signal, 2),
		rules: newRuleEngine(f), Config: Config{DryRun: true},
	}
	next := func() *apiv1.ScrubRuleCounters {
		t.Helper()
		select {
		case sig := <-c.ruleReports:
			if sig.GetType() != apiv1.SignalType_SIGNAL_SCRUB_RULE_COUNTERS || sig.GetIp() != nil {
				t.Fatalf("signal %v", sig)
			}
			return sig.GetRuleCounters()
		default:
			return nil
		}
	}
	mustApply(t, c.rules, upsert(testRule("ctl/a/1", "203.0.113.1/32", 0)), ruleT0)
	f.counts[slotOf(t, c.rules, "ctl/a/1")] = ebpf.RuleCounter{Packets: 3, Bytes: 300, DroppedPackets: 2, DroppedBytes: 200}

	c.reportRuleCounters()
	if got := next(); got != nil {
		t.Fatalf("reported while disconnected: %v", got)
	}
	c.connected.Store(true)
	c.reportRuleCounters()
	got := next()
	if len(got.GetRules()) != 1 || got.GetRemoved() || !got.GetDryRun() || got.GetCountedAt() == nil {
		t.Fatalf("report = %v", got)
	}
	r := got.GetRules()[0]
	if r.GetScope() != "ctl" || r.GetRuleId() != "a/1" || !r.GetSince().AsTime().Equal(ruleT0) ||
		r.GetMatchedPackets() != 3 || r.GetMatchedBytes() != 300 || r.GetDroppedPackets() != 2 || r.GetDroppedBytes() != 200 {
		t.Errorf("counters = %v", r)
	}

	// Counts that cannot be read must not look like no rules.
	f.readErr = errors.New("boom")
	c.reportRuleCounters()
	if got := next(); got != nil {
		t.Errorf("reported %v after a read error", got)
	}
	f.readErr = nil

	// A full queue keeps the last counts for later.
	mustApply(t, c.rules, &apiv1.RuleSetDelta{Replace: true}, ruleT0.Add(time.Second))
	if _, err := c.rules.Expire(ruleT0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	c.ruleReports <- &apiv1.Signal{}
	c.ruleReports <- &apiv1.Signal{}
	c.reportRuleCounters()
	<-c.ruleReports
	<-c.ruleReports
	c.reportRuleCounters()
	if got := next(); !got.GetRemoved() || len(got.GetRules()) != 1 || got.GetRules()[0].GetMatchedPackets() != 3 {
		t.Errorf("last counts = %v", got)
	}
	if got := next(); got == nil || got.GetRemoved() || len(got.GetRules()) != 0 {
		t.Errorf("after the last rule: %v, want an empty list", got)
	}
	c.reportRuleCounters()
	if got := next(); got != nil {
		t.Errorf("empty list repeated: %v", got)
	}
}

// Long ids must not make a signal the analyzer cannot receive.
func TestRemovedCountsAreSplit(t *testing.T) {
	c := &Collector{Logger: logrus.New(), ruleReports: make(chan *apiv1.Signal, 10), rules: newRuleEngine(newFakeRuleMaps())}
	c.connected.Store(true)
	long := "ctl/" + strings.Repeat("x", 300<<10)
	c.rules.addRemoved(slices.Repeat([]ruleCount{{id: long}}, 8)...)
	c.rules.addRemoved(ruleCount{id: "ctl/" + strings.Repeat("y", 900<<10)})
	c.reportRuleCounters()
	total := 0
	for len(c.ruleReports) > 0 {
		sig := <-c.ruleReports
		if size := proto.Size(sig); size > maxRemovedSignalBytes {
			t.Errorf("signal of %d bytes", size)
		}
		total += len(sig.GetRuleCounters().GetRules())
	}
	if total != 9 {
		t.Errorf("%d rules sent, want 9", total)
	}
}

// recordingStream keeps what the collector sends.
type recordingStream struct {
	apiv1.AnalyzerService_StreamSignalsClient
	sent chan *apiv1.Signal
}

func (s *recordingStream) Send(sig *apiv1.Signal) error {
	s.sent <- sig
	return nil
}

// From a rule set to the analyzer: after the command, then every interval, and
// also when detection signals overflow their own queue.
func TestRuleCountersAreSent(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	stream := &recordingStream{sent: make(chan *apiv1.Signal, 100)}
	c := &Collector{
		Logger: logrus.New(), rules: newRuleEngine(newFakeRuleMaps()),
		signalQueue: make(chan *apiv1.Signal, 1), ruleReports: make(chan *apiv1.Signal, ruleReportQueue),
		signalStream: stream, ctx: ctx, Config: Config{FingerprintInterval: 20 * time.Millisecond},
	}
	c.settings = newSettingsEngine(&fakeSettingsMaps{}, c.startupSettings(), false, c.allowNet, c.disallowNet)
	c.connected.Store(true)
	defer func() { cancel(); c.wg.Wait() }()

	c.applyRuleCommand(&apiv1.Command{Rules: upsert(testRule("ctl/a", "203.0.113.1/32", 0, func(r *apiv1.Rule) {
		r.ExpiresAt = timestamppb.New(time.Now().Add(time.Hour))
	}))})
	if len(c.ruleReports) != 1 {
		t.Fatalf("%d reports after a rule set, want 1", len(c.ruleReports))
	}
	for range 10 {
		c.sendSignal(&apiv1.Signal{Type: apiv1.SignalType_SIGNAL_SYN_FLOOD})
	}
	next := func(what string) {
		t.Helper()
		timeout := time.After(5 * time.Second)
		for {
			select {
			case sig := <-stream.sent:
				if n := sig.GetRuleCounters(); n != nil {
					if len(n.GetRules()) != 1 || n.GetRules()[0].GetRuleId() != "a" {
						t.Fatalf("%s: %v", what, n)
					}
					return
				}
			case <-timeout:
				t.Fatalf("%s: no report", what)
			}
		}
	}
	c.wg.Add(1)
	go c.signalSender()
	next("after the rule set")
	c.wg.Add(1)
	go c.runRuleExpiry()
	next("first interval")
	next("second interval")
}
