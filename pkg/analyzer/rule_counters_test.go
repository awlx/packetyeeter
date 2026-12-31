package analyzer

import (
	"context"
	"math"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "PacketYeeter/api/proto/v1"
)

func countersSignal(removed bool, rules ...*apiv1.RuleCounters) *apiv1.Signal {
	return &apiv1.Signal{
		Type:         apiv1.SignalType_SIGNAL_SCRUB_RULE_COUNTERS,
		RuleCounters: &apiv1.ScrubRuleCounters{CountedAt: timestamppb.Now(), CollectorId: "spoofed", Node: "spoofed", Removed: removed, Rules: rules},
	}
}

func ruleCounter(scope, id string, matched, dropped uint64) *apiv1.RuleCounters {
	return &apiv1.RuleCounters{Scope: scope, RuleId: id, Since: timestamppb.Now(), MatchedPackets: matched, DroppedPackets: dropped}
}

func listCounters(t *testing.T, a *Analyzer, scope string) []*apiv1.ScrubRuleCounters {
	t.Helper()
	resp, err := a.ListRules(context.Background(), &apiv1.ListRulesRequest{Scope: scope, IncludeCounters: true})
	if err != nil {
		t.Fatal(err)
	}
	return resp.GetCounters()
}

func TestRuleCountersReachControllers(t *testing.T) {
	a := newWatchAnalyzer(t, Config{EnableRuleAPI: true, InsecureRuleAPI: true})
	push(t, a, "a", dropRule("x"), dropRule("y"))
	push(t, a, "b", dropRule("x"))
	w := startWatch(t, a, "controller", nil, 16)
	cs, _ := registerRole(t, a, "scrub")
	cs.node = "n1"
	host, _ := registerRole(t, a, "host")

	a.handleRuleCounters("id", cs, countersSignal(false, ruleCounter("a", "x", 9, 4), ruleCounter("b", "x", 3, 3), ruleCounter("a", "gone", 1, 1)))
	got := w.next(t).GetRuleCounters()
	if got.GetCollectorId() != "id" || got.GetNode() != "n1" || len(got.GetRules()) != 3 {
		t.Fatalf("decision = %v", got)
	}

	// Last counts of removed rules are passed on, but do not replace the others.
	a.handleRuleCounters("id", cs, countersSignal(true, ruleCounter("a", "gone", 2, 2)))
	if got := w.next(t).GetRuleCounters(); !got.GetRemoved() {
		t.Fatalf("decision = %v", got)
	}

	badSince := ruleCounter("a", "x", 1, 1)
	badSince.Since.Seconds = math.MaxInt64
	noSince := ruleCounter("a", "x", 1, 1)
	noSince.Since = nil
	badTime := countersSignal(false, ruleCounter("a", "x", 1, 1))
	badTime.RuleCounters.CountedAt.Nanos = -1
	for name, sig := range map[string]*apiv1.Signal{
		"no message":         {Type: apiv1.SignalType_SIGNAL_SCRUB_RULE_COUNTERS},
		"no scope":           countersSignal(false, ruleCounter("", "x", 1, 1)),
		"slash in the scope": countersSignal(false, ruleCounter("a/b", "x", 1, 1)),
		"no id":              countersSignal(false, ruleCounter("a", "", 1, 1)),
		"since invalid":      countersSignal(true, badSince),
		"no since":           countersSignal(false, noSince),
		"counted_at invalid": badTime,
		"rule twice":         countersSignal(false, ruleCounter("a", "x", 1, 1), ruleCounter("a", "x", 1, 1)),
		"more dropped":       countersSignal(false, ruleCounter("a", "x", 1, 2)),
		"too many rules":     countersSignal(false, make([]*apiv1.RuleCounters, maxRuleCounters+1)...),
	} {
		a.handleRuleCounters("id", cs, sig)
		select {
		case d := <-w.stream.got:
			t.Errorf("%s: published %v", name, d)
		default:
		}
	}
	a.handleRuleCounters("host", host, countersSignal(false, ruleCounter("a", "x", 1, 1)))
	w.expectNone(t)

	all := listCounters(t, a, "")
	if len(all) != 1 || len(all[0].GetRules()) != 2 || all[0].GetCollectorId() != "id" {
		t.Fatalf("listed %v, want a/x and b/x of one collector", all)
	}
	if one := listCounters(t, a, "b"); len(one) != 1 || len(one[0].GetRules()) != 1 || one[0].GetRules()[0].GetMatchedPackets() != 3 {
		t.Errorf("scope b: %v", one)
	}
	if resp := listRules(t, a, ""); resp.GetCounters() != nil {
		t.Errorf("counters without include_counters: %v", resp.GetCounters())
	}
}

func TestRuleCountersNeedTrustedCollector(t *testing.T) {
	a := newRuleAnalyzer(t)
	allowScrubNames(a)
	push(t, a, "a", dropRule("x"))
	unlisted, _ := registerRole(t, a, "scrub")
	a.handleRuleCounters("id", unlisted, countersSignal(false, ruleCounter("a", "x", 1, 1)))
	if got := listCounters(t, a, ""); len(got) != 0 {
		t.Errorf("counters of a collector not on -scrub-client-names: %v", got)
	}
}

// Reports of a slow subscriber must not pile up, but nothing else may go.
func TestWatchKeepsOneReportPerCollector(t *testing.T) {
	s := &watchSubscriber{ring: make([]*apiv1.Decision, 8), notify: make(chan struct{}, 1)}
	report := func(collector string, removed bool, matched uint64) *apiv1.Decision {
		return &apiv1.Decision{Kind: &apiv1.Decision_RuleCounters{RuleCounters: &apiv1.ScrubRuleCounters{
			CollectorId: collector, Removed: removed, Rules: []*apiv1.RuleCounters{ruleCounter("a", "x", matched, 0)},
		}}}
	}
	cmd := &apiv1.Decision{Kind: &apiv1.Decision_Command{Command: blockCmd("192.0.2.1")}}
	last := report("1", false, 3)
	other, gone1, gone2 := report("2", false, 9), report("1", true, 5), report("1", true, 6)
	for _, d := range []*apiv1.Decision{report("1", false, 1), cmd, other, gone1, report("1", false, 2), gone2, last} {
		s.push(d)
	}
	for i, want := range []*apiv1.Decision{cmd, other, gone1, gone2, last, nil} {
		if got := s.pop(); got != want {
			t.Errorf("decision %d = %v, want %v", i, got, want)
		}
	}
	if s.dropped != 0 || s.counterBytes != 0 {
		t.Errorf("%d counted as dropped, %d bytes left", s.dropped, s.counterBytes)
	}
}

// The buffer counts decisions, but these can be large.
func TestWatchBoundsCounterMemory(t *testing.T) {
	s := &watchSubscriber{ring: make([]*apiv1.Decision, 100), notify: make(chan struct{}, 1)}
	rules := slices.Repeat([]*apiv1.RuleCounters{ruleCounter("a", strings.Repeat("x", 1<<20), 1, 1)}, 3)
	gone := &apiv1.Decision{Kind: &apiv1.Decision_RuleCounters{RuleCounters: &apiv1.ScrubRuleCounters{Removed: true, Rules: rules}}}
	for range 50 {
		s.push(gone)
	}
	s.push(&apiv1.Decision{Kind: &apiv1.Decision_Command{Command: blockCmd("192.0.2.1")}})
	if s.n != 21+1 || s.dropped != 29 {
		t.Errorf("%d kept and %d dropped, want 21 reports of 3 MiB and the command", s.n, s.dropped)
	}
	for s.pop() != nil {
	}
	if s.counterBytes != 0 {
		t.Errorf("%d bytes left in an empty buffer", s.counterBytes)
	}
}

// What a collector makes up must not take the memory shared by all of them, nor
// be passed on as fields nobody checked.
func TestRuleCountersKeepOnlyKnownContent(t *testing.T) {
	a := newWatchAnalyzer(t, Config{EnableRuleAPI: true, InsecureRuleAPI: true})
	push(t, a, "a", dropRule("x"))
	w := startWatch(t, a, "controller", nil, 16)
	cs, _ := registerRole(t, a, "scrub")
	junk := protowire.AppendBytes(protowire.AppendTag(nil, 999, protowire.BytesType), make([]byte, 1<<20))
	sig := countersSignal(false, ruleCounter("a", "x", 1, 1), ruleCounter("a", strings.Repeat("y", 1<<20), 1, 1))
	for _, m := range []proto.Message{sig.RuleCounters, sig.RuleCounters.CountedAt, sig.RuleCounters.Rules[0], sig.RuleCounters.Rules[0].Since} {
		m.ProtoReflect().SetUnknown(junk)
	}
	a.handleRuleCounters("id", cs, sig)
	got := w.next(t).GetRuleCounters()
	if size := proto.Size(got); len(got.GetRules()) != 2 || size > 1<<20+1000 {
		t.Errorf("published %d rules in %d bytes", len(got.GetRules()), size)
	}
	if r := cs.ruleCounters.Load(); r == nil || len(r.encoded) > 1000 {
		t.Errorf("kept %v, want only the rule the analyzer holds", r)
	}

	// Without room, no counters rather than old ones.
	other, _ := registerRole(t, a, "scrub")
	other.ruleCounters.Store(&scrubStatusReport{encoded: make([]byte, maxScrubStatusTotal)})
	a.handleRuleCounters("id", cs, countersSignal(false, ruleCounter("a", "x", 2, 1)))
	if cs.ruleCounters.Load() != nil {
		t.Error("old counters kept")
	}
}
