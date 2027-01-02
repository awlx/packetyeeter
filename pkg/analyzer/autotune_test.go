package analyzer

import (
	"context"
	"fmt"
	"math"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	apiv1 "PacketYeeter/api/proto/v1"
	"PacketYeeter/pkg/scrubrules"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

var floodedIP = netip.MustParseAddr("192.0.2.10")

func testTuner(mode string) *autoTuner {
	return newAutoTuner(AutoTuneConfig{Mode: mode, SYNPPS: 1000, DropPPS: 1000})
}

// report sends rates per second as a 10 second total.
func report(t *autoTuner, collector string, dst netip.Addr, syn, dropped uint64, now time.Time) {
	t.record(collector, "", dst, &apiv1.ScrubDestination{SynPackets: syn * 10, DroppedPackets: dropped * 10, IntervalMs: 10000}, now)
}

func TestAutoTuneConfigValidate(t *testing.T) {
	for _, tt := range []struct {
		cfg   AutoTuneConfig
		named bool
		ok    bool
	}{
		{AutoTuneConfig{}, false, true},
		{AutoTuneConfig{Mode: "off"}, false, true},
		{AutoTuneConfig{Mode: "yes", SYNPPS: 1}, true, false},
		{AutoTuneConfig{Mode: "log", SYNPPS: 1}, false, true},
		{AutoTuneConfig{Mode: "log"}, true, false},
		{AutoTuneConfig{Mode: "record", DropPPS: 1}, false, false},
		{AutoTuneConfig{Mode: "record", DropPPS: 1}, true, true},
		{AutoTuneConfig{Mode: "full", SYNPPS: 1}, false, false},
		{AutoTuneConfig{Mode: "full", SYNPPS: 1}, true, true},
	} {
		if err := tt.cfg.validate(tt.named); (err == nil) != tt.ok {
			t.Errorf("%+v, named %v: err = %v", tt.cfg, tt.named, err)
		}
	}
}

func TestAutoTuneLifecycle(t *testing.T) {
	tu := testTuner(AutoTuneRecord)
	now := time.Unix(1_800_000_000, 0)
	step := func(syn, dropped uint64) []netip.Addr {
		now = now.Add(10 * time.Second)
		report(tu, "a", floodedIP, syn, dropped, now)
		return tu.evaluate(now)
	}

	if started := step(600, 0); len(started) != 0 {
		t.Fatalf("tuned below the threshold: %v", started)
	}
	report(tu, "b", floodedIP, 600, 0, now) // 1200 over both collectors
	if started := tu.evaluate(now); len(started) != 1 {
		t.Fatalf("started %v; want the flooded destination", started)
	}
	if r := tu.rule(floodedIP); r.GetTuning().GetHandshakeMinSyns() != autoTuneMinSYNs || r.GetTuning().FingerprintDropSample != nil {
		t.Errorf("SYN flood rule = %v", r)
	}

	// Above half the threshold it goes on.
	for range 60 {
		step(600, 0)
	}
	synEnds := tu.tuned[floodedIP].syn
	if !synEnds.After(now) {
		t.Fatalf("after 10 minutes: %+v, want the SYN flood tuned", tu.tuned)
	}

	// It ends while another kind starts, which must not prolong it.
	if started := step(0, 5000); len(started) != 1 || tu.tuned[floodedIP].syn != synEnds {
		t.Fatalf("started %v, tuned %+v; want drops added and the SYN flood to end as before", started, tu.tuned)
	}
	if r := tu.rule(floodedIP).GetTuning(); r.HandshakeMinSyns == nil || r.FingerprintDropSample == nil {
		t.Errorf("rule = %v, want both options", r)
	}
	for now.Before(synEnds) {
		step(0, 5000)
	}
	if r := tu.rule(floodedIP).GetTuning(); r.HandshakeMinSyns != nil || r.FingerprintDropSample == nil {
		t.Errorf("rule = %v, want only the drop sampling", r)
	}

	for end := tu.tuned[floodedIP].drop; now.Before(end); step(0, 100) {
		if len(tu.tuned) != 1 {
			t.Fatal("rule gone before it expired")
		}
	}
	step(0, 100)
	if len(tu.tuned) != 0 {
		t.Fatalf("still tuned after the flood: %+v", tu.tuned)
	}
}

func TestAutoTuneForgetsOldReports(t *testing.T) {
	tu := testTuner(AutoTuneRecord)
	now := time.Unix(1_800_000_000, 0)
	report(tu, "gone", floodedIP, 5000, 0, now)
	if started := tu.evaluate(now.Add(17 * time.Second)); len(started) != 0 || len(tu.reports) != 0 {
		t.Errorf("a report from a silent collector still counts: %v", started)
	}
}

func TestAutoTuneLimitsDestinations(t *testing.T) {
	tu := testTuner(AutoTuneRecord)
	now := time.Unix(1_800_000_000, 0)
	for i := range 100 {
		report(tu, "a", netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}), 2000+uint64(i), 0, now)
	}
	if tu.evaluate(now); len(tu.tuned) != autoTuneMaxDestinations {
		t.Fatalf("%d tuned, want %d", len(tu.tuned), autoTuneMaxDestinations)
	}
	if _, ok := tu.tuned[netip.MustParseAddr("192.0.2.99")]; !ok {
		t.Error("the largest flood was left out")
	}
}

// Small floods must not keep a large one out.
func TestAutoTuneLargeFloodReplacesSmallest(t *testing.T) {
	tu := testTuner(AutoTuneRecord)
	now := time.Unix(1_800_000_000, 0)
	for i := range autoTuneMaxDestinations {
		report(tu, "a", netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}), 2000+uint64(i), 0, now)
	}
	tu.evaluate(now)
	similar, large := netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("198.51.100.2")
	report(tu, "a", similar, 3000, 3000, now)
	if started := tu.evaluate(now); len(started) != 0 || !tu.full {
		t.Fatalf("started %v, full %v; a similar flood must not displace one", started, tu.full)
	}
	report(tu, "a", large, 50000, 0, now)
	started := tu.evaluate(now)
	_, smallest := tu.tuned[netip.MustParseAddr("192.0.2.0")]
	if len(started) != 1 || started[0] != large || smallest || len(tu.tuned) != autoTuneMaxDestinations {
		t.Errorf("started %v, smallest kept %v, %d tuned", started, smallest, len(tu.tuned))
	}
}

func TestAutoTuneReconnectCountsOnce(t *testing.T) {
	a := newRuleAnalyzer(t)
	a.autoTune = testTuner(AutoTuneRecord)
	now := time.Now()
	id := a.registerCollector(context.Background(), &collectorStream{stream: newFakeCollectorStream()})
	report(a.autoTune, id, floodedIP, 600, 0, now)
	a.unregisterCollector(id)
	report(a.autoTune, "its new stream", floodedIP, 600, 0, now)
	if r := a.autoTune.rates(now)[floodedIP]; r.syn != 600 {
		t.Errorf("rate %v after a reconnect, want 600", r.syn)
	}

	// The old stream may be found dead only after the new one reports.
	tu := testTuner(AutoTuneRecord)
	d := &apiv1.ScrubDestination{SynPackets: 6000, IntervalMs: 10000}
	tu.record("old", "node", floodedIP, d, now)
	tu.record("new", "node", floodedIP, d, now)
	if tu.forget("old"); tu.rates(now)[floodedIP].syn != 600 {
		t.Errorf("rates %v, want 600 from the new stream", tu.rates(now))
	}
}

func TestAutoTuneIgnoresThresholdZero(t *testing.T) {
	tu := newAutoTuner(AutoTuneConfig{Mode: AutoTuneFull, DropPPS: 1000})
	now := time.Unix(1_800_000_000, 0)
	report(tu, "a", floodedIP, 1e6, 0, now)
	if started := tu.evaluate(now); len(started) != 0 {
		t.Error("SYNs count although their threshold is 0")
	}
}

func newAutoTuneAnalyzer(t *testing.T, mode string) (*Analyzer, *fakeCollectorStream) {
	t.Helper()
	a := newRuleAnalyzer(t)
	a.autoTune = testTuner(mode)
	fake := newFakeCollectorStream()
	cs := &collectorStream{stream: fake}
	id := a.registerCollector(context.Background(), cs)
	sig := roleSignal("scrub")
	sig.Metadata[scrubrules.FeatureTune] = "true"
	a.handleRoleSignal(id, cs, sig)
	fake.waitForCommand(t)
	return a, fake
}

func flood(a *Analyzer, now time.Time) { report(a.autoTune, "a", floodedIP, 5000, 0, now) }

func TestAutoTunePushesRule(t *testing.T) {
	a, fake := newAutoTuneAnalyzer(t, AutoTuneFull)
	now := time.Now()
	flood(a, now)
	a.autoTuneOnce(now)

	d := rulesDelta(t, fake.waitForCommand(t))
	assertIDs(t, "upsert", upsertIDs(d), []string{"analyzer-auto/192.0.2.10"})
	r := d.GetUpsert()[0]
	if r.GetDstPrefix() != "192.0.2.10/32" || r.GetPriority() != math.MaxUint32 ||
		!r.GetTuning().GetOnlyReduce() || r.GetTuning().GetSynCookieMode() != apiv1.SynCookieMode_SYN_COOKIE_MODE_ON {
		t.Errorf("rule = %v", r)
	}

	// Nothing new, nothing sent.
	a.autoTuneOnce(now.Add(time.Second))
	fake.expectNoCommand(t)

	// The kill switch withdraws the rule, and enforcement brings it back.
	a.Config.DryRun = true
	a.autoTuneOnce(now.Add(2 * time.Second))
	if d := rulesDelta(t, fake.waitForCommand(t)); len(d.GetUpsert()) != 0 {
		t.Errorf("not enforcing: still sends %v", d.GetUpsert())
	}
	a.autoTuneOnce(now.Add(3 * time.Second))
	fake.expectNoCommand(t)
	a.Config.DryRun = false
	a.autoTuneOnce(now.Add(4 * time.Second))
	assertIDs(t, "upsert", upsertIDs(rulesDelta(t, fake.waitForCommand(t))), []string{"analyzer-auto/192.0.2.10"})
}

func TestAutoTuneLogPushesNothing(t *testing.T) {
	a, fake := newAutoTuneAnalyzer(t, AutoTuneLog)
	now := time.Now()
	flood(a, now)
	a.autoTuneOnce(now)
	if len(a.autoTune.tuned) != 1 || len(a.rules.scopes[autoTuneScope]) != 0 {
		t.Errorf("tuned %v, %d rules; want the flood seen and no rule", a.autoTune.tuned, len(a.rules.scopes[autoTuneScope]))
	}
	fake.expectNoCommand(t)
}

func TestAutoTuneScopeIsReserved(t *testing.T) {
	a := newRuleAnalyzer(t)
	_, err := a.PushRules(context.Background(), &apiv1.RuleSet{Scope: autoTuneScope, Rules: []*apiv1.Rule{dropRule("r")}})
	if status.Code(err) != codes.InvalidArgument {
		t.Errorf("PushRules: %v", err)
	}
	last := testRule("t", "192.0.2.10/32", apiv1.RuleAction_RULE_ACTION_TUNE)
	last.Tuning, last.Priority = &apiv1.RuleTuning{FingerprintSample: proto.Uint32(2)}, math.MaxUint32
	if _, err := a.PushRules(context.Background(), &apiv1.RuleSet{Scope: "ctl", Rules: []*apiv1.Rule{last}}); status.Code(err) != codes.InvalidArgument {
		t.Errorf("TUNE rule at the reserved priority: %v", err)
	}
	_, err = a.UpdateRules(context.Background(), &apiv1.UpdateRulesRequest{Scope: autoTuneScope, Remove: []string{"192.0.2.10"}})
	if status.Code(err) != codes.InvalidArgument {
		t.Errorf("UpdateRules: %v", err)
	}
}

// 32 TUNE rules may cover one destination; an operator gets all of them.
func TestAutoTuneMakesRoomForClients(t *testing.T) {
	a, _ := newAutoTuneAnalyzer(t, AutoTuneRecord)
	now := time.Now()
	flood(a, now)
	a.autoTuneOnce(now)
	if len(a.rules.scopes[autoTuneScope]) != 1 {
		t.Fatal("no automatic rule")
	}
	var rules []*apiv1.Rule
	for i := range 32 {
		r := testRule(fmt.Sprintf("r%d", i), "192.0.2.10/32", apiv1.RuleAction_RULE_ACTION_TUNE)
		r.Tuning = &apiv1.RuleTuning{FingerprintSample: proto.Uint32(2)}
		rules = append(rules, r)
	}
	push(t, a, "ctl", rules...)
	if len(a.rules.scopes[autoTuneScope]) != 0 || len(a.rules.scopes["ctl"]) != 32 {
		t.Errorf("%d automatic and %d pushed rules, want 0 and 32", len(a.rules.scopes[autoTuneScope]), len(a.rules.scopes["ctl"]))
	}

	// It cannot come back until there is room again.
	a.autoTuneOnce(now.Add(time.Second))
	if len(a.rules.scopes[autoTuneScope]) != 0 {
		t.Error("automatic rule added beyond the limit")
	}
	push(t, a, "ctl", rules[:5]...)
	a.autoTuneOnce(now.Add(2 * time.Second))
	if len(a.rules.scopes[autoTuneScope]) != 1 {
		t.Error("automatic rule did not return")
	}
}

// One destination without room must not cost the others their rules.
func TestAutoTuneLeavesOutOnlyWhatDoesNotFit(t *testing.T) {
	a, _ := newAutoTuneAnalyzer(t, AutoTuneRecord)
	now := time.Now()
	var rules []*apiv1.Rule
	for i := range 32 {
		r := testRule(fmt.Sprintf("r%d", i), "192.0.2.10/32", apiv1.RuleAction_RULE_ACTION_TUNE)
		r.Tuning = &apiv1.RuleTuning{FingerprintSample: proto.Uint32(2)}
		rules = append(rules, r)
	}
	push(t, a, "ctl", rules...)
	flood(a, now)
	for i := range 20 {
		report(a.autoTune, "a", netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}), 2000, 0, now)
	}
	a.autoTuneOnce(now)
	if n := len(a.rules.scopes[autoTuneScope]); n != 20 || !a.autoTune.noRoom {
		t.Fatalf("%d automatic rules, noRoom %v; want 20 and one left out", n, a.autoTune.noRoom)
	}
	push(t, a, "ctl", rules[:5]...)
	a.autoTuneOnce(now.Add(time.Second))
	if n := len(a.rules.scopes[autoTuneScope]); n != 21 || a.autoTune.noRoom {
		t.Errorf("%d automatic rules, want 21 once there is room", n)
	}
}

func TestAutoTuneRulesAreNotPersisted(t *testing.T) {
	a, _ := newAutoTuneAnalyzer(t, AutoTuneRecord)
	a.rulePersister = &ruleStatePersister{path: filepath.Join(t.TempDir(), ruleStateFile)}
	now := time.Now()
	flood(a, now)
	a.autoTuneOnce(now)
	push(t, a, "ctl", dropRule("r"))

	restored := ruleStore{scopes: map[string]map[string]*apiv1.Rule{}}
	if n, err := a.rulePersister.load(&restored, now); err != nil || n != 1 || len(restored.scopes[autoTuneScope]) != 0 {
		t.Errorf("restored %d rules, %d automatic, err %v; want only the pushed one", n, len(restored.scopes[autoTuneScope]), err)
	}
}

func TestDestinationSignalOnlyFromListedCollectors(t *testing.T) {
	a := newRuleAnalyzer(t)
	a.autoTune = testTuner(AutoTuneRecord)
	a.Config.ScrubClientNames = []string{"scrub-1"}
	sig := func(dst []byte, secs uint32) *apiv1.Signal {
		return &apiv1.Signal{Type: apiv1.SignalType_SIGNAL_SCRUB_DESTINATION,
			ScrubDestination: &apiv1.ScrubDestination{DstIp: dst, SynPackets: 1, IntervalMs: secs * 1000}}
	}
	connect := func(trusted bool) (string, *collectorStream) {
		cs := &collectorStream{stream: newFakeCollectorStream(), certTrusted: trusted}
		id := a.registerCollector(context.Background(), cs)
		a.handleRoleSignal(id, cs, roleSignal("scrub"))
		return id, cs
	}
	id, cs := connect(false)
	a.handleDestinationSignal(id, cs, sig(floodedIP.AsSlice(), 10))
	if len(a.autoTune.reports) != 0 {
		t.Fatal("report of an unlisted collector counts")
	}
	id, cs = connect(true)
	a.handleDestinationSignal(id, cs, sig(floodedIP.AsSlice(), 0))
	a.handleDestinationSignal(id, cs, sig([]byte{1, 2}, 10))
	a.handleDestinationSignal(id, cs, &apiv1.Signal{Type: apiv1.SignalType_SIGNAL_SCRUB_DESTINATION})
	if len(a.autoTune.reports) != 0 {
		t.Fatal("invalid totals count")
	}
	a.handleDestinationSignal(id, cs, sig(floodedIP.AsSlice(), 10))
	if len(a.autoTune.reports) != 1 {
		t.Fatal("report of a listed collector ignored")
	}
}

func TestAutoTuneIgnoresDropsInTheNetworkCard(t *testing.T) {
	now, dst := time.Now(), netip.MustParseAddr("192.0.2.1")
	tuner := newAutoTuner(AutoTuneConfig{Mode: AutoTuneRecord, DropPPS: 1000})
	tuner.record("a", "", dst, &apiv1.ScrubDestination{DroppedPackets: 5000, HardwarePackets: 4500, IntervalMs: 1000}, now)
	if got := tuner.rates(now)[dst].dropped; got != 500 {
		t.Errorf("dropped %v/s, want 500", got)
	}
	// Garbage must not wrap around.
	tuner.record("a", "", dst, &apiv1.ScrubDestination{DroppedPackets: 5, HardwarePackets: 6, IntervalMs: 1000}, now)
	if got := tuner.rates(now)[dst].dropped; got != 0 {
		t.Errorf("dropped %v/s, want 0", got)
	}
}
