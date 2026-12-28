package collector

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	apiv1 "PacketYeeter/api/proto/v1"
	"PacketYeeter/pkg/collector/ebpf"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func tuneRule(t *apiv1.RuleTuning) func(*apiv1.Rule) {
	return func(r *apiv1.Rule) { r.Action, r.Tuning = apiv1.RuleAction_RULE_ACTION_TUNE, t }
}

func TestTuneRulesReachEveryCoveredPrefix(t *testing.T) {
	f := newFakeRuleMaps()
	e := newRuleEngine(f)
	res := mustApply(t, e, upsert(
		testRule("wide", "198.51.0.0/16", 5, tuneRule(&apiv1.RuleTuning{
			HandshakeMinSyns: proto.Uint32(24), FingerprintDropSample: proto.Uint32(16)})),
		testRule("host", "198.51.100.10/32", 1, tuneRule(&apiv1.RuleTuning{
			HandshakeMinSyns: proto.Uint32(0), SynCookieMode: apiv1.SynCookieMode_SYN_COOKIE_MODE_ON.Enum()})),
		testRule("late", "198.51.100.10/32", 9, tuneRule(&apiv1.RuleTuning{FingerprintDropSample: proto.Uint32(64)})),
		testRule("drop", "198.51.100.0/24", 3),
	), ruleT0)
	if res.ActiveV4 != 4 {
		t.Errorf("%d active rules, want 4", res.ActiveV4)
	}
	wide := ebpf.RuleTuning{HandshakeMinSYNs: proto.Uint32(24), FingerprintDropSample: 16}
	want := map[netip.Prefix]ebpf.RuleTuning{
		netip.MustParsePrefix("198.51.0.0/16"):    wide,
		netip.MustParsePrefix("198.51.100.0/24"):  wide,
		netip.MustParsePrefix("198.51.100.10/32"): {HandshakeMinSYNs: proto.Uint32(0), FingerprintDropSample: 16, SynCookies: ebpf.SynCookiesOn},
	}
	if !reflect.DeepEqual(f.tunes[0], want) {
		t.Errorf("tuning = %+v, want %+v", f.tunes[0], want)
	}
	drop := slotOf(t, e, "drop")
	for p, slots := range f.tries[0] {
		if p.Bits() == 16 && len(slots) != 0 || p.Bits() > 16 && !reflect.DeepEqual(slots, []uint16{drop}) {
			t.Errorf("%s: rule slots %v; TUNE rules must not take any", p, slots)
		}
	}
	if len(f.puts) != 1 {
		t.Errorf("%d rule bodies written, want only the DROP rule's", len(f.puts))
	}
}

func TestTuneRuleExpires(t *testing.T) {
	f := newFakeRuleMaps()
	e := newRuleEngine(f)
	r := testRule("t", "198.51.100.10/32", 0, tuneRule(&apiv1.RuleTuning{HandshakeMinSyns: proto.Uint32(24)}))
	r.ExpiresAt = timestamppb.New(ruleT0.Add(time.Minute))
	mustApply(t, e, upsert(r), ruleT0)
	expired, err := e.Expire(ruleT0.Add(time.Minute))
	if err != nil || len(expired) != 1 {
		t.Fatalf("Expire = %v, %v", expired, err)
	}
	if len(f.tunes[0]) != 0 {
		t.Errorf("tuning left after expiry: %v", f.tunes[0])
	}
}

// Which SYN cookie mode a TUNE rule gets depends on the node, and nobody would
// notice a rule without effect unless the collector says so.
func TestTunedSynCookieMode(t *testing.T) {
	const off, auto, on, node = ebpf.SynCookiesOff, ebpf.SynCookiesAuto, ebpf.SynCookiesOn, ebpf.SynCookiesNode
	wire := map[ebpf.SynCookieMode]apiv1.SynCookieMode{
		off: apiv1.SynCookieMode_SYN_COOKIE_MODE_OFF, auto: apiv1.SynCookieMode_SYN_COOKIE_MODE_AUTO, on: apiv1.SynCookieMode_SYN_COOKIE_MODE_ON,
	}
	for _, tc := range []struct {
		name       string
		node, rule ebpf.SynCookieMode
		synPPS     uint32
		set        *apiv1.ScrubSettings
		relaxOnly  bool
		want       ebpf.SynCookieMode
		problem    string
	}{
		{name: "on", node: auto, rule: on, synPPS: 1000, want: on},
		{name: "not loaded", node: off, rule: on, want: node, problem: "-scrub-syn-cookies off"},
		{name: "not loaded, off", node: off, rule: off, want: off},
		{name: "auto without a threshold", node: on, rule: auto, want: node, problem: "syn_cookie_syn_pps"},
		{name: "auto, threshold from the API", node: on, rule: auto, set: &apiv1.ScrubSettings{SynCookieSynPps: proto.Uint32(500)}, want: auto},
		{name: "relax only, stricter", node: auto, rule: on, synPPS: 1000, relaxOnly: true, want: node},
		{name: "relax only, milder", node: on, rule: auto, synPPS: 1000, relaxOnly: true, want: auto},
		{name: "relax only, off", node: on, rule: off, synPPS: 1000, relaxOnly: true, want: off},
		{name: "relax only, node turned off", node: on, rule: auto, synPPS: 1000, set: &apiv1.ScrubSettings{SynCookieMode: wire[off].Enum()}, relaxOnly: true, want: node},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := scrubTestCollector(t, func(cfg *Config) { cfg.SynCookies, cfg.SynCookieSynPPS = tc.node, tc.synPPS })
			f := newFakeRuleMaps()
			c.rules = newRuleEngine(f)
			c.settings = newSettingsEngine(&fakeSettingsMaps{}, c.startupSettings(), tc.node != off, c.allowNet, c.disallowNet)
			// The sampling stays in force whatever becomes of the mode.
			r := testRule("ctl/t", "198.51.100.10/32", 0, tuneRule(&apiv1.RuleTuning{SynCookieMode: wire[tc.rule].Enum(), FingerprintSample: proto.Uint32(8)}))
			r.ExpiresAt = timestamppb.New(time.Now().Add(time.Hour))
			// A rule of a later priority must not take the place of a refused mode.
			later := testRule("ctl/later", "198.51.100.0/24", 9, tuneRule(&apiv1.RuleTuning{SynCookieMode: wire[off].Enum()}))
			later.ExpiresAt = r.ExpiresAt
			c.executeCommand(&apiv1.Command{
				Type:     apiv1.CommandType_COMMAND_SET_RULES,
				Rules:    &apiv1.RuleSetDelta{Replace: true, Upsert: []*apiv1.Rule{later, r}},
				Settings: &apiv1.ScrubSettingsUpdate{Overrides: tc.set, RelaxOnly: tc.relaxOnly},
			})
			st := (<-c.signalQueue).GetScrubStatus()
			if st.GetRuleError() != "" || st.GetActiveRulesIpv4() != 2 {
				t.Errorf("rule error %q, %d active", st.GetRuleError(), st.GetActiveRulesIpv4())
			}
			want := ebpf.RuleTuning{FingerprintSample: 8, SynCookies: tc.want}
			if got := f.tunes[0][netip.MustParsePrefix("198.51.100.10/32")]; !reflect.DeepEqual(got, want) {
				t.Errorf("tuning = %+v, want %+v", got, want)
			}
			errs := strings.Join(st.GetSettingErrors(), "\n")
			if (tc.problem == "") != (errs == "") || !strings.Contains(errs, tc.problem) || (errs != "" && !strings.Contains(errs, "ctl/t")) {
				t.Errorf("setting errors %q, want one with %q", errs, tc.problem)
			}
		})
	}
}

// only_reduce holds for the values of its own rule after several are merged,
// whichever comes first, and does not limit those of the others.
func TestOnlyReduceWithSeveralTuneRules(t *testing.T) {
	reduce := &apiv1.RuleTuning{HandshakeMinSyns: proto.Uint32(24), FingerprintSample: proto.Uint32(2), FingerprintDropSample: proto.Uint32(16), OnlyReduce: true}
	flags := ebpf.RuleTuning{HandshakeMinSYNs: proto.Uint32(40), FingerprintSample: 8, FingerprintDropSample: 256}
	for _, tc := range []struct {
		name  string
		other *apiv1.RuleTuning
		first bool // the other rule comes before the one with only_reduce
		want  ebpf.RuleTuning
	}{
		{"after another option", &apiv1.RuleTuning{SynCookieMode: apiv1.SynCookieMode_SYN_COOKIE_MODE_OFF.Enum()}, true,
			ebpf.RuleTuning{HandshakeMinSYNs: flags.HandshakeMinSYNs, FingerprintSample: 8, FingerprintDropSample: 256, SynCookies: ebpf.SynCookiesOff}},
		{"after one of the same options", &apiv1.RuleTuning{FingerprintDropSample: proto.Uint32(1)}, true,
			ebpf.RuleTuning{HandshakeMinSYNs: flags.HandshakeMinSYNs, FingerprintSample: 8, FingerprintDropSample: 1}},
		{"before the same options", &apiv1.RuleTuning{HandshakeMinSyns: proto.Uint32(0), FingerprintSample: proto.Uint32(1), FingerprintDropSample: proto.Uint32(1)}, false, flags},
		{"both", &apiv1.RuleTuning{FingerprintSample: proto.Uint32(4), OnlyReduce: true}, true, flags},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := scrubTestCollector(t, func(cfg *Config) {
				cfg.ScrubHandshakeMinSYNs, cfg.FingerprintSample, cfg.FingerprintDropSample = 40, 8, 256
			})
			f := newFakeRuleMaps()
			c.rules = newRuleEngine(f)
			c.settings = newSettingsEngine(&fakeSettingsMaps{}, c.startupSettings(), true, c.allowNet, c.disallowNet)
			rule := func(id string, priority uint32, tuning *apiv1.RuleTuning) *apiv1.Rule {
				r := testRule(id, "198.51.100.10/32", priority, tuneRule(tuning))
				r.ExpiresAt = timestamppb.New(time.Now().Add(time.Hour))
				return r
			}
			priority := uint32(9)
			if tc.first {
				priority = 1
			}
			gone := rule("ctl/gone", 0, &apiv1.RuleTuning{FingerprintSample: proto.Uint32(1)})
			gone.ExpiresAt = timestamppb.New(time.Now().Add(time.Minute))
			check := func(when string, want ebpf.RuleTuning) {
				t.Helper()
				if got := f.tunes[0][netip.MustParsePrefix("198.51.100.10/32")]; !reflect.DeepEqual(got, want) {
					t.Errorf("%s: tuning = %+v, want %+v", when, got, want)
				}
			}
			apply := func(delta *apiv1.RuleSetDelta) {
				c.executeCommand(&apiv1.Command{Type: apiv1.CommandType_COMMAND_SET_RULES, Rules: delta})
				if st := (<-c.signalQueue).GetScrubStatus(); st.GetRuleError() != "" {
					t.Fatal(st.GetRuleError())
				}
			}

			// In deltas of their own: the later ones merge rules that were
			// accepted earlier.
			apply(&apiv1.RuleSetDelta{Replace: true, Upsert: []*apiv1.Rule{rule("ctl/reduce", 5, reduce)}})
			check("alone", flags)
			apply(&apiv1.RuleSetDelta{Upsert: []*apiv1.Rule{rule("ctl/other", priority, tc.other)}})
			check("merged", tc.want)
			// Expiry merges the remaining rules again.
			apply(&apiv1.RuleSetDelta{Upsert: []*apiv1.Rule{gone}})
			unlimited := tc.want
			unlimited.FingerprintSample = 1
			check("with an unlimited rule first", unlimited)
			if ids, err := c.rules.Expire(time.Now().Add(2 * time.Minute)); err != nil || len(ids) != 1 {
				t.Fatalf("Expire = %v, %v", ids, err)
			}
			check("after an expiry", tc.want)
		})
	}
}
