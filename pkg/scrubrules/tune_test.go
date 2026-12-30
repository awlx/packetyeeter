package scrubrules

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	apiv1 "PacketYeeter/api/proto/v1"
	"PacketYeeter/pkg/collector/ebpf"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func tune(mods ...func(*apiv1.Rule)) *apiv1.Rule {
	r := &apiv1.Rule{
		Id: "t", DstPrefix: "198.51.100.0/24", Priority: 3,
		Action:    apiv1.RuleAction_RULE_ACTION_TUNE,
		ExpiresAt: timestamppb.New(time.Unix(2000, 0)),
		Tuning:    &apiv1.RuleTuning{HandshakeMinSyns: proto.Uint32(24)},
	}
	for _, m := range mods {
		m(r)
	}
	return r
}

func TestParseTune(t *testing.T) {
	now := time.Unix(1000, 0)
	r, err := Parse(tune(), now)
	if err != nil {
		t.Fatal(err)
	}
	if !r.IsTune() || r.Tune.HandshakeMinSYNs == nil || *r.Tune.HandshakeMinSYNs != 24 {
		t.Errorf("parsed %+v", r)
	}
	for name, mod := range map[string]func(*apiv1.Rule){
		"needs at least one option":  func(r *apiv1.Rule) { r.Tuning = nil },
		"at least one option":        func(r *apiv1.Rule) { r.Tuning = &apiv1.RuleTuning{} },
		"option in tuning":           func(r *apiv1.Rule) { r.Tuning = &apiv1.RuleTuning{OnlyReduce: true} },
		"at most 1000":               func(r *apiv1.Rule) { r.Tuning.HandshakeMinSyns = proto.Uint32(1001) },
		"power of two":               func(r *apiv1.Rule) { r.Tuning.FingerprintSample = proto.Uint32(3) },
		"must be above 0":            func(r *apiv1.Rule) { r.Tuning.FingerprintDropSample = proto.Uint32(0) },
		"syn_cookie_mode":            func(r *apiv1.Rule) { r.Tuning.SynCookieMode = apiv1.SynCookieMode(0).Enum() },
		"no conditions":              func(r *apiv1.Rule) { r.Protocols = []uint32{6} },
		"takes no conditions":        func(r *apiv1.Rule) { r.SrcPrefixes = []string{"192.0.2.0/24"} },
		"takes no conditions or":     func(r *apiv1.Rule) { r.Fragment = proto.Bool(false) },
		"conditions or rate":         func(r *apiv1.Rule) { r.RatePps = 5 },
		"expires_at is required":     func(r *apiv1.Rule) { r.ExpiresAt = nil },
		"only valid with RULE_ACTIO": func(r *apiv1.Rule) { r.Action = apiv1.RuleAction_RULE_ACTION_DROP },
		"does not know": func(r *apiv1.Rule) {
			r.Tuning.ProtoReflect().SetUnknown([]byte{0xf8, 0x07, 1}) // field 127
		},
	} {
		if _, err := Parse(tune(mod), now); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("error %v, want %q", err, name)
		}
	}
}

func TestTuneRulesHaveTheirOwnLimit(t *testing.T) {
	var rules []*Rule
	for i := range ebpf.RulesPerDst {
		for _, pr := range []*apiv1.Rule{
			tune(func(r *apiv1.Rule) { r.Id = fmt.Sprintf("t%d", i) }),
			tune(func(r *apiv1.Rule) {
				r.Id, r.Action, r.Tuning = fmt.Sprintf("d%d", i), apiv1.RuleAction_RULE_ACTION_DROP, nil
			}),
		} {
			r, err := Parse(pr, time.Unix(1000, 0))
			if err != nil {
				t.Fatal(err)
			}
			rules = append(rules, r)
		}
	}
	if _, err := Flatten(rules); err != nil {
		t.Errorf("Flatten: %v", err)
	}
	for i, kind := range []string{"TUNE", "DROP"} {
		extra := *rules[i]
		extra.ID = "one more"
		if _, err := Flatten(append(slices.Clone(rules), &extra)); err == nil {
			t.Errorf("more %s rules than fit were accepted", kind)
		}
	}
}
