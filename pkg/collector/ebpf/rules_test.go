package ebpf

import (
	"encoding/binary"
	"math"
	"testing"
)

// Sizes must match the C structs in protector.bpf.c byte for byte.
func TestRuleLayout(t *testing.T) {
	tests := []struct {
		name string
		v    any
		want int
	}{
		{"scrub_rule", ScrubRule{}, 392},
		{"rule_list", ruleList{}, 712},
		{"rule_summary", ruleSummary{}, 20},
		{"rule_bucket", ruleBucket{}, 64},
		{"rule_counter", RuleCounter{}, 32},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := binary.Size(tt.v); got != tt.want {
				t.Fatalf("binary.Size = %d, want %d", got, tt.want)
			}
		})
	}
}

// XDP skips a rule its summary rejects, so a summary must never be narrower
// than the body, and should be as narrow as it can express.
func TestSummarizeRule(t *testing.T) {
	open := ruleSummary{SrcHi: math.MaxUint32, SrcPortHi: 65535, DstPortHi: 65535, ProtoAny: 1}
	with := func(edit func(*ruleSummary)) ruleSummary { s := open; edit(&s); return s }
	bit := func(protos ...uint8) (b [4]uint64) {
		for _, p := range protos {
			b[p/64] |= 1 << (p % 64)
		}
		return b
	}
	for name, tc := range map[string]struct {
		rule ScrubRule
		want ruleSummary
	}{
		"any":         {ScrubRule{AnyProto: 1}, open},
		"udp":         {ScrubRule{ProtoBits: bit(17)}, with(func(s *ruleSummary) { s.Proto, s.ProtoAny = 17, 0 })},
		"protocol 0":  {ScrubRule{ProtoBits: bit(0)}, with(func(s *ruleSummary) { s.ProtoAny = 0 })},
		"high":        {ScrubRule{ProtoBits: bit(255)}, with(func(s *ruleSummary) { s.Proto, s.ProtoAny = 255, 0 })},
		"tcp and udp": {ScrubRule{ProtoBits: bit(6, 17)}, open},
		"two words":   {ScrubRule{ProtoBits: bit(17, 132)}, open},
		"ports": {
			ScrubRule{AnyProto: 1, NSrcPorts: 1, SrcPorts: [RuleMaxRanges]RuleRange{{From: 53, To: 53}}, NDstPorts: 2, DstPorts: [RuleMaxRanges]RuleRange{{From: 10, To: 20}, {From: 400, To: 500}}},
			with(func(s *ruleSummary) { s.SrcPortLo, s.SrcPortHi, s.DstPortLo, s.DstPortHi = 53, 53, 10, 500 }),
		},
		"sources":              {ScrubRule{AnyProto: 1, NSources: 2, SrcLo: 5, SrcHi: 9}, with(func(s *ruleSummary) { s.SrcLo, s.SrcHi = 5, 9 })},
		"IPv6 sources":         {ScrubRule{AnyProto: 1, NSources: 2}, with(func(s *ruleSummary) { s.SrcHi = 0 })},
		"every source":         {ScrubRule{AnyProto: 1, NSources: 1, SrcHi: math.MaxUint32}, open},
		"pass is marked":       {ScrubRule{AnyProto: 1, Action: RuleActionPass}, with(func(s *ruleSummary) { s.Pass = 1 })},
		"counts unestablished": {ScrubRule{AnyProto: 1, Action: RuleActionCountUnestablished}, with(func(s *ruleSummary) { s.Conns = ruleConnsAny })},
		// Without this bit, XDP would judge and drop only a part of a flood.
		"drops unestablished": {ScrubRule{AnyProto: 1, Action: RuleActionDropUnestablished}, with(func(s *ruleSummary) { s.Conns = ruleConnsAny | ruleConnsDrop })},
	} {
		if got := summarizeRule(&tc.rule); got != tc.want {
			t.Errorf("%s: %+v, want %+v", name, got, tc.want)
		}
	}
}
