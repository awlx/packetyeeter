package ebpf

import (
	"errors"
	"fmt"
	"math"
	"math/bits"
	"net/netip"

	"github.com/cilium/ebpf"
)

// Rule limits and layouts, mirroring the RULE_* #defines and structs in
// protector.bpf.c.
const (
	RulesMax       = 4096 // per family
	RuleSlots      = 16384
	RulesPerDst    = 32
	RuleMaxRanges  = 8
	RuleMaxSources = 8
)

// Rule actions, indexed like the rule_matches map.
const (
	RuleActionDrop      = 1
	RuleActionRateLimit = 2
	RuleActionPass      = 3
	// TCP packets of no connection the node knows; needs Connections.
	RuleActionDropUnestablished  = 4
	RuleActionCountUnestablished = 5
)

var RuleActionNames = map[uint8]string{
	RuleActionDrop:      "drop",
	RuleActionRateLimit: "rate_limit",
	RuleActionPass:      "pass",

	RuleActionDropUnestablished:  "drop_unestablished",
	RuleActionCountUnestablished: "count_unestablished",
}

const (
	RuleFragAny  = 0
	RuleFragOnly = 1
	RuleFragNone = 2
)

type RuleRange struct {
	From, To uint16
}

// RulePrefix holds a source prefix in network byte order, address pre-masked;
// IPv4 uses the first four bytes.
type RulePrefix struct {
	Addr [16]byte
	Mask [16]byte
}

// ScrubRule mirrors struct scrub_rule.
type ScrubRule struct {
	ProtoBits     [4]uint64
	RateWindowNS  uint64
	RateBudget    uint64
	Sources       [RuleMaxSources]RulePrefix
	SrcPorts      [RuleMaxRanges]RuleRange
	DstPorts      [RuleMaxRanges]RuleRange
	LenFrom       uint16
	LenTo         uint16
	Action        uint8
	AnyProto      uint8
	NSources      uint8
	NSrcPorts     uint8
	NDstPorts     uint8
	Fragment      uint8
	TCPFlagsMask  uint8
	TCPFlagsValue uint8
	SrcBsearch    uint8
	Pad           [3]byte
	SrcLo         uint32 // IPv4 source span, host byte order
	SrcHi         uint32
}

// ruleList mirrors struct rule_list.
type ruleList struct {
	Count   uint32
	HasPass uint16
	Conns   uint16 // 1: one of the rules is an UNESTABLISHED one
	Slots   [RulesPerDst]uint16
	Summary [RulesPerDst]ruleSummary
}

// ruleSummary mirrors struct rule_summary: bounds that let XDP reject most
// packets without reading the rule body. It must accept every packet the body
// accepts.
type ruleSummary struct {
	SrcLo, SrcHi         uint32
	SrcPortLo, SrcPortHi uint16
	DstPortLo, DstPortHi uint16
	Proto                uint8
	ProtoAny             uint8
	Pass                 uint8 // userspace only; padding in C
	Conns                uint8 // userspace only; an UNESTABLISHED rule
}

func summarizeRule(r *ScrubRule) ruleSummary {
	s := ruleSummary{SrcHi: math.MaxUint32, SrcPortHi: math.MaxUint16, DstPortHi: math.MaxUint16, ProtoAny: 1}
	// IPv6 rules leave the span at 0-0, and XDP compares it with 0.
	if r.NSources > 0 {
		s.SrcLo, s.SrcHi = r.SrcLo, r.SrcHi
	}
	// The ranges are sorted and disjoint.
	if n := r.NSrcPorts; n > 0 {
		s.SrcPortLo, s.SrcPortHi = r.SrcPorts[0].From, r.SrcPorts[n-1].To
	}
	if n := r.NDstPorts; n > 0 {
		s.DstPortLo, s.DstPortHi = r.DstPorts[0].From, r.DstPorts[n-1].To
	}
	if proto, ok := singleProto(r); ok {
		s.Proto, s.ProtoAny = proto, 0
	}
	if r.Action == RuleActionPass {
		s.Pass = 1
	}
	if r.Action == RuleActionDropUnestablished || r.Action == RuleActionCountUnestablished {
		s.Conns = 1
	}
	return s
}

func singleProto(r *ScrubRule) (uint8, bool) {
	if r.AnyProto != 0 {
		return 0, false
	}
	proto, n := 0, 0
	for i, word := range r.ProtoBits {
		if word != 0 {
			proto = i*64 + bits.TrailingZeros64(word)
			n += bits.OnesCount64(word)
		}
	}
	return uint8(proto), n == 1
}

type ruleBucket struct {
	Window uint64
	Count  uint64
	Pad    [6]uint64
}

func (m *Maps) PutRuleBody(slot uint16, rule *ScrubRule) error {
	if m.ScrubRules == nil {
		return errors.New("scrub_rules map not loaded")
	}
	if int(slot) >= len(m.ruleSummaries) {
		return fmt.Errorf("rule slot %d out of range", slot)
	}
	if err := m.ScrubRules.Put(uint32(slot), rule); err != nil {
		return err
	}
	m.ruleSummaries[slot] = summarizeRule(rule)
	return nil
}

// ResetRuleBucket gives a reused slot a fresh rate window.
func (m *Maps) ResetRuleBucket(slot uint16) error {
	if m.RuleBuckets == nil {
		return errors.New("rule_buckets map not loaded")
	}
	return m.RuleBuckets.Put(uint32(slot), ruleBucket{})
}

// SwapRuleTrie builds a new destination trie and installs it with a single
// outer-map update, so XDP sees either the old or the new rule set for the
// family, never a mix. The slots' bodies must have been written with
// PutRuleBody. Not safe for concurrent use with it.
func (m *Maps) SwapRuleTrie(v6 bool, entries map[netip.Prefix][]uint16) error {
	outer, spec := m.RulesV4, m.RulesTrieSpecV4
	if v6 {
		outer, spec = m.RulesV6, m.RulesTrieSpecV6
	}
	if outer == nil || spec == nil {
		return errors.New("rules maps not loaded")
	}
	trie, err := ebpf.NewMap(spec)
	if err != nil {
		return fmt.Errorf("create rule trie: %w", err)
	}
	defer trie.Close()

	fam, bit := 0, emptyRulesV4
	if v6 {
		fam, bit = 1, emptyRulesV6
	}

	for prefix, slots := range entries {
		if len(slots) > RulesPerDst {
			return fmt.Errorf("%s: %d rules, at most %d", prefix, len(slots), RulesPerDst)
		}
		var list ruleList
		list.Count = uint32(len(slots))
		copy(list.Slots[:], slots)
		for i, slot := range slots {
			list.Summary[i] = m.ruleSummaries[slot]
			if list.Summary[i].Pass != 0 {
				list.HasPass = 1
			}
			if list.Summary[i].Conns != 0 {
				list.Conns = 1
			}
		}
		if err := trie.Put(lpmKey(prefix), list); err != nil {
			return fmt.Errorf("add %s to rule trie: %w", prefix, err)
		}
	}
	// Whether the flag for an empty trie is set again is left to
	// MarkEmptyTables: looking up an empty trie is only slower.
	return m.insertInto(bit, func() error {
		if err := outer.Put(uint32(0), trie); err != nil {
			return fmt.Errorf("install rule trie: %w", err)
		}
		m.rulesInstalled[fam] = len(entries) > 0
		return nil
	})
}

func lpmKey(p netip.Prefix) any {
	if p.Addr().Is4() {
		return lpmKeyV4{Prefixlen: uint32(p.Bits()), Data: p.Addr().As4()}
	}
	return lpmKeyV6{Prefixlen: uint32(p.Bits()), Data: p.Addr().As16()}
}

// RuleMatches returns per-action match counts summed over CPUs.
func (m *Maps) RuleMatches() (map[uint8]uint64, error) {
	if m.RuleMatchCounts == nil {
		return nil, errors.New("rule_matches map not loaded")
	}
	out := make(map[uint8]uint64, len(RuleActionNames))
	for action := range RuleActionNames {
		var perCPU []uint64
		if err := m.RuleMatchCounts.Lookup(uint32(action), &perCPU); err != nil {
			return nil, fmt.Errorf("read rule_matches[%d]: %w", action, err)
		}
		for _, v := range perCPU {
			out[action] += v
		}
	}
	return out, nil
}
