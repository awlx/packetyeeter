package ebpf

import (
	"cmp"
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

// Rule actions.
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

// configKeyScrubRules is the config_map index of the word that says where the
// live rules are (CONFIG_KEY_SCRUB_RULES in protector.bpf.c).
const configKeyScrubRules uint32 = 14

// Bits of that word by family (IPv4, IPv6); mirrors of SCRUB_RULES_*.
var (
	rulesNoHosts    = [2]uint32{1 << 0, 1 << 1}
	rulesNoPrefixes = [2]uint32{1 << 2, 1 << 3}
	rulesSet        = [2]uint32{1 << 4, 1 << 5} // which of the two sets is live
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

// RuleEntry is what SwapRules installs for one destination prefix.
type RuleEntry struct {
	Slots []uint16 // in evaluation order
	Tune  RuleTuning
}

// RuleTuning is what TUNE rules set for a destination. The zero value leaves
// the collector's own options in force.
type RuleTuning struct {
	HandshakeMinSYNs      *uint32
	FingerprintSample     uint32 // one in N; 0: not set
	FingerprintDropSample uint32
	SynCookies            SynCookieMode // "": not set
	// OnlyReduce is about the values of this one rule. Reduce applies it before
	// rules are merged, so Merge does not carry it over: it must not limit what
	// other rules set.
	OnlyReduce bool
}

// Reduce raises the values that t sets to those of the collector's flags, if t
// asks for it, so that it never makes a collector record more.
func (t RuleTuning) Reduce(handshakeMinSYNs, sample, dropSample uint32) RuleTuning {
	if !t.OnlyReduce {
		return t
	}
	if n := t.HandshakeMinSYNs; n != nil && *n < handshakeMinSYNs {
		t.HandshakeMinSYNs = &handshakeMinSYNs
	}
	if t.FingerprintSample != 0 {
		t.FingerprintSample = max(t.FingerprintSample, sample)
	}
	if t.FingerprintDropSample != 0 {
		t.FingerprintDropSample = max(t.FingerprintDropSample, dropSample)
	}
	return t
}

// Merge fills what t leaves unset from o.
func (t RuleTuning) Merge(o RuleTuning) RuleTuning {
	if t.HandshakeMinSYNs == nil {
		t.HandshakeMinSYNs = o.HandshakeMinSYNs
	}
	t.FingerprintSample = cmp.Or(t.FingerprintSample, o.FingerprintSample)
	t.FingerprintDropSample = cmp.Or(t.FingerprintDropSample, o.FingerprintDropSample)
	t.SynCookies = cmp.Or(t.SynCookies, o.SynCookies)
	return t
}

// ruleTune mirrors struct rule_tune.
type ruleTune struct {
	HandshakeGate     uint16
	FingerprintSample uint8
	SynCookieMode     uint8
}

// tuneDefaults are the options the program was loaded with, which decide what
// a partly set RuleTuning means.
type tuneDefaults struct {
	handshakeSample       uint32
	fingerprintSample     uint32
	fingerprintDropSample uint32
}

func (d tuneDefaults) encode(t RuleTuning) (ruleTune, error) {
	var out ruleTune
	if n := t.HandshakeMinSYNs; n != nil {
		if err := ValidateHandshakeMinSYNs(*n); err != nil {
			return ruleTune{}, fmt.Errorf("handshake_min_syns: %w", err)
		}
		limit, _ := handshakeGate(*n, d.handshakeSample, 0)
		out.HandshakeGate = uint16(limit + 1)
	}
	if t.FingerprintSample != 0 || t.FingerprintDropSample != 0 {
		forwarded := max(cmp.Or(t.FingerprintSample, d.fingerprintSample), 1)
		// As with the flags, the higher rate applies to dropped packets.
		dropped := max(cmp.Or(t.FingerprintDropSample, d.fingerprintDropSample), forwarded)
		for _, n := range []uint32{forwarded, dropped} {
			if err := ValidateSample(n); err != nil {
				return ruleTune{}, fmt.Errorf("fingerprint sampling: %w", err)
			}
		}
		out.FingerprintSample = uint8(bits.Len32(forwarded) | bits.Len32(dropped)<<4)
	}
	switch t.SynCookies {
	case "", SynCookiesNode:
	case SynCookiesOff:
		out.SynCookieMode = 1
	case SynCookiesAuto:
		out.SynCookieMode = uint8(scModeAuto + 1)
	case SynCookiesOn:
		out.SynCookieMode = uint8(scModeOn + 1)
	default:
		return ruleTune{}, fmt.Errorf("invalid SYN cookie mode %q", t.SynCookies)
	}
	return out, nil
}

// Mirrors of RULE_CONNS_*.
const (
	ruleConnsAny  = 1 // an UNESTABLISHED rule
	ruleConnsDrop = 2 // one that drops
)

// ruleList mirrors struct rule_list.
type ruleList struct {
	Count   uint16
	HasPass uint8
	Conns   uint8 // ruleConns* bits
	Tune    ruleTune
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
	Conns                uint8 // userspace only; ruleConns* bits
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
	switch r.Action {
	case RuleActionCountUnestablished:
		s.Conns = ruleConnsAny
	case RuleActionDropUnestablished:
		s.Conns = ruleConnsAny | ruleConnsDrop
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

// RuleCounter mirrors struct rule_counter. Bytes are IP lengths.
type RuleCounter struct {
	Packets        uint64 // matched, dropped or not
	Bytes          uint64
	DroppedPackets uint64
	DroppedBytes   uint64
}

// ResetRuleCounter makes a slot count from zero, for a rule with this action.
func (m *Maps) ResetRuleCounter(slot uint16, action uint8) error {
	if m.RuleCounterSlots == nil {
		return errors.New("rule_counters map not loaded")
	}
	if int(slot) >= RuleSlots || int(action) >= len(m.ruleMatchesPast) {
		return fmt.Errorf("rule slot %d or action %d out of range", slot, action)
	}
	cpus, err := ebpf.PossibleCPU()
	if err != nil {
		return err
	}
	m.ruleCountMu.Lock()
	defer m.ruleCountMu.Unlock()
	var past RuleCounter
	if m.ruleCountActions[slot] != 0 {
		if past, err = m.ReadRuleCounter(slot); err != nil {
			return err
		}
	}
	if err := m.RuleCounterSlots.Put(uint32(slot), make([]RuleCounter, cpus)); err != nil {
		return err
	}
	m.ruleMatchesPast[m.ruleCountActions[slot]] += past.Packets
	m.ruleCountActions[slot] = action
	return nil
}

// ReadRuleCounter returns the counts of one slot summed over CPUs.
func (m *Maps) ReadRuleCounter(slot uint16) (RuleCounter, error) {
	if m.RuleCounterSlots == nil {
		return RuleCounter{}, errors.New("rule_counters map not loaded")
	}
	var perCPU []RuleCounter
	if err := m.RuleCounterSlots.Lookup(uint32(slot), &perCPU); err != nil {
		return RuleCounter{}, fmt.Errorf("read rule_counters[%d]: %w", slot, err)
	}
	return sumRuleCounters(perCPU), nil
}

func sumRuleCounters(perCPU []RuleCounter) RuleCounter {
	var sum RuleCounter
	for _, c := range perCPU {
		sum.Packets += c.Packets
		sum.Bytes += c.Bytes
		sum.DroppedPackets += c.DroppedPackets
		sum.DroppedBytes += c.DroppedBytes
	}
	// A packet counted during the read can be in the later fields only.
	sum.Packets = max(sum.Packets, sum.DroppedPackets)
	sum.Bytes = max(sum.Bytes, sum.DroppedBytes)
	return sum
}

// SwapRules replaces the rules of one family. It fills the set of tables XDP
// is not using (single addresses in a hash table, wider prefixes in a trie) and
// makes it the live one with a single write to config_map, so a packet sees
// either the old or the new rules, never a mix. The slots' bodies must have
// been written with PutRuleBody. Not safe for concurrent use with it.
func (m *Maps) SwapRules(v6 bool, entries map[netip.Prefix]RuleEntry) error {
	prefixes, prefixSpec := m.RulesV4, m.RulesTrieSpecV4
	hosts, hostSpec := m.RuleHostsV4, m.RuleHostSpecV4
	fam, bit := 0, emptyRulesV4
	if v6 {
		prefixes, prefixSpec = m.RulesV6, m.RulesTrieSpecV6
		hosts, hostSpec = m.RuleHostsV6, m.RuleHostSpecV6
		fam, bit = 1, emptyRulesV6
	}
	if prefixes == nil || prefixSpec == nil || hosts == nil || hostSpec == nil || m.ConfigMap == nil {
		return errors.New("rules maps not loaded")
	}
	trie, err := ebpf.NewMap(prefixSpec)
	if err != nil {
		return fmt.Errorf("create rule trie: %w", err)
	}
	defer trie.Close()
	nHosts := 0
	for prefix := range entries {
		if prefix.IsSingleIP() {
			nHosts++
		}
	}
	// Sized to fit, so that a few rules touch little memory.
	hostSpec = hostSpec.Copy()
	hostSpec.MaxEntries = uint32(max(nHosts, 1))
	table, err := ebpf.NewMap(hostSpec)
	if err != nil {
		return fmt.Errorf("create rule host table: %w", err)
	}
	defer table.Close()

	challenge := false
	for prefix, entry := range entries {
		slots := entry.Slots
		if len(slots) > RulesPerDst {
			return fmt.Errorf("%s: %d rules, at most %d", prefix, len(slots), RulesPerDst)
		}
		var list ruleList
		list.Count = uint16(len(slots))
		if list.Tune, err = m.tuneDefaults.encode(entry.Tune); err != nil {
			return fmt.Errorf("%s: %w", prefix, err)
		}
		challenge = challenge || list.Tune.SynCookieMode > 1
		copy(list.Slots[:], slots)
		for i, slot := range slots {
			list.Summary[i] = m.ruleSummaries[slot]
			if list.Summary[i].Pass != 0 {
				list.HasPass = 1
			}
			list.Conns |= list.Summary[i].Conns
		}
		if prefix.IsSingleIP() {
			err = table.Put(prefix.Addr().AsSlice(), list)
		} else {
			err = trie.Put(lpmKey(prefix), list)
		}
		if err != nil {
			return fmt.Errorf("add %s to rule tables: %w", prefix, err)
		}
	}
	// Whether the flag for no rules at all is set again is left to
	// MarkEmptyTables: looking up empty tables is only slower.
	return m.insertInto(bit, func() error {
		// The idle set went out of use with the previous swap. Creating the
		// tables above took far longer than a packet that still read it.
		flags := m.rulesWord ^ rulesSet[fam]
		idle := uint32(0)
		if flags&rulesSet[fam] != 0 {
			idle = 1
		}
		if err := hosts.Put(idle, table); err != nil {
			return fmt.Errorf("install rule host table: %w", err)
		}
		if err := prefixes.Put(idle, trie); err != nil {
			return fmt.Errorf("install rule trie: %w", err)
		}
		flags &^= rulesNoHosts[fam] | rulesNoPrefixes[fam]
		if nHosts == 0 {
			flags |= rulesNoHosts[fam]
		}
		if nHosts == len(entries) {
			flags |= rulesNoPrefixes[fam]
		}
		if err := m.ConfigMap.Put(configKeyScrubRules, flags); err != nil {
			return fmt.Errorf("switch to the new rules: %w", err)
		}
		m.rulesWord = flags
		m.rulesInstalled[fam] = len(entries) > 0
		m.rulesChallenge[fam].Store(challenge)
		return nil
	})
}

func lpmKey(p netip.Prefix) any {
	if p.Addr().Is4() {
		return lpmKeyV4{Prefixlen: uint32(p.Bits()), Data: p.Addr().As4()}
	}
	return lpmKeyV6{Prefixlen: uint32(p.Bits()), Data: p.Addr().As16()}
}

// RuleMatches returns how many packets matched a rule since start, by action.
func (m *Maps) RuleMatches() (map[uint8]uint64, error) {
	if m.RuleCounterSlots == nil {
		return nil, errors.New("rule_counters map not loaded")
	}
	m.ruleCountMu.Lock()
	defer m.ruleCountMu.Unlock()
	out := make(map[uint8]uint64, len(RuleActionNames))
	for action := range RuleActionNames {
		out[action] = m.ruleMatchesPast[action]
	}
	for slot, action := range m.ruleCountActions {
		if action == 0 {
			continue
		}
		n, err := m.ReadRuleCounter(uint16(slot))
		if err != nil {
			return nil, err
		}
		out[action] += n.Packets
	}
	return out, nil
}
