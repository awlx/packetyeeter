// Package hwdrop drops the packets of simple DROP rules in the network card,
// before they cost PCIe bandwidth, a receive descriptor or CPU time. XDP keeps
// every rule as well, so a rule that is not in the card only costs more.
//
// The card must not drop a packet that XDP would have let through, so rules that
// it may read differently stay out: see Translate and Eligible. The exceptions,
// all broken packets, are listed in docs/scrub-hardware.md.
package hwdrop

import (
	"errors"
	"math/bits"
	"net/netip"

	"PacketYeeter/pkg/collector/ebpf"
	"PacketYeeter/pkg/scrubrules"
)

const (
	protoICMPv6 = 58
	protoTCP    = 6
	protoUDP    = 17
)

// Masked matches a port p with p&Mask == Value; the zero value matches any.
type Masked struct {
	Value, Mask uint16
}

// FragMode says which packets a filter takes by their being fragments.
type FragMode uint8

const (
	FragAny FragMode = iota
	FragOnly
	FragNone
)

// Match is one filter of the card. Every condition has to hold. It is
// comparable, and two filters with the same Match cannot be installed.
type Match struct {
	Dst, Src         netip.Prefix // Src may be unset; both are of one family
	Proto            uint8
	AnyProto         bool
	SrcPort, DstPort Masked
	FlagsMask, Flags uint8 // TCP
	Frag             FragMode
}

// MaxFiltersPerRule bounds what one rule may expand to.
const MaxFiltersPerRule = 64

// Why a DROP rule stays in XDP only.
var (
	ErrCondition = errors.New("has a condition the card cannot match exactly")
	ErrTooMany   = errors.New("expands to too many filters")
	ErrOverlap   = errors.New("overlaps a rule that is evaluated before it")
	ErrLocal     = errors.New("covers an address of the node, multicast or link-local addresses")
)

// Translate returns the filters that together match what the rule matches in
// XDP. They may match less, since XDP sees what they let through, but not more:
//
//   - The card does not know the length that pkt_len compares.
//   - Ports and TCP flags are read by XDP in first fragments too, and by no
//     one in later ones. What a card reports for a header it did not parse is
//     up to the card, so these filters leave all fragments to XDP.
//   - An IPv6 fragment that is a whole packet (RFC 6946) is a fragment to XDP;
//     cards may differ, so IPv6 rules on fragments stay out.
//   - XDP takes the IPv6 protocol from behind the extension headers. A card
//     may match their own numbers, so only protocols that cannot be one of
//     them are translated.
//
// Filters match untagged frames only; XDP handles tagged ones.
func Translate(r *scrubrules.Rule) ([]Match, error) {
	b := &r.Body
	if b.Action != ebpf.RuleActionDrop || b.LenTo != 0 {
		return nil, ErrCondition
	}
	v6 := r.Dst.Addr().Is6()
	if v6 && b.Fragment != ebpf.RuleFragAny {
		return nil, ErrCondition
	}
	ports := b.NSrcPorts > 0 || b.NDstPorts > 0
	l4 := ports || b.TCPFlagsMask != 0
	if l4 && b.Fragment == ebpf.RuleFragOnly {
		return nil, ErrCondition
	}

	base := Match{Dst: r.Dst, FlagsMask: b.TCPFlagsMask, Flags: b.TCPFlagsValue}
	switch {
	case l4 || b.Fragment == ebpf.RuleFragNone:
		base.Frag = FragNone
	case b.Fragment == ebpf.RuleFragOnly:
		base.Frag = FragOnly
	}

	protos, anyProto, err := protocols(b, v6, ports, b.TCPFlagsMask != 0)
	if err != nil {
		return nil, err
	}
	if anyProto {
		protos = []uint8{0}
	}
	srcs := sources(b, v6)
	sports := portMasks(b.SrcPorts[:b.NSrcPorts])
	dports := portMasks(b.DstPorts[:b.NDstPorts])
	if len(protos)*len(srcs)*len(sports)*len(dports) > MaxFiltersPerRule {
		return nil, ErrTooMany
	}
	var out []Match
	for _, proto := range protos {
		for _, src := range srcs {
			for _, sport := range sports {
				for _, dport := range dports {
					m := base
					m.Proto, m.AnyProto, m.Src, m.SrcPort, m.DstPort = proto, anyProto, src, sport, dport
					out = append(out, m)
				}
			}
		}
	}
	return out, nil
}

func hasProto(b *ebpf.ScrubRule, p int) bool {
	return b.AnyProto != 0 || b.ProtoBits[p/64]&(1<<(p%64)) != 0
}

// protocols lists the protocols of which the rule can match packets.
func protocols(b *ebpf.ScrubRule, v6, ports, flags bool) (list []uint8, all bool, err error) {
	if b.AnyProto != 0 && !ports && !flags {
		return nil, true, nil
	}
	for p := range 256 {
		if !hasProto(b, p) {
			continue
		}
		if flags && p != protoTCP || ports && p != protoTCP && p != protoUDP {
			continue // XDP finds no such field in it
		}
		if v6 && p != protoTCP && p != protoUDP && p != protoICMPv6 {
			return nil, false, ErrCondition
		}
		if len(list) == MaxFiltersPerRule {
			return nil, false, ErrTooMany
		}
		list = append(list, uint8(p))
	}
	if len(list) == 0 {
		return nil, false, ErrCondition
	}
	return list, false, nil
}

func sources(b *ebpf.ScrubRule, v6 bool) []netip.Prefix {
	if b.NSources == 0 {
		return []netip.Prefix{{}}
	}
	out := make([]netip.Prefix, 0, b.NSources)
	seen := map[netip.Prefix]bool{}
	for _, s := range b.Sources[:b.NSources] {
		addr, n := netip.AddrFrom16(s.Addr), 0
		if !v6 {
			addr = netip.AddrFrom4([4]byte(s.Addr[:4]))
		}
		for _, m := range s.Mask {
			n += bits.OnesCount8(m)
		}
		p := netip.PrefixFrom(addr, n)
		if n == 0 {
			return []netip.Prefix{{}} // any source
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// portMasks splits ranges into blocks that a mask can express, since cards match
// no ranges. The blocks do not overlap.
func portMasks(ranges []ebpf.RuleRange) []Masked {
	if len(ranges) == 0 {
		return []Masked{{}}
	}
	var out []Masked
	for _, r := range ranges {
		for lo, hi := uint32(r.From), uint32(r.To); lo <= hi; {
			size := uint32(1) << 16
			if lo != 0 {
				size = lo & -lo
			}
			for lo+size-1 > hi {
				size /= 2
			}
			out = append(out, Masked{Value: uint16(lo), Mask: uint16(-size)})
			lo += size
		}
	}
	return out
}

// Eligible reports why r, one of the active rules, must not be in the card,
// apart from what Translate refuses.
//
// The card knows no order of rules, so r may not share a packet with a rule that
// XDP evaluates before it: that one may let the packet pass, limit it, or count
// it as its own. local are the node's addresses, which XDP exempts from rules.
func Eligible(r *scrubrules.Rule, active []*scrubrules.Rule, local []netip.Addr) error {
	for _, p := range neverMatched {
		if p.Overlaps(r.Dst) {
			return ErrLocal
		}
	}
	for _, a := range local {
		if r.Dst.Contains(a.Unmap().WithZone("")) {
			return ErrLocal
		}
	}
	for _, o := range active {
		if o.ID != r.ID && !o.IsTune() && before(o, r) && overlap(o, r) {
			return ErrOverlap
		}
	}
	return nil
}

// Mirrors scrub_link_scope_v4 and _v6 in protector.bpf.c.
var neverMatched = []netip.Prefix{
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("ff00::/8"),
	netip.MustParsePrefix("fe80::/10"),
}

// before mirrors the order that scrubrules.Flatten sorts in.
func before(a, b *scrubrules.Rule) bool {
	if a.Priority != b.Priority {
		return a.Priority < b.Priority
	}
	return a.ID < b.ID
}

// overlap is false only if no packet can match both rules.
func overlap(a, b *scrubrules.Rule) bool {
	if !a.Dst.Overlaps(b.Dst) {
		return false
	}
	x, y := &a.Body, &b.Body
	if x.AnyProto == 0 && y.AnyProto == 0 {
		common := false
		for i := range x.ProtoBits {
			common = common || x.ProtoBits[i]&y.ProtoBits[i] != 0
		}
		if !common {
			return false
		}
	}
	if (x.TCPFlagsValue^y.TCPFlagsValue)&x.TCPFlagsMask&y.TCPFlagsMask != 0 {
		return false
	}
	if x.Fragment != ebpf.RuleFragAny && y.Fragment != ebpf.RuleFragAny && x.Fragment != y.Fragment {
		return false
	}
	if x.LenTo != 0 && y.LenTo != 0 && (x.LenFrom > y.LenTo || y.LenFrom > x.LenTo) {
		return false
	}
	v6 := a.Dst.Addr().Is6()
	return rangesOverlap(x.SrcPorts[:x.NSrcPorts], y.SrcPorts[:y.NSrcPorts]) &&
		rangesOverlap(x.DstPorts[:x.NDstPorts], y.DstPorts[:y.NDstPorts]) &&
		sourcesOverlap(sources(x, v6), sources(y, v6))
}

func rangesOverlap(a, b []ebpf.RuleRange) bool {
	if len(a) == 0 || len(b) == 0 {
		return true
	}
	for _, x := range a {
		for _, y := range b {
			if x.From <= y.To && y.From <= x.To {
				return true
			}
		}
	}
	return false
}

func sourcesOverlap(a, b []netip.Prefix) bool {
	for _, x := range a {
		for _, y := range b {
			if !x.IsValid() || !y.IsValid() || x.Overlaps(y) {
				return true
			}
		}
	}
	return false
}
