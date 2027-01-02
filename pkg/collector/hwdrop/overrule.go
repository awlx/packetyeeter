package hwdrop

import (
	"fmt"
	"net/netip"
	"slices"
	"time"

	"PacketYeeter/pkg/collector/ebpf"
	"PacketYeeter/pkg/scrubrules"
)

// maxCompared bounds the kinds of filters that are compared with the rules one by
// one, since rule changes wait meanwhile.
const maxCompared = 64

// Overruled returns an error if a change of the rules from old to next lets packets
// through that old drops, and that a filter goes on dropping although Retain or an
// earlier run tried to take it out. It does not matter which rule the filter is
// from. What old lets through does not count: the card drops it either way.
//
// MaxHold after the first such change it only logs that, until no filter is left.
// This relies on controllers sending all their rules each time, as the analyzer does.
func (m *Manager) Overruled(old, next []*scrubrules.Rule) error {
	var unknown Match
	left := map[Match]int{}
	for _, f := range m.left {
		left[f]++
	}
	for _, f := range m.stuck {
		left[f.match]++
	}
	if len(left) == 0 && !m.unlisted {
		m.refused = time.Time{}
		return nil
	}
	delete(left, checkMatch) // no packet is like that
	if len(left) > maxCompared {
		all := 0
		for _, filters := range left {
			all += filters
		}
		left = map[Match]int{unknown: all}
	}
	c := newChange(old, next)
	n := 0
	for f, filters := range left {
		if c.passes(f, m.local) {
			n += filters
		}
	}
	unlisted := n == 0 && m.unlisted && c.passes(unknown, m.local)
	if n == 0 && !unlisted {
		return nil
	}

	now := m.cfg.Now()
	if m.refused.IsZero() {
		m.refused = now
	}
	if now.Sub(m.refused) >= MaxHold {
		msg := "The network card does not let go of filters and overrules the new rules"
		if unlisted {
			msg = "The network card may have filters of an earlier run, and then it overrules the new rules"
		}
		m.cfg.Logger.WithField("filters", n).Warn(msg)
		return nil
	}
	if unlisted {
		return fmt.Errorf("cannot tell whether the network card still has filters of an earlier run, which would overrule the new rules; retry once it can, or %v after the first refusal", MaxHold)
	}
	return fmt.Errorf("the network card does not let go of %d filters, which would overrule the new rules; retry once it has, or %v after the first refusal", n, MaxHold)
}

// change compares two sets of rules.
//
// Rules to drop or count packets of no known connection let none through: they
// drop them, or leave them to the rules behind.
type change struct {
	gone    []goneRule
	drops   []*scrubrules.Rule // of next, those that drop all they match
	passing []*scrubrules.Rule // of next, those that let some or all packets through
	byID    map[string]*scrubrules.Rule
	byDst   map[netip.Prefix][]*scrubrules.Rule // next
	oldByID map[string]*scrubrules.Rule
}

// goneRule is an old rule that drops packets which next may let through.
type goneRule struct {
	*scrubrules.Rule
	passing []*scrubrules.Rule // those of next that could, if they come first
}

func newChange(old, next []*scrubrules.Rule) *change {
	c := &change{byID: map[string]*scrubrules.Rule{}, oldByID: map[string]*scrubrules.Rule{}, byDst: map[netip.Prefix][]*scrubrules.Rule{}}
	for _, r := range old {
		c.oldByID[r.ID] = r
	}
	var moved []*scrubrules.Rule // of passing, those that old does not have in the same place
	for _, r := range next {
		c.byID[r.ID] = r
		c.byDst[r.Dst] = append(c.byDst[r.Dst], r)
		switch r.Body.Action {
		case ebpf.RuleActionDrop:
			c.drops = append(c.drops, r)
		case ebpf.RuleActionPass, ebpf.RuleActionRateLimit:
			c.passing = append(c.passing, r)
			if !samePlace(c.oldByID[r.ID], r) {
				moved = append(moved, r)
			}
		}
	}
	for _, d := range old {
		switch d.Body.Action {
		case ebpf.RuleActionDrop, ebpf.RuleActionRateLimit, ebpf.RuleActionDropUnestablished:
			if r := c.byID[d.ID]; samePlace(d, r) && !anyBefore(c.passingFor(d, moved), r) {
				continue // as most often
			}
			g := goneRule{d, c.passingFor(d, c.passing)}
			if !c.hasSame(d, g.passing) {
				c.gone = append(c.gone, g)
			}
		}
	}
	return c
}

func samePlace(a, b *scrubrules.Rule) bool {
	return a != nil && b != nil && a.Priority == b.Priority && sameRule(a, b)
}

// passingFor returns which of passing can match a packet that the old rule d drops.
// Those that came before d already cannot: d does not get what they match.
func (c *change) passingFor(d *scrubrules.Rule, passing []*scrubrules.Rule) (out []*scrubrules.Rule) {
	for _, o := range passing {
		if overlap(o, d) {
			if was := c.oldByID[o.ID]; was == nil || !sameRule(was, o) || !before(was, d) {
				out = append(out, o)
			}
		}
	}
	return out
}

// hasSame reports whether next has the old rule d, maybe with another ID or
// priority, and none of passing in front of it.
func (c *change) hasSame(d *scrubrules.Rule, passing []*scrubrules.Rule) bool {
	return slices.ContainsFunc(c.byDst[d.Dst], func(r *scrubrules.Rule) bool { return sameRule(r, d) && !anyBefore(passing, r) })
}

func anyBefore(rules []*scrubrules.Rule, r *scrubrules.Rule) bool {
	return slices.ContainsFunc(rules, func(o *scrubrules.Rule) bool { return before(o, r) })
}

// passes reports whether the new rules may let through a packet that f matches and
// the old ones drop. It is never wrong when it says no. The zero Match stands for
// a filter of which nothing is known.
func (c *change) passes(f Match, local []netip.Addr) bool {
	if !f.Dst.IsValid() {
		return len(c.gone) > 0
	}
	if f.Dst.IsSingleIP() && slices.ContainsFunc(local, func(a netip.Addr) bool { return a.Unmap() == f.Dst.Addr() }) {
		return false // XDP never applies rules to it
	}
	var first *scrubrules.Rule // of those that drop all of f
	for _, r := range c.drops {
		if (first == nil || before(r, first)) && covers(r, f) {
			first = r
		}
	}
	fr := f.rule()
	return slices.ContainsFunc(c.gone, func(g goneRule) bool {
		if !overlap(g.Rule, fr) {
			return false
		}
		var passing []*scrubrules.Rule
		for _, o := range g.passing {
			if overlap(o, fr) {
				passing = append(passing, o)
			}
		}
		return (first == nil || anyBefore(passing, first)) && !c.hasSame(g.Rule, passing)
	})
}

// covers reports whether XDP finds that r matches every packet that f matches.
func covers(r *scrubrules.Rule, f Match) bool {
	if r.Dst.Bits() > f.Dst.Bits() || !r.Dst.Overlaps(f.Dst) {
		return false
	}
	matches, err := Translate(r)
	return err == nil && slices.ContainsFunc(matches, func(m Match) bool { return m.contains(f) })
}

// contains is true only if m matches all that f matches.
func (m Match) contains(f Match) bool {
	in := func(f, m netip.Prefix) bool {
		return !m.IsValid() || f.IsValid() && m.Bits() <= f.Bits() && m.Overlaps(f)
	}
	port := func(f, m Masked) bool { return m.Mask&^f.Mask == 0 && f.Value&m.Mask == m.Value }
	return in(f.Dst, m.Dst) && in(f.Src, m.Src) &&
		(m.AnyProto || !f.AnyProto && m.Proto == f.Proto) &&
		port(f.SrcPort, m.SrcPort) && port(f.DstPort, m.DstPort) &&
		m.FlagsMask&^f.FlagsMask == 0 && f.Flags&m.FlagsMask == m.Flags &&
		(m.Frag == FragAny || m.Frag == f.Frag)
}

// rule returns a rule that matches what f matches.
func (f Match) rule() *scrubrules.Rule {
	r := &scrubrules.Rule{Dst: f.Dst}
	b := &r.Body
	b.Action, b.TCPFlagsMask, b.TCPFlagsValue = ebpf.RuleActionDrop, f.FlagsMask, f.Flags
	if f.AnyProto {
		b.AnyProto = 1
	} else {
		b.ProtoBits[f.Proto/64] = 1 << (f.Proto % 64)
	}
	switch f.Frag {
	case FragOnly:
		b.Fragment = ebpf.RuleFragOnly
	case FragNone:
		b.Fragment = ebpf.RuleFragNone
	}
	if p := f.Src; p.IsValid() {
		copy(b.Sources[0].Addr[:], p.Addr().AsSlice())
		for i := range p.Bits() {
			b.Sources[0].Mask[i/8] |= 0x80 >> (i % 8)
		}
		b.NSources = 1
	}
	if p := f.SrcPort; p.Mask != 0 {
		b.SrcPorts[0], b.NSrcPorts = ebpf.RuleRange{From: p.Value, To: p.Value | ^p.Mask}, 1
	}
	if p := f.DstPort; p.Mask != 0 {
		b.DstPorts[0], b.NDstPorts = ebpf.RuleRange{From: p.Value, To: p.Value | ^p.Mask}, 1
	}
	return r
}
