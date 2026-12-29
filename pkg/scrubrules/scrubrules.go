// Package scrubrules validates scrub-mode runtime rules and lays them out for
// the XDP matcher. The analyzer uses it to reject a rule set before sending
// it; scrub collectors use it to build what they install.
package scrubrules

import (
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"time"

	apiv1 "PacketYeeter/api/proto/v1"
	"PacketYeeter/pkg/collector/ebpf"

	"google.golang.org/protobuf/proto"
)

// FeatureTune is the metadata key of the role signal with which a collector
// says that it understands TUNE rules.
const FeatureTune = "tune_rules"

// NeedsConnections reports whether only collectors that track connections can
// apply the rule.
func NeedsConnections(pr *apiv1.Rule) bool {
	switch pr.GetAction() {
	case apiv1.RuleAction_RULE_ACTION_DROP_UNESTABLISHED, apiv1.RuleAction_RULE_ACTION_COUNT_UNESTABLISHED:
		return true
	}
	return false
}

// Rule is a validated rule with its kernel encoding.
type Rule struct {
	ID       string
	Priority uint32
	Dst      netip.Prefix
	Expires  time.Time
	Body     ebpf.ScrubRule  // unset for a TUNE rule
	Tune     ebpf.RuleTuning // TUNE rules only
}

// IsTune reports whether r only sets options for its destination. Such rules
// are not among those a packet is matched against.
func (r *Rule) IsTune() bool { return r.Body.Action == 0 }

// CheckCapacity reports whether rules fit the XDP matcher's limits.
func CheckCapacity(rules map[string]*Rule) error {
	v4, v6 := SplitFamilies(rules)
	if len(v4) > ebpf.RulesMax || len(v6) > ebpf.RulesMax {
		return fmt.Errorf("too many rules: %d IPv4, %d IPv6 (at most %d per family)", len(v4), len(v6), ebpf.RulesMax)
	}
	if _, err := Flatten(v4); err != nil {
		return err
	}
	_, err := Flatten(v6)
	return err
}

func SplitFamilies(rules map[string]*Rule) (v4, v6 []*Rule) {
	for _, r := range rules {
		if r.Dst.Addr().Is4() {
			v4 = append(v4, r)
		} else {
			v6 = append(v6, r)
		}
	}
	return v4, v6
}

// Flatten returns, for each distinct destination prefix, every rule
// whose prefix covers it, in evaluation order. The kernel only sees the
// longest-prefix match, so a /24 rule with a lower priority than a /32 rule
// must also be listed under the /32.
func Flatten(rules []*Rule) (map[netip.Prefix][]*Rule, error) {
	byPrefix := map[netip.Prefix][]*Rule{}
	for _, r := range rules {
		byPrefix[r.Dst] = append(byPrefix[r.Dst], r)
	}
	out := make(map[netip.Prefix][]*Rule, len(byPrefix))
	for p := range byPrefix {
		// Walking p's ancestors keeps this linear in the number of prefixes.
		var covering []*Rule
		for bits := 0; bits <= p.Bits(); bits++ {
			ancestor, _ := p.Addr().Prefix(bits)
			covering = append(covering, byPrefix[ancestor]...)
		}
		slices.SortFunc(covering, func(a, b *Rule) int {
			return cmp.Or(cmp.Compare(a.Priority, b.Priority), cmp.Compare(a.ID, b.ID))
		})
		matched := 0
		for _, r := range covering {
			if !r.IsTune() {
				matched++
			}
		}
		if matched > ebpf.RulesPerDst {
			return nil, fmt.Errorf("destination %s would be covered by %d rules, at most %d", p, matched, ebpf.RulesPerDst)
		}
		// Not a kernel limit, but it bounds the work here.
		if n := len(covering) - matched; n > ebpf.RulesPerDst {
			return nil, fmt.Errorf("destination %s would be covered by %d TUNE rules, at most %d", p, n, ebpf.RulesPerDst)
		}
		out[p] = covering
	}
	return out, nil
}

func Parse(pr *apiv1.Rule, now time.Time) (*Rule, error) {
	r := &Rule{ID: pr.GetId(), Priority: pr.GetPriority()}
	if r.ID == "" {
		return nil, errors.New("rule without id")
	}
	fail := func(format string, args ...any) (*Rule, error) {
		return nil, fmt.Errorf("rule %q: %s", r.ID, fmt.Sprintf(format, args...))
	}

	dst, err := netip.ParsePrefix(pr.GetDstPrefix())
	if err != nil {
		return fail("dst_prefix: %v", err)
	}
	r.Dst = dst.Masked()
	v4 := r.Dst.Addr().Is4()

	if pr.GetExpiresAt() == nil {
		return fail("expires_at is required")
	}
	r.Expires = pr.GetExpiresAt().AsTime()
	if !now.Before(r.Expires) {
		return fail("already expired at %s", r.Expires.Format(time.RFC3339))
	}

	if pr.GetAction() == apiv1.RuleAction_RULE_ACTION_TUNE {
		if r.Tune, err = parseTuning(pr); err != nil {
			return fail("%v", err)
		}
		return r, nil
	}
	if pr.GetTuning() != nil {
		return fail("tuning is only valid with RULE_ACTION_TUNE")
	}

	b := &r.Body
	switch pr.GetAction() {
	case apiv1.RuleAction_RULE_ACTION_DROP:
		b.Action = ebpf.RuleActionDrop
	case apiv1.RuleAction_RULE_ACTION_PASS:
		b.Action = ebpf.RuleActionPass
	case apiv1.RuleAction_RULE_ACTION_DROP_UNESTABLISHED, apiv1.RuleAction_RULE_ACTION_COUNT_UNESTABLISHED:
		b.Action = ebpf.RuleActionDropUnestablished
		if pr.GetAction() == apiv1.RuleAction_RULE_ACTION_COUNT_UNESTABLISHED {
			b.Action = ebpf.RuleActionCountUnestablished
		}
		// The rule has to see every packet of a connection from its SYN on,
		// so it cannot select packets by anything that changes within one.
		if pr.GetTcpFlagsMask() != 0 || pr.Fragment != nil || pr.GetPktLen().GetTo() != 0 {
			return fail("%v cannot be combined with tcp flags, fragment or pkt_len", pr.GetAction())
		}
		if ps := pr.GetProtocols(); len(ps) != 1 || ps[0] != 6 {
			return fail("%v needs protocols to be 6 (TCP) alone", pr.GetAction())
		}
	case apiv1.RuleAction_RULE_ACTION_RATE_LIMIT:
		if pr.GetRatePps() == 0 {
			return fail("rate_limit needs rate_pps > 0")
		}
		b.Action = ebpf.RuleActionRateLimit
		b.RateWindowNS, b.RateBudget = RateWindow(pr.GetRatePps())
	default:
		return fail("unsupported action %v", pr.GetAction())
	}
	if pr.GetRatePps() != 0 && b.Action != ebpf.RuleActionRateLimit {
		return fail("rate_pps is only valid with RULE_ACTION_RATE_LIMIT")
	}

	// Conditions the protocols rule out could never match; reject them
	// rather than install a rule that silently does nothing.
	allows := func(proto uint32) bool {
		return len(pr.GetProtocols()) == 0 || slices.Contains(pr.GetProtocols(), proto)
	}
	if (len(pr.GetSrcPorts()) > 0 || len(pr.GetDstPorts()) > 0) && !allows(6) && !allows(17) {
		return fail("port ranges need protocol 6 (TCP) or 17 (UDP)")
	}
	if pr.GetTcpFlagsMask() != 0 && !allows(6) {
		return fail("tcp flags need protocol 6 (TCP)")
	}

	if len(pr.GetProtocols()) == 0 {
		b.AnyProto = 1
	}
	for _, p := range pr.GetProtocols() {
		if p > 255 {
			return fail("protocol %d out of range", p)
		}
		b.ProtoBits[p/64] |= 1 << (p % 64)
	}

	if b.NSrcPorts, err = portRanges(b.SrcPorts[:], pr.GetSrcPorts()); err != nil {
		return fail("src_ports: %v", err)
	}
	if b.NDstPorts, err = portRanges(b.DstPorts[:], pr.GetDstPorts()); err != nil {
		return fail("dst_ports: %v", err)
	}

	if l := pr.GetPktLen(); l != nil && (l.GetFrom() != 0 || l.GetTo() != 0) {
		if l.GetFrom() > l.GetTo() || l.GetTo() > 65535 || l.GetTo() == 0 {
			return fail("pkt_len %d-%d is not a valid range", l.GetFrom(), l.GetTo())
		}
		b.LenFrom, b.LenTo = uint16(l.GetFrom()), uint16(l.GetTo())
	}

	if pr.GetTcpFlagsMask() > 255 || pr.GetTcpFlagsValue() > 255 {
		return fail("tcp flags must fit in 8 bits")
	}
	if pr.GetTcpFlagsValue()&^pr.GetTcpFlagsMask() != 0 {
		return fail("tcp_flags_value sets bits outside tcp_flags_mask")
	}
	b.TCPFlagsMask, b.TCPFlagsValue = uint8(pr.GetTcpFlagsMask()), uint8(pr.GetTcpFlagsValue())

	if pr.Fragment != nil {
		b.Fragment = ebpf.RuleFragNone
		if pr.GetFragment() {
			b.Fragment = ebpf.RuleFragOnly
		}
	}

	if len(pr.GetSrcPrefixes()) > ebpf.RuleMaxSources {
		return fail("%d src_prefixes, at most %d", len(pr.GetSrcPrefixes()), ebpf.RuleMaxSources)
	}
	srcs := make([]netip.Prefix, 0, len(pr.GetSrcPrefixes()))
	for _, s := range pr.GetSrcPrefixes() {
		src, err := netip.ParsePrefix(s)
		if err != nil {
			return fail("src_prefixes: %v", err)
		}
		if src.Addr().Is4() != v4 {
			return fail("src_prefixes %s is not the same address family as dst_prefix", s)
		}
		srcs = append(srcs, src.Masked())
	}
	encodeSources(b, srcs, v4)
	return r, nil
}

func parseTuning(pr *apiv1.Rule) (ebpf.RuleTuning, error) {
	out := ebpf.RuleTuning{OnlyReduce: pr.GetTuning().GetOnlyReduce()}
	// A condition that is ignored would change more traffic than asked for.
	rest := proto.Clone(pr).(*apiv1.Rule)
	rest.Id, rest.DstPrefix, rest.Action, rest.ExpiresAt, rest.Priority, rest.Tuning = "", "", 0, nil, 0, nil
	if proto.Size(rest) != 0 {
		return out, errors.New("RULE_ACTION_TUNE takes no conditions or rate besides dst_prefix")
	}
	t := pr.GetTuning()
	if t == nil || t.HandshakeMinSyns == nil && t.FingerprintSample == nil && t.FingerprintDropSample == nil &&
		t.SynCookieMode == nil && len(t.ProtoReflect().GetUnknown()) == 0 {
		return out, errors.New("RULE_ACTION_TUNE needs at least one option in tuning")
	}
	if len(t.ProtoReflect().GetUnknown()) > 0 {
		return out, errors.New("tuning has an option this version does not know")
	}
	if t.HandshakeMinSyns != nil {
		if err := ebpf.ValidateHandshakeMinSYNs(t.GetHandshakeMinSyns()); err != nil {
			return out, fmt.Errorf("handshake_min_syns: %w", err)
		}
		out.HandshakeMinSYNs = proto.Uint32(t.GetHandshakeMinSyns())
	}
	for _, f := range []struct {
		name string
		in   *uint32
		out  *uint32
	}{
		{"fingerprint_sample", t.FingerprintSample, &out.FingerprintSample},
		{"fingerprint_drop_sample", t.FingerprintDropSample, &out.FingerprintDropSample},
	} {
		if f.in == nil {
			continue
		}
		if *f.in == 0 {
			return out, fmt.Errorf("%s must be above 0; 1 counts every packet", f.name)
		}
		if err := ebpf.ValidateSample(*f.in); err != nil {
			return out, fmt.Errorf("%s: %w", f.name, err)
		}
		*f.out = *f.in
	}
	if t.SynCookieMode != nil {
		switch t.GetSynCookieMode() {
		case apiv1.SynCookieMode_SYN_COOKIE_MODE_OFF:
			out.SynCookies = ebpf.SynCookiesOff
		case apiv1.SynCookieMode_SYN_COOKIE_MODE_AUTO:
			out.SynCookies = ebpf.SynCookiesAuto
		case apiv1.SynCookieMode_SYN_COOKIE_MODE_ON:
			out.SynCookies = ebpf.SynCookiesOn
		default:
			return out, fmt.Errorf("syn_cookie_mode %v is not valid", t.GetSynCookieMode())
		}
	}
	return out, nil
}

// encodeSources sorts IPv4 sources and records their span and whether they
// share one length, which lets XDP reject most packets with two compares and
// binary-search the rest.
func encodeSources(b *ebpf.ScrubRule, srcs []netip.Prefix, v4 bool) {
	if v4 {
		slices.SortFunc(srcs, func(x, y netip.Prefix) int { return x.Addr().Compare(y.Addr()) })
		srcs = slices.Compact(srcs)
	}
	for i, p := range srcs {
		b.Sources[i] = rulePrefix(p)
	}
	b.NSources = uint8(len(srcs))
	if !v4 || len(srcs) == 0 {
		return
	}
	b.SrcBsearch = 1
	b.SrcLo = math.MaxUint32
	for _, p := range srcs {
		if p.Bits() != srcs[0].Bits() {
			b.SrcBsearch = 0
		}
		start := binary.BigEndian.Uint32(p.Addr().AsSlice())
		end := start | uint32(math.MaxUint32>>p.Bits())
		if p.Bits() == 0 {
			end = math.MaxUint32
		}
		b.SrcLo = min(b.SrcLo, start)
		b.SrcHi = max(b.SrcHi, end)
	}
}

func portRanges(dst []ebpf.RuleRange, in []*apiv1.PortRange) (uint8, error) {
	if len(in) > len(dst) {
		return 0, fmt.Errorf("%d ranges, at most %d", len(in), len(dst))
	}
	ranges := make([]ebpf.RuleRange, 0, len(in))
	for _, pr := range in {
		if pr.GetFrom() > pr.GetTo() || pr.GetTo() > 65535 {
			return 0, fmt.Errorf("%d-%d is not a valid port range", pr.GetFrom(), pr.GetTo())
		}
		ranges = append(ranges, ebpf.RuleRange{From: uint16(pr.GetFrom()), To: uint16(pr.GetTo())})
	}
	// XDP binary-searches the ranges, so they must be sorted and disjoint.
	slices.SortFunc(ranges, func(x, y ebpf.RuleRange) int { return cmp.Compare(x.From, y.From) })
	n := 0
	for _, r := range ranges {
		if n > 0 && uint32(r.From) <= uint32(dst[n-1].To)+1 {
			dst[n-1].To = max(dst[n-1].To, r.To)
			continue
		}
		dst[n] = r
		n++
	}
	return uint8(n), nil
}

func rulePrefix(p netip.Prefix) ebpf.RulePrefix {
	var out ebpf.RulePrefix
	addr := p.Addr().AsSlice()
	copy(out.Addr[:], addr)
	for i := 0; i < p.Bits(); i++ {
		out.Mask[i/8] |= 0x80 >> (i % 8)
	}
	return out
}

// RateWindow uses 100ms windows for smooth pacing, and 1s below 100 pps so a
// small rate is not rounded down to zero packets per window.
func RateWindow(pps uint64) (windowNS, budget uint64) {
	if pps < 100 {
		return uint64(time.Second), pps
	}
	return uint64(100 * time.Millisecond), pps / 10
}
