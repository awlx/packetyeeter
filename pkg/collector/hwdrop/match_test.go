package hwdrop

import (
	"errors"
	"fmt"
	"math/rand"
	"net/netip"
	"slices"
	"testing"
	"time"

	apiv1 "PacketYeeter/api/proto/v1"
	"PacketYeeter/pkg/collector/ebpf"
	"PacketYeeter/pkg/scrubrules"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func parseRule(t testing.TB, pr *apiv1.Rule) *scrubrules.Rule {
	t.Helper()
	pr.ExpiresAt = timestamppb.New(time.Now().Add(time.Hour))
	r, err := scrubrules.Parse(pr, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// packet has what XDP and the card can read of one.
type packet struct {
	src, dst     netip.Addr
	proto        uint8
	sport, dport uint16
	flags        uint8
	length       uint16
	frag, later  bool // later: a fragment without L4 header
}

func (p packet) ports() bool { return !p.later && (p.proto == protoTCP || p.proto == protoUDP) }

// matches says whether the card drops p, which is what the filter's fields say.
func (m Match) matches(p packet) bool {
	port := func(k Masked, v uint16) bool { return v&k.Mask == k.Value }
	switch {
	case !m.Dst.Contains(p.dst), m.Src.IsValid() && !m.Src.Contains(p.src),
		!m.AnyProto && m.Proto != p.proto,
		m.Frag == FragOnly && !p.frag, m.Frag == FragNone && p.frag:
		return false
	}
	sport, dport, flags := p.sport, p.dport, p.flags
	if !p.ports() {
		sport, dport = 0, 0 // the worst case: read as zeros
	}
	if p.later || p.proto != protoTCP {
		flags = 0
	}
	return port(m.SrcPort, sport) && port(m.DstPort, dport) && flags&m.FlagsMask == m.Flags
}

func inRanges(rs []ebpf.RuleRange, v uint16) bool {
	return len(rs) == 0 || slices.ContainsFunc(rs, func(r ebpf.RuleRange) bool { return r.From <= v && v <= r.To })
}

// xdpMatches restates rule_match in protector.bpf.c, which
// TestScrubRuleMatcher checks against the real program.
func xdpMatches(r *scrubrules.Rule, p packet) bool {
	b := &r.Body
	v6 := r.Dst.Addr().Is6()
	switch {
	case !r.Dst.Contains(p.dst), !hasProto(b, int(p.proto)),
		b.Fragment == ebpf.RuleFragOnly && !p.frag, b.Fragment == ebpf.RuleFragNone && p.frag,
		b.LenTo != 0 && (p.length < b.LenFrom || p.length > b.LenTo),
		b.TCPFlagsMask != 0 && (p.proto != protoTCP || p.later || p.flags&b.TCPFlagsMask != b.TCPFlagsValue),
		(b.NSrcPorts > 0 || b.NDstPorts > 0) && !p.ports(),
		!inRanges(b.SrcPorts[:b.NSrcPorts], p.sport), !inRanges(b.DstPorts[:b.NDstPorts], p.dport):
		return false
	}
	return slices.ContainsFunc(sources(b, v6), func(s netip.Prefix) bool { return !s.IsValid() || s.Contains(p.src) })
}

func pick[T any](r *rand.Rand, xs ...T) T { return xs[r.Intn(len(xs))] }

func randRanges(r *rand.Rand) []*apiv1.PortRange {
	var out []*apiv1.PortRange
	for range r.Intn(3) {
		from := pick[uint32](r, 0, 1, 53, 80, 123, 1000, 1023, 1024)
		out = append(out, &apiv1.PortRange{From: from, To: from + pick[uint32](r, 0, 0, 1, 7, 100, 64511)})
	}
	return out
}

func randRule(r *rand.Rand, id string, v6 bool) *apiv1.Rule {
	pr := &apiv1.Rule{Id: id, Priority: uint32(r.Intn(3)), Action: apiv1.RuleAction_RULE_ACTION_DROP}
	if r.Intn(4) == 0 {
		pr.Action = pick(r, apiv1.RuleAction_RULE_ACTION_PASS, apiv1.RuleAction_RULE_ACTION_RATE_LIMIT)
		if pr.Action == apiv1.RuleAction_RULE_ACTION_RATE_LIMIT {
			pr.RatePps = 1000
		}
	}
	pr.DstPrefix = pick(r, "192.0.2.0/24", "192.0.2.0/30", "192.0.2.1/32")
	srcs := []string{"10.0.0.0/8", "10.0.0.0/30", "10.0.0.1/32", "0.0.0.0/0"}
	if v6 {
		pr.DstPrefix = pick(r, "2001:db8::/64", "2001:db8::/126", "2001:db8::1/128")
		srcs = []string{"fd00::/16", "fd00::/126", "fd00::1/128", "::/0"}
	}
	for range pick(r, 0, 0, 1, 2) {
		pr.SrcPrefixes = append(pr.SrcPrefixes, pick(r, srcs...))
	}
	pr.Protocols = pick(r, nil, nil, []uint32{6}, []uint32{17}, []uint32{6, 17}, []uint32{1, 58}, []uint32{47, 17})
	l4 := func(p uint32) bool { return len(pr.Protocols) == 0 || slices.Contains(pr.Protocols, p) }
	if (l4(6) || l4(17)) && r.Intn(2) == 0 {
		pr.SrcPorts, pr.DstPorts = randRanges(r), randRanges(r)
	}
	if l4(6) && r.Intn(4) == 0 {
		pr.TcpFlagsMask = pick[uint32](r, 0x02, 0x12, 0x3f)
		pr.TcpFlagsValue = pr.TcpFlagsMask & pick[uint32](r, 0, 0x02, 0x10)
	}
	if r.Intn(4) == 0 {
		pr.Fragment = proto.Bool(r.Intn(2) == 0)
	}
	if r.Intn(6) == 0 {
		pr.PktLen = &apiv1.PortRange{From: 40, To: 100}
	}
	return pr
}

func randPacket(r *rand.Rand, v6 bool) packet {
	last := byte(r.Intn(5))
	p := packet{
		src: netip.AddrFrom4([4]byte{10, 0, 0, byte(r.Intn(5))}), dst: netip.AddrFrom4([4]byte{192, 0, 2, last}),
		proto: pick[uint8](r, 1, 6, 6, 17, 17, 47, 58), length: pick[uint16](r, 40, 100, 101, 1500),
		sport: pick[uint16](r, 0, 1, 53, 60, 61, 80, 123, 1023, 1024, 1101, 65535),
		dport: pick[uint16](r, 0, 1, 53, 60, 61, 80, 123, 1023, 1024, 1101, 65535),
		flags: pick[uint8](r, 0, 0x02, 0x10, 0x12, 0x18),
	}
	if v6 {
		p.src = netip.MustParseAddr(fmt.Sprintf("fd00::%d", r.Intn(5)))
		p.dst = netip.MustParseAddr(fmt.Sprintf("2001:db8::%d", last))
	}
	if r.Intn(4) == 0 {
		p.frag, p.later = true, r.Intn(2) == 0
	}
	return p
}

// A filter must never take a packet that XDP would have treated otherwise, and
// should take the rest, apart from the fragments Translate leaves to XDP.
func TestCardDropsOnlyWhatXDPDrops(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	taken, refused := 0, 0
	for i := range 4000 {
		v6 := i%2 == 1
		var rules []*scrubrules.Rule
		for n := range 1 + r.Intn(4) {
			rules = append(rules, parseRule(t, randRule(r, fmt.Sprint(n), v6)))
		}
		slices.SortFunc(rules, func(a, b *scrubrules.Rule) int {
			if before(a, b) {
				return -1
			}
			return 1
		})
		for _, rule := range rules {
			matches, err := Translate(rule)
			if err == nil {
				err = Eligible(rule, rules, nil)
			}
			if err != nil {
				refused++
				continue
			}
			for range 60 {
				p := randPacket(r, v6)
				card := slices.ContainsFunc(matches, func(m Match) bool { return m.matches(p) })
				first := slices.IndexFunc(rules, func(o *scrubrules.Rule) bool { return xdpMatches(o, p) })
				xdp := first >= 0 && rules[first] == rule
				if card && !xdp {
					t.Fatalf("the card drops %+v, XDP would not for this rule\nrule %+v\nmatches %+v", p, rule, matches)
				}
				if xdp && !card && !p.frag {
					t.Fatalf("the card lets %+v through\nrule %+v\nmatches %+v", p, rule, matches)
				}
				if card {
					taken++
				}
			}
		}
	}
	if taken < 1000 || refused < 1000 {
		t.Fatalf("the test hardly tests: %d packets dropped, %d rules refused", taken, refused)
	}
}

func TestTranslateRefuses(t *testing.T) {
	yes := proto.Bool(true)
	for name, c := range map[string]struct {
		rule *apiv1.Rule
		err  error
	}{
		"length":                {&apiv1.Rule{DstPrefix: "192.0.2.1/32", PktLen: &apiv1.PortRange{From: 40, To: 60}}, ErrCondition},
		"IPv6 fragments":        {&apiv1.Rule{DstPrefix: "2001:db8::1/128", Fragment: yes}, ErrCondition},
		"IPv6 no fragments":     {&apiv1.Rule{DstPrefix: "2001:db8::1/128", Fragment: proto.Bool(false)}, ErrCondition},
		"IPv6 extension header": {&apiv1.Rule{DstPrefix: "2001:db8::1/128", Protocols: []uint32{17, 44}}, ErrCondition},
		"fragments with ports":  {&apiv1.Rule{DstPrefix: "192.0.2.1/32", Fragment: yes, DstPorts: []*apiv1.PortRange{{From: 53, To: 53}}}, ErrCondition},
		"many ports": {&apiv1.Rule{DstPrefix: "192.0.2.1/32", SrcPorts: []*apiv1.PortRange{{From: 1, To: 65534}},
			DstPorts: []*apiv1.PortRange{{From: 1, To: 65534}}}, ErrTooMany},
	} {
		c.rule.Id, c.rule.Action = name, apiv1.RuleAction_RULE_ACTION_DROP
		if _, err := Translate(parseRule(t, c.rule)); !errors.Is(err, c.err) {
			t.Errorf("%s: got %v, want %v", name, err, c.err)
		}
	}
	for _, action := range []apiv1.RuleAction{apiv1.RuleAction_RULE_ACTION_PASS, apiv1.RuleAction_RULE_ACTION_DROP_UNESTABLISHED} {
		r := parseRule(t, &apiv1.Rule{Id: "a", DstPrefix: "192.0.2.1/32", Action: action, Protocols: []uint32{6}})
		if _, err := Translate(r); err == nil {
			t.Errorf("%v was translated", action)
		}
	}
}

func TestEligibleLocal(t *testing.T) {
	local := []netip.Addr{netip.MustParseAddr("::ffff:192.0.2.9"), netip.MustParseAddr("2001:db8::9")}
	for dst, want := range map[string]error{
		"192.0.2.0/24": ErrLocal, "192.0.2.9/32": ErrLocal, "192.0.2.8/32": nil,
		"2001:db8::/64": ErrLocal, "2001:db8::8/128": nil,
		"0.0.0.0/0": ErrLocal, "224.0.0.5/32": ErrLocal, "255.255.255.255/32": ErrLocal, "::/0": ErrLocal, "fe80::1/128": ErrLocal,
	} {
		r := parseRule(t, &apiv1.Rule{Id: "a", DstPrefix: dst, Action: apiv1.RuleAction_RULE_ACTION_DROP})
		if err := Eligible(r, nil, local); !errors.Is(err, want) {
			t.Errorf("%s: got %v, want %v", dst, err, want)
		}
	}
}
