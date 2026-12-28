//go:build linux && e2e_ebpf

// Runs xdp_scrub through BPF_PROG_TEST_RUN to check which runtime rules apply
// to allowlisted sources. Requires root and `make bpf`:
//
//	sudo -E go test -tags e2e_ebpf -run AllowlistRules -v ./pkg/collector/
package collector

import (
	"bytes"
	"math"
	"net"
	"testing"
	"time"

	apiv1 "PacketYeeter/api/proto/v1"
	"PacketYeeter/pkg/collector/ebpf"

	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	actDrop = apiv1.RuleAction_RULE_ACTION_DROP
	actRate = apiv1.RuleAction_RULE_ACTION_RATE_LIMIT
	actPass = apiv1.RuleAction_RULE_ACTION_PASS
)

func allowRule(id, dst string, prio uint32, action apiv1.RuleAction, edit func(*apiv1.Rule)) *apiv1.Rule {
	r := &apiv1.Rule{
		Id: id, DstPrefix: dst, Priority: prio, Action: action,
		ExpiresAt: timestamppb.New(time.Now().Add(time.Hour)),
	}
	if action == actRate {
		r.RatePps = 1
	}
	if edit != nil {
		edit(r)
	}
	return r
}

// loadScrubAllowing loads xdp_scrub with vBlocked4 and vBlocked6 both blocked
// and allowlisted, so that only a rule can drop their packets.
func loadScrubAllowing(t *testing.T, monitor bool, rules ...*apiv1.Rule) *ebpf.Loader {
	t.Helper()
	requireRoot(t)
	l := ebpf.NewLoader(ebpf.LoaderConfig{Mode: ebpf.ModeScrub, Interface: "lo"})
	if err := l.Load(); err != nil {
		t.Fatalf("load eBPF: %v", err)
	}
	t.Cleanup(func() { l.Close() })
	m := l.GetMaps()
	for _, ip := range []net.IP{vBlocked4, vBlocked6} {
		bits := 128
		if v4 := ip.To4(); v4 != nil {
			ip, bits = v4, 32
		}
		if err := m.AddAllowlistEntry(&net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.BlockedIPs.Put(v4Key(vBlocked4), blockStart); err != nil {
		t.Fatal(err)
	}
	if err := m.BlockedIPsV6.Put(v6Key(vBlocked6), blockStart); err != nil {
		t.Fatal(err)
	}
	if monitor {
		if err := m.ConfigMap.Put(uint32(1), uint32(1)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := newRuleEngine(m).Apply(&apiv1.RuleSetDelta{Upsert: rules}, time.Now()); err != nil {
		t.Fatal(err)
	}
	return l
}

func ruleDrops(t *testing.T, l *ebpf.Loader) uint64 {
	t.Helper()
	m, err := l.GetMaps().RuleMatches()
	if err != nil {
		t.Fatal(err)
	}
	return m[uint8(actDrop)]
}

func TestScrubAllowlistRules(t *testing.T) {
	udp := func(r *apiv1.Rule) { r.Protocols = []uint32{17} }
	tcp80 := func(r *apiv1.Rule) {
		r.Protocols = []uint32{6}
		r.DstPorts = []*apiv1.PortRange{{From: 80, To: 80}}
	}
	from := func(src string) func(*apiv1.Rule) {
		return func(r *apiv1.Rule) { r.SrcPrefixes = []string{src} }
	}
	// Destinations by what covers them: .1 DROP for UDP and TCP port 80, .2 a
	// rate limit before a DROP, .3 a PASS for one source before a DROP, .4 a
	// DROP for another source, .9 nothing.
	rules := []*apiv1.Rule{
		allowRule("drop-udp4", "10.98.0.1/32", 0, actDrop, udp),
		allowRule("drop-tcp4", "10.98.0.1/32", 0, actDrop, tcp80),
		allowRule("rate4", "10.98.0.2/32", 1, actRate, nil),
		allowRule("rate-drop4", "10.98.0.2/32", 2, actDrop, nil),
		allowRule("pass4", "10.98.0.3/32", 1, actPass, from(vBlocked4.String()+"/32")),
		allowRule("pass-drop4", "10.98.0.3/32", 2, actDrop, nil),
		allowRule("other4", "10.98.0.4/32", 0, actDrop, from("10.1.2.3/32")),
		allowRule("drop-udp6", "2001:db8:a::1/128", 0, actDrop, udp),
		allowRule("drop-tcp6", "2001:db8:a::1/128", 0, actDrop, tcp80),
		allowRule("rate6", "2001:db8:a::2/128", 1, actRate, nil),
		allowRule("rate-drop6", "2001:db8:a::2/128", 2, actDrop, nil),
		allowRule("pass6", "2001:db8:a::3/128", 1, actPass, from(vBlocked6.String()+"/128")),
		allowRule("pass-drop6", "2001:db8:a::3/128", 2, actDrop, nil),
		allowRule("other6", "2001:db8:a::4/128", 0, actDrop, from("2001:db8:1::1/128")),
	}
	type fam struct {
		name string
		pkt  func(host string, proto byte, l4 []byte) []byte
	}
	fams := []fam{
		{"v4", func(host string, proto byte, l4 []byte) []byte {
			return vIPv4(proto, vBlocked4, net.ParseIP("10.98.0."+host), l4)
		}},
		{"v6", func(host string, proto byte, l4 []byte) []byte {
			return vIPv6(proto, vBlocked6, net.ParseIP("2001:db8:a::"+host), l4)
		}},
	}
	xmas := vTCP(2300, tcpFIN|tcpPSH|tcpURG)
	for _, monitor := range []bool{false, true} {
		l := loadScrubAllowing(t, monitor, rules...)
		for _, f := range fams {
			for _, c := range []fragCase{
				{"drop rule, udp", f.pkt("1", 17, vUDP()), true},
				{"drop rule, tcp port", f.pkt("1", 6, vTCP(2300, tcpACK)), true},
				{"no rule for icmp", f.pkt("1", 1, vICMP(false)), false},
				{"rate limit first", f.pkt("2", 17, vUDP()), false},
				{"pass first", f.pkt("3", 17, vUDP()), false},
				{"drop rule for another source", f.pkt("4", 17, vUDP()), false},
				{"no rule, blocked source", f.pkt("9", 17, vUDP()), false},
				{"no rule, bad flags", f.pkt("9", 6, xmas), false},
			} {
				before := ruleDrops(t, l)
				// Three runs, so a limit of 1 pps would trip.
				for range 3 {
					want := c.drop && !monitor
					if got := runVerdict(t, l, c.pkt); (got == xdpDrop) != want {
						t.Errorf("monitor=%v %s %s: verdict %d, want drop=%v", monitor, f.name, c.name, got, want)
					}
				}
				if got := ruleDrops(t, l) > before; got != c.drop {
					t.Errorf("monitor=%v %s %s: drop match counted=%v, want %v", monitor, f.name, c.name, got, c.drop)
				}
			}
		}
	}
}

// An allowlisted source is exempt from per-source limits, also next to rules.
func TestScrubAllowlistRulesKeepLimitsOff(t *testing.T) {
	l := loadScrubAllowing(t, false, allowRule("drop", "10.98.0.1/32", 0, actDrop, nil))
	if err := l.GetMaps().ConfigMap.Put(uint32(2), uint32(1)); err != nil { // UDP packets per second
		t.Fatal(err)
	}
	for i := range 20 {
		if got := runVerdict(t, l, vIPv4(17, vBlocked4, vDst4, vUDP())); got == xdpDrop {
			t.Fatalf("packet %d of an allowlisted source hit the UDP limit", i)
		}
	}
}

// Fragmenting a packet, or burying its headers, does not hide it from a DROP
// rule. Without the allowlist such packets are dropped as malformed anyway.
func TestScrubAllowlistRulesHiddenHeaders(t *testing.T) {
	port := func(proto, port uint32) func(*apiv1.Rule) {
		return func(r *apiv1.Rule) {
			r.Protocols = []uint32{proto}
			r.DstPorts = []*apiv1.PortRange{{From: port, To: port}}
		}
	}
	l := loadScrubAllowing(t, false,
		allowRule("tcp4", "10.98.0.1/32", 0, actDrop, port(6, 443)),
		allowRule("udp4", "10.98.0.2/32", 0, actDrop, port(17, 443)),
		allowRule("pass4", "10.98.0.3/32", 1, actPass, nil),
		allowRule("pass-drop4", "10.98.0.3/32", 2, actDrop, port(6, 443)),
		allowRule("rate4", "10.98.0.4/32", 0, actRate, nil),
		allowRule("other4", "10.98.0.5/32", 0, actDrop, func(r *apiv1.Rule) {
			port(6, 443)(r)
			r.SrcPrefixes = []string{"10.1.2.3/32"}
		}),
		allowRule("len4", "10.98.0.6/32", 0, actDrop, func(r *apiv1.Rule) {
			port(6, 443)(r)
			r.PktLen = &apiv1.PortRange{From: 1000, To: 1500}
		}),
		allowRule("tcp6", "2001:db8:a::1/128", 0, actDrop, port(6, 443)),
		allowRule("pass6", "2001:db8:a::3/128", 0, actPass, port(6, 443)),
		allowRule("pass-whole6", "2001:db8:a::4/128", 1, actPass, func(r *apiv1.Rule) { r.Fragment = new(bool) }),
		allowRule("pass-none6", "2001:db8:a::4/128", 1, actPass, func(r *apiv1.Rule) { r.Protocols = []uint32{59} }),
		allowRule("pass-drop6", "2001:db8:a::4/128", 2, actDrop, nil),
		allowRule("pass-any6", "2001:db8:a::5/128", 1, actPass, nil),
		allowRule("any-drop6", "2001:db8:a::5/128", 2, actDrop, nil),
		allowRule("flags6", "2001:db8:a::7/128", 0, actDrop, func(r *apiv1.Rule) {
			r.TcpFlagsMask, r.TcpFlagsValue = tcpSYN, tcpSYN
		}),
		allowRule("udp6", "2001:db8:a::8/128", 0, actDrop, func(r *apiv1.Rule) { r.Protocols = []uint32{17} }),
	)
	ack := vTCP(2400, tcpACK) // to port 80
	tiny4 := func(host string) []byte {
		return vIPv4Frag(6, vBlocked4, net.ParseIP("10.98.0."+host), ipv4MoreFragments, ack[:8])
	}
	// Nine extension headers, one more than the walk follows.
	deep := ack
	next := byte(6)
	for range 9 {
		deep, next = vDestOpts(next, deep), ipv6DestOptsNext
	}
	v6 := func(host string, next byte, payload []byte) []byte {
		return vIPv6(next, vBlocked6, net.ParseIP("2001:db8:a::"+host), payload)
	}
	tiny6 := vIPv6Frag(6, 0, true, ack[:8])
	later6 := func(host string, next byte, off uint16) []byte {
		return v6(host, ipv6FragmentNext, vIPv6Frag(next, off, false, ack))
	}
	for _, c := range []fragCase{
		{"v4 tiny fragment, tcp rule", tiny4("1"), true},
		{"v4 tiny fragment padded to look whole", withIPLen(vIPv4Frag(6, vBlocked4, net.ParseIP("10.98.0.1"), ipv4MoreFragments, ack), 28), true},
		{"v4 whole header, other port", vIPv4(6, vBlocked4, net.ParseIP("10.98.0.1"), ack), false},
		{"v4 tiny fragment, udp rule", tiny4("2"), false},
		{"v4 tiny fragment, pass first", tiny4("3"), false},
		{"v4 tiny fragment, rate limit", tiny4("4"), false},
		{"v4 tiny fragment, other source", tiny4("5"), false},
		{"v4 tiny fragment, other length", tiny4("6"), false},
		{"v4 tiny fragment, no rule", tiny4("9"), false},
		{"v6 deep chain, tcp rule", v6("1", next, deep), true},
		{"v6 tiny fragment, tcp rule", v6("1", ipv6FragmentNext, tiny6), true},
		{"v6 tiny fragment, flags rule", v6("7", ipv6FragmentNext, tiny6), true},
		{"v6 fragment inside the tcp header, tcp rule", later6("1", 6, 1), true},
		{"v6 fragment behind the tcp header, tcp rule", later6("1", 6, 3), false},
		{"v6 fragment inside the tcp header, no rule", later6("9", 6, 1), false},
		{"v6 later fragment, udp rule", later6("8", 17, 185), true},
		{"v6 later fragment naming destopts, udp rule", later6("8", ipv6DestOptsNext, 185), true},
		{"v6 later fragment naming a fragment header, udp rule", later6("8", ipv6FragmentNext, 185), true},
		{"v6 later fragment naming destopts, port rule", later6("1", ipv6DestOptsNext, 185), false},
		{"v6 later fragment naming destopts, no rule", later6("9", ipv6DestOptsNext, 185), false},
		{"v6 whole header, other port", v6("1", 6, ack), false},
		{"v6 deep chain, pass rule", v6("3", next, deep), false},
		{"v6 deep chain, pass rule for non-fragments first", v6("4", next, deep), true},
		{"v6 tiny fragment, pass rule for non-fragments first", v6("4", ipv6FragmentNext, tiny6), true},
		{"v6 whole packet, pass rule for non-fragments first", v6("4", 6, ack), false},
		{"v6 deep chain, pass rule without conditions first", v6("5", next, deep), false},
		{"v6 deep chain, no rule", v6("9", next, deep), false},
		{"v6 tiny fragment, no rule", v6("9", ipv6FragmentNext, tiny6), false},
	} {
		if got := runVerdict(t, l, c.pkt); (got == xdpDrop) != c.drop {
			t.Errorf("%s: verdict %d, want drop=%v", c.name, got, c.drop)
		}
	}

	// Other sources are not affected: still malformed, not a rule match.
	before := ruleDrops(t, l)
	pkt := bytes.Clone(tiny4("1"))
	copy(pkt[26:30], vClean4.To4())
	if got := runVerdict(t, l, pkt); got != xdpDrop {
		t.Errorf("tiny fragment from another source: verdict %d, want XDP_DROP", got)
	}
	if got := ruleDrops(t, l); got != before {
		t.Errorf("tiny fragment from another source counted as a rule match")
	}
}

// Whatever an allowlisted source sends, the rule alone decides.
func TestScrubAllowlistRulesDecideAlone(t *testing.T) {
	rule := func(id, dst string) *apiv1.Rule {
		return allowRule(id, dst, 0, actDrop, func(r *apiv1.Rule) { r.Protocols = []uint32{6} })
	}
	l := loadScrubAllowing(t, false, rule("v4", vDst4.String()+"/32"), rule("v6", vDst6.String()+"/128"))
	if err := l.GetMaps().ConfigMap.Put(uint32(0), uint32(math.MaxUint32)); err != nil {
		t.Fatal(err)
	}
	for _, c := range verdictCorpus() {
		pkt := bytes.Clone(c.pkt)
		proto := pkt[23]
		if pkt[14]>>4 == 6 {
			copy(pkt[22:38], vBlocked6.To16())
			proto = pkt[20]
		} else {
			copy(pkt[26:30], vBlocked4.To4())
		}
		want := proto == 6
		if got := runVerdict(t, l, pkt); (got == xdpDrop) != want {
			t.Errorf("%s from an allowlisted source: verdict %d, want drop=%v", c.name, got, want)
		}
	}
}

// Rules and an allowlist that arrive together from the analyzer.
func TestScrubAllowlistRulesFromAnalyzer(t *testing.T) {
	requireRoot(t)
	c := scrubTestCollector(t, func(c *Config) { c.SynCookies, c.AllowlistCIDRs, c.PolicyRules = ebpf.SynCookiesOff, "", "" })
	l := ebpf.NewLoader(ebpf.LoaderConfig{Mode: ebpf.ModeScrub, Interface: "lo"})
	if err := l.Load(); err != nil {
		t.Fatalf("load eBPF: %v", err)
	}
	t.Cleanup(l.Close)
	c.Maps = l.GetMaps()
	c.rules = newRuleEngine(c.Maps)
	c.settings = newSettingsEngine(c.Maps, c.startupSettings(), false, c.allowNet, c.disallowNet)

	c.applyRuleCommand(&apiv1.Command{
		Rules: &apiv1.RuleSetDelta{Replace: true, Upsert: []*apiv1.Rule{
			allowRule("drop4", "10.98.0.1/32", 0, actDrop, nil),
			allowRule("drop6", "2001:db8:a::1/128", 0, actDrop, nil),
		}},
		Settings: &apiv1.ScrubSettingsUpdate{Overrides: &apiv1.ScrubSettings{
			Allowlist: &apiv1.CidrList{Cidrs: []string{vPolBlk4.String() + "/32", vPolBlk6.String() + "/128"}},
			Policy: &apiv1.PolicyList{Entries: []*apiv1.PolicyEntry{
				{Cidr: vPolBlk4.String() + "/32", Action: apiv1.PolicyAction_POLICY_ACTION_BLOCK},
				{Cidr: vPolBlk6.String() + "/128", Action: apiv1.PolicyAction_POLICY_ACTION_BLOCK},
			}},
		}},
	})
	if _, errs := c.settings.snapshot(); len(errs) > 0 || c.lastRuleError != "" {
		t.Fatalf("apply: settings %v, rules %q", errs, c.lastRuleError)
	}
	for _, tc := range []fragCase{
		{"v4 drop rule", vIPv4(17, vPolBlk4, net.ParseIP("10.98.0.1"), vUDP()), true},
		{"v4 no rule, policy exempted", vIPv4(17, vPolBlk4, net.ParseIP("10.98.0.9"), vUDP()), false},
		{"v6 drop rule", vIPv6(17, vPolBlk6, net.ParseIP("2001:db8:a::1"), vUDP()), true},
		{"v6 no rule, policy exempted", vIPv6(17, vPolBlk6, net.ParseIP("2001:db8:a::9"), vUDP()), false},
	} {
		if got := runVerdict(t, l, tc.pkt); (got == xdpDrop) != tc.drop {
			t.Errorf("%s: verdict %d, want drop=%v", tc.name, got, tc.drop)
		}
	}
}
