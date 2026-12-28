//go:build linux && e2e_ebpf

// Runs xdp_filter and xdp_scrub through BPF_PROG_TEST_RUN to check that
// fragmentation cannot hide a packet from the filters. Requires root and
// `make bpf`:
//
//	sudo -E go test -tags e2e_ebpf -run Fragment -v ./pkg/collector/
package collector

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	apiv1 "PacketYeeter/api/proto/v1"
	"PacketYeeter/pkg/collector/ebpf"

	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	configKeyICMPLimit = uint32(0)
	configKeyFragMode  = uint32(4)
	ipv6DestOptsNext   = 60
)

// vDestOpts is an 8-byte Destination Options header (PadN) before payload.
func vDestOpts(next byte, payload []byte) []byte {
	return append([]byte{next, 0, 1, 4, 0, 0, 0, 0}, payload...)
}

// withIPLen overwrites the declared IP length, as when the frame carries
// link-layer padding (or anything else) behind the IP packet.
func withIPLen(pkt []byte, n uint16) []byte {
	if pkt[14]>>4 == 6 {
		binary.BigEndian.PutUint16(pkt[18:], n)
	} else {
		binary.BigEndian.PutUint16(pkt[16:], n)
	}
	return pkt
}

type fragCase struct {
	name string
	pkt  []byte
	drop bool
}

// fragCorpus covers what is dropped whatever the source or rate, and the
// fragmented traffic that has to keep flowing.
func fragCorpus() []fragCase {
	const more = ipv4MoreFragments
	synFin := vTCP(2000, tcpSYN|tcpFIN)
	ack := vTCP(2001, tcpACK)
	v4 := func(frag uint16, l4 []byte) []byte { return vIPv4Frag(6, vClean4, vDst4, frag, l4) }
	v6 := func(next byte, off uint16, more bool, payload []byte) []byte {
		return vIPv6(ipv6FragmentNext, vClean6, vDst6, vIPv6Frag(next, off, more, payload))
	}
	inner := vIPv6Frag(6, 0, false, ack)
	return []fragCase{
		{"v4 tcp first fragment, 8 bytes", v4(more, ack[:8]), true},
		{"v4 tcp first fragment, 16 bytes", v4(more, ack[:16]), true},
		{"v4 tcp first fragment, 8 bytes padded to look whole", withIPLen(v4(more, ack), 28), true},
		{"v4 tcp fragment at 8 bytes", v4(1, ack[8:]), true},
		{"v4 tcp fragment at 16 bytes", v4(2|more, ack[16:]), true},
		{"v4 tcp first fragment, whole header", v4(more, ack[:24]), false},
		{"v4 tcp fragment at 24 bytes", v4(3, ack[24:]), false},
		{"v4 tcp last fragment", v4(185, ack), false},
		{"v4 udp first fragment, 8 bytes", vIPv4Frag(17, vClean4, vDst4, more, vUDP()[:8]), false},
		{"v4 udp fragment at 8 bytes", vIPv4Frag(17, vClean4, vDst4, 1, vUDP()[8:]), false},

		{"v6 atomic syn fin", v6(6, 0, false, synFin), true},
		{"v6 first fragment syn fin", v6(6, 0, true, synFin), true},
		{"v6 atomic, destopts, syn fin", v6(ipv6DestOptsNext, 0, false, vDestOpts(6, synFin)), true},
		{"v6 first fragment, destopts, syn fin", v6(ipv6DestOptsNext, 0, true, vDestOpts(6, synFin)), true},
		{"v6 destopts, atomic, syn fin", vIPv6(ipv6DestOptsNext, vClean6, vDst6, vDestOpts(ipv6FragmentNext, vIPv6Frag(6, 0, false, synFin))), true},
		{"v6 tcp first fragment, 8 bytes", v6(6, 0, true, ack[:8]), true},
		{"v6 tcp first fragment, 8 bytes padded to look whole", withIPLen(v6(6, 0, true, ack), 16), true},
		{"v6 first fragment ends in destopts", v6(ipv6DestOptsNext, 0, true, vDestOpts(6, nil)), true},
		{"v6 first fragment ends in destopts, padded to look whole", withIPLen(v6(ipv6DestOptsNext, 0, true, vDestOpts(6, ack)), 16), true},
		{"v6 udp first fragment without udp header", v6(17, 0, true, nil), true},
		{"v6 tcp fragment at 8 bytes", v6(6, 1, false, ack[8:]), true},
		{"v6 two fragment headers", v6(ipv6FragmentNext, 0, false, inner), true},
		{"v6 later fragment, then a fragment header", v6(ipv6FragmentNext, 185, true, inner), true},
		{"v6 last fragment, then a fragment header", v6(ipv6FragmentNext, 1, false, inner), true},
		{"v6 atomic ack", v6(6, 0, false, ack), false},
		{"v6 first fragment ack", v6(6, 0, true, ack), false},
		{"v6 first fragment, destopts, ack", v6(ipv6DestOptsNext, 0, true, vDestOpts(6, ack)), false},
		{"v6 tcp last fragment", v6(6, 185, false, synFin), false},
		{"v6 udp first fragment", v6(17, 0, true, vUDP()), false},
		{"v6 udp last fragment", v6(17, 185, false, vUDP()), false},
		{"v6 icmp first fragment", v6(58, 0, true, vICMP(true)), false},
		// Only TCP and UDP headers have to be complete.
		{"v6 icmp first fragment without icmp header", v6(58, 0, true, nil), false},
		{"v6 esp atomic", v6(50, 0, false, make([]byte, 32)), false},
	}
}

func TestXDPFragmentVerdicts(t *testing.T) {
	for _, prog := range []string{"xdp_filter", "xdp_scrub"} {
		for _, monitor := range []bool{false, true} {
			name := prog + "/enforce"
			if monitor {
				name = prog + "/monitor"
			}
			t.Run(name, func(t *testing.T) {
				coll := loadPrograms(t, prog)
				seedMaps(t, coll, monitor)
				for _, c := range fragCorpus() {
					got := runProg(t, coll.Programs[prog], c.pkt, 1)
					if wantDrop := c.drop && !monitor; (got == xdpDrop) != wantDrop {
						t.Errorf("%s: verdict %d, want drop=%v", c.name, got, wantDrop)
					}
				}
			})
		}
	}
}

// Every fragment counts against its source's ICMP or UDP limit, however many
// headers stand between the Fragment header and the upper layer.
func TestXDPIPv6FragmentFloodIsRateLimited(t *testing.T) {
	const limit = 10
	frag := func(next byte, off uint16, more bool, payload []byte) []byte {
		return vIPv6(ipv6FragmentNext, vClean6, vDst6, vIPv6Frag(next, off, more, payload))
	}
	cases := []struct {
		name, rates string
		pkt         []byte
	}{
		{"atomic icmp", "icmp_rates_v6", frag(58, 0, false, vICMP(true))},
		{"later icmp", "icmp_rates_v6", frag(58, 185, true, make([]byte, 64))},
		{"atomic destopts icmp", "icmp_rates_v6", frag(ipv6DestOptsNext, 0, false, vDestOpts(58, vICMP(true)))},
		{"atomic udp", "udp_rates_v6", frag(17, 0, false, vUDP())},
		{"atomic destopts udp", "udp_rates_v6", frag(ipv6DestOptsNext, 0, false, vDestOpts(17, vUDP()))},
		{"first destopts udp", "udp_rates_v6", frag(ipv6DestOptsNext, 0, true, vDestOpts(17, vUDP()))},
		// The upper layer is unknown, so it is held to the UDP limit.
		{"later destopts", "udp_rates_v6", frag(ipv6DestOptsNext, 185, true, make([]byte, 64))},
	}
	for _, prog := range []string{"xdp_filter", "xdp_scrub"} {
		t.Run(prog, func(t *testing.T) {
			coll := loadPrograms(t, prog)
			for _, key := range []uint32{configKeyICMPLimit, configKeyUDPLimit} {
				if err := coll.Maps["config_map"].Put(key, uint32(limit)); err != nil {
					t.Fatal(err)
				}
			}
			for _, c := range cases {
				if got := runProg(t, coll.Programs[prog], c.pkt, 1); got == xdpDrop {
					t.Errorf("%s: dropped under the limit", c.name)
				}
				if got := runProg(t, coll.Programs[prog], c.pkt, 5*limit); got != xdpDrop {
					t.Errorf("%s: flood past the limit: verdict %d, want XDP_DROP", c.name, got)
				}
				if err := coll.Maps[c.rates].Delete(v6Key(vClean6)); err != nil {
					t.Errorf("%s: no %s entry: %v", c.name, c.rates, err)
				}
			}
		})
	}
}

// -udp-frag-mode drop still drops every IPv6 fragment, now that first
// fragments are resolved to their upper layer.
func TestXDPIPv6FragmentDropMode(t *testing.T) {
	for _, prog := range []string{"xdp_filter", "xdp_scrub"} {
		t.Run(prog, func(t *testing.T) {
			coll := loadPrograms(t, prog)
			if err := coll.Maps["config_map"].Put(configKeyFragMode, uint32(ebpf.UDPFragModeDrop)); err != nil {
				t.Fatal(err)
			}
			for name, f := range map[string][]byte{
				"atomic tcp": vIPv6Frag(6, 0, false, vTCP(2100, tcpACK)),
				"first udp":  vIPv6Frag(17, 0, true, vUDP()),
				"later tcp":  vIPv6Frag(6, 185, false, make([]byte, 64)),
				"later esp":  vIPv6Frag(50, 185, false, make([]byte, 64)),
			} {
				if got := runProg(t, coll.Programs[prog], vIPv6(ipv6FragmentNext, vClean6, vDst6, f), 1); got != xdpDrop {
					t.Errorf("%s: verdict %d, want XDP_DROP", name, got)
				}
			}
		})
	}
}

func TestScrubRulesSeePastFragmentHeaders(t *testing.T) {
	requireRoot(t)
	l := ebpf.NewLoader(ebpf.LoaderConfig{Mode: ebpf.ModeScrub, Interface: "lo"})
	if err := l.Load(); err != nil {
		t.Fatalf("load eBPF: %v", err)
	}
	defer l.Close()
	rule := func(id, dst string, proto, port uint32, action apiv1.RuleAction) *apiv1.Rule {
		r := &apiv1.Rule{
			Id: id, DstPrefix: dst, Protocols: []uint32{proto}, Action: action,
			ExpiresAt: timestamppb.New(time.Now().Add(time.Hour)),
		}
		if port != 0 {
			r.DstPorts = []*apiv1.PortRange{{From: port, To: port}}
		}
		return r
	}
	const passDst4, passDst6 = "198.51.100.77", "2001:db8:5::77"
	onlyFrags := true
	passFrags := rule("pass-frags", passDst4+"/32", 6, 0, apiv1.RuleAction_RULE_ACTION_PASS)
	passFrags.Fragment = &onlyFrags
	// Matches the flags a tiny fragment's padding pretends to have.
	passAck := rule("pass-ack", "10.99.0.0/24", 6, 80, apiv1.RuleAction_RULE_ACTION_PASS)
	passAck.TcpFlagsMask, passAck.TcpFlagsValue = tcpACK, tcpACK
	if _, err := newRuleEngine(l.GetMaps()).Apply(&apiv1.RuleSetDelta{Upsert: []*apiv1.Rule{
		rule("tcp80", "2001:db8:99::/64", 6, 80, apiv1.RuleAction_RULE_ACTION_DROP),
		rule("udp53", "2001:db8:99::/64", 17, 53, apiv1.RuleAction_RULE_ACTION_DROP),
		passFrags, passAck,
	}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	tcp, udp := vTCP(2200, tcpACK), vUDP()
	otherPort := vTCP(2201, tcpACK)
	binary.BigEndian.PutUint16(otherPort[2:], 81)
	v6 := func(next byte, payload []byte) []byte {
		return vIPv6(ipv6FragmentNext, vClean6, vDst6, vIPv6Frag(next, 0, false, payload))
	}
	for _, c := range []fragCase{
		{"atomic tcp", v6(6, tcp), true},
		{"atomic destopts tcp", v6(ipv6DestOptsNext, vDestOpts(6, tcp)), true},
		{"atomic destopts udp", v6(ipv6DestOptsNext, vDestOpts(17, udp)), true},
		{"atomic destopts tcp, other port", v6(ipv6DestOptsNext, vDestOpts(6, otherPort)), false},
		{"tiny v4 fragment under a pass rule", vIPv4Frag(6, vClean4, net.ParseIP(passDst4), ipv4MoreFragments, tcp[:8]), false},
		{"whole ack under a pass rule", vIPv4(6, vClean4, vDst4, tcp), false},
		{"tiny v4 fragment, padding matches a pass rule", withIPLen(vIPv4Frag(6, vClean4, vDst4, ipv4MoreFragments, tcp), 28), true},
	} {
		if got := runVerdict(t, l, c.pkt); (got == xdpDrop) != c.drop {
			t.Errorf("%s: verdict %d, want drop=%v", c.name, got, c.drop)
		}
	}
}

func runVerdict(t *testing.T, l *ebpf.Loader, pkt []byte) uint32 {
	t.Helper()
	ret, _ := run(t, l.Program("xdp_scrub"), pkt)
	return ret
}

// A SYN cannot reach the server unchallenged by being fragmented.
func TestScrubSynCookieFragments(t *testing.T) {
	_, prog := loadSynCookieScrub(t, ebpf.SynCookieConfig{Mode: ebpf.SynCookiesOn})
	syn := vTCP(2300, tcpSYN)

	v6 := func(next byte, off uint16, more bool, payload []byte) []byte {
		return vIPv6(ipv6FragmentNext, vClean6, vDst6, vIPv6Frag(next, off, more, payload))
	}
	for name, pkt := range map[string][]byte{
		"v4 tiny first":              vIPv4Frag(6, vClean4, vDst4, ipv4MoreFragments, syn[:8]),
		"v4 tiny second":             vIPv4Frag(6, vClean4, vDst4, 1, syn[8:]),
		"v4 first with whole header": vIPv4Frag(6, vClean4, vDst4, ipv4MoreFragments, syn[:24]),
		"v6 atomic":                  v6(6, 0, false, syn),
		"v6 atomic destopts":         v6(ipv6DestOptsNext, 0, false, vDestOpts(6, syn)),
		"v6 first destopts":          v6(ipv6DestOptsNext, 0, true, vDestOpts(6, syn)),
		"v6 tiny first":              v6(6, 0, true, syn[:8]),
	} {
		if ret, _ := run(t, prog, pkt); ret != xdpDrop {
			t.Errorf("%s: verdict %d, want XDP_DROP", name, ret)
		}
	}
}
