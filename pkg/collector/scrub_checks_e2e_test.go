//go:build linux && e2e_ebpf

// Runs xdp_scrub through BPF_PROG_TEST_RUN to check what it refuses to forward
// or trust: declared lengths, impossible sources, IPv4 options and neighbour
// discovery from off link; and that it still fits the stack of older kernels.
// Requires root and `make bpf`:
//
//	sudo -E go test -tags e2e_ebpf -run ScrubChecks -v ./pkg/collector/
package collector

import (
	"bytes"
	"net"
	"strings"
	"testing"
	"time"

	apiv1 "PacketYeeter/api/proto/v1"
	"PacketYeeter/pkg/collector/ebpf"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// withIPv4Options inserts n bytes of NOP options behind the 20-byte header.
func withIPv4Options(pkt []byte, n int) []byte {
	out := append([]byte{}, pkt[:34]...)
	out = append(out, bytes.Repeat([]byte{1}, n)...)
	out = append(out, pkt[34:]...)
	out[14] = 0x40 | byte(5+n/4)
	return withIPLen(out, uint16(len(out)-14))
}

func withVLAN(pkt []byte) []byte {
	out := append([]byte{}, pkt[:12]...)
	return append(append(out, 0x81, 0x00, 0x00, 0x07), pkt[12:]...)
}

func scrubStats(t *testing.T, coll *cebpf.Collection) ebpf.ScrubStats {
	t.Helper()
	s, err := (&ebpf.Maps{ScrubStats: coll.Maps["scrub_stats"]}).ReadScrubStats()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func slowReason(t *testing.T, name string) int {
	t.Helper()
	for i, n := range ebpf.ScrubSlowReasonNames {
		if n == name {
			return i
		}
	}
	t.Fatalf("no slow-path reason %q", name)
	return 0
}

func TestScrubChecksPacketLength(t *testing.T) {
	requireRoot(t)
	l := ebpf.NewLoader(ebpf.LoaderConfig{Mode: ebpf.ModeScrub, Interface: "lo"})
	if err := l.Load(); err != nil {
		t.Fatalf("load eBPF: %v", err)
	}
	defer l.Close()
	const small4 = "10.99.1.2"
	const small6 = "2001:db8:98::2"
	rule := func(id, dst string, from, to uint32) *apiv1.Rule {
		return &apiv1.Rule{
			Id: id, DstPrefix: dst, Protocols: []uint32{17}, PktLen: &apiv1.PortRange{From: from, To: to},
			Action: apiv1.RuleAction_RULE_ACTION_DROP, ExpiresAt: timestamppb.New(time.Now().Add(time.Hour)),
		}
	}
	if _, err := newRuleEngine(l.GetMaps()).Apply(&apiv1.RuleSetDelta{Upsert: []*apiv1.Rule{
		rule("large4", "10.99.0.0/24", 1000, 1500),
		rule("large6", "2001:db8:99::/64", 1000, 1500),
		rule("padded4", small4+"/32", 29, 1500),
		rule("exact4", "10.99.2.2/32", 28, 28),
		rule("small6", small6+"/128", 49, 1500),
	}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	v4 := func(dst string, n int) []byte { return vIPv4(17, vClean4, net.ParseIP(dst), make([]byte, n)) }
	v6 := func(dst string, n int) []byte { return vIPv6(17, vClean6, net.ParseIP(dst), make([]byte, n)) }
	pad := func(pkt []byte, frame int) []byte { return append(pkt, make([]byte, frame-len(pkt))...) }

	for _, c := range []fragCase{
		{"v4 large", v4("10.99.0.2", 1400), true},
		{"v4 large declared as 100", withIPLen(v4("10.99.0.2", 1400), 100), true},
		{"v4 large declared as 0", withIPLen(v4("10.99.0.2", 1400), 0), true},
		{"v4 large declared as 100, tagged", withVLAN(withIPLen(v4("10.99.0.2", 1400), 100)), true},
		{"v4 small", v4("10.99.0.2", 80), false},
		{"v4 small declared as 1400", withIPLen(v4("10.99.0.2", 80), 1400), true},
		{"v6 large", v6("2001:db8:99::2", 1400), true},
		{"v6 large declared as 60", withIPLen(v6("2001:db8:99::2", 1400), 60), true},
		{"v6 small", v6("2001:db8:99::2", 80), false},
		// A 28-byte packet in a minimum-size frame is still 28 bytes long.
		{"v4 padded to 60", pad(v4(small4, 8), 60), false},
		{"v4 padded to 60, exact length", pad(v4("10.99.2.2", 8), 60), true},
		{"v4 tagged, padded to 60", pad(withVLAN(v4(small4, 8)), 60), false},
		{"v4 tagged, padded to 64", pad(withVLAN(v4(small4, 8)), 64), false},
		{"v4 one byte past padding", pad(v4(small4, 8), 61), true},
		{"v6 smallest udp", v6(small6, 8), false},
	} {
		if got := runVerdict(t, l, c.pkt); (got == xdpDrop) != c.drop {
			t.Errorf("%s: verdict %d, want drop=%v", c.name, got, c.drop)
		}
	}
}

func TestScrubChecksBogusSources(t *testing.T) {
	ip := net.ParseIP
	type srcCase struct {
		src   string
		bogus bool
	}
	cases4 := []srcCase{
		{"0.0.0.0", true}, {"0.1.2.3", true}, {"127.0.0.1", true}, {"127.255.0.1", true},
		{"224.0.0.1", true}, {"239.255.255.255", true}, {"255.255.255.255", true}, {vDst4.String(), true},
		{"1.0.0.1", false}, {"126.255.255.255", false}, {"128.0.0.1", false}, {"223.255.255.255", false},
		// Accepted as unicast by Linux, or in use on private networks.
		{"240.0.0.1", false}, {"10.0.0.1", false}, {"100.64.0.1", false}, {"169.254.1.1", false},
	}
	cases6 := []srcCase{
		{"::", true}, {"::1", true}, {"ff02::1", true}, {"ff0e::1", true}, {vDst6.String(), true},
		{"::2", false}, {"::1:0:1", false}, {"2001:db8:99::3", false}, {"2001:db8:98::2", false},
		{"64:ff9b::7f00:1", false}, {"fd00::1", false}, {"fe80::1", false},
	}
	mapped := vIPv6(17, vClean6, vDst6, vUDP())
	copy(mapped[22:38], append(append(make([]byte, 10), 0xff, 0xff), 192, 0, 2, 1))

	for _, monitor := range []bool{false, true} {
		coll := loadPrograms(t, "xdp_scrub")
		seedMaps(t, coll, monitor)
		// Neither the allowlist nor being in monitor mode makes them real.
		for _, m := range []string{"allowlist_v4", "allowlist_v6"} {
			key := any(lpm4{8, [4]byte{127}})
			if m == "allowlist_v6" {
				key = lpm6{128, v6Key(ip("::1"))}
			}
			if err := coll.Maps[m].Put(key, uint64(1)); err != nil {
				t.Fatalf("seed %s: %v", m, err)
			}
		}
		check := func(name string, pkt []byte, bogus bool) {
			t.Helper()
			got := runProg(t, coll.Programs["xdp_scrub"], pkt, 1)
			if want := bogus && !monitor; (got == xdpDrop) != want {
				t.Errorf("monitor=%v, source %s: verdict %d, want drop=%v", monitor, name, got, want)
			}
		}
		for _, c := range cases4 {
			check(c.src, vIPv4(17, ip(c.src), vDst4, vUDP()), c.bogus)
		}
		for _, c := range cases6 {
			check(c.src, vIPv6(17, ip(c.src), vDst6, vUDP()), c.bogus)
		}
		check("::ffff:192.0.2.1", mapped, true)

		// DHCP and duplicate address detection use the unspecified source.
		check("0.0.0.0 to broadcast", vIPv4(17, ip("0.0.0.0"), ip("255.255.255.255"), vUDP()), false)
		check(":: to multicast", vIPv6(58, ip("::"), ip("ff02::1:ff00:1"), vICMP(true)), false)
	}
}

func TestScrubChecksIPv4HeaderLength(t *testing.T) {
	ack := vTCP(2400, tcpACK)
	// The header claims 60 bytes, the frame ends before that.
	short := vIPv4(6, vClean4, vDst4, ack[:20])
	short[14] = 0x4f
	options := withIPv4Options(vIPv4(6, vClean4, vDst4, ack), 40)
	synFin := withIPv4Options(vIPv4(6, vClean4, vDst4, vTCP(2401, tcpSYN|tcpFIN)), 4)
	reason := slowReason(t, "ip_options")

	for _, monitor := range []bool{false, true} {
		coll := loadPrograms(t, "xdp_scrub")
		seedMaps(t, coll, monitor)
		p := coll.Programs["xdp_scrub"]
		for _, c := range []struct {
			name    string
			pkt     []byte
			drop    bool
			options uint64
		}{
			{"header past the frame", short, true, 0},
			{"no options", vIPv4(6, vClean4, vDst4, ack), false, 0},
			{"options", options, false, 1},
			{"options, udp", withIPv4Options(vIPv4(17, vClean4, vDst4, vUDP()), 4), false, 1},
			// Other tagged traffic is exempt from the slow-path limit.
			{"options, tagged", withVLAN(options), false, 1},
			{"no options, tagged", withVLAN(vIPv4(6, vClean4, vDst4, ack)), false, 0},
			// Still filtered before the kernel sees it.
			{"options, bad flags", synFin, true, 0},
		} {
			stats := scrubStats(t, coll)
			before := stats.SlowPath[reason]
			got := runProg(t, p, c.pkt, 1)
			// Whole frames, as network cards count. The sum with their drops in
			// packetyeeter_scrub_bytes_total relies on that.
			if got == xdpDrop {
				old, now := stats.Verdicts[scrubVerdictDrop][0], scrubStats(t, coll).Verdicts[scrubVerdictDrop][0]
				if now.Packets-old.Packets != 1 || now.Bytes-old.Bytes != uint64(len(c.pkt)) {
					t.Errorf("monitor=%v, %s: counted %d packets with %d bytes, want 1 with %d", monitor, c.name, now.Packets-old.Packets, now.Bytes-old.Bytes, len(c.pkt))
				}
			}
			if want := c.drop && !monitor; (got == xdpDrop) != want {
				t.Errorf("monitor=%v, %s: verdict %d, want drop=%v", monitor, c.name, got, want)
			}
			if !c.drop && c.options == 1 && got != xdpPass {
				t.Errorf("monitor=%v, %s: verdict %d, want XDP_PASS", monitor, c.name, got)
			}
			if n := scrubStats(t, coll).SlowPath[reason] - before; !c.drop && n != c.options {
				t.Errorf("monitor=%v, %s: %d packets counted as ip_options, want %d", monitor, c.name, n, c.options)
			}
		}
	}
}

func TestScrubChecksNeighbourDiscoveryHopLimit(t *testing.T) {
	coll := loadPrograms(t, "xdp_scrub")
	seedMaps(t, coll, false)
	if err := coll.Maps["local_addrs_v6"].Put(v6Key(vDst6), uint8(1)); err != nil {
		t.Fatal(err)
	}
	icmp := func(src net.IP, typ, hopLimit byte) []byte {
		b := make([]byte, 24)
		b[0] = typ
		pkt := vIPv6(58, src, vDst6, b)
		pkt[21] = hopLimit
		return pkt
	}
	for typ := byte(133); typ <= 137; typ++ {
		for _, src := range []net.IP{vBlocked6, vPolBlk6, vClean6} {
			for _, hopLimit := range []byte{1, 64, 254, 255} {
				want := uint32(xdpPass)
				if hopLimit != 255 && !src.Equal(vClean6) {
					want = xdpDrop
				}
				if got := runProg(t, coll.Programs["xdp_scrub"], icmp(src, typ, hopLimit), 1); got != want {
					t.Errorf("type %d from %s, hop limit %d: verdict %d, want %d", typ, src, hopLimit, got, want)
				}
			}
		}
	}
	if got := runProg(t, coll.Programs["xdp_scrub"], icmp(vBlocked6, 128, 255), 1); got != xdpDrop {
		t.Errorf("echo from a blocked source, hop limit 255: verdict %d, want XDP_DROP", got)
	}
}

// With SYN cookies on, xdp_scrub calls deep enough that older kernels (6.8 and
// before) reject it if a function on the way gains a little stack: they round
// each one up to 32 bytes and allow 512 in total. Newer kernels round to 16, so
// loading the program there does not show it.
func TestScrubChecksStackFitsOldKernels(t *testing.T) {
	spec, err := cebpf.LoadCollectionSpec(bpfObjPath())
	if err != nil {
		t.Fatalf("load spec %s (run make bpf): %v", bpfObjPath(), err)
	}
	for _, prog := range []string{"xdp_filter", "xdp_scrub"} {
		stack := map[string]int{}
		calls := map[string][]string{}
		var fn string
		var prev asm.Instruction
		for _, ins := range spec.Programs[prog].Instructions {
			if ins.Symbol() != "" && !strings.HasPrefix(ins.Symbol(), "LBB") {
				fn = ins.Symbol()
				stack[fn] = 0
			}
			depth := 0
			switch class := ins.OpCode.Class(); {
			case class.IsStore() && ins.Dst == asm.RFP, class.IsLoad() && ins.Src == asm.RFP:
				depth = -int(ins.Offset)
			case class.IsALU() && ins.OpCode.ALUOp() == asm.Add && prev.OpCode.ALUOp() == asm.Mov &&
				prev.Src == asm.RFP && prev.Dst == ins.Dst:
				depth = -int(ins.Constant)
			case ins.IsFunctionReference():
				calls[fn] = append(calls[fn], ins.Reference())
			}
			stack[fn] = max(stack[fn], depth)
			prev = ins
		}
		var deepest func(fn string) int
		deepest = func(fn string) int {
			below := 0
			for _, c := range calls[fn] {
				if _, ok := stack[c]; !ok {
					t.Fatalf("%s calls unknown function %q", fn, c)
				}
				below = max(below, deepest(c))
			}
			return (max(stack[fn], 1)+31)/32*32 + below
		}
		total := deepest(prog)
		t.Logf("%s: %d bytes, per function %v", prog, total, stack)
		if total > 512 {
			t.Errorf("%s needs %d bytes of stack, over the 512 that older kernels allow: %v", prog, total, stack)
		}
	}
}
