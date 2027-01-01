//go:build linux && e2e_ebpf

// Checks what xdp_scrub skips to save time: the per-source rate maps for quiet
// sources, lookups of empty tables, and sampled handshakes and fingerprints.
// Runs through BPF_PROG_TEST_RUN; needs root but no interfaces.
//
//	sudo -E go test -tags e2e_ebpf -run TestScrub -v ./pkg/collector/
package collector

import (
	"encoding/binary"
	"fmt"
	"math"
	"math/rand"
	"net"
	"os"
	"os/exec"
	"runtime"
	"testing"
	"time"

	apiv1 "PacketYeeter/api/proto/v1"
	pyebpf "PacketYeeter/pkg/collector/ebpf"

	"github.com/cilium/ebpf"
	"github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func loadScrub(t *testing.T, cfg pyebpf.LoaderConfig) (*ebpf.Program, *pyebpf.Maps) {
	t.Helper()
	requireRoot(t)
	cfg.Mode = pyebpf.ModeScrub
	l := pyebpf.NewLoader(cfg)
	if err := l.Load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	t.Cleanup(l.Close)
	return l.Program("xdp_scrub"), l.GetMaps()
}

func mapLen(t *testing.T, m *ebpf.Map) int {
	t.Helper()
	n := 0
	key, err := m.NextKeyBytes(nil)
	for ; key != nil && err == nil; key, err = m.NextKeyBytes(key) {
		n++
	}
	if err != nil {
		t.Fatal(err)
	}
	return n
}

type rateValue struct {
	LastTime uint64
	Count    uint64
	Incident uint8
	Pad      [7]uint8
}

// runEach runs the packet n times and returns the last verdict. A run with
// Repeat set starts over when a signal interrupts it, which would make the
// program see more packets than asked for.
func runEach(t *testing.T, p *ebpf.Program, pkt []byte, n uint32) uint32 {
	t.Helper()
	var verdict uint32
	for range n {
		verdict = runProg(t, p, pkt, 1)
	}
	return verdict
}

// A source is tracked, and limited, only once it sends a noticeable rate.
func TestScrubRateGate(t *testing.T) {
	src4, dst4 := net.IPv4(198, 51, 100, 30), net.IPv4(198, 51, 100, 10)
	src6, dst6 := net.ParseIP("2001:db8::30"), net.ParseIP("2001:db8::10")
	p, m := loadScrub(t, pyebpf.LoaderConfig{})
	for _, tc := range []struct {
		name   string
		cfgKey uint32
		rates  *ebpf.Map
		key    any
		pkt    []byte
	}{
		{"udp4", 2, m.UDPRates, v4Key(src4), vIPv4(17, src4, dst4, vUDP())},
		{"udp6", 2, m.UDPRatesV6, v6Key(src6), vIPv6(17, src6, dst6, vUDP())},
		{"icmp4", 0, m.ICMPRates, v4Key(src4), vIPv4(1, src4, dst4, vICMP(false))},
		{"icmp6", 0, m.ICMPRatesV6, v6Key(src6), vIPv6(58, src6, dst6, vICMP(true))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, lim := range []struct{ limit, quiet uint32 }{{1, 0}, {7, 0}, {80, 10}, {2500, 64}} {
				if err := m.ConfigMap.Put(tc.cfgKey, lim.limit); err != nil {
					t.Fatal(err)
				}
				// The gate's window is 2^30 ns of the kernel clock; start each
				// check early in a fresh one.
				freshGateWindow(t)
				clearMap(t, tc.rates)
				if lim.quiet > 0 {
					if v := runEach(t, p, tc.pkt, lim.quiet); v == xdpDrop {
						t.Fatalf("limit %d: dropped within the quiet share", lim.limit)
					}
					if n := mapLen(t, tc.rates); n != 0 {
						t.Fatalf("limit %d: source tracked after %d packets", lim.limit, lim.quiet)
					}
				}
				if v := runEach(t, p, tc.pkt, lim.limit); v == xdpDrop {
					t.Errorf("limit %d: dropped before the limit", lim.limit)
				}
				var rate rateValue
				if err := tc.rates.Lookup(tc.key, &rate); err != nil {
					t.Fatalf("limit %d: source not tracked: %v", lim.limit, err)
				}
				if rate.Count != uint64(lim.limit) {
					t.Errorf("limit %d: counted %d packets", lim.limit, rate.Count)
				}
				if v := runProg(t, p, tc.pkt, 1); v != xdpDrop {
					t.Errorf("limit %d: packet %d has verdict %d, want XDP_DROP", lim.limit, lim.quiet+lim.limit+1, v)
				}
			}
		})
	}
}

// A sender that knows the code but not the keys must not find addresses that
// share gate slots. These would, under any seed, with a hash that mixes one
// 32-bit word after the other by multiply and shift: the last word undoes the
// change the word before it caused.
func TestScrubRateGateCraftedSources(t *testing.T) {
	p, m := loadScrub(t, pyebpf.LoaderConfig{})
	src, dst := net.ParseIP("2001:db8::"), net.ParseIP("2001:db8:1::10")
	freshGateWindow(t)
	for x := range uint32(256) {
		for y := range uint32(256) {
			binary.NativeEndian.PutUint32(src[8:], x<<24)
			binary.NativeEndian.PutUint32(src[12:], y*0x01000100)
			runProg(t, p, vIPv6(17, src, dst, vUDP()), 1)
		}
	}
	// 65,536 one-packet sources over 1M slots: none should fill a slot.
	if n := mapLen(t, m.UDPRatesV6); n != 0 {
		t.Errorf("%d of 65536 one-packet sources entered the rate map", n)
	}
}

// freshGateWindow waits for the start of a rate_gate window.
func freshGateWindow(t *testing.T) {
	t.Helper()
	now, err := monotonicNowNS()
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Duration((1<<30)-now%(1<<30)) + time.Millisecond)
}

// The untracked share is for new sources: one that keeps sending is limited from
// its first packet of the next second, and gets the share again after a pause.
func TestScrubRateGateRemembersSource(t *testing.T) {
	const limit, quiet = 80, 10
	src4, dst4 := net.IPv4(198, 51, 100, 30), net.IPv4(198, 51, 100, 10)
	src6, dst6 := net.ParseIP("2001:db8::30"), net.ParseIP("2001:db8::10")
	p, m := loadScrub(t, pyebpf.LoaderConfig{})
	if err := m.ConfigMap.Put(uint32(2), uint32(limit)); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		rates *ebpf.Map
		key   any
		pkt   []byte
	}{
		{"v4", m.UDPRates, v4Key(src4), vIPv4(17, src4, dst4, vUDP())},
		{"v6", m.UDPRatesV6, v6Key(src6), vIPv6(17, src6, dst6, vUDP())},
	} {
		t.Run(tc.name, func(t *testing.T) {
			count := func() uint64 {
				t.Helper()
				var rate rateValue
				if err := tc.rates.Lookup(tc.key, &rate); err != nil {
					t.Fatal(err)
				}
				return rate.Count
			}
			// One by one: a signal makes the library repeat a whole batch.
			send := func(n int) (v uint32) {
				t.Helper()
				for range n {
					v = runProg(t, p, tc.pkt, 1)
				}
				return v
			}
			freshGateWindow(t)
			if v := send(quiet + limit); v == xdpDrop {
				t.Fatal("new source dropped before the limit")
			}
			freshGateWindow(t)
			if v := send(limit); v == xdpDrop {
				t.Error("known source dropped before the limit")
			}
			if n := count(); n != limit {
				t.Errorf("known source: counted %d of %d packets", n, limit)
			}
			if v := send(1); v != xdpDrop {
				t.Errorf("known source over the limit has verdict %d, want XDP_DROP", v)
			}
			before := count()
			freshGateWindow(t)
			freshGateWindow(t)
			if v := send(quiet); v == xdpDrop {
				t.Error("source dropped after a pause")
			}
			if n := count(); n != before {
				t.Errorf("source counted again within its untracked share: %d, was %d", n, before)
			}
		})
	}
}

// Every table xdp_scrub may skip while empty must take effect with its first
// entry, and again after it was emptied and flagged once more.
func TestScrubEmptyTablesTakeEffect(t *testing.T) {
	src4, dst4 := net.IPv4(198, 51, 100, 30), net.IPv4(198, 51, 100, 10)
	src6, dst6 := net.ParseIP("2001:db8::30"), net.ParseIP("2001:db8::10")
	host := func(ip net.IP) *net.IPNet {
		bits := 128
		if ip.To4() != nil {
			ip, bits = ip.To4(), 32
		}
		return &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}
	}
	for _, fam := range []struct {
		name     string
		src, dst net.IP
		pkt      []byte
	}{
		{"v4", src4, dst4, vIPv4(17, src4, dst4, vUDP())},
		{"v6", src6, dst6, vIPv6(17, src6, dst6, vUDP())},
	} {
		t.Run(fam.name, func(t *testing.T) {
			p, m := loadScrub(t, pyebpf.LoaderConfig{})
			e := newRuleEngine(m)
			drop := &apiv1.Rule{Id: "d", DstPrefix: host(fam.dst).String(), Action: apiv1.RuleAction_RULE_ACTION_DROP, ExpiresAt: timestamppb.New(time.Now().Add(time.Hour))}
			rules := func(rs ...*apiv1.Rule) error {
				_, err := e.Apply(&apiv1.RuleSetDelta{Replace: true, Upsert: rs}, time.Now())
				return err
			}
			block := func() error { return m.BlockIP(fam.src, "test", logrus.Fields{}) }
			check := func(what string, dropped bool) {
				t.Helper()
				if v := runProg(t, p, fam.pkt, 1); (v == xdpDrop) != dropped {
					t.Errorf("%s: verdict %d, want dropped=%v", what, v, dropped)
				}
			}
			allowlist, policy := m.AllowListV4, m.PolicyV4
			if fam.name == "v6" {
				allowlist, policy = m.AllowListV6, m.PolicyV6
			}
			for round := range 2 {
				for _, tc := range []struct {
					name     string
					add, del func() error
				}{
					{"block", block, func() error { return m.UnblockIP(fam.src) }},
					{"policy", func() error {
						return m.SetPolicies([]pyebpf.PolicyRule{{Net: host(fam.src), Action: pyebpf.PolicyBlock}})
					}, func() error { clearMap(t, policy); return nil }},
					{"rule", func() error { return rules(drop) }, func() error { return rules() }},
				} {
					if err := m.MarkEmptyTables(); err != nil {
						t.Fatal(err)
					}
					var flags uint32
					if err := m.ConfigMap.Lookup(uint32(13), &flags); err != nil {
						t.Fatal(err)
					}
					if flags != 0xff {
						t.Errorf("round %d, before %s: flags %#x, want every table flagged empty", round, tc.name, flags)
					}
					check("before "+tc.name, false)
					if err := tc.add(); err != nil {
						t.Fatal(err)
					}
					check(tc.name, true)
					// Marking must not flag a table that has an entry.
					if err := m.MarkEmptyTables(); err != nil {
						t.Fatal(err)
					}
					check(tc.name+" after marking", true)
					if err := m.SyncAllowlist([]*net.IPNet{host(fam.src)}); err != nil {
						t.Fatal(err)
					}
					// The allowlist suppresses blocks and policies, but not DROP rules.
					check(tc.name+" with the source allowlisted", tc.name == "rule")
					clearMap(t, allowlist)
					check(tc.name+" after leaving the allowlist", true)
					if err := tc.del(); err != nil {
						t.Fatal(err)
					}
					check("after removing "+tc.name, false)
				}
			}
		})
	}
}

// Whatever the order of the lookups, a PASS rule overrides a block, a DROP rule
// overrides a MONITOR policy, and a MONITOR policy overrides a block. The
// source is looked up before the rules only when a destination has many.
func TestScrubBlockAndRulePrecedence(t *testing.T) {
	src, dst := net.IPv4(198, 51, 100, 30), net.IPv4(198, 51, 100, 10)
	pkt := vIPv4(17, src, dst, vUDP())
	p, m := loadScrub(t, pyebpf.LoaderConfig{})
	e := newRuleEngine(m)
	for _, filler := range []uint32{0, 10} {
		for _, tc := range []struct {
			name             string
			blocked, monitor bool
			action           apiv1.RuleAction
			dropped          bool
			matches          uint64
		}{
			{"block, no matching rule", true, false, 0, true, 0},
			{"block and PASS", true, false, apiv1.RuleAction_RULE_ACTION_PASS, false, 1},
			{"block and monitor policy", true, true, 0, false, 0},
			{"monitor policy and DROP", false, true, apiv1.RuleAction_RULE_ACTION_DROP, true, 1},
			{"block, monitor policy and DROP", true, true, apiv1.RuleAction_RULE_ACTION_DROP, true, 1},
			{"block and DROP", true, false, apiv1.RuleAction_RULE_ACTION_DROP, true, 1},
		} {
			var rules []*apiv1.Rule
			add := func(id string, prio, port uint32, action apiv1.RuleAction) {
				rules = append(rules, &apiv1.Rule{Id: id, Priority: prio, DstPrefix: "198.51.100.0/24", Protocols: []uint32{17},
					DstPorts: []*apiv1.PortRange{{From: port, To: port}}, Action: action, ExpiresAt: timestamppb.New(time.Now().Add(time.Hour))})
			}
			for i := range filler {
				add("filler"+string(rune('a'+i)), i, 20000+i, apiv1.RuleAction_RULE_ACTION_DROP)
			}
			if tc.action != 0 {
				add("match", 100, uint32(binary.BigEndian.Uint16(vUDP()[2:])), tc.action)
			}
			if _, err := e.Apply(&apiv1.RuleSetDelta{Replace: true, Upsert: rules}, time.Now()); err != nil {
				t.Fatal(err)
			}
			clearMap(t, m.PolicyV4)
			if tc.monitor {
				policy := pyebpf.PolicyRule{Net: &net.IPNet{IP: src.To4(), Mask: net.CIDRMask(32, 32)}, Action: pyebpf.PolicyMonitor}
				if err := m.SetPolicies([]pyebpf.PolicyRule{policy}); err != nil {
					t.Fatal(err)
				}
			}
			if err := m.UnblockIP(src); err != nil {
				t.Fatal(err)
			}
			if tc.blocked {
				if err := m.BlockIP(src, "test", logrus.Fields{}); err != nil {
					t.Fatal(err)
				}
			}
			before := ruleMatchTotal(t, m)
			if v := runProg(t, p, pkt, 1); (v == xdpDrop) != tc.dropped {
				t.Errorf("%d other rules, %s: verdict %d, want dropped=%v", filler, tc.name, v, tc.dropped)
			}
			want := tc.matches
			if filler > 0 && tc.blocked && !tc.monitor && tc.action == apiv1.RuleAction_RULE_ACTION_DROP {
				want = 0 // counted as blocked: the walk is skipped
			}
			if got := ruleMatchTotal(t, m) - before; got != want {
				t.Errorf("%d other rules, %s: %d rule matches, want %d", filler, tc.name, got, want)
			}
		}
	}
}

// Entries another process writes, e.g. with bpftool, count from the next check.
func TestScrubEmptyFlagSeesForeignEntries(t *testing.T) {
	src, dst := net.IPv4(198, 51, 100, 30), net.IPv4(198, 51, 100, 10)
	p, m := loadScrub(t, pyebpf.LoaderConfig{})
	if err := m.MarkEmptyTables(); err != nil {
		t.Fatal(err)
	}
	if err := m.BlockedIPs.Put(v4Key(src), uint64(1)); err != nil {
		t.Fatal(err)
	}
	if err := m.MarkEmptyTables(); err != nil {
		t.Fatal(err)
	}
	if v := runProg(t, p, vIPv4(17, src, dst, vUDP()), 1); v != xdpDrop {
		t.Errorf("verdict %d, want XDP_DROP", v)
	}
}

func ruleMatchTotal(t *testing.T, m *pyebpf.Maps) uint64 {
	t.Helper()
	matches, err := m.RuleMatches()
	if err != nil {
		t.Fatal(err)
	}
	var sum uint64
	for _, n := range matches {
		sum += n
	}
	return sum
}

func TestScrubFingerprintSample(t *testing.T) {
	const sample, packets = 16, 60000
	p, m := loadScrub(t, pyebpf.LoaderConfig{Fingerprints: true, FingerprintSample: sample})
	if err := m.ConfigMap.Put(uint32(2), uint32(math.MaxUint32)); err != nil {
		t.Fatal(err)
	}
	if err := m.SetFingerprintGeneration(1); err != nil {
		t.Fatal(err)
	}
	pkt := vIPv4(17, net.IPv4(198, 51, 100, 30), net.IPv4(198, 51, 100, 10), vUDP())
	runEach(t, p, pkt, packets)
	fps, err := m.DrainFingerprints(1)
	if err != nil {
		t.Fatal(err)
	}
	if len(fps) != 1 {
		t.Fatalf("%d buckets, want 1", len(fps))
	}
	// 3750 samples expected, standard deviation about 59: 10% is over 6 of them.
	if got := float64(fps[0].Packets); math.Abs(got/packets-1) > 0.1 {
		t.Errorf("estimated %v packets, sent %d", got, packets)
	}
	if fps[0].Packets%sample != 0 || fps[0].Bytes != fps[0].Packets*uint64(len(pkt)-14) {
		t.Errorf("packets %d and bytes %d are not scaled alike", fps[0].Packets, fps[0].Bytes)
	}
}

// Dropped packets have a sampling rate of their own and stay comparable with
// forwarded ones, which are all counted.
func TestScrubFingerprintDropSample(t *testing.T) {
	const sample, packets = 16, 60000
	src4, dst4 := net.IPv4(198, 51, 100, 30), net.IPv4(198, 51, 100, 10)
	src6, dst6 := net.ParseIP("2001:db8::30"), net.ParseIP("2001:db8::10")
	for name, tc := range map[string]struct {
		src net.IP
		pkt []byte
	}{"v4": {src4, vIPv4(17, src4, dst4, vUDP())}, "v6": {src6, vIPv6(17, src6, dst6, vUDP())}} {
		t.Run(name, func(t *testing.T) {
			p, m := loadScrub(t, pyebpf.LoaderConfig{Fingerprints: true, FingerprintDropSample: sample})
			if err := m.ConfigMap.Put(uint32(2), uint32(math.MaxUint32)); err != nil {
				t.Fatal(err)
			}
			if err := m.SetFingerprintGeneration(1); err != nil {
				t.Fatal(err)
			}
			runEach(t, p, tc.pkt, 1000)
			if err := m.BlockIP(tc.src, "test", logrus.Fields{}); err != nil {
				t.Fatal(err)
			}
			runEach(t, p, tc.pkt, packets)
			fps, err := m.DrainFingerprints(1)
			if err != nil {
				t.Fatal(err)
			}
			got := map[uint8]uint64{}
			for _, fp := range fps {
				got[fp.Key.Dropped] += fp.Packets
			}
			if got[0] != 1000 {
				t.Errorf("counted %d forwarded packets, sent 1000", got[0])
			}
			if n := float64(got[1]); math.Abs(n/packets-1) > 0.1 {
				t.Errorf("estimated %v dropped packets, sent %d", n, packets)
			}
		})
	}
}

// Single addresses and prefixes sit in different tables. Whichever of them the
// rules use, before and after swaps between them, the most specific destination
// must win and nothing may be left over from an earlier rule set.
func TestScrubRuleTables(t *testing.T) {
	const drop, pass = apiv1.RuleAction_RULE_ACTION_DROP, apiv1.RuleAction_RULE_ACTION_PASS
	type rule struct {
		dst    string
		action apiv1.RuleAction
	}
	for _, fam := range []struct {
		name              string
		src               net.IP
		host, near, far   net.IP // near is in the wide prefix, far is not
		single, wide      string
		packet            func(src, dst net.IP) []byte
		noHosts, noPrefix uint32
	}{
		{"v4", net.IPv4(11, 0, 0, 5), net.IPv4(198, 51, 100, 10), net.IPv4(198, 51, 100, 11), net.IPv4(203, 0, 113, 1), "198.51.100.10/32", "198.51.100.0/24",
			func(src, dst net.IP) []byte { return vIPv4(17, src, dst, vUDP()) }, 1 << 0, 1 << 2},
		{"v6", net.ParseIP("2001:db8:1::5"), net.ParseIP("2001:db8::10"), net.ParseIP("2001:db8::11"), net.ParseIP("2001:db8:9::1"), "2001:db8::10/128", "2001:db8::/64",
			func(src, dst net.IP) []byte { return vIPv6(17, src, dst, vUDP()) }, 1 << 1, 1 << 3},
	} {
		t.Run(fam.name, func(t *testing.T) {
			p, m := loadScrub(t, pyebpf.LoaderConfig{})
			e := newRuleEngine(m)
			for round, tc := range []struct {
				rules      []rule
				host, near bool // dropped
				flags      uint32
			}{
				{[]rule{{fam.single, drop}}, true, false, fam.noPrefix},
				{[]rule{{fam.wide, drop}}, true, true, fam.noHosts},
				{[]rule{{fam.single, pass}, {fam.wide, drop}}, false, true, 0},
				{[]rule{{fam.wide, drop}}, true, true, fam.noHosts},
				{[]rule{{fam.single, drop}}, true, false, fam.noPrefix},
				{nil, false, false, fam.noHosts | fam.noPrefix},
				{[]rule{{fam.single, drop}, {fam.wide, drop}}, true, true, 0},
				{nil, false, false, fam.noHosts | fam.noPrefix},
			} {
				var rules []*apiv1.Rule
				for i, r := range tc.rules {
					rules = append(rules, &apiv1.Rule{Id: string(rune('a' + i)), Priority: uint32(i), DstPrefix: r.dst, Action: r.action, ExpiresAt: timestamppb.New(time.Now().Add(time.Hour))})
				}
				if _, err := e.Apply(&apiv1.RuleSetDelta{Replace: true, Upsert: rules}, time.Now()); err != nil {
					t.Fatal(err)
				}
				for _, dst := range []struct {
					ip      net.IP
					dropped bool
				}{{fam.host, tc.host}, {fam.near, tc.near}, {fam.far, false}} {
					if v := runProg(t, p, fam.packet(fam.src, dst.ip), 1); (v == xdpDrop) != dst.dropped {
						t.Errorf("round %d, %s: verdict %d, want dropped=%v", round, dst.ip, v, dst.dropped)
					}
				}
				var flags uint32
				if err := m.ConfigMap.Lookup(uint32(14), &flags); err != nil {
					t.Fatal(err)
				}
				if got := flags & (fam.noHosts | fam.noPrefix); got != tc.flags {
					t.Errorf("round %d: table flags %#x, want %#x", round, got, tc.flags)
				}
			}
		})
	}
}

// Packets that arrive while the rules are swapped must match the old set or the
// new one: every set here drops them, each from another table.
func TestScrubRuleSwapIsAtomic(t *testing.T) {
	src, dst := net.IPv4(11, 0, 0, 5), net.IPv4(198, 51, 100, 10)
	p, m := loadScrub(t, pyebpf.LoaderConfig{})
	e := newRuleEngine(m)
	apply := func(prefix string) {
		t.Helper()
		if _, err := e.Apply(&apiv1.RuleSetDelta{Replace: true, Upsert: []*apiv1.Rule{{Id: "r", DstPrefix: prefix, Action: apiv1.RuleAction_RULE_ACTION_DROP,
			ExpiresAt: timestamppb.New(time.Now().Add(time.Hour))}}}, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	apply("198.51.100.10/32")
	before := ruleMatchTotal(t, m)
	const swaps = 40
	stop, sent := make(chan struct{}), make(chan int)
	pkt := vIPv4(17, src, dst, vUDP())
	go func() {
		n, bad := 0, 0
		for {
			select {
			case <-stop:
				if bad > 0 {
					t.Errorf("%d of %d packets passed during a swap", bad, n)
				}
				sent <- n
				return
			default:
			}
			v, err := p.Run(&ebpf.RunOptions{Data: pkt})
			if err != nil {
				t.Error(err)
			}
			n++
			if v != xdpDrop {
				bad++
			}
		}
	}()
	for i := range swaps {
		apply([]string{"198.51.100.0/24", "198.51.100.10/32"}[i%2])
	}
	close(stop)
	n := <-sent
	if got := ruleMatchTotal(t, m) - before; got < uint64(n) {
		t.Errorf("%d packets, %d rule matches", n, got)
	}
	t.Logf("%d packets during %d swaps", n, swaps)
}

// handshakeSender loads xdp_scrub on the ports of scripts/scrub_regress.sh:
// SYNs are only tracked when forwarded. send sends one TCP packet from source
// src and port sport.
func handshakeSender(t *testing.T, cfg pyebpf.LoaderConfig) (m *pyebpf.Maps, send func(t *testing.T, v6 bool, src, sport int, flags byte)) {
	t.Helper()
	env := regressEnv{outside: os.Getenv("YEET_REGRESS_OUTSIDE"), inside: os.Getenv("YEET_REGRESS_INSIDE")}
	if env.outside == "" {
		t.Skip("needs forwarding; run scripts/scrub_regress.sh")
	}
	cfg.Mode, cfg.Interface, cfg.InsideIface = pyebpf.ModeScrub, env.outside, env.inside
	l := pyebpf.NewLoader(cfg)
	if err := l.Load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	t.Cleanup(l.Close)
	if err := l.Attach(); err != nil {
		t.Fatalf("attach: %v", err)
	}
	p := l.Program("xdp_scrub")
	return l.GetMaps(), func(t *testing.T, v6 bool, src, sport int, flags byte) {
		t.Helper()
		l4 := vTCP(uint16(sport), flags)
		pkt := vIPv4(6, net.IPv4(11, 0, byte(src>>8), byte(src)), net.IPv4(198, 18, 0, 10), l4)
		if v6 {
			ip := net.ParseIP("2001:db8:1::")
			binary.BigEndian.PutUint16(ip[14:], uint16(src))
			pkt = vIPv6(6, ip, net.ParseIP("2001:db8:18::10"), l4)
		}
		const xdpRedirect = 4
		v, err := p.Run(&ebpf.RunOptions{Data: pkt, DataOut: make([]byte, len(pkt)+256), Context: env.ctx(t, len(pkt))})
		if err != nil {
			t.Fatal(err)
		}
		if v != xdpRedirect {
			t.Fatalf("source %d port %d: verdict %d, want XDP_REDIRECT", src, sport, v)
		}
	}
}

func eachHandshakeFamily(t *testing.T, m *pyebpf.Maps, run func(t *testing.T, v6 bool, m *ebpf.Map)) {
	for _, tc := range []struct {
		name string
		v6   bool
		m    *ebpf.Map
	}{{"v4", false, m.PendingHandshakes}, {"v6", true, m.PendingHandshakesV6}} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := os.Stat("/proc/sys/net/ipv6"); tc.v6 && err != nil {
				t.Skip("kernel without IPv6")
			}
			run(t, tc.v6, tc.m)
		})
	}
}

// scatteredPorts gives each source a port of its own, in random order. The hash
// that picks the sample is a sum of products, so tuples in regular steps are
// picked in regular steps too: with some of its random keys, far more or fewer
// of them than one in N.
var scatteredPorts = rand.New(rand.NewSource(1)).Perm(60000)

func scatteredPort(src int) int { return 1024 + scatteredPorts[src] }

// A sampled SYN and the ACK that completes its handshake must be picked alike.
func TestScrubHandshakeSample(t *testing.T) {
	const sample, tuples = 16, 16000
	m, send := handshakeSender(t, pyebpf.LoaderConfig{HandshakeSample: sample})
	eachHandshakeFamily(t, m, func(t *testing.T, v6 bool, hs *ebpf.Map) {
		for i := range tuples {
			send(t, v6, i, scatteredPort(i), tcpSYN)
		}
		// 1000 expected, standard deviation about 31.
		if n := mapLen(t, hs); n < 800 || n > 1200 {
			t.Errorf("%d of %d handshakes tracked, want about %d", n, tuples, tuples/sample)
		}
		for i := range tuples {
			send(t, v6, i, scatteredPort(i), tcpACK)
		}
		if n := mapLen(t, hs); n != 0 {
			t.Errorf("%d handshakes still pending after every ACK", n)
		}
	})
}

// Quiet sources mostly stay out of the handshake map, a source over the gate is
// tracked at once and on into the next second, and every tracked handshake ends
// with its ACK, also when that comes late.
func TestScrubHandshakeGate(t *testing.T) {
	const minSYNs = 8
	for _, sample := range []uint32{1, 4} {
		t.Run(fmt.Sprintf("sample%d", sample), func(t *testing.T) {
			m, send := handshakeSender(t, pyebpf.LoaderConfig{HandshakeMinSYNs: minSYNs, HandshakeSample: sample, HandshakeMaxAge: 3 * time.Second})
			eachHandshakeFamily(t, m, func(t *testing.T, v6 bool, hs *ebpf.Map) {
				s := int(sample)
				// One SYN each: one in 16 is tracked regardless.
				const quiet = 16000
				for i := range quiet {
					send(t, v6, i, scatteredPort(i), tcpSYN)
				}
				if n, want := mapLen(t, hs), quiet/16/s; n < want*3/4 || n > want*5/4 {
					t.Errorf("sample %d: %d of %d quiet handshakes tracked, want about %d", sample, n, quiet, want)
				}
				for i := range quiet {
					send(t, v6, i, scatteredPort(i), tcpACK)
				}
				if n := mapLen(t, hs); n != 0 {
					t.Errorf("sample %d: %d handshakes of quiet sources pending after every ACK", sample, n)
				}

				// A busy source, over three windows of the gate.
				const busy, perWindow = 40000, 400
				for w := range 3 {
					freshGateWindow(t)
					before := mapLen(t, hs)
					for i := range perWindow {
						send(t, v6, busy, 3000+w*perWindow+i, tcpSYN)
					}
					n := mapLen(t, hs) - before
					switch {
					case sample == 1 && w == 0 && (n < perWindow-minSYNs || n > perWindow):
						t.Errorf("first second: %d of %d handshakes tracked, want at most %d missed", n, perWindow, minSYNs)
					case sample == 1 && w > 0 && n != perWindow:
						t.Errorf("second %d: %d of %d handshakes tracked, want all", w+1, n, perWindow)
					case sample > 1 && (n < perWindow/s/2 || n > perWindow/s*2):
						t.Errorf("sample %d, second %d: %d of %d handshakes tracked", sample, w+1, n, perWindow)
					}
				}
				// The source is quiet again by now; its handshakes must still end.
				freshGateWindow(t)
				freshGateWindow(t)
				for i := range 3 * perWindow {
					send(t, v6, busy, 3000+i, tcpACK)
				}
				if n := mapLen(t, hs); n != 0 {
					t.Errorf("sample %d: %d handshakes pending after late ACKs", sample, n)
				}
			})
		})
	}
}

// Cached routes must expire, and must not answer for packets that the kernel
// would route differently. Needs the ports and routes of
// scripts/scrub_regress.sh.
func TestScrubRouteCache(t *testing.T) {
	env := regressEnv{outside: os.Getenv("YEET_REGRESS_OUTSIDE"), inside: os.Getenv("YEET_REGRESS_INSIDE")}
	if env.outside == "" {
		t.Skip("needs forwarding; run scripts/scrub_regress.sh")
	}
	const xdpPass, xdpRedirect = 2, 4
	l := pyebpf.NewLoader(pyebpf.LoaderConfig{Mode: pyebpf.ModeScrub, Interface: env.outside, InsideIface: env.inside, RouteCache: true})
	if err := l.Load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	t.Cleanup(l.Close)
	if err := l.Attach(); err != nil {
		t.Fatalf("attach: %v", err)
	}
	p := l.Program("xdp_scrub")
	ip := func(t *testing.T, args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	window := func(t *testing.T) uint64 {
		t.Helper()
		now, err := monotonicNowNS()
		if err != nil {
			t.Fatal(err)
		}
		return uint64(now) >> 26
	}
	expire := func(t *testing.T) {
		t.Helper()
		for w := window(t); window(t) == w; {
			time.Sleep(time.Millisecond)
		}
	}
	const oldMAC, newMAC = "02:00:00:00:00:09", "02:00:00:00:00:0a"
	for _, tc := range []struct {
		name, family, nextHop, prefix string
		packet                        func(host byte, tos byte, payload int) []byte
	}{
		{"v4", "-4", "10.98.0.2", "198.18.0.0/16", func(host, tos byte, payload int) []byte {
			pkt := vIPv4(17, net.IPv4(11, 0, 0, 5), net.IPv4(198, 18, 0, host), append(vUDP(), make([]byte, payload)...))
			pkt[15] = tos
			return pkt
		}},
		{"v6", "-6", "2001:db8:98::2", "2001:db8:18::/48", func(host, tos byte, payload int) []byte {
			dst := net.ParseIP("2001:db8:18::")
			dst[15] = host
			pkt := vIPv6(17, net.ParseIP("2001:db8:1::5"), dst, append(vUDP(), make([]byte, payload)...))
			pkt[14], pkt[15] = 0x60|tos>>4, tos<<4
			return pkt
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := os.Stat("/proc/sys/net/ipv6"); tc.name == "v6" && err != nil {
				t.Skip("kernel without IPv6")
			}
			// The cache is per CPU.
			runtime.LockOSThread() // never unlocked: the pinned thread dies with the goroutine
			var set unix.CPUSet
			set.Set(0)
			if err := unix.SchedSetaffinity(0, &set); err != nil {
				t.Fatal(err)
			}
			send := func(pkt []byte) (uint32, string) {
				t.Helper()
				opts := &ebpf.RunOptions{Data: pkt, DataOut: make([]byte, len(pkt)+256), Context: env.ctx(t, len(pkt))}
				v, err := p.Run(opts)
				if err != nil {
					t.Fatal(err)
				}
				return v, net.HardwareAddr(opts.DataOut[:6]).String()
			}
			want := func(what string, pkt []byte, verdict uint32, mac string) {
				t.Helper()
				v, got := send(pkt)
				if v != verdict || (verdict == xdpRedirect && got != mac) {
					t.Errorf("%s: verdict %d to %s, want %d to %s", what, v, got, verdict, mac)
				}
			}
			setMAC := func(mac string) {
				t.Helper()
				ip(t, tc.family, "neigh", "replace", tc.nextHop, "lladdr", mac, "dev", env.inside, "nud", "permanent")
			}
			t.Cleanup(func() { setMAC(oldMAC) })

			// Only counts if all of it happened within one cache window.
			reused := false
			for try := 0; try < 20 && !reused; try++ {
				setMAC(oldMAC)
				expire(t)
				w := window(t)
				want("first packet", tc.packet(10, 0, 0), xdpRedirect, oldMAC)
				setMAC(newMAC)
				v, mac := send(tc.packet(10, 0, 0))
				_, other := send(tc.packet(11, 0, 0))
				if window(t) != w {
					continue
				}
				reused = true
				if v != xdpRedirect || mac != oldMAC {
					t.Errorf("second packet: verdict %d to %s, want the cached %s", v, mac, oldMAC)
				}
				if other != newMAC {
					t.Errorf("other destination went to %s, want %s", other, newMAC)
				}
			}
			if !reused {
				t.Error("never finished within one cache window")
			}
			expire(t)
			want("after the window", tc.packet(10, 0, 0), xdpRedirect, newMAC)

			ip(t, tc.family, "route", "add", "blackhole", tc.prefix, "table", "100")
			t.Cleanup(func() { ip(t, tc.family, "route", "del", "blackhole", tc.prefix, "table", "100") })
			ip(t, tc.family, "rule", "add", "tos", "0x10", "lookup", "100")
			t.Cleanup(func() { ip(t, tc.family, "rule", "del", "tos", "0x10", "lookup", "100") })
			for range 3 {
				want("small packet", tc.packet(10, 0, 0), xdpRedirect, newMAC)
				want("packet over the MTU", tc.packet(10, 0, 1500), xdpPass, "")
				want("packet with another route for its TOS", tc.packet(10, 0x10, 0), xdpPass, "")
			}
		})
	}
}
