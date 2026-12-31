//go:build linux && e2e_ebpf

// Regression checks of xdp_scrub against another commit, driven by
// scripts/scrub_regress.sh. The script copies this file into a checkout of the
// base commit and runs it on both sides, so it may only use APIs both have.
//
//   - TestScrubRegressTrace writes the verdict and the resulting frame of every
//     packet of a fixed pseudo-random corpus; the script diffs the two files.
//   - TestScrubRegressSpeed writes the time per packet of typical and hostile
//     traffic; the script compares the two sides.
package collector

import (
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"io"
	"math"
	"math/rand"
	"net"
	"os"
	"reflect"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	apiv1 "PacketYeeter/api/proto/v1"
	pyebpf "PacketYeeter/pkg/collector/ebpf"

	"github.com/cilium/ebpf"
	"github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// xdpCtx mirrors struct xdp_md, to run packets as if received on a port.
type xdpCtx struct{ Data, DataEnd, DataMeta, IngressIfindex, RxQueueIndex, EgressIfindex uint32 }

type regressEnv struct {
	outside, inside string
	out             io.Writer
}

func regressSetup(t *testing.T, outVar string) regressEnv {
	t.Helper()
	path := os.Getenv(outVar)
	if path == "" {
		t.Skipf("%s not set; run scripts/scrub_regress.sh", outVar)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.Close(); err != nil {
			t.Error(err)
		}
	})
	return regressEnv{outside: os.Getenv("YEET_REGRESS_OUTSIDE"), inside: os.Getenv("YEET_REGRESS_INSIDE"), out: f}
}

func (e regressEnv) load(t *testing.T, cookies bool, connections uint32) *pyebpf.Loader {
	t.Helper()
	cfg := pyebpf.LoaderConfig{
		Mode: pyebpf.ModeScrub, Interface: e.outside, InsideIface: e.inside,
		Fingerprints: true, SynCookies: cookies, Connections: connections, ConnectionFloodPPS: pyebpf.DefaultConnectionFloodPPS,
	}
	// By name, because the base commit may not have the fields.
	if os.Getenv("YEET_REGRESS_SAMPLING") != "" {
		for name, v := range map[string]any{"HandshakeMinSYNs": uint32(24), "HandshakeMaxAge": 4 * time.Second, "FingerprintDropSample": uint32(16), "ConnectionCountSample": uint32(16)} {
			if f := reflect.ValueOf(&cfg).Elem().FieldByName(name); f.IsValid() {
				f.Set(reflect.ValueOf(v))
			}
		}
	}
	if os.Getenv("YEET_REGRESS_EXACT_TOTALS") != "" {
		if f := reflect.ValueOf(&cfg).Elem().FieldByName("FingerprintExactTotals"); f.IsValid() {
			f.SetBool(true)
		}
	}
	if os.Getenv("YEET_REGRESS_ROUTE_CACHE") != "" {
		f := reflect.ValueOf(&cfg).Elem().FieldByName("RouteCache")
		if !f.IsValid() {
			t.Fatal("this build has no route cache")
		}
		f.SetBool(true)
	}
	l := pyebpf.NewLoader(cfg)
	if err := l.Load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	t.Cleanup(l.Close)
	m := l.GetMaps()
	// Per-source limits depend on timing; they have their own tests.
	for _, key := range []uint32{0, 2} {
		if err := m.ConfigMap.Put(key, uint32(math.MaxUint32)); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.SetFingerprintGeneration(1); err != nil {
		t.Fatal(err)
	}
	if err := m.SyncLocalAddrs([]net.IP{net.IPv4(10, 99, 0, 1), net.ParseIP("2001:db8:99::1")}); err != nil {
		t.Fatal(err)
	}
	if err := l.Attach(); err != nil {
		t.Fatalf("attach: %v", err)
	}
	return l
}

// ready applies start-up steps the base commit may not have.
func ready(t *testing.T, m *pyebpf.Maps) {
	t.Helper()
	if me, ok := any(m).(interface{ MarkEmptyTables() error }); ok {
		if err := me.MarkEmptyTables(); err != nil {
			t.Fatal(err)
		}
	}
}

func (e regressEnv) ctx(t *testing.T, n int) *xdpCtx {
	t.Helper()
	i, err := net.InterfaceByName(e.outside)
	if err != nil {
		t.Fatal(err)
	}
	return &xdpCtx{DataEnd: uint32(n), IngressIfindex: uint32(i.Index)}
}

func mustCIDR(t *testing.T, s string) *net.IPNet {
	t.Helper()
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

var (
	regressSrc4 = []string{
		"11.1.0.1", "11.1.0.2", "11.1.0.3", "11.1.0.200", "11.9.0.1", // clean
		"11.2.0.1", "11.2.0.2", // blocked
		"11.3.0.1", "11.3.0.2", // policy block, the second also blocked
		"11.4.0.1", "11.4.0.2", // policy monitor, the second also blocked
		"11.5.0.1", "11.5.0.2", // allowlisted, the second also blocked
		"0.0.0.0", "255.255.255.255",
	}
	regressSrc6 = []string{
		"2001:db8:1::1", "2001:db8:1::2", "2001:db8:1:1::3",
		"2001:db8:2::1", "2001:db8:3::1", "2001:db8:3::2", "2001:db8:4::1", "2001:db8:4::2", "2001:db8:5::1", "2001:db8:5::2", "::",
	}
	regressDst4 = []string{
		"198.18.0.10", "198.18.0.10", "198.18.0.11", "198.18.1.1", // forwarded
		"10.99.0.1", "203.0.113.1", "224.0.0.5", // own address, unrouted, multicast
	}
	regressDst6 = []string{"2001:db8:18::10", "2001:db8:18::10", "2001:db8:18:1::1", "2001:db8:99::1", "2001:db8:ffff::1", "ff02::1"}
)

func seedRegressSources(t *testing.T, m *pyebpf.Maps) {
	t.Helper()
	for _, s := range []string{"11.2.0.1", "11.2.0.2", "11.3.0.2", "11.4.0.2", "11.5.0.2", "2001:db8:2::1", "2001:db8:3::2", "2001:db8:4::2", "2001:db8:5::2"} {
		if err := m.BlockIP(net.ParseIP(s), "regress", logrus.Fields{}); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.SetPolicies([]pyebpf.PolicyRule{
		{Net: mustCIDR(t, "11.3.0.0/24"), Action: pyebpf.PolicyBlock},
		{Net: mustCIDR(t, "11.4.0.0/24"), Action: pyebpf.PolicyMonitor},
		{Net: mustCIDR(t, "2001:db8:3::/48"), Action: pyebpf.PolicyBlock},
		{Net: mustCIDR(t, "2001:db8:4::/48"), Action: pyebpf.PolicyMonitor},
	}); err != nil {
		t.Fatal(err)
	}
	if err := m.SyncAllowlist([]*net.IPNet{mustCIDR(t, "11.5.0.0/24"), mustCIDR(t, "2001:db8:5::/48")}); err != nil {
		t.Fatal(err)
	}
}

func regressRules(r *rand.Rand, n int) []*apiv1.Rule {
	ports := func() []*apiv1.PortRange {
		var out []*apiv1.PortRange
		for range r.Intn(4) {
			a := uint32(pick(r, ruleTestPorts))
			out = append(out, &apiv1.PortRange{From: a, To: min(a+uint32(r.Intn(3)*500), 65535)})
		}
		return out
	}
	var rules []*apiv1.Rule
	for i := range n {
		v6 := r.Intn(3) == 0
		pr := &apiv1.Rule{
			Id: fmt.Sprintf("r%d", i), Priority: uint32(r.Intn(8)), ExpiresAt: timestamppb.New(time.Now().Add(time.Hour)),
			Action: pick(r, []apiv1.RuleAction{apiv1.RuleAction_RULE_ACTION_DROP, apiv1.RuleAction_RULE_ACTION_DROP, apiv1.RuleAction_RULE_ACTION_PASS, apiv1.RuleAction_RULE_ACTION_RATE_LIMIT}),
		}
		if pr.Action == apiv1.RuleAction_RULE_ACTION_RATE_LIMIT {
			pr.RatePps = 1 << 30 // never reached: verdicts must not depend on timing
		}
		srcs := regressSrc4
		pr.DstPrefix = pick(r, []string{"198.18.0.10/32", "198.18.0.0/24", "198.18.0.0/16"})
		if v6 {
			srcs = regressSrc6
			pr.DstPrefix = pick(r, []string{"2001:db8:18::10/128", "2001:db8:18::/48"})
		}
		pr.Protocols = pick(r, [][]uint32{nil, {6}, {17}, {17}, {6, 17}, {1}, {58}})
		if len(pr.Protocols) == 0 || pr.Protocols[0] == 6 || pr.Protocols[0] == 17 {
			pr.SrcPorts, pr.DstPorts = ports(), ports()
		}
		if r.Intn(5) == 0 {
			frag := r.Intn(2) == 0
			pr.Fragment = &frag
		}
		if r.Intn(2) == 0 {
			for range 1 + r.Intn(5) {
				ip := net.ParseIP(pick(r, srcs))
				bits := 32
				if v6 {
					bits = 128
				}
				pr.SrcPrefixes = append(pr.SrcPrefixes, fmt.Sprintf("%s/%d", ip, bits-r.Intn(2)*8))
			}
		}
		rules = append(rules, pr)
	}
	return rules
}

// countRules has a counting rule for every prefix of regressRules, before most of
// its rules.
func countRules() []*apiv1.Rule {
	var rules []*apiv1.Rule
	for _, dst := range []string{"198.18.0.10/32", "198.18.0.0/24", "198.18.0.0/16", "2001:db8:18::10/128", "2001:db8:18::/48"} {
		rules = append(rules, &apiv1.Rule{
			Id: "count " + dst, Priority: 1, DstPrefix: dst, Protocols: []uint32{6}, ExpiresAt: timestamppb.New(time.Now().Add(time.Hour)),
			Action: apiv1.RuleAction_RULE_ACTION_COUNT_UNESTABLISHED,
		})
	}
	return rules
}

// regressPacket builds one frame, valid or not. Every random draw happens on
// both sides in the same order.
func regressPacket(r *rand.Rand) []byte {
	v6 := r.Intn(3) == 0
	proto := pick(r, []byte{6, 6, 17, 17, 17, 1, 47})
	sport, dport := pick(r, ruleTestPorts), pick(r, ruleTestPorts)
	payload := make([]byte, r.Intn(200))
	var l4 []byte
	switch proto {
	case 6:
		l4 = make([]byte, 20)
		binary.BigEndian.PutUint16(l4, sport)
		binary.BigEndian.PutUint16(l4[2:], dport)
		l4[12] = 5 << 4
		l4[13] = pick(r, []byte{tcpSYN, tcpSYN, tcpACK, tcpACK, tcpACK | tcpPSH, tcpRST, tcpFIN | tcpACK, 0, tcpSYN | tcpFIN, tcpFIN | tcpPSH | tcpURG})
	case 17:
		l4 = make([]byte, 8)
		binary.BigEndian.PutUint16(l4, sport)
		binary.BigEndian.PutUint16(l4[2:], dport)
		binary.BigEndian.PutUint16(l4[4:], uint16(8+len(payload)))
	case 1:
		l4 = []byte{8, 0, 0, 0, 0, 1, 0, 1}
	}
	l4 = append(l4, payload...)

	var frame []byte
	if v6 {
		next := proto
		if proto == 1 {
			next = 58
			l4[0] = pick(r, []byte{128, 135})
		}
		switch r.Intn(8) {
		case 0: // hop-by-hop
			l4 = append([]byte{next, 0, 1, 4, 0, 0, 0, 0}, l4...)
			next = 0
		case 1: // fragment, first or later
			l4 = append([]byte{next, 0, 0, pick(r, []byte{1, 0x11}), 0, 0, 0, 1}, l4...)
			next = 44
		}
		frame = vIPv6(next, net.ParseIP(pick(r, regressSrc6)), net.ParseIP(pick(r, regressDst6)), l4)
		if r.Intn(20) == 0 {
			frame[14+7] = 1
		}
	} else {
		frag := pick(r, []uint16{0, 0, 0, 0, 0, 0, 0x2000, 0x0010})
		frame = vIPv4Frag(proto, net.ParseIP(pick(r, regressSrc4)), net.ParseIP(pick(r, regressDst4)), frag, l4)
		if r.Intn(20) == 0 {
			frame[14+8] = 1
		}
	}
	switch r.Intn(40) {
	case 0: // cut inside the headers, but not below the 14-byte minimum
		frame = frame[:min(14+r.Intn(45), len(frame))]
	case 1: // VLAN tag
		frame = slices.Concat(frame[:12], []byte{0x81, 0, 0, 5}, frame[12:])
	}
	return frame
}

func TestScrubRegressTrace(t *testing.T) {
	env := regressSetup(t, "YEET_REGRESS_TRACE")
	const packets = 40000
	for _, c := range []struct {
		name                        string
		sources, rules, monitor, sc bool
		count                       bool // connections are tracked and ACKs counted
	}{
		{name: "bare"},
		{name: "sources", sources: true},
		{name: "rules", rules: true},
		{name: "sources+rules", sources: true, rules: true},
		{name: "sources+rules+monitor", sources: true, rules: true, monitor: true},
		{name: "sources+rules+cookies", sources: true, rules: true, sc: true},
		{name: "sources+rules+cookies+count", sources: true, rules: true, sc: true, count: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			connections := uint32(0)
			if c.count {
				connections = 65536
			}
			l := env.load(t, c.sc, connections)
			m := l.GetMaps()
			prog := l.Program("xdp_scrub")
			if c.sources {
				seedRegressSources(t, m)
			}
			if err := m.SetMonitorMode(c.monitor); err != nil {
				t.Fatal(err)
			}
			if c.sc {
				if err := m.SetSynCookies(pyebpf.SynCookieConfig{Mode: pyebpf.SynCookiesOn, Style: pyebpf.SynCookieStyleOOS, SynPPS: 1, TTL: time.Hour}); err != nil {
					t.Fatal(err)
				}
			}
			ready(t, m)
			e := newRuleEngine(m)
			e.conns = c.count
			r := rand.New(rand.NewSource(7))
			verdicts := map[uint32]int{}
			for i := range packets {
				if c.rules && i%4000 == 0 {
					rules := regressRules(r, 5+r.Intn(20))
					if c.count {
						rules = append(rules, countRules()...)
					}
					if _, err := e.Apply(&apiv1.RuleSetDelta{Replace: true, Upsert: rules}, time.Now()); err != nil {
						t.Fatal(err)
					}
				}
				pkt := regressPacket(r)
				if len(pkt) < 14 {
					continue
				}
				out := make([]byte, len(pkt)+256)
				opts := &ebpf.RunOptions{Data: pkt, DataOut: out, Context: env.ctx(t, len(pkt))}
				ret, err := prog.Run(opts)
				if err != nil {
					t.Fatalf("packet %d: %v", i, err)
				}
				verdicts[ret]++
				h := fnv.New32a()
				// Replies carry a cookie made from a per-boot secret and the time.
				if ret != 3 {
					_, _ = h.Write(opts.DataOut)
				}
				fmt.Fprintf(env.out, "%s %d verdict=%d frame=%08x in=%x\n", c.name, i, ret, h.Sum32(), pkt[:min(len(pkt), 74)])
			}
			t.Logf("verdicts %v", verdicts)
			st, err := m.ReadScrubStats()
			if err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(env.out, "%s stats %+v\n", c.name, st)
			if c.count {
				cs, err := m.ReadConnectionStats()
				if err != nil {
					t.Fatal(err)
				}
				if cs[0][2] == 0 || cs[1][2] == 0 {
					t.Fatalf("no packets counted: %v", cs)
				}
			}
			for _, hm := range []*ebpf.Map{m.PendingHandshakes, m.PendingHandshakesV6, m.BadFlags, m.BadFlagsV6} {
				n := 0
				for key, err := hm.NextKeyBytes(nil); key != nil || err != nil; key, err = hm.NextKeyBytes(key) {
					if err != nil {
						t.Fatal(err)
					}
					n++
				}
				fmt.Fprintf(env.out, "%s entries of map %s: %d\n", c.name, hm.String()[:10], n)
			}
			fps, err := m.DrainFingerprints(1)
			if err != nil {
				t.Fatal(err)
			}
			var pk, by, dropped uint64
			for _, fp := range fps {
				pk, by = pk+fp.Packets, by+fp.Bytes
				if fp.Key.Dropped != 0 {
					dropped += fp.Packets
				}
			}
			fmt.Fprintf(env.out, "%s fingerprints buckets=%d packets=%d bytes=%d dropped=%d\n", c.name, len(fps), pk, by, dropped)
		})
	}
}

type speedCase struct {
	name             string
	cpus             int
	srcMask, dstMask uint32
	portMask         uint32
	pkt              []byte
	warm             int // packets before measuring, to fill LRU maps
	control          bool
	connections      uint32 // tracked, and the packets get random ports and sequence numbers
	cookies          bool   // challenge every SYN of pkt
	seed             func(t *testing.T, m *pyebpf.Maps)
}

func speedRules(t *testing.T, m *pyebpf.Maps, edit func(i uint32, r *apiv1.Rule), n int) {
	t.Helper()
	var rules []*apiv1.Rule
	for i := range uint32(n) {
		r := &apiv1.Rule{
			Id: fmt.Sprintf("s%d", i), DstPrefix: "198.18.0.0/16", Protocols: []uint32{17}, Priority: i,
			Action: apiv1.RuleAction_RULE_ACTION_DROP, ExpiresAt: timestamppb.New(time.Now().Add(time.Hour)),
		}
		edit(i, r)
		rules = append(rules, r)
	}
	e := newRuleEngine(m)
	e.conns = true
	if _, err := e.Apply(&apiv1.RuleSetDelta{Replace: true, Upsert: rules}, time.Now()); err != nil {
		t.Fatal(err)
	}
}

func speedCases() []speedCase {
	src, dst := net.IPv4(11, 0, 0, 5), net.IPv4(198, 18, 0, 10)
	udp := vIPv4(17, src, dst, vUDP())
	tcp := func(flags byte) []byte { return vIPv4(6, src, dst, vTCP(4000, flags)) }
	block := func(ips ...string) func(*testing.T, *pyebpf.Maps) {
		return func(t *testing.T, m *pyebpf.Maps) {
			for _, ip := range ips {
				if err := m.BlockIP(net.ParseIP(ip), "regress", logrus.Fields{}); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	missPort := func(i uint32, r *apiv1.Rule) { r.DstPorts = []*apiv1.PortRange{{From: 1000 + i, To: 1000 + i}} }
	missSource := func(_ uint32, r *apiv1.Rule) {
		r.SrcPorts = []*apiv1.PortRange{{From: 1, To: 1}, {From: 3, To: 3}, {From: 5, To: 5}, {From: 7, To: 7}, {From: 1024, To: 65535}}
		r.DstPorts = []*apiv1.PortRange{{From: 1, To: 900}, {From: 1000, To: 1000}, {From: 1002, To: 1002}, {From: 1004, To: 1004}}
		for _, last := range []int{0, 1, 3, 4, 7, 8, 9, 10} {
			r.SrcPrefixes = append(r.SrcPrefixes, fmt.Sprintf("11.0.0.%d/32", last))
		}
	}
	const pool, dsts, flood = 0xffff, 0xf, 0xffffff
	// Forwarding, counting and dropping the same ACK flood: what COUNT_UNESTABLISHED costs.
	acks := func(name string, action apiv1.RuleAction) speedCase {
		c := speedCase{name: name, cpus: 4, srcMask: flood, pkt: tcp(tcpACK), connections: 262144}
		if action != 0 {
			c.seed = func(t *testing.T, m *pyebpf.Maps) {
				speedRules(t, m, func(_ uint32, r *apiv1.Rule) { r.Protocols, r.Action = []uint32{6}, action }, 1)
			}
		}
		return c
	}
	return []speedCase{
		{name: "control", cpus: 1, srcMask: pool, dstMask: dsts, pkt: udp, control: true},
		{name: "clean-udp", cpus: 1, srcMask: pool, dstMask: dsts, pkt: udp},
		{name: "clean-udp-blocklist", cpus: 1, srcMask: pool, dstMask: dsts, pkt: udp, seed: block("12.0.0.1")},
		{name: "clean-tcp-ack", cpus: 1, srcMask: pool, dstMask: dsts, pkt: tcp(tcpACK)},
		{name: "udp-flood", cpus: 4, srcMask: flood, pkt: udp, warm: 3500000},
		// More pairs of source network and destination than the fingerprint map holds;
		// random ports also fill the next one.
		{name: "udp-flood-64-dsts", cpus: 4, srcMask: flood, dstMask: 0x3f, pkt: udp, warm: 3500000},
		{name: "udp-flood-64-dsts-ports", cpus: 4, srcMask: flood, dstMask: 0x3f, portMask: 0xffff, pkt: udp, warm: 3500000},
		{name: "syn-flood", cpus: 4, srcMask: flood, pkt: tcp(tcpSYN), warm: 800000},
		{name: "control-syn-flood-cookies", cpus: 4, srcMask: flood, pkt: tcp(tcpSYN), control: true, cookies: true},
		{name: "syn-flood-cookies", cpus: 4, srcMask: flood, pkt: tcp(tcpSYN), warm: 800000, cookies: true, seed: verifySources},
		{name: "32-rules-miss-port", cpus: 1, srcMask: pool, pkt: udp, seed: func(t *testing.T, m *pyebpf.Maps) { speedRules(t, m, missPort, 32) }},
		{name: "32-rules-miss-source", cpus: 1, pkt: udp, seed: func(t *testing.T, m *pyebpf.Maps) { speedRules(t, m, missSource, 32) }},
		{name: "rule-drop-flood", cpus: 1, srcMask: flood, pkt: udp, seed: func(t *testing.T, m *pyebpf.Maps) {
			block("12.0.0.1")(t, m)
			speedRules(t, m, func(uint32, *apiv1.Rule) {}, 1)
		}},
		{name: "4096-host-rules", cpus: 1, srcMask: pool, dstMask: 0xfff, pkt: udp, seed: func(t *testing.T, m *pyebpf.Maps) {
			speedRules(t, m, func(i uint32, r *apiv1.Rule) {
				r.DstPrefix = fmt.Sprintf("198.18.%d.%d/32", i>>8, i&255)
				r.DstPorts = []*apiv1.PortRange{{From: 9, To: 9}}
			}, 4096)
		}},
		{name: "blocked-32-rules", cpus: 1, pkt: udp, seed: func(t *testing.T, m *pyebpf.Maps) {
			block("11.0.0.5")(t, m)
			speedRules(t, m, missSource, 32)
		}},
		acks("ack-flood-no-rule", 0),
		acks("ack-flood-count", apiv1.RuleAction_RULE_ACTION_COUNT_UNESTABLISHED),
		acks("ack-flood-drop", apiv1.RuleAction_RULE_ACTION_DROP_UNESTABLISHED),
	}
}

// verifySources fills the table of verified sources with clients that are not
// part of the flood. It writes the table only, so their bits in syncookie_seen
// (2.4% of all) stay clear.
func verifySources(t *testing.T, m *pyebpf.Maps) {
	t.Helper()
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		t.Fatal(err)
	}
	keys, times := make([][4]byte, 100000), make([]uint64, 100000)
	for i := range keys {
		binary.BigEndian.PutUint32(keys[i][:], 12<<24|uint32(i))
		times[i] = uint64(ts.Nano())
	}
	if _, err := m.SynCookieVerifiedV4.BatchUpdate(keys, times, nil); err != nil {
		t.Fatal(err)
	}
}

func TestScrubRegressSpeed(t *testing.T) {
	env := regressSetup(t, "YEET_REGRESS_SPEED")
	const packets, rounds = 400000, 5
	for _, c := range speedCases() {
		t.Run(c.name, func(t *testing.T) {
			l := env.load(t, c.cookies, c.connections)
			m := l.GetMaps()
			synLen := uint32(0)
			if c.cookies {
				synLen = uint32(len(c.pkt))
				if err := m.SetSynCookies(pyebpf.SynCookieConfig{Mode: pyebpf.SynCookiesOn, Style: pyebpf.SynCookieStyleOOS, SynPPS: 1, TTL: time.Hour}); err != nil {
					t.Fatal(err)
				}
			}
			if err := newRuleEngineReset(m); err != nil {
				t.Fatal(err)
			}
			if c.seed != nil {
				c.seed(t, m)
			}
			ready(t, m)

			spec, err := ebpf.LoadCollectionSpec(os.Getenv("YEET_REGRESS_PKTGEN"))
			if err != nil {
				t.Fatal(err)
			}
			noCall, randomTCP := uint32(0), min(c.connections, 1)
			if c.control {
				noCall = 1
			}
			for name, v := range map[string]uint32{"src_base": 11 << 24, "src_mask": c.srcMask, "dst_base": 0xc6120000, "dst_mask": c.dstMask, "port_mask": c.portMask, "no_call": noCall, "random_tcp": randomTCP, "syn_len": synLen} {
				if err := spec.Variables[name].Set(v); err != nil {
					t.Fatal(err)
				}
			}
			gen, err := ebpf.NewCollection(spec)
			if err != nil {
				t.Fatal(err)
			}
			defer gen.Close()
			if err := gen.Maps["target"].Put(uint32(0), l.Program("xdp_scrub")); err != nil {
				t.Fatal(err)
			}

			cpus := min(c.cpus, runtime.NumCPU())
			run := func(n int) float64 { return env.timePackets(t, gen.Programs["pktgen"], c.pkt, cpus, n) }
			run(max(c.warm/cpus, packets/4))
			best := math.Inf(1)
			for range rounds {
				best = min(best, run(packets/cpus))
			}
			if c.cookies && !c.control {
				st, err := m.ReadSynCookieStats()
				if err != nil {
					t.Fatal(err)
				}
				want := uint64((max(c.warm/cpus, packets/4) + rounds*(packets/cpus)) * cpus)
				if got := st[0][slices.Index(pyebpf.SynCookieEventNames, "challenge")]; got < want {
					t.Fatalf("%d of %d SYNs challenged", got, want)
				}
			}
			fmt.Fprintf(env.out, "%s %.1f\n", c.name, best)
			t.Logf("%.1f ns/packet on %d CPU(s)", best, cpus)
		})
	}
}

// newRuleEngineReset installs empty rule tries, as the analyzer's first
// (empty) rule set does.
func newRuleEngineReset(m *pyebpf.Maps) error {
	_, err := newRuleEngine(m).Apply(&apiv1.RuleSetDelta{Replace: true}, time.Now())
	return err
}

// timePackets returns the mean time per packet and CPU of n packets on each of
// the first cpus CPUs.
func (e regressEnv) timePackets(t *testing.T, p *ebpf.Program, pkt []byte, cpus, n int) float64 {
	t.Helper()
	ns := make([]float64, cpus)
	errs := make([]error, cpus)
	var wg sync.WaitGroup
	for cpu := range cpus {
		opts := &ebpf.RunOptions{Data: pkt, DataOut: make([]byte, len(pkt)+256), Repeat: uint32(n), Context: e.ctx(t, len(pkt))}
		wg.Go(func() {
			runtime.LockOSThread() // never unlocked: the pinned thread dies with the goroutine
			var set unix.CPUSet
			set.Set(cpu)
			if errs[cpu] = unix.SchedSetaffinity(0, &set); errs[cpu] != nil {
				return
			}
			start := time.Now()
			ret, err := p.Run(opts)
			ns[cpu] = float64(time.Since(start).Nanoseconds()) / float64(n)
			if err == nil && ret == 0 {
				err = fmt.Errorf("verdict XDP_ABORTED: tail call failed")
			}
			errs[cpu] = err
		})
	}
	wg.Wait()
	sum := 0.0
	for cpu := range cpus {
		if errs[cpu] != nil {
			t.Fatalf("CPU %d: %v", cpu, errs[cpu])
		}
		sum += ns[cpu]
	}
	return sum / float64(cpus)
}
