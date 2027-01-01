//go:build linux && e2e_ebpf

// Runs xdp_scrub through BPF_PROG_TEST_RUN to check which TCP packets the
// UNESTABLISHED rules drop. Requires root and `make bpf`:
//
//	sudo -E go test -tags e2e_ebpf -run TestScrubConnections -v ./pkg/collector/
package collector

import (
	"math"
	"math/rand"
	"net"
	"net/netip"
	"testing"
	"time"

	cebpf "github.com/cilium/ebpf"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "PacketYeeter/api/proto/v1"
	"PacketYeeter/pkg/collector/ebpf"
)

func loadConnScrub(t *testing.T, synCookies bool, dst string, actions ...apiv1.RuleAction) (*ebpf.Maps, *cebpf.Program) {
	t.Helper()
	return loadConnScrubConfig(t, ebpf.LoaderConfig{SynCookies: synCookies}, dst, actions...)
}

func loadConnScrubConfig(t *testing.T, cfg ebpf.LoaderConfig, dst string, actions ...apiv1.RuleAction) (*ebpf.Maps, *cebpf.Program) {
	t.Helper()
	requireRoot(t)
	cfg.Mode, cfg.Connections = ebpf.ModeScrub, 65536
	l := ebpf.NewLoader(cfg)
	if err := l.Load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	t.Cleanup(l.Close)
	e := newRuleEngine(l.GetMaps())
	e.conns = true
	var rules []*apiv1.Rule
	for _, a := range actions {
		rules = append(rules, &apiv1.Rule{
			Id: a.String(), DstPrefix: dst, Protocols: []uint32{6}, Action: a,
			ExpiresAt: timestamppb.New(time.Now().Add(time.Hour)),
		})
	}
	if _, err := e.Apply(&apiv1.RuleSetDelta{Upsert: rules}, time.Now()); err != nil {
		t.Fatalf("apply: %v", err)
	}
	return l.GetMaps(), l.Program("xdp_scrub")
}

type connFamily struct {
	name     string
	idx      int
	src, dst netip.Addr
	prefix   string
	other    netip.Addr // not covered by the rule
}

var connFamilies = []connFamily{
	{"ipv4", 0, netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("198.51.100.10"), "198.51.100.10/32", netip.MustParseAddr("198.51.100.11")},
	{"ipv6", 1, netip.MustParseAddr("2001:db8:1::10"), netip.MustParseAddr("2001:db8:5::10"), "2001:db8:5::10/128", netip.MustParseAddr("2001:db8:5::11")},
}

const (
	dropUnest  = apiv1.RuleAction_RULE_ACTION_DROP_UNESTABLISHED
	countUnest = apiv1.RuleAction_RULE_ACTION_COUNT_UNESTABLISHED
)

func TestScrubConnections(t *testing.T) {
	for _, f := range connFamilies {
		t.Run(f.name, func(t *testing.T) {
			// Both actions at once: judging a packet twice must not take it
			// for its own retransmission.
			m, prog := loadConnScrub(t, false, f.prefix, countUnest, dropUnest)
			seg := func(sport uint16, flags uint8, seq, ack uint32) tcpSeg {
				return tcpSeg{src: f.src, dst: f.dst, sport: sport, dport: 443, flags: flags, seq: seq, ack: ack}
			}
			check := func(what string, s tcpSeg, drop bool) {
				t.Helper()
				if v, _ := run(t, prog, s.frame()); (v == xdpDrop) != drop {
					t.Errorf("%s: verdict %d, want drop=%v", what, v, drop)
				}
			}

			// A new connection never loses a packet, also when its first
			// sequence number wraps.
			for _, isn := range []uint32{1000, math.MaxUint32} {
				p := uint16(1000 + isn%7)
				check("SYN", seg(p, tcpSYN, isn, 0), false)
				check("handshake ACK", seg(p, tcpACK, isn+1, 77), false)
				check("data", seg(p, tcpACK|tcpPSH, isn+1, 77), false)
				check("data far ahead", seg(p, tcpACK, isn+1<<30, 77+1<<30), false)
				check("FIN", seg(p, tcpACK|tcpFIN, isn+1<<30, 77+1<<30), false)
				check("RST", seg(p, tcpRST, isn+1<<30, 0), false)
			}

			// A connection that was open before loses one packet.
			check("first packet of an open connection", seg(2000, tcpACK, 5<<20-1, 9<<20-1), true)
			check("its retransmission", seg(2000, tcpACK, 5<<20-1, 9<<20-1), false)
			check("next packet", seg(2000, tcpACK, 50<<20, 90<<20), false)
			check("first ACK of a download", seg(2001, tcpACK, 7, 1<<20), true)
			check("next ACK of a download", seg(2001, tcpACK, 7, 4<<20), false)
			// The protected host opens a connection; the peer repeats its SYN-ACK.
			check("SYN-ACK", seg(2002, tcpSYN|tcpACK, 70, 80), true)
			check("SYN-ACK again", seg(2002, tcpSYN|tcpACK, 70, 80), false)
			check("data after it", seg(2002, tcpACK, 71, 80), false)

			// Neither a RST nor another sequence number opens a connection.
			check("unknown RST", seg(3000, tcpRST|tcpACK, 1, 1), true)
			check("unknown RST again", seg(3000, tcpRST|tcpACK, 1, 1), true)
			// Nor does it pass for following a SYN, even with matching numbers.
			check("SYN before a RST", seg(3002, tcpSYN, 100, 0), false)
			check("RST after a SYN", seg(3002, tcpRST, 101, 0), true)
			check("RST after a SYN, other number", seg(3002, tcpRST, 1<<30, 0), true)
			check("handshake ACK after the RSTs", seg(3002, tcpACK, 101, 77), false)
			check("same ports", seg(3001, tcpACK, 1<<30, 1<<30), true)
			check("same ports, other numbers", seg(3001, tcpACK, 1<<31, 1<<31), true)

			other := seg(4000, tcpACK, 1, 1)
			other.dst = f.other
			check("target without a rule", other, false)

			// A flood is dropped and does not push out known connections.
			before, err := m.ReadConnectionStats()
			if err != nil {
				t.Fatal(err)
			}
			rng := rand.New(rand.NewSource(1))
			const flood = 50000
			dropped := 0
			for range flood {
				s := seg(uint16(rng.Uint32()), tcpACK, rng.Uint32(), rng.Uint32())
				a := f.src.AsSlice()
				rng.Read(a[2:])
				s.src, _ = netip.AddrFromSlice(a)
				if v, _ := run(t, prog, s.frame()); v == xdpDrop {
					dropped++
				}
			}
			if dropped < flood-5 {
				t.Errorf("%d of %d flood packets dropped", dropped, flood)
			}
			check("known connection after the flood", seg(2000, tcpACK, 51<<20, 91<<20), false)
			after, err := m.ReadConnectionStats()
			if err != nil {
				t.Fatal(err)
			}
			if got := after[f.idx][2] - before[f.idx][2]; got != uint64(dropped) {
				t.Errorf("unestablished counter rose by %d, dropped %d", got, dropped)
			}
			matches, err := m.RuleMatches()
			if err != nil {
				t.Fatal(err)
			}
			if c, d := matches[ebpf.RuleActionCountUnestablished], matches[ebpf.RuleActionDropUnestablished]; c != d || d == 0 {
				t.Errorf("rule matches: %d counted, %d dropped, want the same", c, d)
			}
		})
	}
}

// A SYN that an earlier rule decides still opens its connection.
func TestScrubConnectionsAfterAnotherRule(t *testing.T) {
	for _, f := range connFamilies {
		t.Run(f.name, func(t *testing.T) {
			m, prog := loadConnScrub(t, false, f.prefix, dropUnest)
			e := newRuleEngine(m)
			e.conns = true
			exp := timestamppb.New(time.Now().Add(time.Hour))
			if _, err := e.Apply(&apiv1.RuleSetDelta{Upsert: []*apiv1.Rule{
				{Id: "syn", Priority: 1, DstPrefix: f.prefix, Protocols: []uint32{6}, TcpFlagsMask: tcpSYN | tcpACK, TcpFlagsValue: tcpSYN,
					Action: apiv1.RuleAction_RULE_ACTION_RATE_LIMIT, RatePps: 1000000, ExpiresAt: exp},
				{Id: "acks", Priority: 2, DstPrefix: f.prefix, Protocols: []uint32{6}, Action: dropUnest, ExpiresAt: exp},
			}}, time.Now()); err != nil {
				t.Fatal(err)
			}
			seg := tcpSeg{src: f.src, dst: f.dst, sport: 7000, dport: 443, flags: tcpSYN, seq: 42}
			run(t, prog, seg.frame())
			seg.flags, seg.seq, seg.ack = tcpACK, 43, 9
			if v, _ := run(t, prog, seg.frame()); v == xdpDrop {
				t.Error("handshake ACK dropped")
			}
			seg.sport++
			if v, _ := run(t, prog, seg.frame()); v != xdpDrop {
				t.Errorf("ACK of no connection: verdict %d, want drop", v)
			}
		})
	}
}

func TestScrubConnectionsCountOnly(t *testing.T) {
	for _, f := range connFamilies {
		t.Run(f.name, func(t *testing.T) {
			m, prog := loadConnScrub(t, false, f.prefix, countUnest)
			if err := m.SetFingerprintGeneration(1); err != nil {
				t.Fatal(err)
			}
			for i := range 10 {
				a := f.src.AsSlice()
				a[1] = byte(i)
				src, _ := netip.AddrFromSlice(a)
				s := tcpSeg{src: src, dst: f.dst, sport: 5000, dport: uint16(5000 + i), flags: tcpACK, seq: 1, ack: 1}
				if v, _ := run(t, prog, s.frame()); v == xdpDrop {
					t.Fatalf("packet %d dropped by a counting rule", i)
				}
			}
			st, err := m.ReadConnectionStats()
			if err != nil {
				t.Fatal(err)
			}
			if st[f.idx] != [3]uint64{0, 0, 10} {
				t.Errorf("events %v, want 10 unestablished", st[f.idx])
			}
			// Random sources and ports make one bucket, not ten.
			fps, err := m.DrainFingerprints(1)
			if err != nil {
				t.Fatal(err)
			}
			if len(fps) != 1 || fps[0].Packets != 10 || fps[0].Key.Unestablished != 1 {
				t.Errorf("fingerprints %+v, want one with 10 unestablished packets", fps)
			}
		})
	}
}

// With sampling, only a part of the packets is judged, and the counts and
// fingerprints are scaled up to what was sent.
func TestScrubConnectionsCountSample(t *testing.T) {
	const packets = 60000
	for _, f := range connFamilies {
		for _, tc := range []struct {
			name           string
			fpSample, want uint32 // want: the scale of the fingerprints
			actions        []apiv1.RuleAction
			drops          bool
		}{
			{"count", 1, 16, []apiv1.RuleAction{countUnest}, false},
			{"fingerprints sampled less", 4, 16, []apiv1.RuleAction{countUnest}, false},
			{"fingerprints sampled more", 64, 64, []apiv1.RuleAction{countUnest}, false},
			// One rule that drops needs every packet judged.
			{"count and drop", 1, 1, []apiv1.RuleAction{countUnest, dropUnest}, true},
		} {
			t.Run(f.name+"/"+tc.name, func(t *testing.T) {
				m, prog := loadConnScrubConfig(t, ebpf.LoaderConfig{Fingerprints: true, FingerprintSample: tc.fpSample, ConnectionCountSample: 16}, f.prefix, tc.actions...)
				if err := m.SetFingerprintGeneration(1); err != nil {
					t.Fatal(err)
				}
				rng := rand.New(rand.NewSource(1))
				frameLen := 0
				for range packets {
					a := f.src.AsSlice()
					rng.Read(a[2:])
					src, _ := netip.AddrFromSlice(a)
					frame := tcpSeg{src: src, dst: f.dst, sport: uint16(rng.Uint32()), dport: 443, flags: tcpACK, seq: rng.Uint32(), ack: rng.Uint32()}.frame()
					frameLen = len(frame)
					if v, _ := run(t, prog, frame); (v == xdpDrop) != tc.drops {
						t.Fatalf("verdict %d, want drop=%v", v, tc.drops)
					}
				}
				tolerance := 0.0
				if !tc.drops {
					tolerance = 0.15 // about 5 standard deviations at one in 64
				}
				near := func(what string, got uint64) {
					t.Helper()
					if math.Abs(float64(got)/packets-1) > tolerance {
						t.Errorf("%s: %d, sent %d", what, got, packets)
					}
				}
				st, err := m.ReadConnectionStats()
				if err != nil {
					t.Fatal(err)
				}
				near("unestablished", st[f.idx][2])
				matches, err := m.RuleMatches()
				if err != nil {
					t.Fatal(err)
				}
				if got := matches[ebpf.RuleActionCountUnestablished]; got != st[f.idx][2] {
					t.Errorf("%d rule matches, %d unestablished packets, want the same", got, st[f.idx][2])
				}
				fps, err := m.DrainFingerprints(1)
				if err != nil {
					t.Fatal(err)
				}
				if len(fps) != 1 || fps[0].Key.Unestablished != 1 {
					t.Fatalf("fingerprints %+v, want one of unestablished packets", fps)
				}
				near("fingerprint", fps[0].Packets)
				if fps[0].Sample != tc.want || fps[0].Packets%uint64(tc.want) != 0 || fps[0].Bytes != fps[0].Packets*uint64(frameLen-14) {
					t.Errorf("fingerprint %+v, want counts scaled by %d", fps[0], tc.want)
				}
			})
		}
	}
}

// Sampling must not cost a new connection its next packet when the rule drops
// from then on.
func TestScrubConnectionsCountSampleRemembersSYNs(t *testing.T) {
	for _, f := range connFamilies {
		t.Run(f.name, func(t *testing.T) {
			m, prog := loadConnScrubConfig(t, ebpf.LoaderConfig{Fingerprints: true, ConnectionCountSample: 1024}, f.prefix, countUnest)
			if err := m.SetFingerprintGeneration(1); err != nil {
				t.Fatal(err)
			}
			seg := func(i int, flags uint8, seq uint32) []byte {
				return tcpSeg{src: f.src, dst: f.dst, sport: uint16(10000 + i), dport: 443, flags: flags, seq: seq, ack: 9}.frame()
			}
			const conns = 500
			for i := range conns {
				run(t, prog, seg(i, tcpSYN, 42))
			}
			fps, err := m.DrainFingerprints(1)
			if err != nil {
				t.Fatal(err)
			}
			if len(fps) != 1 || fps[0].Syns != conns {
				t.Errorf("fingerprints %+v, want %d SYNs", fps, conns)
			}
			e := newRuleEngine(m)
			e.conns = true
			if _, err := e.Apply(&apiv1.RuleSetDelta{Replace: true, Upsert: []*apiv1.Rule{{
				Id: "drop", DstPrefix: f.prefix, Protocols: []uint32{6}, Action: dropUnest, ExpiresAt: timestamppb.New(time.Now().Add(time.Hour)),
			}}}, time.Now()); err != nil {
				t.Fatal(err)
			}
			for i := range conns {
				if v, _ := run(t, prog, seg(i, tcpACK, 43)); v == xdpDrop {
					t.Fatalf("connection %d: handshake ACK dropped", i)
				}
			}
		})
	}
}

// The OOS answer to a challenge is a RST of a connection nobody knows; the
// rule must leave it to the cookie check.
func TestScrubConnectionsWithSynCookies(t *testing.T) {
	for _, f := range connFamilies {
		t.Run(f.name, func(t *testing.T) {
			m, prog := loadConnScrub(t, true, f.prefix, dropUnest)
			if err := m.SetSynCookies(ebpf.SynCookieConfig{Mode: ebpf.SynCookiesOn, TTL: time.Minute}); err != nil {
				t.Fatal(err)
			}
			syn := tcpSeg{src: f.src, dst: f.dst, sport: 6000, dport: 443, flags: tcpSYN, seq: 42, options: synOptions}
			_, ack, _ := runTX(t, prog, syn)
			rst := tcpSeg{src: f.src, dst: f.dst, sport: 6000, dport: 443, flags: tcpRST, seq: ack}
			run(t, prog, rst.frame())
			if v, _ := run(t, prog, syn.frame()); v == xdpDrop || v == xdpTX {
				t.Fatalf("SYN after the answer: verdict %d, want it forwarded", v)
			}
			first := tcpSeg{src: f.src, dst: f.dst, sport: 6000, dport: 443, flags: tcpACK, seq: 43, ack: 9}
			if v, _ := run(t, prog, first.frame()); v == xdpDrop {
				t.Fatal("handshake ACK dropped")
			}
		})
	}
}

// A RST after a SYN is only left to the cookie check while one is awaited.
func TestScrubConnectionsRSTNeedsChallenge(t *testing.T) {
	for _, f := range connFamilies {
		t.Run(f.name, func(t *testing.T) {
			m, prog := loadConnScrub(t, true, f.prefix, dropUnest)
			seg := func(sport uint16, flags uint8, seq uint32) tcpSeg {
				return tcpSeg{src: f.src, dst: f.dst, sport: sport, dport: 443, flags: flags, seq: seq, options: synOptions}
			}
			set := func(cfg ebpf.SynCookieConfig) {
				t.Helper()
				cfg.TTL = time.Minute
				if err := m.SetSynCookies(cfg); err != nil {
					t.Fatal(err)
				}
			}
			wantRST := func(what string, sport uint16, drop bool) {
				t.Helper()
				rst := seg(sport, tcpRST, 1<<30)
				rst.options = nil
				if v, _ := run(t, prog, rst.frame()); (v == xdpDrop) != drop {
					t.Errorf("%s: verdict %d, want drop=%v", what, v, drop)
				}
			}

			// One SYN is far below the rate that starts challenges.
			set(ebpf.SynCookieConfig{Mode: ebpf.SynCookiesAuto, SynPPS: 1000000})
			if v, _ := run(t, prog, seg(6100, tcpSYN, 42).frame()); v == xdpDrop || v == xdpTX {
				t.Fatalf("SYN: verdict %d, want it forwarded", v)
			}
			wantRST("auto, no challenge active", 6100, true)

			// A client answers this style with an ACK, never with a RST.
			set(ebpf.SynCookieConfig{Mode: ebpf.SynCookiesOn, Style: ebpf.SynCookieStyleReset})
			runTX(t, prog, seg(6101, tcpSYN, 42))
			wantRST("reset style", 6101, true)

			// The cookie check forwards a wrong cookie, as without the rule.
			set(ebpf.SynCookieConfig{Mode: ebpf.SynCookiesOn})
			_, ack, _ := runTX(t, prog, seg(6102, tcpSYN, 42))
			wantRST("wrong cookie", 6102, false)
			if st := scEvents(t, m, f.idx == 1); st["invalid"] != 1 {
				t.Errorf("events %v, want 1 invalid", st)
			}
			wantRST("no SYN before", 6103, true)

			answer := seg(6102, tcpRST, ack)
			answer.options = nil
			run(t, prog, answer.frame())
			if st := scEvents(t, m, f.idx == 1); st["valid"] != 1 {
				t.Errorf("events %v, want 1 valid", st)
			}
			wantRST("source verified", 6102, true)
		})
	}
}

// Only a RST that the cookie check really gets may pass the rule unjudged.
func TestScrubConnectionsRSTSkipsCookieCheck(t *testing.T) {
	for _, f := range connFamilies {
		t.Run(f.name, func(t *testing.T) {
			m, prog := loadConnScrub(t, true, f.prefix, dropUnest)
			if err := m.SetSynCookies(ebpf.SynCookieConfig{Mode: ebpf.SynCookiesOn, TTL: time.Minute}); err != nil {
				t.Fatal(err)
			}
			challenge := func(sport uint16) tcpSeg {
				t.Helper()
				syn := tcpSeg{src: f.src, dst: f.dst, sport: sport, dport: 443, flags: tcpSYN, seq: 42, options: synOptions}
				_, ack, _ := runTX(t, prog, syn)
				return tcpSeg{src: f.src, dst: f.dst, sport: sport, dport: 443, flags: tcpRST, seq: ack + 1}
			}
			wantDrop := func(what string, frame []byte) {
				t.Helper()
				if v, _ := run(t, prog, frame); v != xdpDrop {
					t.Errorf("%s: verdict %d, want drop", what, v)
				}
			}

			s := challenge(6200)
			for _, flags := range []uint8{tcpSYN | tcpRST, tcpSYN | tcpRST | tcpACK} {
				s.flags = flags
				wantDrop("SYN+RST", s.frame())
			}

			s = challenge(6201)
			if f.src.Is4() {
				s.ipOptions = []byte{1, 1, 1, 0}
			} else {
				s.destOpts = true
			}
			wantDrop("RST with extra headers", s.frame())
			if f.src.Is4() {
				frag := challenge(6202).frame()
				frag[14+6] = 0x20 // more fragments
				wantDrop("first fragment", frag)
			}
			if st := scEvents(t, m, f.idx == 1); st["invalid"] != 0 || st["valid"] != 0 {
				t.Errorf("events %v, want no cookie checked", st)
			}

			// Nothing is challenged in monitor mode, so this counts as a drop.
			s = challenge(6203)
			if err := m.SetMonitorMode(true); err != nil {
				t.Fatal(err)
			}
			before, err := m.ReadConnectionStats()
			if err != nil {
				t.Fatal(err)
			}
			if v, _ := run(t, prog, s.frame()); v == xdpDrop {
				t.Error("dropped in monitor mode")
			}
			after, err := m.ReadConnectionStats()
			if err != nil {
				t.Fatal(err)
			}
			if got := after[f.idx][2] - before[f.idx][2]; got != 1 {
				t.Errorf("monitor mode: %d unestablished packets counted, want 1", got)
			}
			if err := m.SetMonitorMode(false); err != nil {
				t.Fatal(err)
			}

			// A PASS rule after this one skips the cookie check.
			s = challenge(6204)
			e := newRuleEngine(m)
			e.conns = true
			exp := timestamppb.New(time.Now().Add(time.Hour))
			if _, err := e.Apply(&apiv1.RuleSetDelta{Upsert: []*apiv1.Rule{
				{Id: "acks", Priority: 1, DstPrefix: f.prefix, Protocols: []uint32{6}, Action: dropUnest, ExpiresAt: exp},
				{Id: "pass", Priority: 2, DstPrefix: f.prefix, Protocols: []uint32{6}, Action: apiv1.RuleAction_RULE_ACTION_PASS, ExpiresAt: exp},
			}}, time.Now()); err != nil {
				t.Fatal(err)
			}
			wantDrop("RST before a PASS rule", s.frame())
		})
	}
}

// A flood can fake an allowlisted source, so the rule applies to it as DROP does.
func TestScrubConnectionsAllowlisted(t *testing.T) {
	for _, f := range connFamilies {
		t.Run(f.name, func(t *testing.T) {
			m, prog := loadConnScrub(t, true, f.prefix, countUnest, dropUnest)
			if err := m.SetSynCookies(ebpf.SynCookieConfig{Mode: ebpf.SynCookiesOn, TTL: time.Minute}); err != nil {
				t.Fatal(err)
			}
			bits := f.src.BitLen()
			if err := m.SyncAllowlist([]*net.IPNet{{IP: f.src.AsSlice(), Mask: net.CIDRMask(bits, bits)}}); err != nil {
				t.Fatal(err)
			}
			check := func(what string, frame []byte, drop bool) {
				t.Helper()
				if v, _ := run(t, prog, frame); v == xdpTX || (v == xdpDrop) != drop {
					t.Errorf("%s: verdict %d, want drop=%v", what, v, drop)
				}
			}
			seg := func(sport uint16, flags uint8, seq uint32) []byte {
				return tcpSeg{src: f.src, dst: f.dst, sport: sport, dport: 443, flags: flags, seq: seq, ack: 9}.frame()
			}
			check("SYN", seg(8000, tcpSYN, 42), false) // not challenged
			check("handshake ACK", seg(8000, tcpACK, 43), false)
			check("data", seg(8000, tcpACK, 1<<30), false)
			check("ACK of no connection", seg(8001, tcpACK, 7), true)
			check("its retransmission", seg(8001, tcpACK, 7), false)
			// Without a challenge there is no cookie a RST could carry.
			check("SYN before a RST", seg(8002, tcpSYN, 42), false)
			check("RST after a SYN", seg(8002, tcpRST, 1<<30), true)

			// The first 8 bytes of a TCP header, so its flags are not seen.
			ack := vTCP(8000, tcpACK)[:8]
			tiny := vIPv4Frag(6, f.src.AsSlice(), f.dst.AsSlice(), ipv4MoreFragments, ack)
			if f.src.Is6() {
				tiny = vIPv6(ipv6FragmentNext, f.src.AsSlice(), f.dst.AsSlice(), vIPv6Frag(6, 0, true, ack))
			}
			check("split TCP header", tiny, true)
		})
	}
}
