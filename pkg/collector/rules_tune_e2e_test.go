//go:build linux && e2e_ebpf

// Checks that TUNE rules change the options of xdp_scrub for their destination
// and for no other. Requires root and `make bpf`:
//
//	sudo -E go test -tags e2e_ebpf -run TestScrubTune -v ./pkg/collector/
//
// TestScrubTuneHandshakes also needs the ports of scripts/scrub_regress.sh.
package collector

import (
	"math"
	"net"
	"net/netip"
	"testing"
	"time"

	apiv1 "PacketYeeter/api/proto/v1"
	pyebpf "PacketYeeter/pkg/collector/ebpf"

	"github.com/cilium/ebpf"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func applyRules(t *testing.T, e *ruleEngine, rules ...*apiv1.Rule) {
	t.Helper()
	for _, r := range rules {
		r.ExpiresAt = timestamppb.New(time.Now().Add(time.Hour))
	}
	if _, err := e.Apply(&apiv1.RuleSetDelta{Replace: true, Upsert: rules}, time.Now()); err != nil {
		t.Fatal(err)
	}
}

func hostPrefix(ip net.IP) string {
	a, _ := netip.AddrFromSlice(ip)
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()).String()
}

func TestScrubTuneFingerprints(t *testing.T) {
	// Not a multiple of 16, so that no scaled-up sample can equal it by chance.
	const packets = 30001
	udp4 := func(dst net.IP) []byte { return vIPv4(17, net.IPv4(198, 51, 100, 30), dst, vUDP()) }
	udp6 := func(dst net.IP) []byte { return vIPv6(17, net.ParseIP("2001:db8::30"), dst, vUDP()) }
	for _, fam := range []struct {
		name         string
		tuned, other net.IP
		pkt          func(net.IP) []byte
	}{
		{"v4", net.IPv4(198, 51, 100, 10), net.IPv4(198, 51, 100, 11), udp4},
		{"v6", net.ParseIP("2001:db8::10"), net.ParseIP("2001:db8::11"), udp6},
	} {
		for _, tc := range []struct {
			name           string
			cfg            pyebpf.LoaderConfig
			tuning         *apiv1.RuleTuning
			fwd, drop      uint64 // sampling rates for the tuned destination
			oFwd, oDropped uint64 // and for the other one
		}{
			{"drops", pyebpf.LoaderConfig{}, &apiv1.RuleTuning{FingerprintDropSample: proto.Uint32(16)}, 1, 16, 1, 1},
			{"all", pyebpf.LoaderConfig{}, &apiv1.RuleTuning{FingerprintSample: proto.Uint32(16)}, 16, 16, 1, 1},
			{"back to full, one flag", pyebpf.LoaderConfig{FingerprintSample: 16}, &apiv1.RuleTuning{FingerprintSample: proto.Uint32(1)}, 1, 1, 16, 16},
			{"back to full", pyebpf.LoaderConfig{FingerprintSample: 16, FingerprintDropSample: 16},
				&apiv1.RuleTuning{FingerprintSample: proto.Uint32(1), FingerprintDropSample: proto.Uint32(1)}, 1, 1, 16, 16},
		} {
			t.Run(fam.name+"/"+tc.name, func(t *testing.T) {
				tc.cfg.Fingerprints = true
				p, m := loadScrub(t, tc.cfg)
				if err := m.ConfigMap.Put(uint32(2), uint32(math.MaxUint32)); err != nil {
					t.Fatal(err)
				}
				if err := m.SetFingerprintGeneration(1); err != nil {
					t.Fatal(err)
				}
				e := newRuleEngine(m)
				tune := testRule("tune", hostPrefix(fam.tuned), 9, tuneRule(tc.tuning))
				drop := func(dst net.IP) *apiv1.Rule { return testRule("drop"+dst.String(), hostPrefix(dst), 1) }
				applyRules(t, e, tune)
				runEach(t, p, fam.pkt(fam.tuned), packets)
				runEach(t, p, fam.pkt(fam.other), packets)
				applyRules(t, e, tune, drop(fam.tuned), drop(fam.other))
				for _, dst := range []net.IP{fam.tuned, fam.other} {
					if v := runEach(t, p, fam.pkt(dst), packets); v != xdpDrop {
						t.Fatalf("%s: verdict %d, want the DROP rule to apply", dst, v)
					}
				}
				fps, err := m.DrainFingerprints(1)
				if err != nil {
					t.Fatal(err)
				}
				got := map[[2]bool]uint64{} // tuned, dropped
				rates := map[[2]bool]uint32{}
				tuned, _ := netip.AddrFromSlice(fam.tuned)
				for _, fp := range fps {
					dst := netip.AddrFrom16(fp.Key.Dst)
					if fam.name == "v4" {
						dst = netip.AddrFrom4([4]byte(fp.Key.Dst[:4]))
					}
					key := [2]bool{dst == tuned.Unmap(), fp.Key.Dropped != 0}
					got[key] += fp.Packets
					rates[key] = fp.Sample
				}
				for key, sample := range map[[2]bool]uint64{
					{true, false}: tc.fwd, {true, true}: tc.drop, {false, false}: tc.oFwd, {false, true}: tc.oDropped,
				} {
					n := got[key]
					if rates[key] != uint32(sample) {
						t.Errorf("tuned=%v dropped=%v: recorded a sampling rate of %d, want %d", key[0], key[1], rates[key], sample)
					}
					if sample == 1 && n != packets {
						t.Errorf("tuned=%v dropped=%v: counted %d packets, sent %d", key[0], key[1], n, packets)
					}
					// 1875 samples expected, standard deviation about 42.
					if sample > 1 && (n == packets || n%sample != 0 || math.Abs(float64(n)/packets-1) > 0.15) {
						t.Errorf("tuned=%v dropped=%v: estimated %d packets, sent %d, want 1 in %d sampled", key[0], key[1], n, packets, sample)
					}
				}
			})
		}
	}
}

func TestScrubTuneSynCookies(t *testing.T) {
	on, off := apiv1.SynCookieMode_SYN_COOKIE_MODE_ON, apiv1.SynCookieMode_SYN_COOKIE_MODE_OFF
	for _, f := range scFamilies {
		t.Run(f.name, func(t *testing.T) {
			cfg := pyebpf.SynCookieConfig{Mode: pyebpf.SynCookiesOn, Style: pyebpf.SynCookieStyleOOS, TTL: time.Minute}
			m, prog := loadSynCookieScrub(t, cfg)
			e := newRuleEngine(m)
			tuned := tcpSeg{src: f.client, dst: f.dst, sport: 40001, dport: 443, seq: 1000, flags: tcpSYN, options: synOptions}
			other := tuned
			other.dst = f.dst.Next()
			challenged := func(s tcpSeg) bool {
				t.Helper()
				ret, _ := run(t, prog, s.frame())
				return ret == xdpTX
			}
			check := func(what string, wantTuned, wantOther bool) {
				t.Helper()
				if got := challenged(tuned); got != wantTuned {
					t.Errorf("%s: tuned destination challenged = %v", what, got)
				}
				if got := challenged(other); got != wantOther {
					t.Errorf("%s: other destination challenged = %v", what, got)
				}
			}
			rule := func(mode apiv1.SynCookieMode) *apiv1.Rule {
				return testRule("t", hostPrefix(tuned.dst.AsSlice()), 0, tuneRule(&apiv1.RuleTuning{SynCookieMode: mode.Enum()}))
			}

			check("node on, no rule", true, true)
			applyRules(t, e, rule(off))
			check("node on, rule off", false, true)

			if err := m.DisableSynCookies(cfg); err != nil {
				t.Fatal(err)
			}
			check("node off, rule off", false, false)
			applyRules(t, e, rule(on))
			check("node off, rule on", true, false)
			if err := m.SetMonitorMode(true); err != nil {
				t.Fatal(err)
			}
			check("dry run, rule on", false, false)
			if err := m.SetMonitorMode(false); err != nil {
				t.Fatal(err)
			}

			// A client that answers gets through, with the TTL that was set while
			// the node itself has challenges off.
			_, ack, _ := runTX(t, prog, tuned)
			rst := tuned
			rst.flags, rst.seq, rst.options = tcpRST, ack, nil
			if ret, _ := run(t, prog, rst.frame()); ret != xdpDrop {
				t.Fatalf("answer: verdict %d, want XDP_DROP", ret)
			}
			check("verified source", false, false)

			applyRules(t, e)
			tuned.src = f.attacker
			check("rule gone", false, false)
		})
	}
}

// An UNESTABLISHED rule leaves a RST after a SYN to the cookie check only where
// a cookie is awaited, which a TUNE rule for the destination decides.
func TestScrubTuneSynCookiesWithConnections(t *testing.T) {
	on, off := apiv1.SynCookieMode_SYN_COOKIE_MODE_ON, apiv1.SynCookieMode_SYN_COOKIE_MODE_OFF
	for _, f := range connFamilies {
		t.Run(f.name, func(t *testing.T) {
			m, prog := loadConnScrub(t, true, f.prefix)
			e := newRuleEngine(m)
			e.conns = true
			tcp := func(r *apiv1.Rule) { r.Action, r.Protocols = dropUnest, []uint32{6} }
			for i, tc := range []struct {
				name string
				node pyebpf.SynCookieMode
				rule apiv1.SynCookieMode
			}{
				{"node on, rule off", pyebpf.SynCookiesOn, off},
				{"node off, rule on", pyebpf.SynCookiesOff, on},
			} {
				cfg := pyebpf.SynCookieConfig{Mode: tc.node, Style: pyebpf.SynCookieStyleOOS, TTL: time.Minute}
				set := m.SetSynCookies
				if tc.node == pyebpf.SynCookiesOff {
					set = m.DisableSynCookies
				}
				if err := set(cfg); err != nil {
					t.Fatal(err)
				}
				applyRules(t, e, testRule("acks", f.prefix, 1, tcp),
					testRule("tune", f.prefix, 2, tuneRule(&apiv1.RuleTuning{SynCookieMode: tc.rule.Enum()})))

				challenge := tc.rule == on
				seg := tcpSeg{src: f.src, dst: f.dst, sport: uint16(6200 + i), dport: 443, flags: tcpSYN, seq: 42, options: synOptions}
				if v, _ := run(t, prog, seg.frame()); (v == xdpTX) != challenge {
					t.Errorf("%s: SYN: verdict %d, want challenged=%v", tc.name, v, challenge)
				}
				// The cookie check forwards a wrong cookie; the rule drops it.
				seg.flags, seg.seq, seg.options = tcpRST, 1<<30, nil
				if v, _ := run(t, prog, seg.frame()); (v == xdpDrop) == challenge {
					t.Errorf("%s: RST: verdict %d, want drop=%v", tc.name, v, !challenge)
				}
				seg.sport, seg.flags = seg.sport+100, tcpACK
				if v, _ := run(t, prog, seg.frame()); v != xdpDrop {
					t.Errorf("%s: ACK of no connection: verdict %d, want drop", tc.name, v)
				}
			}
		})
	}
}

// The handshake gate of a TUNE rule holds for its destination only, and no
// handshake may be left open by an ACK that arrives after the rule changed.
func TestScrubTuneHandshakes(t *testing.T) {
	const quiet = 8000
	dst := map[bool]string{false: "198.18.0.10/32", true: "2001:db8:18::10/128"}
	gate := func(v6 bool, n uint32) *apiv1.Rule {
		return testRule("t", dst[v6], 0, tuneRule(&apiv1.RuleTuning{HandshakeMinSyns: proto.Uint32(n)}))
	}
	elsewhere := func(v6 bool) *apiv1.Rule {
		r := gate(v6, 24)
		r.DstPrefix = map[bool]string{false: "198.18.0.11/32", true: "2001:db8:18::11/128"}[v6]
		return r
	}
	about := func(t *testing.T, what string, n, want int) {
		t.Helper()
		if n < want*3/4 || n > want*5/4 {
			t.Errorf("%s: %d of %d quiet handshakes tracked, want about %d", what, n, quiet, want)
		}
	}
	flood := func(send func(*testing.T, bool, int, int, byte), v6 bool, flags byte) func(*testing.T) {
		return func(t *testing.T) {
			for i := range quiet {
				send(t, v6, i, scatteredPort(i), flags)
			}
		}
	}
	for _, tc := range []struct {
		name  string
		flag  uint32
		rule  func(bool) *apiv1.Rule // nil: none
		want  int
		after func(bool) *apiv1.Rule // the rule when the ACKs come
	}{
		{"rule arrives after the SYN", 0, nil, quiet, func(v6 bool) *apiv1.Rule { return gate(v6, 24) }},
		{"rule gone before the ACK", 0, func(v6 bool) *apiv1.Rule { return gate(v6, 24) }, quiet / 16, nil},
		{"rule for another destination", 0, elsewhere, quiet, elsewhere},
		{"flag, rule arrives after the SYN", 24, nil, quiet / 16, func(v6 bool) *apiv1.Rule { return gate(v6, 0) }},
		{"flag, tracking all", 24, func(v6 bool) *apiv1.Rule { return gate(v6, 0) }, quiet, func(v6 bool) *apiv1.Rule { return gate(v6, 0) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, send := handshakeSender(t, pyebpf.LoaderConfig{HandshakeMinSYNs: tc.flag, HandshakeMaxAge: 3 * time.Second})
			e := newRuleEngine(m)
			set := func(t *testing.T, v6 bool, rule func(bool) *apiv1.Rule) {
				if rule == nil {
					applyRules(t, e)
				} else {
					applyRules(t, e, rule(v6))
				}
			}
			eachHandshakeFamily(t, m, func(t *testing.T, v6 bool, hs *ebpf.Map) {
				set(t, v6, tc.rule)
				freshGateWindow(t)
				flood(send, v6, tcpSYN)(t)
				if n := mapLen(t, hs); tc.want == quiet && n != quiet {
					t.Errorf("%d of %d handshakes tracked, want all", n, quiet)
				} else if tc.want != quiet {
					about(t, tc.name, n, tc.want)
				}
				set(t, v6, tc.after)
				flood(send, v6, tcpACK)(t)
				if n := mapLen(t, hs); n != 0 {
					t.Errorf("%d handshakes still open after every ACK", n)
				}
			})
		})
	}
}

// The options are for all traffic to the destination, also from allowlisted
// sources: anyone can fake those, and DROP rules apply to them too.
func TestScrubTuneAllowlisted(t *testing.T) {
	const packets = 30001
	src, dst := net.IPv4(198, 51, 100, 30), net.IPv4(198, 51, 100, 10)
	p, m := loadScrub(t, pyebpf.LoaderConfig{Fingerprints: true})
	if err := m.AddAllowlistEntry(&net.IPNet{IP: src.To4(), Mask: net.CIDRMask(32, 32)}); err != nil {
		t.Fatal(err)
	}
	if err := m.SetFingerprintGeneration(1); err != nil {
		t.Fatal(err)
	}
	applyRules(t, newRuleEngine(m),
		testRule("tune", hostPrefix(dst), 9, tuneRule(&apiv1.RuleTuning{FingerprintDropSample: proto.Uint32(16)})),
		testRule("drop", hostPrefix(dst), 1))
	if v := runEach(t, p, vIPv4(17, src, dst, vUDP()), packets); v != xdpDrop {
		t.Fatalf("verdict %d, want the DROP rule to apply", v)
	}
	fps, err := m.DrainFingerprints(1)
	if err != nil {
		t.Fatal(err)
	}
	if len(fps) != 1 || fps[0].Key.Dropped != 1 || fps[0].Sample != 16 || math.Abs(float64(fps[0].Packets)/packets-1) > 0.15 {
		t.Errorf("fingerprints %+v, want about %d dropped packets sampled at 1 in 16", fps, packets)
	}
}
