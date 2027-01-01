//go:build linux && e2e_ebpf

// Runs xdp_scrub through BPF_PROG_TEST_RUN and compares the counters of each
// rule with the packets sent and the verdicts they got. Requires root and
// `make bpf`:
//
//	sudo -E go test -tags e2e_ebpf -run TestScrubRuleCounters -v ./pkg/collector/
package collector

import (
	"maps"
	"math/rand"
	"net/netip"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "PacketYeeter/api/proto/v1"
	"PacketYeeter/pkg/collector/ebpf"
)

func loadCounting(t *testing.T, monitor bool) (*ruleEngine, *ebpf.Maps, func(tcpSeg) uint32) {
	t.Helper()
	requireRoot(t)
	l := ebpf.NewLoader(ebpf.LoaderConfig{Mode: ebpf.ModeScrub, Connections: 65536})
	if err := l.Load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	t.Cleanup(l.Close)
	if monitor {
		if err := l.GetMaps().ConfigMap.Put(uint32(1), uint32(1)); err != nil {
			t.Fatal(err)
		}
	}
	e := newRuleEngine(l.GetMaps())
	e.conns = true
	prog := l.Program("xdp_scrub")
	return e, l.GetMaps(), func(s tcpSeg) uint32 {
		v, _ := run(t, prog, s.frame())
		return v
	}
}

func ipLen(s tcpSeg) uint64 { return uint64(len(s.frame()) - 14) }

func TestScrubRuleCounters(t *testing.T) {
	for _, monitor := range []bool{false, true} {
		for _, f := range connFamilies {
			name := f.name
			if monitor {
				name += " dry-run"
			}
			t.Run(name, func(t *testing.T) {
				e, m, send := loadCounting(t, monitor)
				host := func(i byte) netip.Addr {
					a := f.dst.AsSlice()
					a[len(a)-1] = 100 + i
					addr, _ := netip.AddrFromSlice(a)
					return addr
				}
				exp := timestamppb.New(time.Now().Add(time.Hour))
				rule := func(id string, dst netip.Addr, prio uint32, action apiv1.RuleAction) *apiv1.Rule {
					r := &apiv1.Rule{Id: id, DstPrefix: netip.PrefixFrom(dst, dst.BitLen()).String(), Priority: prio,
						Protocols: []uint32{6}, Action: action, ExpiresAt: exp}
					if action == actRate {
						r.RatePps = 20
					}
					return r
				}
				mustApply(t, e, upsert(
					rule("drop", host(0), 0, actDrop),
					rule("rate", host(1), 0, actRate),
					rule("pass", host(2), 0, actPass),
					rule("shadowed", host(2), 1, actDrop),
					rule("count-unest", host(3), 0, countUnest),
					rule("drop-unest", host(3), 1, dropUnest),
				), time.Now())

				want := map[string]ebpf.RuleCounter{"shadowed": {}}
				add := func(id string, s tcpSeg, dropped bool) {
					n := want[id]
					n.Packets++
					n.Bytes += ipLen(s)
					if dropped {
						n.DroppedPackets++
						n.DroppedBytes += ipLen(s)
					}
					want[id] = n
				}
				seg := func(dst netip.Addr, i int) tcpSeg {
					return tcpSeg{src: f.src, dst: dst, sport: uint16(1000 + i), dport: 443, flags: tcpACK,
						seq: uint32(i) << 24, ack: 1, payload: make([]byte, 100+i)}
				}
				check := func() {
					t.Helper()
					active, _ := countsOf(t, e)
					for id, w := range want {
						if got := active[id].RuleCounter; got != w {
							t.Errorf("%s: %+v, want %+v", id, got, w)
						}
					}
				}
				for i := range 100 {
					s := seg(host(0), i)
					if v := send(s); (v == xdpDrop) == monitor {
						t.Fatalf("drop rule: verdict %d", v)
					}
					add("drop", s, !monitor)

					s = seg(host(1), i)
					add("rate", s, send(s) == xdpDrop)

					s = seg(host(2), i)
					send(s)
					add("pass", s, false)

					// A connection, whose packets are not counted, and a stray
					// packet, which goes through both rules.
					s = seg(host(3), i)
					s.sport += 1000
					s.flags = tcpSYN
					send(s)
					s.flags = tcpACK
					s.seq++
					if v := send(s); v == xdpDrop {
						t.Fatal("handshake ACK dropped")
					}
					s = seg(host(3), i)
					if v := send(s); (v == xdpDrop) == monitor {
						t.Fatalf("unestablished rule: verdict %d", v)
					}
					add("count-unest", s, false)
					add("drop-unest", s, !monitor)
				}
				if n := want["rate"].DroppedPackets; (n == 0) != monitor {
					t.Fatalf("rate limit dropped %d of 100 packets", n)
				}
				check()
				matches, err := m.RuleMatches()
				if err != nil {
					t.Fatal(err)
				}
				for id, action := range map[string]uint8{"drop": ebpf.RuleActionDrop, "rate": ebpf.RuleActionRateLimit, "pass": ebpf.RuleActionPass,
					"count-unest": ebpf.RuleActionCountUnestablished, "drop-unest": ebpf.RuleActionDropUnestablished} {
					if matches[action] != want[id].Packets {
						t.Errorf("%d matches of action %d, want %d", matches[action], action, want[id].Packets)
					}
				}

				// Other rules come and go; one takes over a slot that counted.
				old := slotOf(t, e, "drop")
				now := time.Now()
				mustApply(t, e, &apiv1.RuleSetDelta{Remove: []string{"drop"}, Upsert: []*apiv1.Rule{rule("other", host(4), 0, actDrop)}}, now)
				mustApply(t, e, upsert(rule("new", host(0), 0, actDrop)), now.Add(slotGrace))
				if slotOf(t, e, "new") != old {
					t.Fatal("the slot was not reused; the test needs it to be")
				}
				_, removed := countsOf(t, e)
				if got := removed["drop"].RuleCounter; got != want["drop"] {
					t.Errorf("last count of the removed rule %+v, want %+v", got, want["drop"])
				}
				delete(want, "drop")
				want["new"] = ebpf.RuleCounter{}
				check()
				// The totals by action never go back.
				after, err := m.RuleMatches()
				if err != nil {
					t.Fatal(err)
				}
				if !maps.Equal(after, matches) {
					t.Errorf("matches by action went from %v to %v without a packet", matches, after)
				}
			})
		}
	}
}

// Sampling scales the per-rule counter just like the connection total.
func TestScrubRuleCountersCountSample(t *testing.T) {
	const packets = 10000
	for _, f := range connFamilies {
		t.Run(f.name, func(t *testing.T) {
			requireRoot(t)
			l := ebpf.NewLoader(ebpf.LoaderConfig{Mode: ebpf.ModeScrub, Connections: 65536, ConnectionCountSample: 16})
			if err := l.Load(); err != nil {
				t.Fatalf("load: %v", err)
			}
			t.Cleanup(l.Close)
			e := newRuleEngine(l.GetMaps())
			e.conns = true
			mustApply(t, e, upsert(&apiv1.Rule{
				Id: "count-unest", DstPrefix: f.prefix, Protocols: []uint32{6}, Action: countUnest,
				ExpiresAt: timestamppb.New(time.Now().Add(time.Hour)),
			}), time.Now())
			prog := l.Program("xdp_scrub")
			rng := rand.New(rand.NewSource(1))
			var frameLen uint64
			for range packets {
				a := f.src.AsSlice()
				rng.Read(a[2:])
				src, _ := netip.AddrFromSlice(a)
				s := tcpSeg{src: src, dst: f.dst, sport: uint16(rng.Uint32()), dport: 443, flags: tcpACK,
					seq: rng.Uint32(), ack: rng.Uint32()}
				frameLen = ipLen(s)
				if v, _ := run(t, prog, s.frame()); v == xdpDrop {
					t.Fatal("a counting rule dropped a packet")
				}
			}
			st, err := l.GetMaps().ReadConnectionStats()
			if err != nil {
				t.Fatal(err)
			}
			active, _ := countsOf(t, e)
			got := active["count-unest"].RuleCounter
			want := st[f.idx][2]
			if got.Packets != want {
				t.Errorf("rule packets = %d, weighted unestablished total = %d", got.Packets, want)
			}
			if got.Bytes != want*frameLen {
				t.Errorf("rule bytes = %d, want %d", got.Bytes, want*frameLen)
			}
			if got.DroppedPackets != 0 || got.DroppedBytes != 0 {
				t.Errorf("counting rule dropped packets: %+v", got)
			}
		})
	}
}

// Allowlisted sources match a rate limit but are not dropped by it.
func TestScrubRuleCountersAllowlisted(t *testing.T) {
	l := loadScrubAllowing(t, false)
	e := newRuleEngine(l.GetMaps())
	mustApply(t, e, upsert(allowRule("rate", "10.98.0.1/32", 0, actRate, nil)), time.Now())
	pkt := vIPv4(6, vBlocked4, []byte{10, 98, 0, 1}, vTCP(2300, tcpACK))
	// From several threads, so that more than one CPU counts.
	const threads, each = 8, 500
	var wg sync.WaitGroup
	for range threads {
		wg.Go(func() {
			for range each {
				if _, _, err := l.Program("xdp_scrub").Test(pkt); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	active, _ := countsOf(t, e)
	if got, want := active["rate"].RuleCounter, (ebpf.RuleCounter{Packets: threads * each, Bytes: threads * each * uint64(len(pkt)-14)}); got != want {
		t.Errorf("counted %+v, want %+v", got, want)
	}
}
