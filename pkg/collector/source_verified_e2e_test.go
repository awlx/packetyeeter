//go:build linux && e2e_ebpf

// Runs xdp_scrub through BPF_PROG_TEST_RUN and the collector's map pollers to
// check which reports say that their source answered a SYN cookie. Needs root,
// Linux 6.0+ and the compiled eBPF object.
//
//	sudo -E go test -tags e2e_ebpf -run TestScrubSourceVerified -v ./pkg/collector/
package collector

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	cebpf "github.com/cilium/ebpf"
	"github.com/sirupsen/logrus"

	apiv1 "PacketYeeter/api/proto/v1"
	"PacketYeeter/pkg/collector/ebpf"
)

func newVerifyCollector(m *ebpf.Maps) *Collector {
	return &Collector{
		Config:             Config{Mode: ebpf.ModeScrub, SynCookies: ebpf.SynCookiesOn, HandshakeTimeout: time.Nanosecond},
		Maps:               m,
		Logger:             logrus.New(),
		signalQueue:        make(chan *apiv1.Signal, 64),
		prevICMPRates:      map[uint32]prevRate{},
		prevUDPRates:       map[uint32]prevRate{},
		prevICMPRatesV6:    map[[16]byte]prevRate{},
		prevUDPRatesV6:     map[[16]byte]prevRate{},
		prevBadFlagsSeen:   map[uint32]uint64{},
		prevBadFlagsSeenV6: map[[16]byte]uint64{},
	}
}

// answerChallenge makes src answer the node's SYN cookie.
func answerChallenge(t *testing.T, prog *cebpf.Program, src, dst netip.Addr) {
	t.Helper()
	syn := tcpSeg{src: src, dst: dst, sport: 40001, dport: 443, seq: 1000, flags: tcpSYN, options: synOptions}
	_, ack, _ := runTX(t, prog, syn)
	rst := tcpSeg{src: src, dst: dst, sport: 40001, dport: 443, seq: ack, flags: tcpRST}
	if ret, _ := run(t, prog, rst.frame()); ret != xdpDrop {
		t.Fatalf("valid RST verdict %d, want XDP_DROP", ret)
	}
}

func putRate(t *testing.T, v4, v6 *cebpf.Map, src netip.Addr, rate ebpf.ICMPRate) {
	t.Helper()
	var err error
	if src.Is4() {
		b := src.As4()
		err = v4.Put(binary.LittleEndian.Uint32(b[:]), rate)
	} else {
		err = v6.Put(src.As16(), rate)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// putHandshake stores an open handshake of src begun at beginNS. A test run
// has no route to forward by, and xdp_scrub tracks only what it forwards.
func putHandshake(t *testing.T, m *ebpf.Maps, src netip.Addr, beginNS uint64) {
	t.Helper()
	val := ebpf.HandshakeStatusGeneric{BeginTime: beginNS}
	var err error
	if src.Is4() {
		b := src.As4()
		err = m.PendingHandshakes.Put(ebpf.TcpSessionKey{Saddr: binary.LittleEndian.Uint32(b[:]), Sport: uint16(beginNS), Dport: 443}, val)
	} else {
		err = m.PendingHandshakesV6.Put(ebpf.TcpSessionKeyV6{Saddr: src.As16(), Sport: uint16(beginNS), Dport: 443}, val)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// reports drains the queue: signal type -> source -> SourceVerified.
func reports(c *Collector) map[apiv1.SignalType]map[netip.Addr]bool {
	out := map[apiv1.SignalType]map[netip.Addr]bool{}
	for {
		select {
		case s := <-c.signalQueue:
			if out[s.GetType()] == nil {
				out[s.GetType()] = map[netip.Addr]bool{}
			}
			ip, _ := netip.AddrFromSlice(s.GetIp())
			out[s.GetType()][ip] = s.GetSourceVerified()
		default:
			return out
		}
	}
}

func wantReport(t *testing.T, got map[apiv1.SignalType]map[netip.Addr]bool, typ apiv1.SignalType, src netip.Addr, want bool) {
	t.Helper()
	v, sent := got[typ][src]
	if !sent {
		t.Errorf("no %v for %s", typ, src)
	} else if v != want {
		t.Errorf("%v for %s: source_verified = %v, want %v", typ, src, v, want)
	}
}

func TestScrubSourceVerified(t *testing.T) {
	for _, f := range scFamilies {
		t.Run(f.name, func(t *testing.T) {
			m, prog := loadSynCookieScrub(t, ebpf.SynCookieConfig{Mode: ebpf.SynCookiesOn})
			c := newVerifyCollector(m)
			badFlags := func(src netip.Addr) {
				t.Helper()
				s := tcpSeg{src: src, dst: f.dst, sport: 40100, dport: 443, seq: 1, flags: tcpSYN | 0x01}
				if ret, _ := run(t, prog, s.frame()); ret != xdpDrop {
					t.Fatalf("SYN+FIN verdict %d, want XDP_DROP", ret)
				}
			}

			// Before it answers, the client is as unproven as anyone.
			badFlags(f.client)
			answerChallenge(t, prog, f.client, f.dst)
			c.sendBadFlagsAlerts()
			wantReport(t, reports(c), apiv1.SignalType_SIGNAL_BAD_FLAGS, f.client, false)

			// The kernel refreshes a source's bad-flags entry at intervals.
			for _, bf := range []*cebpf.Map{m.BadFlags, m.BadFlagsV6} {
				clearMap(t, bf)
			}
			badFlags(f.client)
			badFlags(f.attacker)
			syn := tcpSeg{src: f.client, dst: f.dst, sport: 40002, dport: 443, seq: 1000, flags: tcpSYN, options: synOptions}
			if ret, _ := run(t, prog, syn.frame()); ret == xdpDrop || ret == xdpTX {
				t.Fatalf("SYN of the verified client verdict %d, want it forwarded", ret)
			}
			now, err := monotonicNowNS()
			if err != nil {
				t.Fatal(err)
			}
			for _, src := range []netip.Addr{f.client, f.attacker} {
				putRate(t, m.UDPRates, m.UDPRatesV6, src, ebpf.ICMPRate{LastTime: now, Count: 5000})
				putRate(t, m.ICMPRates, m.ICMPRatesV6, src, ebpf.ICMPRate{LastTime: now, Count: 5000})
				putHandshake(t, m, src, now)
			}
			poll := func() map[apiv1.SignalType]map[netip.Addr]bool {
				c.sendBadFlagsAlerts()
				c.sendUDPRates(rateFreshness{})
				c.sendICMPRates(rateFreshness{})
				return reports(c)
			}
			got := poll()
			for _, typ := range []apiv1.SignalType{apiv1.SignalType_SIGNAL_BAD_FLAGS, apiv1.SignalType_SIGNAL_UDP_FLOOD, apiv1.SignalType_SIGNAL_ICMP_FLOOD} {
				wantReport(t, got, typ, f.client, true)
				wantReport(t, got, typ, f.attacker, false)
			}
			c.sendPendingHandshakes()
			got = reports(c)
			wantReport(t, got, apiv1.SignalType_SIGNAL_INCOMPLETE_HANDSHAKE, f.client, true)
			wantReport(t, got, apiv1.SignalType_SIGNAL_INCOMPLETE_HANDSHAKE, f.attacker, false)

			// One handshake from before the answer taints the whole report.
			putHandshake(t, m, f.client, now)
			putHandshake(t, m, f.client, 1)
			c.sendPendingHandshakes()
			wantReport(t, reports(c), apiv1.SignalType_SIGNAL_INCOMPLETE_HANDSHAKE, f.client, false)

			// XDP tracks an IPv4-mapped IPv6 source apart from the IPv4 one.
			if f.client.Is4() {
				mapped := f.client.As16()
				if c.sourceVerified(mapped[:], now) {
					t.Error("IPv4-mapped IPv6 address verified by the IPv4 answer")
				}
			}

			// Nobody is verified while challenges are off, even with an
			// unexpired entry.
			const modeKey = uint32(7)
			if err := m.ConfigMap.Put(modeKey, uint32(0)); err != nil {
				t.Fatal(err)
			}
			wantReport(t, poll(), apiv1.SignalType_SIGNAL_UDP_FLOOD, f.client, false)

			// Unless a TUNE rule challenges for some destination.
			e := newRuleEngine(m)
			challenge := func(mode apiv1.SynCookieMode) *apiv1.Rule {
				return testRule("t", hostPrefix(f.dst.AsSlice()), 0, tuneRule(&apiv1.RuleTuning{SynCookieMode: mode.Enum()}))
			}
			applyRules(t, e, challenge(apiv1.SynCookieMode_SYN_COOKIE_MODE_ON))
			got = poll()
			wantReport(t, got, apiv1.SignalType_SIGNAL_UDP_FLOOD, f.client, true)
			wantReport(t, got, apiv1.SignalType_SIGNAL_UDP_FLOOD, f.attacker, false)
			applyRules(t, e, challenge(apiv1.SynCookieMode_SYN_COOKIE_MODE_OFF))
			wantReport(t, poll(), apiv1.SignalType_SIGNAL_UDP_FLOOD, f.client, false)
		})
	}
}

// Made-up sources that the analyzer never blocks keep coming; more of them
// than one poll reports must not hide a proven one.
func TestScrubSourceVerifiedNotCrowdedOut(t *testing.T) {
	m, prog := loadSynCookieScrub(t, ebpf.SynCookieConfig{Mode: ebpf.SynCookiesOn})
	c := newVerifyCollector(m)
	c.signalQueue = make(chan *apiv1.Signal, 16*rateMaxBatchSize)
	f := scFamilies[0]
	answerChallenge(t, prog, f.client, f.dst)
	now, err := monotonicNowNS()
	if err != nil {
		t.Fatal(err)
	}
	// Hash order is random, so the client is unlikely to come first each time.
	for i := range 4 * rateMaxBatchSize {
		src := netip.AddrFrom4([4]byte{100, 64, byte(i >> 8), byte(i)})
		putHandshake(t, m, src, now)
		putRate(t, m.UDPRates, m.UDPRatesV6, src, ebpf.ICMPRate{LastTime: now, Count: 5000})
		b := src.As4()
		if err := m.BadFlags.Put(binary.LittleEndian.Uint32(b[:]), ebpf.BadFlagsInfo{LastSeen: now}); err != nil {
			t.Fatal(err)
		}
	}
	putHandshake(t, m, f.client, now)
	putRate(t, m.UDPRates, m.UDPRatesV6, f.client, ebpf.ICMPRate{LastTime: now, Count: 5000})
	b := f.client.As4()
	if err := m.BadFlags.Put(binary.LittleEndian.Uint32(b[:]), ebpf.BadFlagsInfo{LastSeen: now}); err != nil {
		t.Fatal(err)
	}

	c.sendBadFlagsAlerts()
	c.sendUDPRates(rateFreshness{})
	c.sendPendingHandshakes()
	got := reports(c)
	for _, typ := range []apiv1.SignalType{apiv1.SignalType_SIGNAL_BAD_FLAGS, apiv1.SignalType_SIGNAL_UDP_FLOOD, apiv1.SignalType_SIGNAL_INCOMPLETE_HANDSHAKE} {
		wantReport(t, got, typ, f.client, true)
		if n := len(got[typ]); n != rateMaxBatchSize+1 {
			t.Errorf("%v: %d sources reported, want %d", typ, n, rateMaxBatchSize+1)
		}
	}
}

func clearMap(t *testing.T, m *cebpf.Map) {
	t.Helper()
	var keys [][]byte
	var k, v []byte
	it := m.Iterate()
	for it.Next(&k, &v) {
		keys = append(keys, append([]byte(nil), k...))
	}
	if err := it.Err(); err != nil {
		t.Fatal(err)
	}
	for _, k := range keys {
		if err := m.Delete(k); err != nil {
			t.Fatal(err)
		}
	}
}
