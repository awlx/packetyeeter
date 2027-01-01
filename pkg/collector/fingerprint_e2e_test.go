//go:build linux && e2e_ebpf

// Runs xdp_scrub through BPF_PROG_TEST_RUN (no interfaces needed) to check
// the fingerprint keys it records and its behaviour once the map is full.
//
//	sudo -E go test -tags e2e_ebpf -run TestScrubFingerprint -v ./pkg/collector/
package collector

import (
	"encoding/binary"
	"math"
	"math/rand/v2"
	"net"
	"testing"
	"time"

	cebpf "github.com/cilium/ebpf"
	"github.com/sirupsen/logrus"

	"PacketYeeter/pkg/collector/ebpf"
)

type fpPacket struct {
	src, dst net.IP
	proto    uint8
	ttl      uint8
	sport    uint16
	dport    uint16
	payload  int
}

// frame builds an Ethernet frame; checksums are irrelevant to xdp_scrub.
func (p fpPacket) frame() []byte {
	l4 := make([]byte, 8+p.payload)
	binary.BigEndian.PutUint16(l4[0:], p.sport)
	binary.BigEndian.PutUint16(l4[2:], p.dport)
	binary.BigEndian.PutUint16(l4[4:], uint16(len(l4)))
	switch p.proto {
	case 1, 58:
		l4[0], l4[1] = 8, 0 // echo request, not a port
	case 6:
		l4[12], l4[13] = 0x50, 0x10 // 20-byte header, ACK: not a bad-flags scan
	}
	eth := make([]byte, 14)
	if v4 := p.src.To4(); v4 != nil {
		binary.BigEndian.PutUint16(eth[12:], 0x0800)
		ip := make([]byte, 20)
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:], uint16(20+len(l4)))
		ip[8], ip[9] = p.ttl, p.proto
		copy(ip[12:], v4)
		copy(ip[16:], p.dst.To4())
		return append(append(eth, ip...), l4...)
	}
	binary.BigEndian.PutUint16(eth[12:], 0x86DD)
	ip := make([]byte, 40)
	ip[0] = 0x60
	binary.BigEndian.PutUint16(ip[4:], uint16(len(l4)))
	ip[6], ip[7] = p.proto, p.ttl
	copy(ip[8:], p.src.To16())
	copy(ip[24:], p.dst.To16())
	return append(append(eth, ip...), l4...)
}

func (p fpPacket) ipLen() uint16 {
	if p.src.To4() != nil {
		return uint16(20 + 8 + p.payload)
	}
	return uint16(40 + 8 + p.payload)
}

func loadScrubForTest(t *testing.T, fingerprints bool) (*ebpf.Loader, *cebpf.Program) {
	t.Helper()
	requireRoot(t)
	l := ebpf.NewLoader(ebpf.LoaderConfig{Mode: ebpf.ModeScrub, Fingerprints: fingerprints})
	if err := l.Load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	t.Cleanup(l.Close)
	prog := l.Program("xdp_scrub")
	if prog == nil {
		t.Fatal("xdp_scrub not loaded")
	}
	return l, prog
}

func runPacket(t *testing.T, prog *cebpf.Program, frame []byte) {
	t.Helper()
	if _, err := prog.Run(&cebpf.RunOptions{Data: frame}); err != nil {
		t.Fatalf("prog run: %v", err)
	}
}

func TestScrubFingerprintKeys(t *testing.T) {
	l, prog := loadScrubForTest(t, true)
	maps := l.GetMaps()
	f := newFingerprinter(maps)
	if err := f.start(); err != nil {
		t.Fatal(err)
	}
	blocked := net.ParseIP("203.0.113.66")
	if err := maps.BlockIP(blocked, "test", logrus.Fields{}); err != nil {
		t.Fatal(err)
	}

	dst4, dst6 := net.ParseIP("192.0.2.10"), net.ParseIP("2001:db8:1::10")
	cases := []struct {
		pkt     fpPacket
		dropped bool
	}{
		{fpPacket{net.ParseIP("198.51.100.7"), dst4, 17, 64, 123, 5410, 468}, false},      // 496: bucket 2
		{fpPacket{net.ParseIP("198.51.100.8"), dst4, 17, 31, 1, 1, 99}, false},            // 127, ttl 0
		{fpPacket{net.ParseIP("198.51.101.8"), dst4, 17, 32, 1, 2, 100}, false},           // 128, ttl 1
		{fpPacket{net.ParseIP("198.51.102.8"), dst4, 6, 255, 1, 3, 995}, false},           // 1023, ttl 7
		{fpPacket{net.ParseIP("198.51.103.8"), dst4, 17, 128, 1, 4, 996}, false},          // 1024
		{fpPacket{net.ParseIP("198.51.104.8"), dst4, 1, 64, 0, 0, 56}, false},             // ICMP: port 0
		{fpPacket{blocked, dst4, 17, 64, 123, 5410, 468}, true},                           // blocked_ips
		{fpPacket{net.ParseIP("2001:db8:aa:bb::7"), dst6, 17, 64, 123, 5410, 468}, false}, // 516: bucket 3
		{fpPacket{net.ParseIP("2001:db8:aa:cc::7"), dst6, 17, 64, 123, 5410, 79}, false},  // 127
	}
	for _, c := range cases {
		runPacket(t, prog, c.pkt.frame())
	}

	fps, _, err := f.flip()
	if err != nil {
		t.Fatal(err)
	}
	got := map[ebpf.FingerprintKey]ebpf.Fingerprint{}
	for _, fp := range fps {
		got[fp.Key] = fp
	}
	for i, c := range cases {
		var k ebpf.FingerprintKey
		p := c.pkt
		if v4 := p.dst.To4(); v4 != nil {
			copy(k.Dst[:], v4)
			copy(k.SrcNet[:], ebpf.FingerprintSrcNet(p.src).To4())
		} else {
			copy(k.Dst[:], p.dst.To16())
			copy(k.SrcNet[:], ebpf.FingerprintSrcNet(p.src))
			k.Family = 1
		}
		k.Proto = p.proto
		if p.proto == 6 || p.proto == 17 {
			k.DstPort = p.dport
		}
		k.SizeBucket = ebpf.FingerprintSizeBucket(p.ipLen())
		k.TTLBucket = ebpf.FingerprintTTLBucket(p.ttl)
		if c.dropped {
			k.Dropped = 1
		}
		fp, ok := got[k]
		if !ok {
			t.Errorf("case %d: no bucket %+v; have %+v", i, k, fps)
			continue
		}
		if fp.Packets != 1 || fp.Bytes != uint64(p.ipLen()) {
			t.Errorf("case %d: %d packets, %d bytes; want 1, %d", i, fp.Packets, fp.Bytes, p.ipLen())
		}
	}
	if len(fps) != len(cases) {
		t.Errorf("got %d buckets, want %d", len(fps), len(cases))
	}

	// Nothing recorded since the flip is left in the drained map.
	if fps, _, err := f.flip(); err != nil || len(fps) != 0 {
		t.Errorf("second flip: %d buckets, err %v; want none", len(fps), err)
	}

	// Generation 0 stops counting.
	if err := maps.SetFingerprintGeneration(0); err != nil {
		t.Fatal(err)
	}
	runPacket(t, prog, cases[0].pkt.frame())
	for _, gen := range []uint32{1, 2} {
		if fps, err := maps.DrainFingerprints(gen); err != nil || len(fps) != 0 {
			t.Errorf("off: generation %d map has %d buckets, err %v", gen, len(fps), err)
		}
	}
}

func TestScrubFingerprintSyn(t *testing.T) {
	l, prog := loadScrubForTest(t, true)
	f := newFingerprinter(l.GetMaps())
	if err := f.start(); err != nil {
		t.Fatal(err)
	}
	for _, v := range []struct {
		src, dst string
		l4       int
	}{{"198.51.100.7", "192.0.2.10", 14 + 20}, {"2001:db8:aa::7", "2001:db8:1::10", 14 + 40}} {
		for _, flags := range []byte{0x02, 0xc2, 0x12, 0x10} { // SYN, SYN with ECN, SYN-ACK, ACK
			frame := fpPacket{net.ParseIP(v.src), net.ParseIP(v.dst), 6, 255, 1, 80, 32}.frame()
			frame[v.l4+12] = 5 << 4
			frame[v.l4+13] = flags
			runPacket(t, prog, frame)
		}
	}
	fps, _, err := f.flip()
	if err != nil {
		t.Fatal(err)
	}
	if len(fps) != 2 {
		t.Fatalf("%d buckets, want one per family: %+v", len(fps), fps)
	}
	for _, fp := range fps {
		if fp.Packets != 4 || fp.Syns != 2 {
			t.Errorf("bucket %+v: %d packets, %d SYNs; want 4 and 2", fp.Key, fp.Packets, fp.Syns)
		}
	}
	for _, d := range destinationTotals(fps, 0, time.Second, 10) {
		if d.Packets != 4 || d.SynPackets != 2 {
			t.Errorf("totals = %v, want 2 SYNs of 4 packets", d)
		}
	}
}

// Random /24s fill the map; the overflow counter must account for every
// packet that did not fit, and the next generation must start fresh.
func TestScrubFingerprintMapFull(t *testing.T) {
	l, prog := loadScrubForTest(t, true)
	maps := l.GetMaps()
	f := newFingerprinter(maps)
	if err := f.start(); err != nil {
		t.Fatal(err)
	}
	pkt := fpPacket{dst: net.ParseIP("192.0.2.10"), proto: 17, ttl: 64, sport: 1, dport: 53, payload: 32}
	const extra = 5000
	total := ebpf.FingerprintMapSize + extra
	// Distinct /24s: 10.0.0.0/8 has 65536 of them, so use two /8s.
	for i := range total {
		pkt.src = net.IPv4(byte(10+i>>16), byte(i>>8), byte(i), byte(rand.IntN(256)))
		runPacket(t, prog, pkt.frame())
	}
	over, err := maps.FingerprintOverflow()
	if err != nil {
		t.Fatal(err)
	}
	fps, _, err := f.flip()
	if err != nil {
		t.Fatal(err)
	}
	var counted uint64
	for _, fp := range fps {
		counted += fp.Packets
	}
	t.Logf("%d buckets, %d packets counted, %d overflowed", len(fps), counted, over)
	if over < extra || counted+over != uint64(total) {
		t.Errorf("counted %d + overflow %d, want %d with overflow >= %d", counted, over, total, extra)
	}
	if len(fps) > ebpf.FingerprintMapSize {
		t.Errorf("%d buckets exceed the map size", len(fps))
	}

	// The drained map takes new buckets again once it is active.
	if _, _, err := f.flip(); err != nil {
		t.Fatal(err)
	}
	pkt.src = net.ParseIP("198.51.100.1")
	runPacket(t, prog, pkt.frame())
	fps, _, err = f.flip()
	if err != nil || len(fps) != 1 {
		t.Errorf("after drain: %d buckets, err %v; want 1", len(fps), err)
	}
	if after, _ := maps.FingerprintOverflow(); after != over {
		t.Errorf("overflow rose from %d to %d with a drained map", over, after)
	}
}

// The same with exact totals: what does not fit is counted without its source.
func TestScrubFingerprintExactMapFull(t *testing.T) {
	prog, maps := loadScrub(t, ebpf.LoaderConfig{Fingerprints: true, FingerprintExactTotals: true})
	f := newFingerprinter(maps)
	if err := f.start(); err != nil {
		t.Fatal(err)
	}
	pkt := fpPacket{dst: net.ParseIP("192.0.2.10"), proto: 17, ttl: 64, sport: 1, dport: 53, payload: 32}
	const extra = 5000
	total := ebpf.FingerprintMapSize + extra
	// Distinct /24s: 10.0.0.0/8 has 65536 of them, so use two /8s.
	for i := range total {
		pkt.src = net.IPv4(byte(10+i>>16), byte(i>>8), byte(i), byte(rand.IntN(256)))
		runPacket(t, prog, pkt.frame())
	}
	fps, _, err := f.flip()
	if err != nil {
		t.Fatal(err)
	}
	var full, rest []ebpf.Fingerprint
	var counted uint64
	for _, fp := range fps {
		counted += fp.Packets
		if fp.Detail == ebpf.FingerprintFull {
			full = append(full, fp)
		} else {
			rest = append(rest, fp)
		}
	}
	if counted != uint64(total) || len(full) > ebpf.FingerprintMapSize {
		t.Errorf("counted %d packets, %d buckets with a source; want %d and at most %d", counted, len(full), total, ebpf.FingerprintMapSize)
	}
	if len(rest) != 1 || rest[0].Packets < extra {
		t.Fatalf("buckets without a source: %+v, want one with at least %d packets", rest, extra)
	}
	want := ebpf.Fingerprint{Detail: ebpf.FingerprintNoSource, Packets: rest[0].Packets, Bytes: 60 * rest[0].Packets, Sample: 1}
	want.Key = full[0].Key
	want.Key.SrcNet = [8]byte{}
	if rest[0] != want {
		t.Errorf("bucket without a source = %+v, want %+v", rest[0], want)
	}

	// The drained map takes new buckets again once it is active.
	if _, _, err := f.flip(); err != nil {
		t.Fatal(err)
	}
	pkt.src = net.ParseIP("198.51.100.1")
	runPacket(t, prog, pkt.frame())
	fps, _, err = f.flip()
	if err != nil || len(fps) != 1 || fps[0].Detail != ebpf.FingerprintFull {
		t.Errorf("after drain: %+v, err %v; want 1 bucket with its source", fps, err)
	}
	if over, err := maps.FingerprintOverflow(); err != nil || over != 0 {
		t.Errorf("overflow = %d, err %v; want 0", over, err)
	}
}

// A flood that randomises all it can must not disturb the totals of any
// destination, nor of one that gets its first packet when the maps are full.
func TestScrubFingerprintRandomFlood(t *testing.T) {
	// Both sets of maps, and the first again after it was full.
	t.Run("all", func(t *testing.T) { testRandomFlood(t, 1, 3) })
	t.Run("drops sampled", func(t *testing.T) { testRandomFlood(t, 16, 1) })
}

func testRandomFlood(t *testing.T, dropSample uint32, intervals int) {
	prog, maps := loadScrub(t, ebpf.LoaderConfig{Fingerprints: true, FingerprintExactTotals: true, FingerprintDropSample: dropSample})
	if err := maps.ConfigMap.Put(uint32(2), uint32(math.MaxUint32)); err != nil { // no UDP rate limit
		t.Fatal(err)
	}
	f := newFingerprinter(maps)
	if err := f.start(); err != nil {
		t.Fatal(err)
	}
	const dsts, packets = 64, 120000
	type total struct{ packets, dropped, syns uint64 }
	sent := map[string]*total{}
	random := func(v6 bool) net.IP {
		b := make(net.IP, 4)
		if v6 {
			b = make(net.IP, 16)
			b[0], b[1] = 0x20, 0x01
			binary.BigEndian.PutUint64(b[2:], rand.Uint64())
		} else {
			binary.BigEndian.PutUint32(b, rand.Uint32())
			b[0] = 11 + b[0]%80 // neither private nor loopback
		}
		return b
	}
	blocked := map[bool]net.IP{false: net.ParseIP("203.0.113.66"), true: net.ParseIP("2001:db8:66::66")}
	for _, ip := range blocked {
		if err := maps.BlockIP(ip, "test", logrus.Fields{}); err != nil {
			t.Fatal(err)
		}
	}
	send := func(dst net.IP, drop bool) {
		v6 := len(dst) == 16
		p := fpPacket{dst: dst, src: random(v6), proto: 17, ttl: uint8(2 + rand.IntN(254)), sport: 1, dport: uint16(1 + rand.IntN(65535)), payload: 32 + rand.IntN(1200)}
		if drop {
			p.src = blocked[v6]
		}
		syn := rand.IntN(2) == 0
		if syn {
			p.proto = 6
		}
		frame := p.frame()
		if syn {
			l4 := 14 + 20
			if v6 {
				l4 = 14 + 40
			}
			frame[l4+13] = 0x02
		}
		d := sent[string(dst)]
		if d == nil {
			d = &total{}
			sent[string(dst)] = d
		}
		d.packets++
		if drop {
			d.dropped++
		}
		if syn {
			d.syns++
		}
		runPacket(t, prog, frame)
	}
	addr := func(i int) net.IP {
		if i%2 == 0 {
			return net.IPv4(192, 0, 2, byte(i)).To4()
		}
		ip := net.ParseIP("2001:db8:1::")
		ip[15] = byte(i)
		return ip
	}
	for range intervals {
		clear(sent)
		for i := range packets {
			send(addr(i%dsts), i/dsts%4 == 0)
		}
		for i := range 2 * 5 {
			send(addr(200+i%2), false)
		}

		fps, elapsed, err := f.flip()
		if err != nil {
			t.Fatal(err)
		}
		var buckets [3]int
		for _, fp := range fps {
			buckets[fp.Detail]++
		}
		t.Logf("%v buckets by detail", buckets)
		for detail, n := range buckets {
			if n == 0 {
				t.Errorf("no buckets of detail %d: the flood does not fill the maps", detail)
			}
		}
		totals := destinationTotals(fps, 0, elapsed, 256)
		if len(totals) != dsts+2 {
			t.Errorf("%d destinations, want %d", len(totals), dsts+2)
		}
		var dropped, sentDropped uint64
		for _, d := range totals {
			want := sent[string(d.DstIp)]
			if want == nil || d.Packets-d.DroppedPackets != want.packets-want.dropped {
				t.Errorf("%v: %v, sent %+v", net.IP(d.DstIp), d, want)
				continue
			}
			if dropSample == 1 && *want != (total{d.Packets, d.DroppedPackets, d.SynPackets}) {
				t.Errorf("%v: %v, sent %+v", net.IP(d.DstIp), d, want)
			}
			dropped, sentDropped = dropped+d.DroppedPackets, sentDropped+want.dropped
		}
		// About 1900 samples, standard deviation 2%.
		if math.Abs(float64(dropped)/float64(sentDropped)-1) > 0.15 {
			t.Errorf("%d packets dropped in all, sent %d", dropped, sentDropped)
		}
	}
	if over, err := maps.FingerprintOverflow(); err != nil || over != 0 {
		t.Errorf("overflow = %d, err %v; want 0", over, err)
	}
}

// Packets of no connection stay apart from others when they find no room.
func TestScrubFingerprintUnestablishedMapFull(t *testing.T) {
	for _, fam := range connFamilies {
		t.Run(fam.name, func(t *testing.T) {
			// Loaded without fingerprints, so each map holds one bucket.
			m, prog := loadConnScrubConfig(t, ebpf.LoaderConfig{FingerprintExactTotals: true}, fam.prefix, countUnest)
			if err := m.SetFingerprintGeneration(1); err != nil {
				t.Fatal(err)
			}
			run(t, prog, tcpSeg{src: fam.src, dst: fam.other, sport: 1, dport: 443, flags: tcpACK}.frame())
			for i := range uint16(10) {
				run(t, prog, tcpSeg{src: fam.src, dst: fam.dst, sport: 1000 + i, dport: 2000 + i, flags: tcpACK, seq: rand.Uint32(), ack: rand.Uint32()}.frame())
			}
			fps, err := m.DrainFingerprints(1)
			if err != nil || len(fps) != 2 {
				t.Fatalf("%+v, err %v; want 2 buckets", fps, err)
			}
			if fp := fps[1]; fp.Detail != ebpf.FingerprintNoSource || fp.Key.Unestablished != 1 || fp.Key.Proto != 6 || fp.Packets != 10 {
				t.Errorf("%+v, want 10 unestablished packets", fp)
			}
		})
	}
}

// A flood of which only a part is judged (-scrub-connection-count-sample) is
// scaled up in every bucket it falls back to, and what is not sampled stays exact.
func TestScrubFingerprintExactTotalsWithCountSample(t *testing.T) {
	const packets, others = 60000, 100
	for _, fam := range connFamilies {
		t.Run(fam.name, func(t *testing.T) {
			// Loaded without fingerprints, so each map holds one bucket.
			m, prog := loadConnScrubConfig(t, ebpf.LoaderConfig{FingerprintExactTotals: true, ConnectionCountSample: 16}, fam.prefix, countUnest)
			if err := m.SetFingerprintGeneration(1); err != nil {
				t.Fatal(err)
			}
			for range others { // takes the only bucket with a source
				run(t, prog, tcpSeg{src: fam.src, dst: fam.other, sport: 1, dport: 443, flags: tcpACK}.frame())
			}
			var sizes [2]uint64
			for i := range packets {
				// Two sizes, so that one of them only finds room in the totals. Each
				// port once: of two packets with random numbers, the second can look
				// like the next one of a connection (1 in 15000), which is then known.
				seg := tcpSeg{src: fam.src, dst: fam.dst, sport: uint16(i), dport: 443, flags: tcpACK, seq: rand.Uint32(), ack: rand.Uint32(), payload: make([]byte, i%2*600)}
				frame := seg.frame()
				sizes[i%2] = uint64(len(frame) - 14)
				if v, _ := run(t, prog, frame); v == xdpDrop {
					t.Fatal("a counting rule dropped a packet")
				}
			}
			fps, err := m.DrainFingerprints(1)
			if err != nil || len(fps) != 3 {
				t.Fatalf("%+v, err %v; want 3 buckets", fps, err)
			}
			if fp := fps[0]; fp.Detail != ebpf.FingerprintFull || fp.Packets != others || fp.Sample != 1 {
				t.Errorf("%+v, want exactly %d packets that no rule covers", fp, others)
			}
			var counted uint64
			for i, fp := range fps[1:] {
				if fp.Detail != ebpf.FingerprintNoSource+ebpf.FingerprintDetail(i) || fp.Sample != 16 || math.Abs(float64(fp.Packets)/(packets/2)-1) > 0.15 {
					t.Errorf("%+v, want about %d packets with detail %d, scaled by 16", fp, packets/2, i+1)
				}
				// Either size can be the first that is judged.
				if fp.Bytes != fp.Packets*sizes[0] && fp.Bytes != fp.Packets*sizes[1] {
					t.Errorf("%+v, want packets of %d or %d bytes", fp, sizes[0], sizes[1])
				}
				counted += fp.Packets
			}
			st, err := m.ReadConnectionStats()
			if err != nil {
				t.Fatal(err)
			}
			if counted != st[fam.idx][2] {
				t.Errorf("%d packets in the fingerprints, %d counted as unestablished, want the same", counted, st[fam.idx][2])
			}
			if over, err := m.FingerprintOverflow(); err != nil || over != 0 {
				t.Errorf("overflow = %d, err %v; want 0", over, err)
			}
		})
	}
}

// Once a flood spread over many addresses fills every map, the packets of further
// destinations are lost and counted as such.
func TestScrubFingerprintAllMapsFull(t *testing.T) {
	prog, maps := loadScrub(t, ebpf.LoaderConfig{Fingerprints: true, FingerprintExactTotals: true})
	f := newFingerprinter(maps)
	if err := f.start(); err != nil {
		t.Fatal(err)
	}
	const total = ebpf.FingerprintMapSize + 2*ebpf.FingerprintRestSize + 5000
	pkt := fpPacket{src: net.ParseIP("198.51.100.1"), proto: 17, ttl: 64, sport: 1, dport: 53, payload: 32}
	for i := range total {
		pkt.dst = net.IPv4(byte(100+i>>16), byte(i>>8), byte(i), 1)
		runPacket(t, prog, pkt.frame())
	}
	over, err := maps.FingerprintOverflow()
	if err != nil {
		t.Fatal(err)
	}
	fps, _, err := f.flip()
	if err != nil {
		t.Fatal(err)
	}
	var counted uint64
	for _, fp := range fps {
		counted += fp.Packets
	}
	if over < 5000 || counted+over != total {
		t.Errorf("counted %d + overflow %d, want %d with overflow >= 5000", counted, over, total)
	}
}

// A bucket that reaches 2^32 packets on one CPU keeps its count, and the rest go
// to the overflow counter.
func TestScrubFingerprintBucketFull(t *testing.T) {
	l, prog := loadScrubForTest(t, true)
	maps := l.GetMaps()
	f := newFingerprinter(maps)
	if err := f.start(); err != nil {
		t.Fatal(err)
	}
	pkt := fpPacket{src: net.ParseIP("198.51.100.1"), dst: net.ParseIP("192.0.2.10"), proto: 17, ttl: 64, sport: 1, dport: 53, payload: 32}
	runPacket(t, prog, pkt.frame())

	type counter struct { // struct fp_counter
		Packets, Syns uint32
		BytesSample   uint64
	}
	var key ebpf.FingerprintKey
	var perCPU []counter
	if it := maps.FingerprintsA.Iterate(); !it.Next(&key, &perCPU) {
		t.Fatalf("no bucket: %v", it.Err())
	}
	for i := range perCPU {
		perCPU[i] = counter{Packets: math.MaxUint32 - 2, BytesSample: 1<<48 | 1000}
	}
	if err := maps.FingerprintsA.Put(key, perCPU); err != nil {
		t.Fatal(err)
	}
	for range 5 {
		runPacket(t, prog, pkt.frame())
	}
	over, err := maps.FingerprintOverflow()
	if err != nil {
		t.Fatal(err)
	}
	fps, _, err := f.flip()
	if err != nil || len(fps) != 1 {
		t.Fatalf("%d buckets, err %v; want 1", len(fps), err)
	}
	seeded := uint64(len(perCPU)) * (math.MaxUint32 - 2)
	if got := fps[0].Packets + over; got != seeded+5 {
		t.Errorf("%d packets in the bucket and %d in the overflow counter, want %d in all", fps[0].Packets, over, seeded+5)
	}
	// Runs may land on different CPUs, each with room for two.
	if fps[0].Packets == seeded || len(perCPU) == 1 && over != 3 {
		t.Errorf("%d packets added to the bucket, %d to the overflow counter", fps[0].Packets-seeded, over)
	}
}

// With exact totals, the rest are counted without their source.
func TestScrubFingerprintExactBucketFull(t *testing.T) {
	prog, maps := loadScrub(t, ebpf.LoaderConfig{Fingerprints: true, FingerprintExactTotals: true})
	f := newFingerprinter(maps)
	if err := f.start(); err != nil {
		t.Fatal(err)
	}
	pkt := fpPacket{src: net.ParseIP("198.51.100.1"), dst: net.ParseIP("192.0.2.10"), proto: 17, ttl: 64, sport: 1, dport: 53, payload: 32}
	runPacket(t, prog, pkt.frame())

	type counter struct { // struct fp_counter
		Packets, Syns uint32
		BytesSample   uint64
	}
	var key ebpf.FingerprintKey
	var perCPU []counter
	if it := maps.FingerprintsA.Iterate(); !it.Next(&key, &perCPU) {
		t.Fatalf("no bucket: %v", it.Err())
	}
	for i := range perCPU {
		perCPU[i] = counter{Packets: math.MaxUint32 - 2, BytesSample: 1<<48 | 1000}
	}
	if err := maps.FingerprintsA.Put(key, perCPU); err != nil {
		t.Fatal(err)
	}
	for range 5 {
		runPacket(t, prog, pkt.frame())
	}
	fps, _, err := f.flip()
	if err != nil || len(fps) != 2 || fps[0].Detail != ebpf.FingerprintFull || fps[1].Detail != ebpf.FingerprintNoSource {
		t.Fatalf("%+v, err %v; want 1 bucket with and 1 without its source", fps, err)
	}
	seeded := uint64(len(perCPU)) * (math.MaxUint32 - 2)
	full, rest := fps[0].Packets, fps[1].Packets
	// Runs may land on different CPUs, each with room for two.
	if full+rest != seeded+5 || full == seeded || len(perCPU) == 1 && rest != 3 {
		t.Errorf("%d packets added to the full bucket, %d counted without a source; want 5 in all", full-seeded, rest)
	}
}

// Maps that are not used are shrunk, and XDP never touches them.
func TestScrubFingerprintsOffShrinksMaps(t *testing.T) {
	const full, rest = ebpf.FingerprintMapSize, ebpf.FingerprintRestSize
	for _, tc := range []struct {
		on, exact  bool
		full, rest uint32 // 0: not available
	}{{false, false, 1, 0}, {false, true, 1, 1}, {true, false, full, 0}, {true, true, full, rest}} {
		_, m := loadScrub(t, ebpf.LoaderConfig{Fingerprints: tc.on, FingerprintExactTotals: tc.exact})
		for i, fm := range []*cebpf.Map{m.FingerprintsA, m.FingerprintsB, m.FingerprintsNoSrcA, m.FingerprintsNoSrcB, m.FingerprintsDstA, m.FingerprintsDstB} {
			want := tc.full
			if i > 1 {
				want = tc.rest
			}
			if fm == nil || want == 0 {
				if fm != nil || want != 0 {
					t.Errorf("%+v: map %d is %v, want max_entries %d", tc, i, fm, want)
				}
				continue
			}
			info, err := fm.Info()
			if err != nil {
				t.Fatal(err)
			}
			if info.MaxEntries != want {
				t.Errorf("%+v: %s max_entries = %d, want %d", tc, info.Name, info.MaxEntries, want)
			}
		}
	}
}
