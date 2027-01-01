//go:build linux && e2e_ebpf

// Runs xdp_scrub through BPF_PROG_TEST_RUN to check the SYN cookie challenge
// and verification paths. Requires root, Linux 6.0+ and `make bpf`:
//
//	sudo -E go test -tags e2e_ebpf -run TestScrubSynCookie -v ./pkg/collector/
package collector

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"math/rand"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	cebpf "github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	"PacketYeeter/pkg/collector/ebpf"
)

// xdpDrop, xdpPass and the tcp* flags are in xdp_verdict_e2e_test.go.
const xdpTX = 3

// A typical Linux SYN's options: MSS, SACK permitted, timestamps, window scale.
var synOptions = []byte{2, 4, 0x05, 0xb4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 7}

var (
	scClientMAC = []byte{0x02, 0, 0, 0, 0, 1}
	scNodeMAC   = []byte{0x02, 0, 0, 0, 0, 2}
)

type tcpSeg struct {
	src, dst     netip.Addr
	sport, dport uint16
	seq, ack     uint32
	flags        uint8
	options      []byte
	payload      []byte
	ipOptions    []byte // IPv4 only
	destOpts     bool   // IPv6: put a Destination Options header before TCP
}

func csum(b []byte, initial uint32) uint16 {
	sum := initial
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	return ^uint16(sum)
}

func pseudoSum(src, dst netip.Addr, l4Len int) uint32 {
	var sum uint32
	add := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i:]))
		}
	}
	add(src.AsSlice())
	add(dst.AsSlice())
	return sum + 6 + uint32(l4Len)
}

func (s tcpSeg) frame() []byte {
	tcp := make([]byte, 20+len(s.options))
	binary.BigEndian.PutUint16(tcp[0:], s.sport)
	binary.BigEndian.PutUint16(tcp[2:], s.dport)
	binary.BigEndian.PutUint32(tcp[4:], s.seq)
	binary.BigEndian.PutUint32(tcp[8:], s.ack)
	tcp[12] = byte(len(tcp)/4) << 4
	tcp[13] = s.flags
	binary.BigEndian.PutUint16(tcp[14:], 64240)
	copy(tcp[20:], s.options)
	tcp = append(tcp, s.payload...)
	binary.BigEndian.PutUint16(tcp[16:], csum(tcp, pseudoSum(s.src, s.dst, len(tcp))))

	eth := append(append(append([]byte{}, scNodeMAC...), scClientMAC...), 0, 0)
	if s.src.Is4() {
		binary.BigEndian.PutUint16(eth[12:], 0x0800)
		ip := make([]byte, 20+len(s.ipOptions))
		ip[0] = 0x40 | byte(len(ip)/4)
		binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)+len(tcp)))
		ip[6] = 0x40
		ip[8], ip[9] = 64, 6
		copy(ip[12:], s.src.AsSlice())
		copy(ip[16:], s.dst.AsSlice())
		copy(ip[20:], s.ipOptions)
		binary.BigEndian.PutUint16(ip[10:], csum(ip, 0))
		return append(append(eth, ip...), tcp...)
	}
	binary.BigEndian.PutUint16(eth[12:], 0x86dd)
	ip := make([]byte, 40)
	ip[0] = 0x60
	ip[6], ip[7] = 6, 64
	copy(ip[8:], s.src.AsSlice())
	copy(ip[24:], s.dst.AsSlice())
	if s.destOpts {
		ip[6] = 60
		tcp = append([]byte{6, 0, 1, 4, 0, 0, 0, 0}, tcp...) // PadN
	}
	binary.BigEndian.PutUint16(ip[4:], uint16(len(tcp)))
	return append(append(eth, ip...), tcp...)
}

// parseReply checks a frame xdp_scrub transmitted back and returns its TCP
// header; it fails the test on wrong addressing, lengths or checksums.
func parseReply(t *testing.T, in tcpSeg, out []byte) (seq, ack uint32, flags uint8) {
	t.Helper()
	if !bytes.Equal(out[0:6], scClientMAC) || !bytes.Equal(out[6:12], scNodeMAC) {
		t.Fatalf("MACs not swapped: % x", out[:12])
	}
	var tcp []byte
	if in.src.Is4() {
		ip := out[14:34]
		if ip[0] != 0x45 || ip[9] != 6 || binary.BigEndian.Uint16(ip[2:]) != 40 || len(out) != 54 {
			t.Fatalf("bad IPv4 reply header % x (frame %d bytes)", ip, len(out))
		}
		if csum(ip, 0) != 0 {
			t.Fatalf("bad IPv4 header checksum")
		}
		if netip.AddrFrom4([4]byte(ip[12:16])) != in.dst || netip.AddrFrom4([4]byte(ip[16:20])) != in.src {
			t.Fatalf("addresses not swapped: % x", ip[12:20])
		}
		tcp = out[34:54]
	} else {
		ip := out[14:54]
		if ip[0]>>4 != 6 || ip[6] != 6 || binary.BigEndian.Uint16(ip[4:]) != 20 || len(out) != 74 {
			t.Fatalf("bad IPv6 reply header % x (frame %d bytes)", ip, len(out))
		}
		if netip.AddrFrom16([16]byte(ip[8:24])) != in.dst || netip.AddrFrom16([16]byte(ip[24:40])) != in.src {
			t.Fatalf("addresses not swapped")
		}
		tcp = out[54:74]
	}
	if csum(tcp, pseudoSum(in.dst, in.src, len(tcp))) != 0 {
		t.Fatalf("bad TCP checksum")
	}
	if binary.BigEndian.Uint16(tcp[0:]) != in.dport || binary.BigEndian.Uint16(tcp[2:]) != in.sport {
		t.Fatalf("ports not swapped")
	}
	if tcp[12] != 5<<4 {
		t.Fatalf("data offset %d, want 5", tcp[12]>>4)
	}
	return binary.BigEndian.Uint32(tcp[4:]), binary.BigEndian.Uint32(tcp[8:]), tcp[13]
}

func loadSynCookieScrub(t *testing.T, cfg ebpf.SynCookieConfig) (*ebpf.Maps, *cebpf.Program) {
	t.Helper()
	requireRoot(t)
	l := ebpf.NewLoader(ebpf.LoaderConfig{Mode: ebpf.ModeScrub, SynCookies: true})
	if err := l.Load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	t.Cleanup(l.Close)
	m := l.GetMaps()
	if cfg.TTL == 0 {
		cfg.TTL = time.Minute
	}
	if err := m.SetSynCookies(cfg); err != nil {
		t.Fatal(err)
	}
	return m, l.Program("xdp_scrub")
}

func run(t *testing.T, prog *cebpf.Program, frame []byte) (uint32, []byte) {
	t.Helper()
	out := make([]byte, len(frame)+256)
	ret, err := prog.Run(&cebpf.RunOptions{Data: frame, DataOut: out})
	if err != nil {
		t.Fatalf("prog run: %v", err)
	}
	return ret, out
}

// runTX runs a frame that must be answered and returns the reply.
func runTX(t *testing.T, prog *cebpf.Program, s tcpSeg) (seq, ack uint32, flags uint8) {
	t.Helper()
	frame := s.frame()
	out := make([]byte, len(frame))
	opts := &cebpf.RunOptions{Data: frame, DataOut: out}
	ret, err := prog.Run(opts)
	if err != nil {
		t.Fatalf("prog run: %v", err)
	}
	if ret != xdpTX {
		t.Fatalf("verdict %d, want XDP_TX", ret)
	}
	return parseReply(t, s, opts.DataOut)
}

func scEvents(t *testing.T, m *ebpf.Maps, v6 bool) map[string]uint64 {
	t.Helper()
	st, err := m.ReadSynCookieStats()
	if err != nil {
		t.Fatal(err)
	}
	f := 0
	if v6 {
		f = 1
	}
	out := map[string]uint64{}
	for i, name := range ebpf.SynCookieEventNames {
		if st[f][i] != 0 {
			out[name] = st[f][i]
		}
	}
	return out
}

func wantEvents(t *testing.T, m *ebpf.Maps, v6 bool, want map[string]uint64) {
	t.Helper()
	got := scEvents(t, m, v6)
	if len(got) != len(want) {
		t.Fatalf("events %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("events %v, want %v", got, want)
		}
	}
}

func verified(t *testing.T, m *ebpf.Maps, a netip.Addr) bool {
	t.Helper()
	var v uint64
	var err error
	if a.Is4() {
		err = m.SynCookieVerifiedV4.Lookup(a.As4(), &v)
	} else {
		err = m.SynCookieVerifiedV6.Lookup(a.As16(), &v)
	}
	return err == nil
}

type scFamily struct {
	name             string
	client, attacker netip.Addr
	dst              netip.Addr
}

var scFamilies = []scFamily{
	{"ipv4", netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("203.0.113.9"), netip.MustParseAddr("192.0.2.10")},
	{"ipv6", netip.MustParseAddr("2001:db8:1::7"), netip.MustParseAddr("2001:db8:666::9"), netip.MustParseAddr("2001:db8:2::10")},
}

func TestScrubSynCookieOOS(t *testing.T) {
	for _, f := range scFamilies {
		t.Run(f.name, func(t *testing.T) {
			m, prog := loadSynCookieScrub(t, ebpf.SynCookieConfig{Mode: ebpf.SynCookiesOn, Style: ebpf.SynCookieStyleOOS})
			v6 := f.client.Is6()
			syn := tcpSeg{src: f.client, dst: f.dst, sport: 40001, dport: 443, seq: 1000, flags: tcpSYN, options: synOptions}

			_, ack, flags := runTX(t, prog, syn)
			if flags != tcpSYN|tcpACK {
				t.Fatalf("challenge flags %#x, want SYN|ACK", flags)
			}
			if ack == syn.seq+1 {
				t.Fatalf("challenge acknowledges the client's SYN; the client would complete the handshake")
			}
			// Same 4-tuple, same cookie: it does not depend on the ISN.
			syn2 := syn
			syn2.seq = 77777
			if _, ack2, _ := runTX(t, prog, syn2); ack2 != ack {
				t.Fatalf("cookie changed with the ISN: %d vs %d", ack, ack2)
			}
			wantEvents(t, m, v6, map[string]uint64{"challenge": 2})

			// A RST with a wrong sequence number is forwarded, not trusted.
			// (ack+1..ack+3 would pass: the low bits encode the MSS.)
			bad := tcpSeg{src: f.client, dst: f.dst, sport: 40001, dport: 443, seq: ack + 0x1000, flags: tcpRST}
			if ret, _ := run(t, prog, bad.frame()); ret == xdpDrop || ret == xdpTX {
				t.Fatalf("bad RST verdict %d, want it forwarded", ret)
			}
			// Another port's cookie differs.
			other := tcpSeg{src: f.client, dst: f.dst, sport: 40002, dport: 443, seq: ack, flags: tcpRST}
			if ret, _ := run(t, prog, other.frame()); ret == xdpDrop || ret == xdpTX {
				t.Fatalf("RST on another port verdict %d, want it forwarded", ret)
			}
			if verified(t, m, f.client) {
				t.Fatal("source verified by a bad RST")
			}
			wantEvents(t, m, v6, map[string]uint64{"challenge": 2, "invalid": 2})

			// What Linux, BSD and Windows send for an unacceptable SYN-ACK in
			// SYN-SENT: RST, seq = the SYN-ACK's ack.
			rst := tcpSeg{src: f.client, dst: f.dst, sport: 40001, dport: 443, seq: ack, flags: tcpRST}
			if ret, _ := run(t, prog, rst.frame()); ret != xdpDrop {
				t.Fatalf("valid RST verdict %d, want XDP_DROP", ret)
			}
			if !verified(t, m, f.client) {
				t.Fatal("source not verified by a valid RST")
			}
			// The retransmitted SYN passes, and so does one on a new port.
			for _, port := range []uint16{40001, 40009} {
				s := syn
				s.sport = port
				if ret, _ := run(t, prog, s.frame()); ret == xdpDrop || ret == xdpTX {
					t.Fatalf("SYN from a verified source verdict %d, want it forwarded", ret)
				}
			}
			wantEvents(t, m, v6, map[string]uint64{"challenge": 2, "invalid": 2, "valid": 1, "passed": 2})

			// Another source is still challenged.
			spoofed := syn
			spoofed.src = f.attacker
			if _, _, flags := runTX(t, prog, spoofed); flags != tcpSYN|tcpACK {
				t.Fatalf("spoofed SYN answered with %#x", flags)
			}
		})
	}
}

func TestScrubSynCookieReset(t *testing.T) {
	for _, f := range scFamilies {
		t.Run(f.name, func(t *testing.T) {
			m, prog := loadSynCookieScrub(t, ebpf.SynCookieConfig{Mode: ebpf.SynCookiesOn, Style: ebpf.SynCookieStyleReset})
			v6 := f.client.Is6()
			syn := tcpSeg{src: f.client, dst: f.dst, sport: 40001, dport: 443, seq: 1000, flags: tcpSYN, options: synOptions}
			cookie, ack, flags := runTX(t, prog, syn)
			if flags != tcpSYN|tcpACK || ack != syn.seq+1 {
				t.Fatalf("challenge flags %#x ack %d, want SYN|ACK acking %d", flags, ack, syn.seq+1)
			}

			// A data segment is not checked, and a wrong cookie is forwarded.
			data := tcpSeg{src: f.client, dst: f.dst, sport: 40001, dport: 443, seq: 1001, ack: cookie + 1, flags: tcpACK | tcpPSH, payload: []byte("GET / HTTP/1.1\r\n\r\n")}
			if ret, _ := run(t, prog, data.frame()); ret == xdpDrop || ret == xdpTX {
				t.Fatalf("data segment verdict %d, want it forwarded", ret)
			}
			bad := tcpSeg{src: f.client, dst: f.dst, sport: 40001, dport: 443, seq: 1001, ack: cookie + 1 + 0x1000, flags: tcpACK}
			if ret, _ := run(t, prog, bad.frame()); ret == xdpDrop || ret == xdpTX {
				t.Fatalf("bad ACK verdict %d, want it forwarded", ret)
			}
			wantEvents(t, m, v6, map[string]uint64{"challenge": 1, "invalid": 1})

			ackSeg := tcpSeg{src: f.client, dst: f.dst, sport: 40001, dport: 443, seq: 1001, ack: cookie + 1, flags: tcpACK,
				options: []byte{1, 1, 8, 10, 0, 0, 0, 2, 0, 0, 0, 0}}
			rseq, _, rflags := runTX(t, prog, ackSeg)
			if rflags != tcpRST || rseq != cookie+1 {
				t.Fatalf("answer to a valid ACK: flags %#x seq %d, want RST seq %d", rflags, rseq, cookie+1)
			}
			if !verified(t, m, f.client) {
				t.Fatal("source not verified by a valid ACK")
			}
			s := syn
			s.sport = 40002
			if ret, _ := run(t, prog, s.frame()); ret == xdpDrop || ret == xdpTX {
				t.Fatalf("SYN from a verified source verdict %d, want it forwarded", ret)
			}
			wantEvents(t, m, v6, map[string]uint64{"challenge": 1, "invalid": 1, "valid": 1, "passed": 1})
		})
	}
}

func TestScrubSynCookieDryRun(t *testing.T) {
	m, prog := loadSynCookieScrub(t, ebpf.SynCookieConfig{Mode: ebpf.SynCookiesOn})
	if err := m.SetMonitorMode(true); err != nil {
		t.Fatal(err)
	}
	for _, f := range scFamilies {
		syn := tcpSeg{src: f.client, dst: f.dst, sport: 40001, dport: 443, seq: 1000, flags: tcpSYN}
		if ret, _ := run(t, prog, syn.frame()); ret == xdpDrop || ret == xdpTX {
			t.Fatalf("%s: dry-run verdict %d, want the SYN forwarded", f.name, ret)
		}
		unsupported := syn
		if f.client.Is4() {
			unsupported.ipOptions = []byte{1, 1, 1, 0}
		} else {
			unsupported.destOpts = true
		}
		if ret, _ := run(t, prog, unsupported.frame()); ret == xdpDrop || ret == xdpTX {
			t.Fatalf("%s: dry-run verdict %d for a SYN with options, want it forwarded", f.name, ret)
		}
		wantEvents(t, m, f.client.Is6(), map[string]uint64{"dry_run": 2})
	}
}

func TestScrubSynCookieUnsupported(t *testing.T) {
	m, prog := loadSynCookieScrub(t, ebpf.SynCookieConfig{Mode: ebpf.SynCookiesOn})
	for _, f := range scFamilies {
		syn := tcpSeg{src: f.client, dst: f.dst, sport: 40001, dport: 443, seq: 1000, flags: tcpSYN}
		if f.client.Is4() {
			syn.ipOptions = []byte{1, 1, 1, 0} // NOPs
		} else {
			syn.destOpts = true
		}
		if ret, _ := run(t, prog, syn.frame()); ret != xdpDrop {
			t.Fatalf("%s: SYN that cannot be answered: verdict %d, want XDP_DROP", f.name, ret)
		}
		// Other segments with the same headers are left alone.
		ack := syn
		ack.flags = tcpACK
		if ret, _ := run(t, prog, ack.frame()); ret == xdpDrop || ret == xdpTX {
			t.Fatalf("%s: ACK with extra headers verdict %d, want it forwarded", f.name, ret)
		}
		wantEvents(t, m, f.client.Is6(), map[string]uint64{"unsupported": 1})
	}
}

func TestScrubSynCookieAllowlistAndTTL(t *testing.T) {
	m, prog := loadSynCookieScrub(t, ebpf.SynCookieConfig{Mode: ebpf.SynCookiesOn, TTL: time.Second})
	f := scFamilies[0]
	_, allowed, _ := net.ParseCIDR("198.51.100.0/24")
	if err := m.SyncAllowlist([]*net.IPNet{allowed}); err != nil {
		t.Fatal(err)
	}
	syn := tcpSeg{src: f.client, dst: f.dst, sport: 40001, dport: 443, seq: 1000, flags: tcpSYN}
	if ret, _ := run(t, prog, syn.frame()); ret == xdpDrop || ret == xdpTX {
		t.Fatalf("allowlisted SYN verdict %d, want it forwarded", ret)
	}
	if err := m.RemoveAllowlistEntry(allowed); err != nil {
		t.Fatal(err)
	}

	_, ack, _ := runTX(t, prog, syn)
	rst := tcpSeg{src: f.client, dst: f.dst, sport: 40001, dport: 443, seq: ack, flags: tcpRST}
	if ret, _ := run(t, prog, rst.frame()); ret != xdpDrop {
		t.Fatalf("valid RST verdict %d", ret)
	}
	if ret, _ := run(t, prog, syn.frame()); ret == xdpTX {
		t.Fatal("verified source challenged")
	}
	time.Sleep(1100 * time.Millisecond)
	if _, _, flags := runTX(t, prog, syn); flags != tcpSYN|tcpACK {
		t.Fatal("source not challenged again after the TTL")
	}
}

// seenBits counts the bits in the words of prog's syncookie_seen that were last
// set in second since (CLOCK_MONOTONIC) or later.
func seenBits(t *testing.T, prog *cebpf.Program, since uint64) int {
	t.Helper()
	info, err := prog.Info()
	if err != nil {
		t.Fatal(err)
	}
	ids, _ := info.MapIDs()
	for _, id := range ids {
		m, err := cebpf.NewMapFromID(id)
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		if mi, err := m.Info(); err != nil {
			t.Fatal(err)
		} else if mi.Name != "syncookie_seen" {
			continue
		}
		keys, words := make([]uint32, m.MaxEntries()), make([]uint64, m.MaxEntries())
		if _, err := m.BatchLookup(new(cebpf.MapBatchCursor), keys, words, nil); err != nil && !errors.Is(err, cebpf.ErrKeyNotExist) {
			t.Fatal(err)
		}
		n := 0
		for _, w := range words {
			if w>>32 >= since {
				n += bits.OnesCount32(uint32(w))
			}
		}
		return n
	}
	t.Fatal("program has no syncookie_seen map")
	return 0
}

// Every source that answers must pass afterwards, however many share a word of
// syncookie_seen.
func TestScrubSynCookieManySources(t *testing.T) {
	for _, f := range scFamilies {
		t.Run(f.name, func(t *testing.T) {
			cfg := ebpf.SynCookieConfig{Mode: ebpf.SynCookiesOn, TTL: time.Hour}
			m, prog := loadSynCookieScrub(t, cfg)
			// Random, because the hash spreads regular addresses so evenly that
			// they share no words.
			hosts := rand.New(rand.NewSource(1)).Perm(1 << 20)
			syn := func(i int) tcpSeg {
				b := f.client.AsSlice()
				binary.BigEndian.PutUint32(b[len(b)-4:], 11<<24|uint32(hosts[i]))
				src, _ := netip.AddrFromSlice(b)
				h := uint32(i) * 0x9E3779B1
				return tcpSeg{src: src, dst: f.dst, sport: uint16(h>>16) | 1024, dport: 443, seq: ^h, flags: tcpSYN, options: synOptions}
			}
			// The verdict of prog, and the reply.
			do := func(s tcpSeg) (uint32, []byte, error) {
				frame := s.frame()
				opts := &cebpf.RunOptions{Data: frame, DataOut: make([]byte, len(frame))}
				ret, err := prog.Run(opts)
				return ret, opts.DataOut, err
			}
			verify := func(from, to int) {
				t.Helper()
				const workers = 4
				errs := make([]error, workers)
				var wg sync.WaitGroup
				for w := range workers {
					wg.Go(func() {
						for i := from + w; i < to; i += workers {
							s := syn(i)
							ret, out, err := do(s)
							if err != nil || ret != xdpTX {
								errs[w] = fmt.Errorf("SYN %d: verdict %d, %v, want XDP_TX", i, ret, err)
								return
							}
							ack := binary.BigEndian.Uint32(out[len(out)-12:])
							rst := tcpSeg{src: s.src, dst: s.dst, sport: s.sport, dport: s.dport, seq: ack, flags: tcpRST}
							if ret, _, err := do(rst); err != nil || ret != xdpDrop {
								errs[w] = fmt.Errorf("answer %d: verdict %d, %v, want XDP_DROP", i, ret, err)
								return
							}
						}
					})
				}
				wg.Wait()
				if err := errors.Join(errs...); err != nil {
					t.Fatal(err)
				}
			}
			wantPassed := func(from, to int) {
				t.Helper()
				for i := from; i < to; i++ {
					if ret, _, err := do(syn(i)); err != nil || ret == xdpDrop || ret == xdpTX {
						t.Fatalf("SYN from verified source %d: verdict %d, %v, want it forwarded", i, ret, err)
					}
				}
			}
			const n = 20000
			for i := n; i < n+500; i++ { // checks the reply's checksums
				runTX(t, prog, syn(i))
			}
			verify(0, n)
			wantPassed(0, n)

			if got := seenBits(t, prog, 0); got < n*9/10 || got > n {
				t.Fatalf("%d bits set for %d sources", got, n)
			}

			// Words set longer ago than the TTL start over: of the 400 set
			// next, about 60 also have an old bit.
			cfg.TTL = time.Second
			if err := m.SetSynCookies(cfg); err != nil {
				t.Fatal(err)
			}
			time.Sleep(2100 * time.Millisecond)
			var now unix.Timespec
			if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &now); err != nil {
				t.Fatal(err)
			}
			verify(n-200, n+200)
			if got := seenBits(t, prog, uint64(now.Sec)); got > 400 {
				t.Fatalf("%d bits set for 400 sources, so old ones were kept", got)
			}
			cfg.TTL = time.Hour
			if err := m.SetSynCookies(cfg); err != nil {
				t.Fatal(err)
			}
			wantPassed(n-200, n+200)
		})
	}
}

// pinCPU keeps the test on one CPU, so the per-CPU SYN rate sees every SYN.
func pinCPU(t *testing.T) {
	t.Helper()
	runtime.LockOSThread()
	t.Cleanup(runtime.UnlockOSThread)
	var set unix.CPUSet
	set.Set(0)
	if err := unix.SchedSetaffinity(0, &set); err != nil {
		t.Fatal(err)
	}
}

func scSlot(a netip.Addr) uint32 {
	var w [4]uint32
	b := a.As16()
	if a.Is4() {
		w[0] = binary.LittleEndian.Uint32(a.AsSlice())
	} else {
		for i := range w {
			w[i] = binary.LittleEndian.Uint32(b[4*i:])
		}
	}
	return ((w[0] ^ w[1] ^ w[2] ^ w[3]) * 0x9E3779B1) >> (32 - 13)
}

func TestScrubSynCookieAuto(t *testing.T) {
	pinCPU(t)
	cpus, err := cebpf.PossibleCPU()
	if err != nil {
		t.Fatal(err)
	}
	const perCPU = 3
	m, prog := loadSynCookieScrub(t, ebpf.SynCookieConfig{Mode: ebpf.SynCookiesAuto, SynPPS: uint32(perCPU * cpus)})
	for _, f := range scFamilies {
		quiet := f.dst.Next()
		if scSlot(quiet) == scSlot(f.dst) {
			t.Fatalf("%v and %v share a slot", quiet, f.dst)
		}
		// The time window is one second; stay inside one.
		for time.Now().Nanosecond() > 500e6 {
			time.Sleep(10 * time.Millisecond)
		}
		syn := tcpSeg{src: f.attacker, dst: f.dst, sport: 1, dport: 80, seq: 1, flags: tcpSYN}
		for i := range perCPU {
			syn.sport = uint16(1000 + i)
			if ret, _ := run(t, prog, syn.frame()); ret == xdpTX || ret == xdpDrop {
				t.Fatalf("%s: SYN %d under the threshold verdict %d", f.name, i, ret)
			}
		}
		syn.sport = 2000
		runTX(t, prog, syn)
		// Answers count only while the destination is challenged.
		client := tcpSeg{src: f.client, dst: f.dst, sport: 3000, dport: 80, seq: 1, flags: tcpSYN}
		runTX(t, prog, client)
		q := client
		q.dst = quiet
		if ret, _ := run(t, prog, q.frame()); ret == xdpTX {
			t.Fatalf("%s: quiet destination challenged", f.name)
		}
		wantEvents(t, m, f.client.Is6(), map[string]uint64{"challenge": 2, "activated": 1})
	}
}

// A flood with few SYNs for each destination challenges all of them, and one
// that its own threshold already stops does not.
func TestScrubSynCookieAutoTotal(t *testing.T) {
	pinCPU(t)
	cpus, err := cebpf.PossibleCPU()
	if err != nil {
		t.Fatal(err)
	}
	const perDst, total = 2, 20
	for _, f := range scFamilies {
		cfg := ebpf.SynCookieConfig{Mode: ebpf.SynCookiesAuto, TTL: time.Minute, SynPPS: uint32(perDst * cpus), TotalSynPPS: uint32(total * cpus)}
		m, prog := loadSynCookieScrub(t, cfg)
		v6 := f.client.Is6()
		// The time window is one second; stay inside one.
		for time.Now().Nanosecond() > 300e6 {
			time.Sleep(10 * time.Millisecond)
		}
		syn := tcpSeg{src: f.attacker, dst: f.dst, sport: 1, dport: 80, seq: 1, flags: tcpSYN}
		for i := range 3 * total {
			syn.sport = uint16(1000 + i)
			if ret, _ := run(t, prog, syn.frame()); (ret == xdpTX) != (i >= perDst) {
				t.Fatalf("%s: SYN %d to one destination verdict %d", f.name, i, ret)
			}
		}
		challenged := uint64(3*total - perDst)
		wantEvents(t, m, v6, map[string]uint64{"activated": 1, "challenge": challenged})

		for i := range total { // perDst of them count already
			syn.dst = syn.dst.Next()
			if ret, _ := run(t, prog, syn.frame()); (ret == xdpTX) != (i >= total-perDst) {
				t.Fatalf("%s: SYN to destination %d verdict %d", f.name, i, ret)
			}
		}
		challenged += perDst
		wantEvents(t, m, v6, map[string]uint64{"activated": 1, "activated_all": 1, "challenge": challenged})

		// A client can verify itself at a destination with no SYNs so far.
		client := tcpSeg{src: f.client, dst: syn.dst.Next(), sport: 3000, dport: 80, seq: 1, flags: tcpSYN}
		_, ack, _ := runTX(t, prog, client)
		rst := client
		rst.seq, rst.flags = ack, tcpRST
		if ret, _ := run(t, prog, rst.frame()); ret != xdpDrop || !verified(t, m, f.client) {
			t.Fatalf("%s: answer verdict %d, verified %v", f.name, ret, verified(t, m, f.client))
		}
		if ret, _ := run(t, prog, client.frame()); ret == xdpDrop || ret == xdpTX {
			t.Fatalf("%s: SYN from a verified source verdict %d", f.name, ret)
		}

		// A threshold of 0 ends the challenges at once, except where a
		// destination is over its own.
		cfg.TotalSynPPS = 0
		if err := m.SetSynCookies(cfg); err != nil {
			t.Fatal(err)
		}
		syn.dst = client.dst
		for range total {
			syn.dst = syn.dst.Next()
			if ret, _ := run(t, prog, syn.frame()); ret == xdpDrop || ret == xdpTX {
				t.Fatalf("%s: SYN challenged without a total threshold: %d", f.name, ret)
			}
		}
		syn.dst = f.dst
		runTX(t, prog, syn)
	}
}

const scAllSlot = 1 << 13 // SC_ALL_SLOT

// scActiveMap is syncookie_active: until when each slot is challenged.
func scActiveMap(t *testing.T, prog *cebpf.Program) *cebpf.Map {
	t.Helper()
	info, err := prog.Info()
	if err != nil {
		t.Fatal(err)
	}
	ids, ok := info.MapIDs()
	if !ok {
		t.Fatal("no map IDs")
	}
	for _, id := range ids {
		m, err := cebpf.NewMapFromID(id)
		if err != nil {
			t.Fatal(err)
		}
		mi, err := m.Info()
		if err != nil {
			t.Fatal(err)
		}
		if mi.Name == "syncookie_activ" { // the kernel keeps 15 characters
			t.Cleanup(func() { _ = m.Close() })
			return m
		}
		_ = m.Close()
	}
	t.Fatal("no syncookie_active map")
	return nil
}

func monotonicNS(t *testing.T) uint64 {
	t.Helper()
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		t.Fatal(err)
	}
	return uint64(ts.Nano())
}

// freshWindow waits for the start of a new one-second window of the program,
// which counts from CLOCK_MONOTONIC.
func freshWindow(t *testing.T) {
	t.Helper()
	time.Sleep(time.Duration(1e9-monotonicNS(t)%1e9) + time.Millisecond)
}

func setCPU(t *testing.T, cpu int) {
	t.Helper()
	var set unix.CPUSet
	set.Set(cpu)
	if err := unix.SchedSetaffinity(0, &set); err != nil {
		t.Fatal(err)
	}
}

// scSpread returns SYNs of an unverified source, each to another destination.
func scSpread(f scFamily) func() tcpSeg {
	syn := tcpSeg{src: f.attacker, dst: f.dst, sport: 1000, dport: 80, seq: 1, flags: tcpSYN}
	return func() tcpSeg {
		syn.dst = syn.dst.Next()
		return syn
	}
}

// loadTotalScrub challenges all destinations from perCPU+1 SYNs on one CPU.
func loadTotalScrub(t *testing.T, perCPU int) (*ebpf.Maps, *cebpf.Program) {
	t.Helper()
	cpus, err := cebpf.PossibleCPU()
	if err != nil {
		t.Fatal(err)
	}
	return loadSynCookieScrub(t, ebpf.SynCookieConfig{Mode: ebpf.SynCookiesAuto, SynPPS: 1 << 31, TotalSynPPS: uint32(perCPU * cpus)})
}

// The total is split over CPUs. However uneven the load, challenges start no
// later than at the total, and at the earliest once one CPU is over its share.
func TestScrubSynCookieTotalUneven(t *testing.T) {
	if runtime.NumCPU() < 2 {
		t.Skip("needs two CPUs")
	}
	cpus, err := cebpf.PossibleCPU()
	if err != nil {
		t.Fatal(err)
	}
	const share = 20
	for name, others := range map[string]int{"one CPU": 0, "uneven": share / 2, "others at their share": share} {
		t.Run(name, func(t *testing.T) {
			pinCPU(t)
			_, prog := loadTotalScrub(t, share)
			next := scSpread(scFamilies[0])
			freshWindow(t)
			sent := 0
			for cpu := 1; cpu < runtime.NumCPU(); cpu++ {
				setCPU(t, cpu)
				for range others {
					sent++
					if ret, _ := run(t, prog, next().frame()); ret == xdpTX {
						t.Fatalf("challenged on CPU %d within its share", cpu)
					}
				}
			}
			setCPU(t, 0)
			for i := range share + 1 {
				if ret, _ := run(t, prog, next().frame()); (ret == xdpTX) != (i == share) {
					t.Fatalf("SYN %d on the busy CPU: verdict %d", i+1, ret)
				}
				sent++
			}
			if sent > share*cpus+1 {
				t.Errorf("challenges started after %d SYNs, later than the total of %d", sent, share*cpus)
			}
			// One CPU over its share starts them for all.
			setCPU(t, 1)
			runTX(t, prog, next())
		})
	}
}

// IPv4 and IPv6 SYNs add up to one total, which challenges both.
func TestScrubSynCookieTotalMixedFamilies(t *testing.T) {
	pinCPU(t)
	const share = 20
	m, prog := loadTotalScrub(t, share)
	next := []func() tcpSeg{scSpread(scFamilies[0]), scSpread(scFamilies[1])}
	freshWindow(t)
	for i := range share { // 10 of each: exactly the threshold
		if ret, _ := run(t, prog, next[i%2]().frame()); ret == xdpTX || ret == xdpDrop {
			t.Fatalf("SYN %d of %d: verdict %d, want it forwarded", i+1, share, ret)
		}
	}
	runTX(t, prog, next[1]())
	runTX(t, prog, next[0]())
	wantEvents(t, m, false, map[string]uint64{"challenge": 1})
	wantEvents(t, m, true, map[string]uint64{"challenge": 1, "activated_all": 1})
}

// Challenges last 30 s from the last second in which the rate was over the
// threshold, for one destination as for all. The test moves the end instead of
// waiting for it.
func TestScrubSynCookieHold(t *testing.T) {
	const share, hold = 5, uint64(30e9)
	cpus, err := cebpf.PossibleCPU()
	if err != nil {
		t.Fatal(err)
	}
	f := scFamilies[0]
	one := tcpSeg{src: f.attacker, dst: f.dst, sport: 1000, dport: 80, seq: 1, flags: tcpSYN}
	for _, tc := range []struct {
		name, event string
		slot        uint32
		cfg         ebpf.SynCookieConfig
		next        func() tcpSeg
	}{
		{"one destination", "activated", scSlot(f.dst), ebpf.SynCookieConfig{SynPPS: uint32(share * cpus)}, func() tcpSeg { return one }},
		{"all destinations", "activated_all", scAllSlot, ebpf.SynCookieConfig{SynPPS: 1 << 31, TotalSynPPS: uint32(share * cpus)}, scSpread(f)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pinCPU(t)
			tc.cfg.Mode = ebpf.SynCookiesAuto
			m, prog := loadSynCookieScrub(t, tc.cfg)
			active := scActiveMap(t, prog)
			end := func() (v uint64) {
				t.Helper()
				if err := active.Lookup(tc.slot, &v); err != nil {
					t.Fatal(err)
				}
				return v
			}
			setEnd := func(v uint64) {
				t.Helper()
				if err := active.Put(tc.slot, v); err != nil {
					t.Fatal(err)
				}
			}
			send := func(n int) (last uint32) {
				t.Helper()
				for range n {
					last, _ = run(t, prog, tc.next().frame())
				}
				return last
			}
			// wantFullHold: the challenges end 30 s after a time since before.
			wantFullHold := func(before uint64) {
				t.Helper()
				if got := end(); got < before+hold || got > monotonicNS(t)+hold {
					t.Fatalf("challenges end in %v, want 30s", time.Duration(got-before))
				}
			}

			freshWindow(t)
			if send(share) == xdpTX || end() != 0 {
				t.Fatal("challenged at the threshold, want only above it")
			}
			before := monotonicNS(t)
			if send(1) != xdpTX {
				t.Fatal("not challenged above the threshold")
			}
			wantFullHold(before)
			first := end()
			if send(share); end() != first {
				t.Fatal("extended twice within a second")
			}

			// Quiet again: still challenged, not extended.
			soon := monotonicNS(t) + 10e9
			setEnd(soon)
			freshWindow(t)
			if send(share) != xdpTX {
				t.Fatal("not challenged during the hold")
			}
			if end() != soon {
				t.Fatal("extended at a rate within the threshold")
			}
			before = monotonicNS(t)
			send(1)
			wantFullHold(before)
			if got := scEvents(t, m, false)[tc.event]; got != 1 {
				t.Fatalf("%s = %d after an extension, want 1", tc.event, got)
			}

			// The hold has run out.
			setEnd(monotonicNS(t))
			freshWindow(t)
			if send(share) == xdpTX {
				t.Fatal("still challenged after the hold")
			}
			if send(1) != xdpTX {
				t.Fatal("challenges did not start again")
			}
			if got := scEvents(t, m, false)[tc.event]; got != 2 {
				t.Fatalf("%s = %d after starting again, want 2", tc.event, got)
			}
		})
	}
}

// Several CPUs go over the threshold at the same moment: one of them starts the
// challenges, they count once, and every CPU challenges from then on.
func TestScrubSynCookieTotalConcurrent(t *testing.T) {
	cpus := runtime.NumCPU()
	if cpus < 2 {
		t.Skip("needs two CPUs")
	}
	const rounds = 3000
	m, prog := loadTotalScrub(t, 1)
	active := scActiveMap(t, prog)
	// Threads meet at the start and the end of each round.
	var start, done atomic.Int64
	var failed atomic.Bool
	meet := func(at *atomic.Int64, round int) {
		at.Add(1)
		for at.Load() < int64(round*cpus) && !failed.Load() {
			runtime.Gosched()
		}
	}
	var wg sync.WaitGroup
	for cpu := range cpus {
		wg.Go(func() {
			fail := func(format string, args ...any) {
				failed.Store(true)
				t.Errorf(format, args...)
			}
			runtime.LockOSThread() // never unlocked: the pinned thread dies with the goroutine
			var set unix.CPUSet
			set.Set(cpu)
			if err := unix.SchedSetaffinity(0, &set); err != nil {
				fail("CPU %d: %v", cpu, err)
				return
			}
			next := scSpread(scFamilies[cpu%2])
			for round := 1; round <= rounds && !failed.Load(); round++ {
				if cpu == 0 { // the challenges have ended
					if err := active.Put(uint32(scAllSlot), uint64(0)); err != nil {
						fail("%v", err)
						return
					}
				}
				meet(&start, round)
				// Two SYNs go over the threshold even in a new second.
				for i := range 3 {
					ret, err := prog.Run(&cebpf.RunOptions{Data: next().frame()})
					if err != nil || (i == 2 && ret != xdpTX) {
						fail("round %d, CPU %d: verdict %d, %v", round, cpu, ret, err)
						return
					}
				}
				meet(&done, round)
			}
		})
	}
	wg.Wait()
	if t.Failed() {
		return
	}
	if got := scEvents(t, m, false)["activated_all"] + scEvents(t, m, true)["activated_all"]; got != rounds {
		t.Errorf("activated_all = %d after %d starts", got, rounds)
	}
}

func TestScrubSynCookieCap(t *testing.T) {
	// 10/s with a 100 ms burst admits two back to back; the steps below take
	// far less than the 100 ms that frees the next slot.
	m, prog := loadSynCookieScrub(t, ebpf.SynCookieConfig{Mode: ebpf.SynCookiesOn, MaxPPS: 10})
	v4, v6 := scFamilies[0], scFamilies[1]
	syn := func(f scFamily, src netip.Addr) tcpSeg {
		return tcpSeg{src: src, dst: f.dst, sport: 40001, dport: 443, seq: 1000, flags: tcpSYN}
	}
	// Both families draw on one budget.
	_, ack, _ := runTX(t, prog, syn(v4, v4.client))
	runTX(t, prog, syn(v6, v6.client))
	for _, f := range scFamilies {
		if ret, _ := run(t, prog, syn(f, f.attacker).frame()); ret != xdpDrop {
			t.Fatalf("%s: SYN over the cap verdict %d, want XDP_DROP", f.name, ret)
		}
	}
	// Answers and verified sources are not capped.
	rst := tcpSeg{src: v4.client, dst: v4.dst, sport: 40001, dport: 443, seq: ack, flags: tcpRST}
	if ret, _ := run(t, prog, rst.frame()); ret != xdpDrop || !verified(t, m, v4.client) {
		t.Fatalf("valid RST over the cap verdict %d, verified %v", ret, verified(t, m, v4.client))
	}
	if ret, _ := run(t, prog, syn(v4, v4.client).frame()); ret == xdpDrop || ret == xdpTX {
		t.Fatalf("verified SYN over the cap verdict %d, want it forwarded", ret)
	}
	wantEvents(t, m, false, map[string]uint64{"challenge": 1, "suppressed": 1, "valid": 1, "passed": 1})
	wantEvents(t, m, true, map[string]uint64{"challenge": 1, "suppressed": 1})

	time.Sleep(1100 * time.Millisecond)
	runTX(t, prog, syn(v6, v6.attacker))
}

func TestScrubSynCookieCapDryRun(t *testing.T) {
	// 5/s: one slot per 200 ms, longer than the burst allowance.
	m, prog := loadSynCookieScrub(t, ebpf.SynCookieConfig{Mode: ebpf.SynCookiesOn, MaxPPS: 5})
	if err := m.SetMonitorMode(true); err != nil {
		t.Fatal(err)
	}
	f := scFamilies[0]
	for _, port := range []uint16{40001, 40002} {
		syn := tcpSeg{src: f.attacker, dst: f.dst, sport: port, dport: 443, seq: 1000, flags: tcpSYN}
		if ret, _ := run(t, prog, syn.frame()); ret == xdpDrop || ret == xdpTX {
			t.Fatalf("dry-run verdict %d, want the SYN forwarded", ret)
		}
	}
	wantEvents(t, m, false, map[string]uint64{"dry_run": 1, "suppressed": 1})
}

func TestScrubSynCookieCapAllCPUs(t *testing.T) {
	if runtime.NumCPU() < 2 {
		t.Skip("needs two CPUs")
	}
	runtime.LockOSThread()
	t.Cleanup(runtime.UnlockOSThread)
	onCPU := func(cpu int) {
		var set unix.CPUSet
		set.Set(cpu)
		if err := unix.SchedSetaffinity(0, &set); err != nil {
			t.Fatal(err)
		}
	}
	m, prog := loadSynCookieScrub(t, ebpf.SynCookieConfig{Mode: ebpf.SynCookiesOn, MaxPPS: 10})
	f := scFamilies[0]
	syn := tcpSeg{src: f.attacker, dst: f.dst, sport: 40001, dport: 443, seq: 1000, flags: tcpSYN}
	// CPU 0 takes the whole burst; CPU 1 has no share of its own.
	onCPU(0)
	runTX(t, prog, syn)
	runTX(t, prog, syn)
	onCPU(1)
	if ret, _ := run(t, prog, syn.frame()); ret != xdpDrop {
		t.Fatalf("SYN on another CPU over the cap verdict %d, want XDP_DROP", ret)
	}
	wantEvents(t, m, false, map[string]uint64{"challenge": 2, "suppressed": 1})
}
