//go:build linux && e2e_ebpf

// Tests the TC-side TCP option parsing through BPF_PROG_TEST_RUN with perf
// events: parse_tcp_timestamp must read timestamps only from the declared
// options area, reject one that runs past the end of the TCP header, and stay
// independent of where VLAN tags and IPv6 extension headers put the TCP
// header. Requires root and `make bpf`:
//
//	sudo -E go test -tags e2e_ebpf -run 'TCPTime|TCVlanExtension' -v ./pkg/collector/
package collector

import (
	"encoding/binary"
	"net"
	"os"
	"runtime"
	"testing"

	"golang.org/x/sys/unix"

	"PacketYeeter/pkg/collector/ebpf"

	cebpfperf "github.com/cilium/ebpf/perf"
)

// pinToCPU0 keeps BPF_PROG_TEST_RUN and the perf ring on one CPU so events
// arrive in order.
func pinToCPU0(t *testing.T) {
	t.Helper()
	runtime.LockOSThread()
	t.Cleanup(func() {
		runtime.UnlockOSThread()
	})
	var orig, set unix.CPUSet
	if err := unix.SchedGetaffinity(0, &orig); err != nil {
		t.Fatalf("get affinity: %v", err)
	}
	t.Cleanup(func() {
		unix.SchedSetaffinity(0, &orig)
	})
	set.Set(0)
	if err := unix.SchedSetaffinity(0, &set); err != nil {
		t.Fatalf("pin to CPU 0: %v", err)
	}
}

// readMeta reads the next event_metadata record from the events perf map.
func readMeta(t *testing.T, rd *cebpfperf.Reader) ebpf.EventMetadata {
	t.Helper()
	rec, err := rd.Read()
	if err != nil {
		t.Fatalf("read perf event: %v", err)
	}
	meta, err := ebpf.DecodeEventMetadata(rec.RawSample)
	if err != nil {
		t.Fatalf("decode event metadata (%d bytes): %v", len(rec.RawSample), err)
	}
	return meta
}

// tcpWithOptions builds a TCP header of doff*4 bytes with the given options
// and flags, sport 40001, dport 80.
func tcpWithOptions(doff byte, opts []byte, flags byte) []byte {
	b := make([]byte, int(doff)*4)
	binary.BigEndian.PutUint16(b[0:], 40001)
	binary.BigEndian.PutUint16(b[2:], 80)
	binary.BigEndian.PutUint32(b[4:], 1)
	b[12] = doff << 4
	b[13] = flags
	binary.BigEndian.PutUint16(b[14:], 64240)
	copy(b[20:], opts)
	return b
}

// withVLANAfterEth inserts an 802.1Q tag behind the Ethernet header.
func withVLANAfterEth(pkt []byte) []byte {
	out := append([]byte{}, pkt[:12]...)
	out = append(out, 0x81, 0x00, 0x00, 0x07)
	return append(out, pkt[12:]...)
}

// TestTCPTimeOptions checks the timestamp parse on the TC ingress path: a
// complete timestamp option is reported, a truncated one (running past the
// end of the declared TCP header) is not, and payload behind a minimal header
// is never mistaken for options.
func TestTCPTimeOptions(t *testing.T) {
	pinToCPU0(t)
	coll := loadPrograms(t, "tc_ingress_syn_monitor")
	rd, err := cebpfperf.NewReader(coll.Maps["events"], os.Getpagesize())
	if err != nil {
		t.Fatalf("perf reader: %v", err)
	}
	t.Cleanup(func() { rd.Close() })
	p := coll.Programs["tc_ingress_syn_monitor"]

	src4 := net.ParseIP("198.51.100.41").To4()
	src6 := net.ParseIP("2001:db8:1::41")

	// vTCP carries MSS, SACK-permitted and a full timestamp: ts_val 0x01020304.
	pkt := vIPv4(6, src4, vDst4, vTCP(40000, tcpSYN))
	if got := runProg(t, p, pkt, 1); got != 0 {
		t.Fatalf("SYN with timestamp: verdict %d, want TC_ACT_OK", got)
	}
	meta := readMeta(t, rd)
	if meta.HasTimestamp != 1 || meta.TsVal != 0x01020304 || meta.TsEcr != 0 {
		t.Errorf("full timestamp option: has_timestamp=%d ts_val=%#x ts_ecr=%#x, want 1, 0x01020304, 0",
			meta.HasTimestamp, meta.TsVal, meta.TsEcr)
	}

	// A timestamp option that runs past the end of the TCP header: doff=7
	// declares 8 option bytes, the timestamp needs 10. The missing bytes must
	// not be zero-filled into a ts_ecr.
	truncated := tcpWithOptions(7, []byte{2, 4, 0x05, 0xb4, 8, 10, 0x01, 0x02}, tcpSYN)
	pkt = vIPv4(6, src4, vDst4, append(truncated, []byte("payload")...))
	if got := runProg(t, p, pkt, 1); got != 0 {
		t.Fatalf("truncated timestamp: verdict %d, want TC_ACT_OK", got)
	}
	meta = readMeta(t, rd)
	if meta.HasTimestamp != 0 {
		t.Errorf("truncated timestamp option accepted: ts_val=%#x ts_ecr=%#x, want has_timestamp=0",
			meta.TsVal, meta.TsEcr)
	}

	// A minimal-header SYN whose payload begins like a timestamp option.
	payloadSyn := vTCP(40002, tcpSYN)[:20]
	payloadSyn = append(payloadSyn, []byte{8, 10, 1, 2, 3, 4, 0, 0, 0, 0}...)
	pkt = vIPv4(6, src4, vDst4, payloadSyn)
	if got := runProg(t, p, pkt, 1); got != 0 {
		t.Fatalf("payload-lookalike SYN: verdict %d, want TC_ACT_OK", got)
	}
	meta = readMeta(t, rd)
	if meta.HasTimestamp != 0 {
		t.Errorf("payload parsed as options: ts_val=%#x, want has_timestamp=0", meta.TsVal)
	}

	// IPv6 timestamps parse too.
	pkt = vIPv6(6, src6, vDst6, vTCP(40003, tcpSYN))
	if got := runProg(t, p, pkt, 1); got != 0 {
		t.Fatalf("v6 SYN with timestamp: verdict %d, want TC_ACT_OK", got)
	}
	meta = readMeta(t, rd)
	if meta.HasTimestamp != 1 || meta.TsVal != 0x01020304 || meta.IsV6 != 1 {
		t.Errorf("v6 timestamp option: has_timestamp=%d is_v6=%d ts_val=%#x, want 1, 1, 0x01020304",
			meta.HasTimestamp, meta.IsV6, meta.TsVal)
	}
}

// TestTCVlanExtensionHeaders keeps VLAN-tagged and extension-header-wrapped
// TCP visible to the TC handshake monitor: the handshake is tracked, and the
// event reports how many extension headers the walker consumed.
func TestTCVlanExtensionHeaders(t *testing.T) {
	pinToCPU0(t)
	coll := loadPrograms(t, "tc_ingress_syn_monitor")
	p := coll.Programs["tc_ingress_syn_monitor"]

	src4 := net.ParseIP("198.51.100.42").To4()
	src6 := net.ParseIP("2001:db8:1::42")

	// VLAN-tagged IPv4 SYN: tracked like an untagged one.
	pkt := withVLANAfterEth(vIPv4(6, src4, vDst4, vTCP(40004, tcpSYN)))
	if got := runProg(t, p, pkt, 1); got != 0 {
		t.Fatalf("VLAN-tagged v4 SYN: verdict %d, want TC_ACT_OK", got)
	}
	countPending[[12]byte](t, "v4 behind VLAN", coll.Maps["pending_handshakes"], 1)

	// IPv6 SYN behind a Hop-by-Hop header: tracked, and the event says one
	// extension header was consumed.
	hbh := []byte{6, 0, 0, 0, 0, 0, 0, 0} // next header TCP, one 8-byte header
	pkt = vIPv6(0, src6, vDst6, append(hbh, vTCP(40005, tcpSYN)...))
	rd, err := cebpfperf.NewReader(coll.Maps["events"], os.Getpagesize())
	if err != nil {
		t.Fatalf("perf reader: %v", err)
	}
	t.Cleanup(func() { rd.Close() })
	if got := runProg(t, p, pkt, 1); got != 0 {
		t.Fatalf("v6 SYN behind hop-by-hop: verdict %d, want TC_ACT_OK", got)
	}
	meta := readMeta(t, rd)
	if meta.Ipv6ExtHeaders != 1 || meta.IsV6 != 1 || meta.HasTimestamp != 1 {
		t.Errorf("hop-by-hop event: ext_headers=%d is_v6=%d has_timestamp=%d, want 1, 1, 1",
			meta.Ipv6ExtHeaders, meta.IsV6, meta.HasTimestamp)
	}
	countPending[[36]byte](t, "v6 behind hop-by-hop", coll.Maps["pending_handshakes_v6"], 1)
}
