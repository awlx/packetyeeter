//go:build linux && e2e_hwdrop

// Runs the filters in a real kernel: frames go into one end of a link, and the
// other end must count exactly those that the Match describes. By default a
// veth pair and tc in software; with HWDROP_TX and HWDROP_RX set to two
// connected ports, the filters go into the card of HWDROP_RX. Needs root,
// and sch_ingress, cls_flower and act_gact in the kernel:
//
//	go test -tags e2e_hwdrop -run TestKernel ./pkg/collector/hwdrop
package hwdrop

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"PacketYeeter/pkg/scrubrules"

	"github.com/sirupsen/logrus"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// frame builds p. Later fragments carry bytes where the ports would be.
func frame(p packet, dst net.HardwareAddr) []byte {
	l4 := []byte{}
	switch p.proto {
	case protoTCP:
		l4 = make([]byte, 20)
		l4[12], l4[13] = 5<<4, p.flags
	case protoUDP:
		l4 = make([]byte, 8)
		binary.BigEndian.PutUint16(l4[4:], 8)
	default:
		l4 = make([]byte, 24)
	}
	if p.proto == protoTCP || p.proto == protoUDP {
		binary.BigEndian.PutUint16(l4[0:], p.sport)
		binary.BigEndian.PutUint16(l4[2:], p.dport)
	}
	b := append(append([]byte{}, dst...), 2, 0, 0, 0, 0, 99)
	if p.src.Is4() {
		b = binary.BigEndian.AppendUint16(b, unix.ETH_P_IP)
		ip := make([]byte, 20)
		ip[0], ip[8], ip[9] = 0x45, 64, p.proto
		binary.BigEndian.PutUint16(ip[2:], uint16(20+len(l4)))
		if p.frag {
			off := uint16(0x2000) // more fragments
			if p.later {
				off = 100
			}
			binary.BigEndian.PutUint16(ip[6:], off)
		}
		copy(ip[12:], p.src.AsSlice())
		copy(ip[16:], p.dst.AsSlice())
		var sum uint32
		for i := 0; i < 20; i += 2 {
			sum += uint32(binary.BigEndian.Uint16(ip[i:]))
		}
		for sum>>16 != 0 {
			sum = sum&0xffff + sum>>16
		}
		binary.BigEndian.PutUint16(ip[10:], ^uint16(sum))
		b = append(b, ip...)
	} else {
		b = binary.BigEndian.AppendUint16(b, unix.ETH_P_IPV6)
		next := p.proto
		if p.frag {
			fh := make([]byte, 8)
			fh[0] = p.proto
			off := uint16(1)
			if p.later {
				off = 800
			}
			binary.BigEndian.PutUint16(fh[2:], off)
			l4, next = append(fh, l4...), 44
		}
		ip := make([]byte, 40)
		ip[0], ip[6], ip[7] = 0x60, next, 64
		binary.BigEndian.PutUint16(ip[4:], uint16(len(l4)))
		copy(ip[8:], p.src.AsSlice())
		copy(ip[24:], p.dst.AsSlice())
		b = append(b, ip...)
	}
	b = append(b, l4...)
	for len(b) < 60 {
		b = append(b, 0)
	}
	return b
}

type wire struct {
	card *tcCard
	send func(t *testing.T, p packet)
	// sendTagged puts VLAN 5 in front, with this EtherType.
	sendTagged func(t *testing.T, p packet, tpid uint16)
	hw         bool
}

func newWire(t *testing.T) *wire {
	tx, rx := os.Getenv("HWDROP_TX"), os.Getenv("HWDROP_RX")
	hw := tx != ""
	if !hw {
		tx, rx = "hwd0", "hwd1"
		if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: tx}, PeerName: rx}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if l, err := netlink.LinkByName(tx); err == nil {
				netlink.LinkDel(l)
			}
		})
	}
	for _, name := range []string{tx, rx} {
		l, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkSetUp(l); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(time.Second)
	var card *tcCard
	if hw {
		c, err := OpenTC(rx)
		if err != nil {
			t.Fatal(err)
		}
		card = c.(*tcCard)
	} else {
		c, err := openTC(rx, true)
		if err != nil {
			t.Fatal(err)
		}
		card = c
	}
	t.Cleanup(func() { card.Close() })
	in, err := net.InterfaceByName(tx)
	if err != nil {
		t.Fatal(err)
	}
	out, err := net.InterfaceByName(rx)
	if err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	send := func(t *testing.T, b []byte) {
		if err := unix.Sendto(fd, b, 0, &unix.SockaddrLinklayer{Ifindex: in.Index}); err != nil {
			t.Fatal(err)
		}
	}
	return &wire{card: card, hw: hw, send: func(t *testing.T, p packet) {
		send(t, frame(p, out.HardwareAddr))
	}, sendTagged: func(t *testing.T, p packet, tpid uint16) {
		b := frame(p, out.HardwareAddr)
		tag := binary.BigEndian.AppendUint16(nil, tpid)
		send(t, append(append(append([]byte{}, b[:12]...), append(tag, 0, 5)...), b[12:]...))
	}}
}

// settle waits until the counters stop. mlx5 reads them once a second.
func (w *wire) settle() {
	if w.hw {
		time.Sleep(2500 * time.Millisecond)
	} else {
		time.Sleep(50 * time.Millisecond)
	}
}

func TestKernelFiltersMatchExactly(t *testing.T) {
	w := newWire(t)
	r := rand.New(rand.NewSource(3))
	rules := 150
	if w.hw {
		rules = 25
	}
	handle, taken := uint32(0), 0
	for i := 0; i < rules; {
		v6 := i%2 == 1
		pr := randRule(r, fmt.Sprint(i), v6)
		rule := parseRule(t, pr)
		matches, err := Translate(rule)
		if err != nil {
			continue
		}
		i++
		first := handle + 1
		for _, m := range matches {
			handle++
			if err := w.card.Install(handle, m); err != nil {
				t.Fatalf("install %+v: %v", m, err)
			}
		}
		var want, fragments uint64 // fragments: of want, IPv6 with a protocol
		var sent []packet
		for range 200 {
			p := randPacket(r, v6)
			hit := false
			for _, m := range matches {
				hit = hit || m.matches(p)
			}
			if hit {
				want++
				if v6 && p.frag && !matches[0].AnyProto {
					fragments++
				}
				sent = append(sent, p)
			}
			w.send(t, p)
		}
		taken += int(want)
		w.settle()
		stats, err := w.card.Read()
		if err != nil {
			t.Fatal(err)
		}
		var got Counts
		for _, s := range stats {
			got.add(s.Counts)
		}
		// The protocol of an IPv6 fragment stands behind an extension header, and
		// a card may stop before it. What it lets through is up to XDP.
		least := want
		if w.hw {
			least -= fragments
		}
		if got.Packets < least || got.Packets > want || len(stats) != len(matches) {
			t.Errorf("dropped %d of %d, %d filters of %d\nrule %v\nfilters %+v\nhits %+v", got.Packets, want, len(stats), len(matches), pr, matches, sent)
		}
		if want > 0 {
			t.Logf("rule %d: %d filters, %d packets, %d frame bytes", i, len(matches), got.Packets, got.FrameBytes)
		}
		for h := first; h <= handle; h++ {
			if err := w.card.Remove(h); err != nil {
				t.Fatal(err)
			}
		}
	}
	if taken < 100 {
		t.Fatalf("only %d packets hit a filter", taken)
	}
}

// The card leaves frames with a VLAN tag to XDP. tc in software looks behind the
// tag, so this says nothing there.
func TestKernelVLAN(t *testing.T) {
	w := newWire(t)
	if !w.hw {
		t.Skip("needs HWDROP_TX and HWDROP_RX")
	}
	p := packet{src: netip.MustParseAddr("198.51.100.1"), dst: netip.MustParseAddr("192.0.2.1"), proto: protoUDP, sport: 1, dport: 2}
	for i, m := range []Match{
		{Dst: netip.MustParsePrefix("192.0.2.1/32"), AnyProto: true},
		{Dst: netip.MustParsePrefix("192.0.2.1/32"), Proto: protoUDP, DstPort: Masked{Value: 2, Mask: 0xffff}, Frag: FragNone},
	} {
		handle := uint32(i + 1)
		if err := w.card.Install(handle, m); err != nil {
			t.Fatal(err)
		}
		count := func(what string, send func()) uint64 {
			before, err := w.card.Read()
			if err != nil {
				t.Fatal(err)
			}
			for range 20 {
				send()
			}
			w.settle()
			after, err := w.card.Read()
			if err != nil {
				t.Fatal(err)
			}
			n := after[handle].Packets - before[handle].Packets
			t.Logf("%+v: %d of 20 dropped, %s", m, n, what)
			return n
		}
		if n := count("untagged", func() { w.send(t, p) }); n != 20 {
			t.Errorf("dropped %d of 20 without a tag", n)
		}
		if n := count("802.1Q", func() { w.sendTagged(t, p, unix.ETH_P_8021Q) }); n != 0 {
			t.Errorf("dropped %d with a tag", n)
		}
		// Only for the log: XDP has the same rules behind a tag, so either is right.
		count("802.1ad", func() { w.sendTagged(t, p, unix.ETH_P_8021AD) })
		if err := w.card.Remove(handle); err != nil {
			t.Fatal(err)
		}
	}
}

// The driver says when it took the counts, which CountDelay and ledger rely on.
func TestKernelCountTime(t *testing.T) {
	w := newWire(t)
	dst := netip.MustParseAddr("192.0.2.77")
	if err := w.card.Install(1, Match{Dst: netip.PrefixFrom(dst, 32), AnyProto: true}); err != nil {
		t.Fatal(err)
	}
	defer w.card.Remove(1)
	const gap = 5 * time.Millisecond
	p := packet{src: netip.MustParseAddr("198.51.100.1"), dst: dst, proto: protoUDP, sport: 1, dport: 2}
	var sent []time.Time
	var reads []Sample
	var at []time.Time
	next, nextRead := time.Now(), time.Now().Add(700*time.Millisecond)
	for end := next.Add(8 * time.Second); next.Before(end); next = next.Add(gap) {
		time.Sleep(time.Until(next))
		w.send(t, p)
		sent = append(sent, time.Now())
		if time.Now().After(nextRead) {
			stats, err := w.card.Read()
			if err != nil {
				t.Fatal(err)
			}
			reads, at = append(reads, stats[1]), append(at, time.Now())
			nextRead = nextRead.Add(700 * time.Millisecond)
		}
	}
	checked := 0
	for i, r := range reads {
		if r.Packets == 0 {
			continue
		}
		before := 0
		for before < len(sent) && !sent[before].After(r.At) {
			before++
		}
		// 10 ms of resolution, a tick of the kernel, and the emulated wire.
		off := time.Duration(int64(before)-int64(r.Packets)) * gap
		t.Logf("read %d: counts are %v old, %d packets, %d sent by then", i, at[i].Sub(r.At).Round(time.Millisecond), r.Packets, before)
		if off < -60*time.Millisecond || off > 200*time.Millisecond {
			t.Errorf("read %d: the counts belong to a time %v away", i, off)
		}
		if at[i].Sub(r.At) > maxDriverPeriod {
			t.Errorf("read %d: %v old", i, at[i].Sub(r.At))
		}
		checked++
	}
	if checked < 5 {
		t.Errorf("only %d of %d reads had packets", checked, len(reads))
	}
}

func TestKernelRemoveQdisc(t *testing.T) {
	w := newWire(t)
	link, err := netlink.LinkByIndex(w.card.ifindex)
	if err != nil {
		t.Fatal(err)
	}
	name := link.Attrs().Name
	has := func() bool {
		qdiscs, err := netlink.QdiscList(link)
		if err != nil {
			t.Fatal(err)
		}
		for _, q := range qdiscs {
			if q.Type() == "clsact" {
				return true
			}
		}
		return false
	}
	remove := func(want bool, what string) {
		t.Helper()
		if err := RemoveQdisc(name); err != nil {
			t.Errorf("%s: %v", what, err)
		}
		if has() != want {
			t.Fatalf("%s: qdisc there: %v", what, !want)
		}
	}
	// Ours still has a filter, then one of someone else in the other direction.
	if err := w.card.Install(1, Match{Dst: netip.MustParsePrefix("192.0.2.1/32"), AnyProto: true}); err != nil {
		t.Fatal(err)
	}
	remove(true, "with our filter")
	if err := w.card.Remove(1); err != nil {
		t.Fatal(err)
	}
	remove(true, "with the filter that stays in")
	if err := w.card.Close(); err != nil {
		t.Fatal(err)
	}
	egress := &netlink.MatchAll{FilterAttrs: netlink.FilterAttrs{LinkIndex: w.card.ifindex, Parent: netlink.HANDLE_MIN_EGRESS, Priority: 7, Protocol: unix.ETH_P_ALL}}
	if err := netlink.FilterAdd(egress); err != nil {
		t.Logf("no matchall here, flower instead: %v", err)
		flower := &netlink.Flower{FilterAttrs: egress.FilterAttrs, EthType: unix.ETH_P_IP}
		if err := netlink.FilterAdd(flower); err != nil {
			t.Fatal(err)
		}
		remove(true, "with an egress filter of someone else")
		if err := netlink.FilterDel(flower); err != nil {
			t.Fatal(err)
		}
	} else {
		remove(true, "with an egress filter of someone else")
		if err := netlink.FilterDel(egress); err != nil {
			t.Fatal(err)
		}
	}
	remove(false, "empty")
	remove(false, "twice")
	// One that was there before us stays.
	if err := netlink.QdiscAdd(&netlink.GenericQdisc{QdiscAttrs: netlink.QdiscAttrs{
		LinkIndex: w.card.ifindex, Handle: netlink.MakeHandle(0xffff, 0), Parent: netlink.HANDLE_CLSACT}, QdiscType: "clsact"}); err != nil {
		t.Fatal(err)
	}
	again, err := openTC(name, !w.hw)
	if err != nil {
		t.Fatal(err)
	}
	again.Close()
	remove(true, "added by someone else")
}

func TestKernelOwnership(t *testing.T) {
	w := newWire(t)
	m := Match{Dst: netip.MustParsePrefix("192.0.2.1/32"), AnyProto: true}
	if err := w.card.Install(1, m); err != nil {
		t.Fatal(err)
	}
	if err := w.card.Install(2, m); err == nil {
		t.Error("the same filter went in twice")
	}
	if err := w.card.Remove(5); err != nil {
		t.Errorf("remove a filter that is gone: %v", err)
	}
	// A run after a crash finds it and starts clean.
	link, err := netlink.LinkByIndex(w.card.ifindex)
	if err != nil {
		t.Fatal(err)
	}
	name := link.Attrs().Name
	again, err := openTC(name, !w.hw)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if stats, err := again.Read(); err != nil || len(stats) != 0 {
		t.Errorf("left behind: %v, %v", stats, err)
	}
	if err := w.card.Install(1, m); err != nil {
		t.Fatal(err)
	}
	if n, err := RemoveStale(name); n != 1 || err != nil {
		t.Errorf("RemoveStale: %d, %v", n, err)
	}
	// The qdisc goes away under us.
	qdiscs, err := netlink.QdiscList(link)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range qdiscs {
		if q.Type() == "clsact" {
			if err := netlink.QdiscDel(q); err != nil {
				t.Fatal(err)
			}
		}
	}
	if n, err := RemoveStale(name); n != 0 || err != nil {
		t.Errorf("RemoveStale without a qdisc: %d, %v", n, err)
	}
	if err := w.card.Install(1, m); err != nil {
		t.Errorf("install after the qdisc was deleted: %v", err)
	}
	if err := w.card.Remove(1); err != nil {
		t.Error(err)
	}
	// Someone else's filter is neither removed nor joined.
	ours := tcCookie
	defer func() { tcCookie = ours }()
	tcCookie = []byte("someone else")
	if err := again.Install(9, m); err != nil {
		t.Fatal(err)
	}
	tcCookie = ours
	// Also if it has the handle that we want, and we clean up after that.
	if err := w.card.Install(9, Match{Dst: m.Dst, Proto: protoUDP}); err == nil {
		t.Error("installed over a foreign filter")
	}
	if err := w.card.Remove(9); err != nil {
		t.Error(err)
	}
	// One of an earlier run next to it still goes.
	if err := w.card.Install(10, Match{Dst: m.Dst, Proto: protoTCP}); err != nil {
		t.Fatal(err)
	}
	defer again.Remove(9)
	// Or if it got the handle of a filter of ours that someone deleted.
	w.card.ours[9] = true
	if _, err := w.card.Read(); err != nil {
		t.Fatal(err)
	}
	if err := w.card.Remove(9); err != nil {
		t.Error(err)
	}
	if _, err := openTC(name, !w.hw); !errors.Is(err, ErrForeignFilter) {
		t.Errorf("with a foreign filter: %v", err)
	}
	if found, foreign, err := w.card.dump(); len(found) != 0 || !foreign || err != nil {
		t.Errorf("left: %v, foreign %v, %v", found, foreign, err)
	}
	if n, err := RemoveStale(name); n != 0 || err != nil {
		t.Errorf("RemoveStale touched a foreign filter: %d, %v", n, err)
	}
}

// The filter that stays in must let through what it matches, and go at the end.
func TestKernelAnchor(t *testing.T) {
	w := newWire(t)
	anchored := func() (tcFilter, bool) {
		t.Helper()
		found, _, err := w.card.dump()
		if err != nil {
			t.Fatal(err)
		}
		f, ok := found[anchorHandle]
		return f, ok
	}
	if f, ok := anchored(); !ok || f.drops {
		t.Fatalf("there: %v, drops: %v", ok, f.drops)
	}
	if stats, err := w.card.Read(); err != nil || len(stats) != 0 {
		t.Errorf("Read shows it: %v, %v", stats, err)
	}
	p := packet{src: netip.MustParseAddr("198.51.100.1"), dst: anchor.Dst.Addr(), proto: anchor.Proto}
	if w.hw {
		// A socket on the port sees what the card let through.
		fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_NONBLOCK, int(htons(unix.ETH_P_IP)))
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(fd)
		if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_IP), Ifindex: w.card.ifindex}); err != nil {
			t.Fatal(err)
		}
		arrived := func() (n int) {
			for range 20 {
				w.send(t, p)
			}
			time.Sleep(time.Second)
			buf := make([]byte, 2048)
			for {
				size, _, err := unix.Recvfrom(fd, buf, 0)
				if err != nil {
					return n
				}
				if size > 23 && buf[23] == anchor.Proto {
					n++
				}
			}
		}
		if n := arrived(); n != 20 {
			t.Errorf("%d of 20 packets came through", n)
		}
		if err := w.card.Install(1, Match{Dst: anchor.Dst, AnyProto: true, Src: netip.MustParsePrefix("198.51.100.0/24")}); err != nil {
			t.Fatal(err)
		}
		t.Logf("with a rule for the same packets, %d of 20 came through", arrived())
		if err := w.card.Remove(1); err != nil {
			t.Fatal(err)
		}
	} else {
		w.send(t, p)
	}
	w.settle()
	if f, _ := anchored(); f.Packets == 0 {
		t.Error("the packets did not match it, so this test shows nothing")
	}
	// Someone deletes it while a rule is in the card.
	if err := w.card.Install(2, Match{Dst: netip.MustParsePrefix("192.0.2.1/32"), Proto: protoUDP}); err != nil {
		t.Fatal(err)
	}
	if err := w.card.Remove(anchorHandle); err != nil {
		t.Fatal(err)
	}
	if stats, err := w.card.Read(); err != nil || len(stats) != 1 {
		t.Errorf("Read: %v, %v", stats, err)
	}
	if f, ok := anchored(); !ok || f.drops || !w.card.ours[anchorHandle] {
		t.Errorf("put back: %v, drops: %v, ours: %v", ok, f.drops, w.card.ours[anchorHandle])
	}
	if err := w.card.Remove(2); err != nil {
		t.Fatal(err)
	}
	// After a crash it is not among the filters that drop.
	link, err := netlink.LinkByIndex(w.card.ifindex)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := RemoveStale(link.Attrs().Name); n != 0 || err != nil {
		t.Errorf("RemoveStale: %d, %v", n, err)
	}
	if _, ok := anchored(); ok {
		t.Error("RemoveStale left it")
	}
	if err := w.card.Check(); err == nil {
		t.Error("Check does not miss it")
	}
	again, err := openTC(link.Attrs().Name, !w.hw)
	if err != nil {
		t.Fatal(err)
	}
	if err := again.Check(); err != nil {
		t.Error(err)
	}
	if err := again.Close(); err != nil {
		t.Error(err)
	}
	if _, ok := anchored(); ok {
		t.Error("Close left it")
	}
}

// commands counts what the driver has asked the cards' firmware to do.
func commands(t *testing.T) map[string]int {
	files, _ := filepath.Glob("/sys/kernel/debug/mlx5/*/commands/*/n")
	if len(files) == 0 {
		t.Skip("needs debugfs")
	}
	out := map[string]int{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		fmt.Sscan(string(b), &n)
		out[filepath.Base(filepath.Dir(f))] += n
	}
	return out
}

// Rules that come and go, and an idle card, must not make the driver switch the
// root table, through which all received packets go.
func TestKernelKeepsRootTable(t *testing.T) {
	name := os.Getenv("HWDROP_RX")
	if name == "" {
		t.Skip("needs a card")
	}
	newWire(t).card.Close()
	logger := logrus.New()
	logger.SetOutput(t.Output())
	now := time.Now()
	m := NewManager(Config{Logger: logger, Open: func() (Card, error) { return OpenTC(name) }}, now)
	defer m.Close()
	if m.card == nil {
		t.Fatal("not open")
	}
	var rules []*scrubrules.Rule
	tick := func() {
		now = now.Add(time.Second)
		m.Retain(rules, nil)
		m.Tick(now, m.Reader()(), rules, nil, nil)
	}
	// during returns what the driver did, apart from its own reads each second.
	during := func(what string, steady bool, f func()) map[string]int {
		t.Helper()
		before := commands(t)
		f()
		diff := map[string]int{}
		for name, n := range commands(t) {
			if d := n - before[name]; d != 0 && name != "QUERY_FLOW_COUNTER" {
				diff[name] = d
			}
		}
		t.Logf("%s: %v", what, diff)
		for name := range diff {
			if steady && (strings.Contains(name, "FLOW_TABLE_ROOT") || strings.HasSuffix(name, "_FLOW_TABLE")) {
				t.Errorf("%s: %s", what, name)
			}
		}
		return diff
	}
	churn := func(when string) {
		t.Helper()
		for i := range 3 {
			during(fmt.Sprintf("%s, rule %d", when, i), true, func() {
				rules = []*scrubrules.Rule{parseRule(t, drop("a", fmt.Sprintf("192.0.2.%d/32", i+1)))}
				tick()
			})
			if len(m.entries) != 1 {
				t.Fatalf("%s: rule %d is not in the card", when, i)
			}
		}
		during(when+", no rule", true, func() { rules = nil; tick() })
	}
	if d := during("idle for 100 s", true, func() {
		for range 100 {
			tick()
		}
	}); len(d) != 0 {
		t.Errorf("an idle card was asked for %v", d)
	}
	churn("steady")
	if d := during("a rule with the same fields", true, func() {
		if err := m.card.Install(1000, Match{Dst: netip.MustParsePrefix("192.0.2.9/32"), Proto: protoUDP}); err != nil {
			t.Fatal(err)
		}
	}); d["CREATE_FLOW_GROUP"] != 0 {
		t.Error("the filter that stays in takes a group of its own")
	}
	if err := m.card.Remove(1000); err != nil {
		t.Fatal(err)
	}

	// Someone deletes our filter while a rule is in, then everything.
	rules = []*scrubrules.Rule{parseRule(t, drop("a", "192.0.2.1/32"))}
	tick()
	if err := m.card.(*tcCard).Remove(anchorHandle); err != nil {
		t.Fatal(err)
	}
	tick()
	churn("after our filter was deleted")
	link, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	qdiscs, err := netlink.QdiscList(link)
	if err != nil {
		t.Fatal(err)
	}
	during("the qdisc is deleted", false, func() {
		for _, q := range qdiscs {
			if q.Type() == "clsact" {
				if err := netlink.QdiscDel(q); err != nil {
					t.Fatal(err)
				}
			}
		}
	})
	during("first rule after that", false, func() {
		rules = []*scrubrules.Rule{parseRule(t, drop("a", "192.0.2.7/32"))}
		tick()
	})
	churn("after the qdisc was deleted")
}

// What a reset takes out of the card is noticed, whether tc still lists the
// filters (the port stays) or not (it comes back as a new interface).
func TestKernelReset(t *testing.T) {
	if os.Getenv("HWDROP_TX") == "" || os.Getenv("HWDROP_RESET") == "" {
		t.Skip("needs a card that may be reset, and HWDROP_RESET=1 as this also suspends all devices of the machine")
	}
	name := os.Getenv("HWDROP_RX")
	for _, reset := range []struct {
		name string
		do   func() error
	}{
		// What the driver does by itself after a fatal error: unload and load
		// again, under the same interface.
		{"suspend", func() error {
			if err := os.WriteFile("/sys/power/pm_test", []byte("devices"), 0); err != nil {
				return err
			}
			defer os.WriteFile("/sys/power/pm_test", []byte("none"), 0)
			return os.WriteFile("/sys/power/state", []byte("freeze"), 0)
		}},
		{"reload", func() error {
			dev, err := os.Readlink(filepath.Join("/sys/class/net", name, "device"))
			if err != nil {
				return err
			}
			family, err := netlink.GenlFamilyGet(nl.GENL_DEVLINK_NAME)
			if err != nil {
				return err
			}
			const cmdReload, attrReloadAction, driverReinit = 37, 153, 1
			req := nl.NewNetlinkRequest(int(family.ID), unix.NLM_F_ACK)
			req.AddData(&nl.Genlmsg{Command: cmdReload, Version: nl.GENL_DEVLINK_VERSION})
			req.AddData(nl.NewRtAttr(nl.DEVLINK_ATTR_BUS_NAME, nl.ZeroTerminated("pci")))
			req.AddData(nl.NewRtAttr(nl.DEVLINK_ATTR_DEV_NAME, nl.ZeroTerminated(filepath.Base(dev))))
			req.AddData(nl.NewRtAttr(attrReloadAction, []byte{driverReinit}))
			_, err = req.Execute(unix.NETLINK_GENERIC, 0)
			return err
		}},
	} {
		t.Run(reset.name, func(t *testing.T) {
			w := newWire(t)
			if err := w.card.Install(1, Match{Dst: netip.MustParsePrefix("192.0.2.1/32"), AnyProto: true}); err != nil {
				t.Fatal(err)
			}
			if err := reset.do(); err != nil {
				t.Fatal(err)
			}
			time.Sleep(3 * time.Second)
			_, err := netlink.LinkByIndex(w.card.ifindex)
			found, _, dumpErr := w.card.dump()
			t.Logf("same interface: %v, tc lists %d filters, %v", err == nil, len(found), dumpErr)
			if stats, err := w.card.Read(); len(stats) != 0 || err != nil {
				t.Errorf("Read after the reset: %v, %v", stats, err)
			}
			if err := w.card.Check(); err == nil {
				t.Error("Check did not notice the reset")
			} else {
				t.Log(err)
			}
			if err := w.card.Remove(1); err != nil {
				t.Errorf("remove a rule: %v", err)
			}
			if err := w.card.Close(); err != nil {
				t.Errorf("close: %v", err)
			}
			if out, err := exec.Command("ethtool", "-K", name, "hw-tc-offload", "on").CombinedOutput(); err != nil {
				t.Fatalf("ethtool: %v, %s", err, out)
			}
			again, err := OpenTC(name)
			if err != nil {
				t.Fatal(err)
			}
			if err := again.Check(); err != nil {
				t.Error(err)
			}
			if err := again.Close(); err != nil {
				t.Error(err)
			}
		})
	}
}
