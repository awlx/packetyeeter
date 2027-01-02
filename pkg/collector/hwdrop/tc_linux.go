//go:build linux

package hwdrop

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

const (
	ingressParent = 0xffff<<16 | 0xfff2 // clsact ingress
	egressParent  = 0xffff<<16 | 0xfff3

	flagInHW         = 1 << 2 // TCA_CLS_FLAGS_IN_HW
	keyFlagFragment  = 1 << 0 // TCA_FLOWER_KEY_FLAGS_IS_FRAGMENT
	hwStatsImmediate = 1 << 0 // TCA_ACT_HW_STATS_*
	hwStatsDelayed   = 1 << 1
)

// tcCookie marks our filters, so that no others are ever removed.
var tcCookie = []byte("packetyeeter-hw1")

// drivers whose tc flower offload was checked to match as Translate assumes, and
// to count per filter. ice also drops in hardware but reports no counts.
var drivers = map[string]bool{"mlx5_core": true}

// tcCard drops with tc flower filters that exist in the card only (skip_sw).
type tcCard struct {
	ifindex int
	mu      sync.Mutex // Read runs concurrently with the rest
	sock    *nl.SocketHandle
	ours    map[uint32]bool // handles of filters that are surely ours
	// software keeps the filters out of the card, for tests on kernels
	// without one.
	software bool
}

// OpenTC prepares iface and removes filters of an earlier run.
func OpenTC(iface string) (Card, error) {
	driver, err := os.Readlink(filepath.Join("/sys/class/net", iface, "device/driver"))
	if err != nil {
		err = fmt.Errorf("%s has no hardware driver: %w", iface, err)
		if errors.Is(err, os.ErrNotExist) {
			return nil, &CleanError{err} // or is gone, and its filters with it
		}
		return nil, err
	}
	if name := filepath.Base(driver); !drivers[name] {
		return nil, &CleanError{fmt.Errorf("driver %s of %s is not supported (needs mlx5_core)", name, iface)}
	}
	return openTC(iface, false)
}

func openTC(iface string, software bool) (*tcCard, error) {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, err
	}
	sock, err := nl.Subscribe(unix.NETLINK_ROUTE)
	if err != nil {
		return nil, fmt.Errorf("open netlink: %w", err)
	}
	c := &tcCard{ifindex: ifi.Index, sock: &nl.SocketHandle{Socket: sock}, ours: map[uint32]bool{}, software: software}
	if err := c.prepare(); err != nil {
		sock.Close()
		return nil, err
	}
	return c, nil
}

func (c *tcCard) prepare() error {
	tv := unix.Timeval{Sec: 10}
	sock := c.sock.Socket
	if err := errors.Join(sock.SetSendTimeout(&tv), sock.SetReceiveTimeout(&tv), sock.SetExtAck(true)); err != nil {
		return fmt.Errorf("set up netlink: %w", err)
	}
	// Before anything that can fail: what an earlier run left goes on dropping.
	found, foreign, err := c.dump()
	if err != nil {
		return fmt.Errorf("list tc filters: %w", err)
	}
	if _, err := c.removeAll(found); err != nil {
		return err
	}
	if foreign {
		return &CleanError{ErrForeignFilter}
	}
	if err := c.addQdisc(); err != nil {
		return &CleanError{err}
	}
	// mlx5 creates its table for filters with the first one and deletes it with the
	// last. Each time, the card switches all packets it receives to another root
	// table. So that this does not happen whenever rules come and go in a flood,
	// one filter stays in for as long as the card is open.
	if err := c.install(anchorHandle, anchor); err != nil {
		err = fmt.Errorf("the card takes no filters (needs ethtool -K <interface> hw-tc-offload on, and a kernel with CONFIG_MLX5_CLS_ACT): %w", err)
		return &CleanError{errors.Join(err, c.remove(anchorHandle))} // only the answer may be lost
	}
	if err := c.Check(); err != nil {
		return &CleanError{errors.Join(err, c.remove(anchorHandle))}
	}
	return nil
}

// anchor is for an address that no packet can be sent to and a protocol for
// experiments. What matches all the same goes on to XDP like other packets, see add.
// mlx5 searches filters with the same fields together, but does so only for the
// first 4 combinations, so this one is as in rules for an address and a protocol.
var anchor = Match{Dst: netip.MustParsePrefix("0.0.0.0/32"), Proto: 253}

// removeAll returns how many filters it removed that drop packets, and a
// LeftoverError if any of those are left.
func (c *tcCard) removeAll(found map[uint32]tcFilter) (int, error) {
	var last error
	removed, hangs := 0, false
	var left []uint32
	c.mu.Lock()
	defer c.mu.Unlock()
	for handle := range found {
		c.ours[handle] = true
		if handle == anchorHandle {
			continue
		}
		if hangs { // do not wait for each of them
			left = append(left, handle)
			continue
		}
		start := time.Now()
		if err := c.remove(handle); err != nil {
			hangs = time.Since(start) >= time.Second
			last = err
			left = append(left, handle)
		} else {
			removed++
		}
	}
	if len(left) > 0 {
		return removed, &LeftoverError{Handles: left, Err: last}
	}
	if _, ok := found[anchorHandle]; ok {
		if err := c.remove(anchorHandle); err != nil {
			return removed, &CleanError{fmt.Errorf("remove a filter that drops nothing: %w", err)}
		}
	}
	return removed, nil
}

// Check looks for the anchor. The driver answers from memory, so the card is not
// involved. After a reset of the card the driver no longer knows the filter.
func (c *tcCard) Check() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	counted, err := c.read()
	if err != nil {
		return fmt.Errorf("list tc filters: %w", err)
	}
	if _, ok := counted[anchorHandle]; !ok {
		return errLost
	}
	return nil
}

// RemoveStale removes filters that an earlier run left on iface, for a
// collector that does not use the card.
func RemoveStale(iface string) (int, error) {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return 0, err
	}
	sock, err := nl.Subscribe(unix.NETLINK_ROUTE)
	if err != nil {
		return 0, err
	}
	defer sock.Close()
	c := &tcCard{ifindex: ifi.Index, sock: &nl.SocketHandle{Socket: sock}, ours: map[uint32]bool{}}
	found, _, err := c.dump()
	if err != nil {
		return 0, err
	}
	n := 0
	for range 3 { // removeAll does not try all of them if the card hangs
		removed := 0
		removed, err = c.removeAll(found)
		n += removed
		var left *LeftoverError
		if !errors.As(err, &left) {
			break
		}
		maps.DeleteFunc(found, func(handle uint32, _ tcFilter) bool {
			return handle != anchorHandle && !slices.Contains(left.Handles, handle)
		})
	}
	return n, err
}

func (c *tcCard) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	err := c.remove(anchorHandle)
	c.sock.Socket.Close()
	if err != nil {
		return fmt.Errorf("remove the filter that drops nothing: %w", err)
	}
	return nil
}

func (c *tcCard) addQdisc() error {
	err := netlink.QdiscAdd(&netlink.GenericQdisc{
		QdiscAttrs: netlink.QdiscAttrs{
			LinkIndex: c.ifindex,
			Handle:    netlink.MakeHandle(0xffff, 0),
			Parent:    netlink.HANDLE_CLSACT,
		},
		QdiscType: "clsact",
	})
	if errors.Is(err, unix.EEXIST) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("add clsact qdisc: %w", err)
	}
	addedQdisc.Store(c.ifindex, true)
	return nil
}

// addedQdisc has the interfaces on which this process added the clsact qdisc.
var addedQdisc sync.Map

// RemoveQdisc removes the clsact qdisc from iface if this process added it and
// nobody has filters there. It is for the end only, and not for each time that the
// card is given up: the kernel stops sending on all queues of the port for a
// moment when a qdisc comes or goes.
func RemoveQdisc(iface string) error {
	link, err := netlink.LinkByName(iface)
	if err != nil {
		return err
	}
	index := link.Attrs().Index
	if _, ok := addedQdisc.Load(index); !ok {
		return nil
	}
	qdiscs, err := netlink.QdiscList(link)
	if err != nil {
		return fmt.Errorf("list qdiscs: %w", err)
	}
	for _, q := range qdiscs {
		if q.Type() != "clsact" || q.Attrs().IngressBlock != nil {
			continue
		}
		for _, parent := range []uint32{ingressParent, egressParent} {
			req := nl.NewNetlinkRequest(unix.RTM_GETTFILTER, unix.NLM_F_DUMP)
			req.AddData(&nl.TcMsg{Family: nl.FAMILY_ALL, Ifindex: int32(index), Parent: parent})
			filters, err := req.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWTFILTER)
			if err != nil {
				return fmt.Errorf("list tc filters: %w", err)
			}
			if len(filters) > 0 {
				return nil
			}
		}
		if err := netlink.QdiscDel(q); err != nil {
			return fmt.Errorf("remove clsact qdisc: %w", err)
		}
	}
	addedQdisc.Delete(index)
	return nil
}

func htons(v uint16) uint16 { return binary.NativeEndian.Uint16(binary.BigEndian.AppendUint16(nil, v)) }

func be16(v uint16) []byte { return binary.BigEndian.AppendUint16(nil, v) }
func be32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }
func ne32(v uint32) []byte { return binary.NativeEndian.AppendUint32(nil, v) }

func (c *tcCard) request(cmd, flags int, handle uint32, protocol uint16) *nl.NetlinkRequest {
	req := nl.NewNetlinkRequest(cmd, flags)
	req.Sockets = map[int]*nl.SocketHandle{unix.NETLINK_ROUTE: c.sock}
	req.AddData(&nl.TcMsg{
		Family:  unix.AF_UNSPEC,
		Ifindex: int32(c.ifindex),
		Handle:  handle,
		Parent:  ingressParent,
		Info:    tcPref<<16 | uint32(htons(protocol)),
	})
	return req
}

func (c *tcCard) Install(handle uint32, m Match) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.install(handle, m)
}

func (c *tcCard) install(handle uint32, m Match) error {
	err := c.add(handle, m)
	if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOENT) {
		// Someone may have deleted the qdisc.
		if err := c.addQdisc(); err != nil {
			return err
		}
		err = c.add(handle, m)
	}
	if err == nil {
		c.ours[handle] = true
	}
	return err
}

func (c *tcCard) add(handle uint32, m Match) error {
	req := c.request(unix.RTM_NEWTFILTER, unix.NLM_F_CREATE|unix.NLM_F_EXCL|unix.NLM_F_ACK, handle, unix.ETH_P_ALL)
	req.AddData(nl.NewRtAttr(nl.TCA_KIND, nl.ZeroTerminated("flower")))
	o := nl.NewRtAttr(nl.TCA_OPTIONS, nil)
	addKeys(o, m)
	flags := uint32(nl.TCA_CLS_FLAGS_SKIP_SW)
	if c.software {
		flags = nl.TCA_CLS_FLAGS_SKIP_HW
	}
	o.AddRtAttr(nl.TCA_FLOWER_FLAGS, ne32(flags))

	act := o.AddRtAttr(nl.TCA_FLOWER_ACT, nil).AddRtAttr(1, nil)
	act.AddRtAttr(nl.TCA_ACT_KIND, nl.ZeroTerminated("gact"))
	gact := make([]byte, 20) // struct tc_gact: index, capab, action, refcnt, bindcnt
	action := netlink.TC_ACT_SHOT
	if handle == anchorHandle {
		action = netlink.TC_ACT_OK
	}
	binary.NativeEndian.PutUint32(gact[8:], uint32(action))
	act.AddRtAttr(nl.TCA_ACT_OPTIONS, nil).AddRtAttr(nl.TCA_GACT_PARMS, gact)
	act.AddRtAttr(nl.TCA_ACT_COOKIE, tcCookie)
	req.AddData(o)
	_, err := req.Execute(unix.NETLINK_ROUTE, 0)
	return err
}

func addKeys(o *nl.RtAttr, m Match) {
	addr := func(p netip.Prefix, key, mask int) {
		if p.IsValid() && p.Bits() > 0 {
			o.AddRtAttr(key, p.Addr().AsSlice())
			o.AddRtAttr(mask, net.CIDRMask(p.Bits(), p.Addr().BitLen()))
		}
	}
	port := func(p Masked, key, mask int) {
		if p.Mask != 0 {
			o.AddRtAttr(key, be16(p.Value))
			o.AddRtAttr(mask, be16(p.Mask))
		}
	}
	if m.Dst.Addr().Is4() {
		o.AddRtAttr(nl.TCA_FLOWER_KEY_ETH_TYPE, be16(unix.ETH_P_IP))
		addr(m.Dst, nl.TCA_FLOWER_KEY_IPV4_DST, nl.TCA_FLOWER_KEY_IPV4_DST_MASK)
		addr(m.Src, nl.TCA_FLOWER_KEY_IPV4_SRC, nl.TCA_FLOWER_KEY_IPV4_SRC_MASK)
	} else {
		o.AddRtAttr(nl.TCA_FLOWER_KEY_ETH_TYPE, be16(unix.ETH_P_IPV6))
		addr(m.Dst, nl.TCA_FLOWER_KEY_IPV6_DST, nl.TCA_FLOWER_KEY_IPV6_DST_MASK)
		addr(m.Src, nl.TCA_FLOWER_KEY_IPV6_SRC, nl.TCA_FLOWER_KEY_IPV6_SRC_MASK)
	}
	if !m.AnyProto {
		o.AddRtAttr(nl.TCA_FLOWER_KEY_IP_PROTO, []byte{m.Proto})
	}
	switch m.Proto {
	case protoTCP:
		port(m.SrcPort, nl.TCA_FLOWER_KEY_TCP_SRC, nl.TCA_FLOWER_KEY_TCP_SRC_MASK)
		port(m.DstPort, nl.TCA_FLOWER_KEY_TCP_DST, nl.TCA_FLOWER_KEY_TCP_DST_MASK)
	case protoUDP:
		port(m.SrcPort, nl.TCA_FLOWER_KEY_UDP_SRC, nl.TCA_FLOWER_KEY_UDP_SRC_MASK)
		port(m.DstPort, nl.TCA_FLOWER_KEY_UDP_DST, nl.TCA_FLOWER_KEY_UDP_DST_MASK)
	}
	if m.FlagsMask != 0 {
		o.AddRtAttr(nl.TCA_FLOWER_KEY_TCP_FLAGS, be16(uint16(m.Flags)))
		o.AddRtAttr(nl.TCA_FLOWER_KEY_TCP_FLAGS_MASK, be16(uint16(m.FlagsMask)))
	}
	if m.Frag != FragAny {
		v := uint32(0)
		if m.Frag == FragOnly {
			v = keyFlagFragment
		}
		o.AddRtAttr(nl.TCA_FLOWER_KEY_FLAGS, be32(v))
		o.AddRtAttr(nl.TCA_FLOWER_KEY_FLAGS_MASK, be32(keyFlagFragment))
	}
}

func (c *tcCard) Remove(handle uint32) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.remove(handle)
}

func (c *tcCard) remove(handle uint32) error {
	if !c.ours[handle] {
		// Its installation failed. The kernel may have it all the same, or the
		// handle was taken: it gives someone else's filter the lowest free one.
		found, _, err := c.dump()
		if err != nil {
			return fmt.Errorf("list tc filters: %w", err)
		}
		if _, ok := found[handle]; !ok {
			return nil
		}
	}
	req := c.request(unix.RTM_DELTFILTER, unix.NLM_F_ACK, handle, unix.ETH_P_ALL)
	req.AddData(nl.NewRtAttr(nl.TCA_KIND, nl.ZeroTerminated("flower")))
	_, err := req.Execute(unix.NETLINK_ROUTE, 0)
	if err == nil || errors.Is(err, unix.ENOENT) {
		delete(c.ours, handle)
		return nil
	}
	// The error does not say whether the filter was gone already.
	if found, _, derr := c.dump(); derr == nil {
		if _, ok := found[handle]; !ok {
			delete(c.ours, handle)
			return nil
		}
	}
	return err
}

type tcFilter struct {
	Counts
	age     time.Duration // since the driver saw the counts change
	inHW    bool
	counted bool // the driver answered with counts
	drops   bool
}

func (c *tcCard) Read() (map[uint32]Sample, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	out, err := c.read()
	if _, ok := out[anchorHandle]; !ok && len(out) > 0 {
		// Someone deleted it. While others are in, putting it back does not
		// switch the root table. If it fails, the next read tries again.
		rerr := c.remove(anchorHandle)
		if rerr == nil {
			rerr = c.add(anchorHandle, anchor)
		}
		if rerr != nil {
			err = fmt.Errorf("%w: %w", errPutBack, rerr)
		} else {
			c.ours[anchorHandle] = true
		}
	}
	delete(out, anchorHandle)
	return out, err
}

func (c *tcCard) read() (map[uint32]Sample, error) {
	found, _, err := c.dump()
	now := time.Now()
	if err != nil {
		return nil, err
	}
	// Someone deleted the others, and their handles may be given to new filters.
	maps.DeleteFunc(c.ours, func(handle uint32, _ bool) bool {
		_, ok := found[handle]
		return !ok
	})
	out := make(map[uint32]Sample, len(found))
	for handle, f := range found {
		if c.software || f.inHW && f.counted {
			out[handle] = Sample{f.Counts, now.Add(-f.age)}
		}
	}
	return out, nil
}

// dump lists our filters, and says whether others use our priority.
func (c *tcCard) dump() (found map[uint32]tcFilter, foreign bool, err error) {
	for range 3 {
		var msgs [][]byte
		msgs, err = c.request(unix.RTM_GETTFILTER, unix.NLM_F_DUMP, 0, 0).Execute(unix.NETLINK_ROUTE, unix.RTM_NEWTFILTER)
		if errors.Is(err, nl.ErrDumpInterrupted) {
			continue // changed meanwhile
		}
		if err != nil {
			return nil, false, err
		}
		found = map[uint32]tcFilter{}
		for _, msg := range msgs {
			f, handle, ours, err := parseFilter(msg)
			if err != nil {
				return nil, false, err
			}
			switch {
			case !ours:
				foreign = true
			case handle != 0: // 0 stands for the priority itself
				found[handle] = f
			}
		}
		return found, foreign, nil
	}
	return nil, false, err
}

type attrs map[uint16][]byte

func parseAttrs(b []byte) (attrs, error) {
	list, err := nl.ParseRouteAttr(b)
	if err != nil {
		return nil, err
	}
	out := attrs{}
	for _, a := range list {
		out[a.Attr.Type&nl.NLA_TYPE_MASK] = a.Value
	}
	return out, nil
}

func (a attrs) nested(t uint16) (attrs, error) { return parseAttrs(a[t]) }

func parseFilter(b []byte) (f tcFilter, handle uint32, ours bool, err error) {
	if len(b) < nl.SizeofTcMsg {
		return f, 0, false, errors.New("short tc message")
	}
	msg := nl.DeserializeTcMsg(b)
	top, err := parseAttrs(b[nl.SizeofTcMsg:])
	if err != nil {
		return f, 0, false, err
	}
	if msg.Info>>16 != tcPref {
		return f, 0, true, nil
	}
	if chain := top[nl.TCA_CHAIN]; len(chain) == 4 && binary.NativeEndian.Uint32(chain) != 0 {
		return f, 0, true, nil // of no concern to us
	}
	if string(bytes.TrimRight(top[nl.TCA_KIND], "\x00")) != "flower" || uint16(msg.Info) != htons(unix.ETH_P_ALL) {
		return f, msg.Handle, false, nil
	}
	if msg.Handle == 0 {
		return f, 0, true, nil
	}
	opts, err := top.nested(nl.TCA_OPTIONS)
	if err != nil {
		return f, 0, false, err
	}
	acts, err := opts.nested(nl.TCA_FLOWER_ACT)
	if err != nil {
		return f, 0, false, err
	}
	act, err := acts.nested(1)
	if err != nil {
		return f, 0, false, err
	}
	if !bytes.Equal(act[nl.TCA_ACT_COOKIE], tcCookie) {
		return f, msg.Handle, false, nil
	}
	if v := opts[nl.TCA_FLOWER_FLAGS]; len(v) == 4 {
		f.inHW = binary.NativeEndian.Uint32(v)&flagInHW != 0
	}
	// Missing if the driver did not answer. After a reset, mlx5 has lost its
	// filters while tc still lists them as in the card.
	if v := act[nl.TCA_ACT_USED_HW_STATS]; len(v) >= 4 {
		f.counted = binary.NativeEndian.Uint32(v)&(hwStatsImmediate|hwStatsDelayed) != 0
	}
	gact, err := act.nested(nl.TCA_ACT_OPTIONS)
	if err != nil {
		return f, 0, false, err
	}
	if v := gact[nl.TCA_GACT_PARMS]; len(v) >= 12 { // struct tc_gact, as in add
		f.drops = int32(binary.NativeEndian.Uint32(v[8:])) == int32(netlink.TC_ACT_SHOT)
	}
	// struct tcf_t: install, lastuse and others, as the age in 1/100 s. mlx5 sets
	// lastuse when its own query of the card brings new counts.
	if v := gact[nl.TCA_GACT_TM]; len(v) >= 16 {
		f.age = time.Duration(min(binary.NativeEndian.Uint64(v[8:]), 1<<32)) * 10 * time.Millisecond
	}
	stats, err := act.nested(nl.TCA_ACT_STATS)
	if err != nil {
		return f, 0, false, err
	}
	if v := stats[nl.TCA_STATS_BASIC]; len(v) >= 12 {
		f.FrameBytes = binary.NativeEndian.Uint64(v)
		f.Packets = uint64(binary.NativeEndian.Uint32(v[8:]))
	}
	// Only there once the 32 bits above are too few.
	if v := stats[nl.TCA_STATS_PKT64]; len(v) >= 8 {
		f.Packets = binary.NativeEndian.Uint64(v)
	}
	return f, msg.Handle, true, nil
}
