//go:build linux

package hwdrop

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// filterMessage is what the kernel lists for a filter. used is
// TCA_ACT_USED_HW_STATS, or nil to leave it out.
func filterMessage(cookie []byte, flags uint32, used []byte, stats func(*nl.RtAttr)) []byte {
	msg := nl.TcMsg{Handle: 7, Info: tcPref<<16 | uint32(htons(unix.ETH_P_ALL))}
	b := msg.Serialize()
	b = append(b, nl.NewRtAttr(nl.TCA_KIND, nl.ZeroTerminated("flower")).Serialize()...)
	o := nl.NewRtAttr(nl.TCA_OPTIONS, nil)
	o.AddRtAttr(nl.TCA_FLOWER_FLAGS, ne32(flags))
	act := o.AddRtAttr(nl.TCA_FLOWER_ACT, nil).AddRtAttr(1, nil)
	act.AddRtAttr(nl.TCA_ACT_COOKIE, cookie)
	if used != nil {
		act.AddRtAttr(nl.TCA_ACT_USED_HW_STATS, used)
	}
	stats(act.AddRtAttr(nl.TCA_ACT_STATS, nil))
	return append(b, o.Serialize()...)
}

func TestOpenWithoutTheInterface(t *testing.T) {
	_, err := OpenTC("no-such-port")
	var clean *CleanError
	if !errors.As(err, &clean) {
		t.Errorf("filters of an interface that is gone may still be there: %v", err)
	}
}

func TestParseFilter(t *testing.T) {
	basic := func(st *nl.RtAttr) {
		v := binary.NativeEndian.AppendUint64(nil, 6400)
		st.AddRtAttr(nl.TCA_STATS_BASIC, binary.NativeEndian.AppendUint64(v, 100))
	}
	bitfield := func(v uint32) []byte { return append(ne32(v), ne32(3)...) }
	for name, tc := range map[string]struct {
		msg  []byte
		want tcFilter
		ours bool
	}{
		"counted":            {filterMessage(tcCookie, flagInHW, bitfield(hwStatsDelayed), basic), tcFilter{Counts{100, 6400}, 0, true, true, false}, true},
		"driver kept silent": {filterMessage(tcCookie, flagInHW, nil, basic), tcFilter{Counts{100, 6400}, 0, true, false, false}, true},
		"counts disabled":    {filterMessage(tcCookie, flagInHW, bitfield(0), basic), tcFilter{Counts{100, 6400}, 0, true, false, false}, true},
		"not in the card":    {filterMessage(tcCookie, 0, bitfield(hwStatsDelayed), basic), tcFilter{Counts{100, 6400}, 0, false, true, false}, true},
		"over 32 bits": {filterMessage(tcCookie, flagInHW, bitfield(hwStatsDelayed), func(st *nl.RtAttr) {
			basic(st)
			st.AddRtAttr(nl.TCA_STATS_PKT64, binary.NativeEndian.AppendUint64(nil, 1<<33))
		}), tcFilter{Counts{1 << 33, 6400}, 0, true, true, false}, true},
		"foreign": {filterMessage([]byte("someone else"), flagInHW, nil, basic), tcFilter{}, false},
	} {
		f, handle, ours, err := parseFilter(tc.msg)
		if err != nil || handle != 7 || ours != tc.ours || f != tc.want {
			t.Errorf("%s: %+v, handle %d, ours %v, %v", name, f, handle, ours, err)
		}
	}
	if _, _, _, err := parseFilter([]byte{1}); err == nil {
		t.Error("a short message parsed")
	}
}
