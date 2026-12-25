package scrubrules

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	apiv1 "PacketYeeter/api/proto/v1"

	"google.golang.org/protobuf/proto"
)

const (
	block   = apiv1.PolicyAction_POLICY_ACTION_BLOCK
	monitor = apiv1.PolicyAction_POLICY_ACTION_MONITOR
)

func policy(kv ...any) *apiv1.PolicyList {
	l := &apiv1.PolicyList{}
	for i := 0; i < len(kv); i += 2 {
		l.Entries = append(l.Entries, &apiv1.PolicyEntry{Cidr: kv[i].(string), Action: kv[i+1].(apiv1.PolicyAction)})
	}
	return l
}

func startup() *apiv1.ScrubSettings {
	return &apiv1.ScrubSettings{
		UdpPpsPerSource:     proto.Uint32(2500),
		IcmpPpsPerSource:    proto.Uint32(100),
		UdpFragmentMode:     apiv1.UdpFragmentMode_UDP_FRAGMENT_MODE_RATE.Enum(),
		DropBadTcpFlags:     proto.Bool(true),
		SlowPathPps:         proto.Uint32(100000),
		SynCookieMode:       apiv1.SynCookieMode_SYN_COOKIE_MODE_AUTO.Enum(),
		SynCookieStyle:      apiv1.SynCookieStyle_SYN_COOKIE_STYLE_OOS.Enum(),
		SynCookieSynPps:     proto.Uint32(10000),
		SynCookieMaxPps:     proto.Uint32(0),
		SynCookieTtlSeconds: proto.Uint32(600),
		Allowlist:           &apiv1.CidrList{Cidrs: []string{"10.0.0.0/8"}},
		Policy:              policy("203.0.113.0/24", block, "198.51.100.0/24", block, "192.0.2.0/24", monitor),
	}
}

func assertSettings(t *testing.T, got, want *apiv1.ScrubSettings) {
	t.Helper()
	if !proto.Equal(got, want) {
		t.Errorf("settings:\n got %v\nwant %v", got, want)
	}
}

func TestNormalizeSettingsRejects(t *testing.T) {
	many := &apiv1.CidrList{}
	for i := range MaxPrefixes + 1 {
		many.Cidrs = append(many.Cidrs, fmt.Sprintf("10.%d.%d.0/24", i/256, i%256))
	}
	for want, s := range map[string]*apiv1.ScrubSettings{
		"udp_pps_per_source must be above 0":     {UdpPpsPerSource: proto.Uint32(0)},
		"icmp_pps_per_source must be above 0":    {IcmpPpsPerSource: proto.Uint32(0)},
		"syn_cookie_syn_pps must be above 0":     {SynCookieSynPps: proto.Uint32(0)},
		"syn_cookie_ttl_seconds must be above 0": {SynCookieTtlSeconds: proto.Uint32(0)},
		"udp_fragment_mode":                      {UdpFragmentMode: apiv1.UdpFragmentMode(0).Enum()},
		"syn_cookie_mode":                        {SynCookieMode: apiv1.SynCookieMode(9).Enum()},
		"syn_cookie_style":                       {SynCookieStyle: apiv1.SynCookieStyle(0).Enum()},
		"appears twice":                          {Allowlist: &apiv1.CidrList{Cidrs: []string{"10.1.2.3/8", "10.0.0.0/8"}}},
		"allowlist: ":                            {Allowlist: &apiv1.CidrList{Cidrs: []string{"nope"}}},
		"IPv4-mapped":                            {Allowlist: &apiv1.CidrList{Cidrs: []string{"::ffff:192.0.2.0/120"}}},
		"at most 1024":                           {Allowlist: many},
		"action POLICY_ACTION_UNSPECIFIED":       {Policy: policy("192.0.2.0/24", apiv1.PolicyAction(0))},
	} {
		if _, err := NormalizeSettings(s); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("err = %v, want %q", err, want)
		}
	}
}

func TestUpdateSettings(t *testing.T) {
	cur := &apiv1.ScrubSettings{UdpPpsPerSource: proto.Uint32(5), DropBadTcpFlags: proto.Bool(false), Allowlist: &apiv1.CidrList{Cidrs: []string{"10.0.0.0/8"}}}
	before := proto.Clone(cur).(*apiv1.ScrubSettings)

	got, err := UpdateSettings(cur, &apiv1.ScrubSettings{
		UdpPpsPerSource: proto.Uint32(7),
		SlowPathPps:     proto.Uint32(0), // present, though zero
		Allowlist:       &apiv1.CidrList{Cidrs: []string{"2001:db8::1", "192.0.2.77/24", "192.0.2.1"}},
	}, []string{"drop_bad_tcp_flags"})
	if err != nil {
		t.Fatal(err)
	}
	assertSettings(t, got, &apiv1.ScrubSettings{
		UdpPpsPerSource: proto.Uint32(7),
		SlowPathPps:     proto.Uint32(0),
		Allowlist:       &apiv1.CidrList{Cidrs: []string{"192.0.2.0/24", "192.0.2.1/32", "2001:db8::1/128"}},
	})
	assertSettings(t, cur, before)

	// An empty list overrides; clearing it goes back to the flag.
	got, err = UpdateSettings(cur, &apiv1.ScrubSettings{Allowlist: &apiv1.CidrList{}}, nil)
	if err != nil || got.Allowlist == nil || len(got.Allowlist.Cidrs) != 0 {
		t.Errorf("empty allowlist: %v, %v", got, err)
	}

	if _, err := UpdateSettings(cur, nil, []string{"udp_pps"}); err == nil {
		t.Error("unknown name accepted")
	}
	if _, err := UpdateSettings(cur, &apiv1.ScrubSettings{UdpPpsPerSource: proto.Uint32(1)}, []string{"udp_pps_per_source"}); err == nil {
		t.Error("field both set and cleared accepted")
	}
}

func TestEffectiveSettings(t *testing.T) {
	stricter := &apiv1.ScrubSettings{
		UdpPpsPerSource:     proto.Uint32(10),
		IcmpPpsPerSource:    proto.Uint32(1),
		UdpFragmentMode:     apiv1.UdpFragmentMode_UDP_FRAGMENT_MODE_DROP.Enum(),
		DropBadTcpFlags:     proto.Bool(true),
		SlowPathPps:         proto.Uint32(10),
		SynCookieMode:       apiv1.SynCookieMode_SYN_COOKIE_MODE_ON.Enum(),
		SynCookieStyle:      apiv1.SynCookieStyle_SYN_COOKIE_STYLE_RESET.Enum(),
		SynCookieSynPps:     proto.Uint32(10),
		SynCookieMaxPps:     proto.Uint32(10),
		SynCookieTtlSeconds: proto.Uint32(10),
		Allowlist:           &apiv1.CidrList{},
		Policy:              policy("203.0.113.0/24", block, "198.51.100.0/24", block, "192.0.2.0/24", block, "100.64.0.0/10", block),
	}
	relaxed := &apiv1.ScrubSettings{
		UdpPpsPerSource:     proto.Uint32(9000),
		IcmpPpsPerSource:    proto.Uint32(900),
		UdpFragmentMode:     apiv1.UdpFragmentMode_UDP_FRAGMENT_MODE_RATE.Enum(),
		DropBadTcpFlags:     proto.Bool(false),
		SlowPathPps:         proto.Uint32(0),
		SynCookieMode:       apiv1.SynCookieMode_SYN_COOKIE_MODE_OFF.Enum(),
		SynCookieSynPps:     proto.Uint32(90000),
		SynCookieTtlSeconds: proto.Uint32(900),
		Allowlist:           &apiv1.CidrList{Cidrs: []string{"10.0.0.0/8", "172.16.0.0/12"}},
		Policy:              policy("192.0.2.0/24", monitor, "203.0.113.0/24", monitor),
	}

	assertSettings(t, EffectiveSettings(startup(), nil, false), startup())
	want := proto.Clone(stricter).(*apiv1.ScrubSettings)
	assertSettings(t, EffectiveSettings(startup(), stricter, false), want)

	// Not enforcing: nothing stricter than the startup flags is left, and
	// everything that relaxes them stays.
	got := EffectiveSettings(startup(), stricter, true)
	want = startup()
	want.Policy = policy("192.0.2.0/24", monitor, "198.51.100.0/24", block, "203.0.113.0/24", block)
	assertSettings(t, got, want)

	want = proto.Clone(relaxed).(*apiv1.ScrubSettings)
	want.SynCookieStyle, want.SynCookieMaxPps = startup().SynCookieStyle, startup().SynCookieMaxPps
	assertSettings(t, EffectiveSettings(startup(), relaxed, true), want)

	// Any cap is stricter than an unlimited one.
	base := startup()
	base.SlowPathPps = proto.Uint32(0)
	if got := EffectiveSettings(base, &apiv1.ScrubSettings{SlowPathPps: proto.Uint32(1 << 30)}, true).GetSlowPathPps(); got != 0 {
		t.Errorf("slow path cap %d applied over unlimited while relaxing", got)
	}
}

func TestBlocksSource(t *testing.T) {
	s := &apiv1.ScrubSettings{
		Allowlist: &apiv1.CidrList{Cidrs: []string{"192.0.2.1/32"}},
		Policy:    policy("192.0.2.0/24", block, "192.0.2.128/25", monitor, "::/0", block),
	}
	for addr, want := range map[string]bool{
		"192.0.2.1": false, "192.0.2.2": true, "192.0.2.200": false, "198.51.100.1": false, "2001:db8::1": true,
	} {
		if got := BlocksSource(s, netip.MustParseAddr(addr)); got != want {
			t.Errorf("BlocksSource(%s) = %v, want %v", addr, got, want)
		}
	}
}
