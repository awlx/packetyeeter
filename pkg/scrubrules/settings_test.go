package scrubrules

import (
	"fmt"
	"net/netip"
	"slices"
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
		UdpPpsPerSource:        proto.Uint32(2500),
		IcmpPpsPerSource:       proto.Uint32(100),
		Icmp6ErrorPpsPerSource: proto.Uint32(1000),
		UdpFragmentMode:        apiv1.UdpFragmentMode_UDP_FRAGMENT_MODE_RATE.Enum(),
		DropBadTcpFlags:        proto.Bool(true),
		SlowPathPps:            proto.Uint32(100000),
		SynCookieMode:          apiv1.SynCookieMode_SYN_COOKIE_MODE_AUTO.Enum(),
		SynCookieStyle:         apiv1.SynCookieStyle_SYN_COOKIE_STYLE_OOS.Enum(),
		SynCookieSynPps:        proto.Uint32(10000),
		SynCookieMaxPps:        proto.Uint32(0),
		SynCookieTotalSynPps:   proto.Uint32(0),
		SynCookieTtlSeconds:    proto.Uint32(600),
		Allowlist:              &apiv1.CidrList{Cidrs: []string{"10.0.0.0/8"}},
		Policy:                 policy("203.0.113.0/24", block, "198.51.100.0/24", block, "192.0.2.0/24", monitor),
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
		"udp_pps_per_source must be above 0":         {UdpPpsPerSource: proto.Uint32(0)},
		"icmp_pps_per_source must be above 0":        {IcmpPpsPerSource: proto.Uint32(0)},
		"icmp6_error_pps_per_source must be above 0": {Icmp6ErrorPpsPerSource: proto.Uint32(0)},
		"syn_cookie_syn_pps must be above 0":         {SynCookieSynPps: proto.Uint32(0)},
		"syn_cookie_ttl_seconds must be above 0":     {SynCookieTtlSeconds: proto.Uint32(0)},
		"udp_fragment_mode":                          {UdpFragmentMode: apiv1.UdpFragmentMode(0).Enum()},
		"syn_cookie_mode":                            {SynCookieMode: apiv1.SynCookieMode(9).Enum()},
		"syn_cookie_style":                           {SynCookieStyle: apiv1.SynCookieStyle(0).Enum()},
		"appears twice":                              {Allowlist: &apiv1.CidrList{Cidrs: []string{"10.1.2.3/8", "10.0.0.0/8"}}},
		"allowlist: ":                                {Allowlist: &apiv1.CidrList{Cidrs: []string{"nope"}}},
		"IPv4-mapped":                                {Allowlist: &apiv1.CidrList{Cidrs: []string{"::ffff:192.0.2.0/120"}}},
		"at most 1024":                               {Allowlist: many},
		"action POLICY_ACTION_UNSPECIFIED":           {Policy: policy("192.0.2.0/24", apiv1.PolicyAction(0))},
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
		UdpPpsPerSource:        proto.Uint32(10),
		IcmpPpsPerSource:       proto.Uint32(1),
		Icmp6ErrorPpsPerSource: proto.Uint32(100),
		UdpFragmentMode:        apiv1.UdpFragmentMode_UDP_FRAGMENT_MODE_DROP.Enum(),
		DropBadTcpFlags:        proto.Bool(true),
		SlowPathPps:            proto.Uint32(10),
		SynCookieMode:          apiv1.SynCookieMode_SYN_COOKIE_MODE_ON.Enum(),
		SynCookieStyle:         apiv1.SynCookieStyle_SYN_COOKIE_STYLE_RESET.Enum(),
		SynCookieSynPps:        proto.Uint32(10),
		SynCookieMaxPps:        proto.Uint32(10),
		SynCookieTotalSynPps:   proto.Uint32(10),
		SynCookieTtlSeconds:    proto.Uint32(10),
		Allowlist:              &apiv1.CidrList{},
		Policy:                 policy("203.0.113.0/24", block, "198.51.100.0/24", block, "192.0.2.0/24", block, "100.64.0.0/10", block),
	}
	relaxed := &apiv1.ScrubSettings{
		UdpPpsPerSource:        proto.Uint32(9000),
		IcmpPpsPerSource:       proto.Uint32(900),
		Icmp6ErrorPpsPerSource: proto.Uint32(9000),
		UdpFragmentMode:        apiv1.UdpFragmentMode_UDP_FRAGMENT_MODE_RATE.Enum(),
		DropBadTcpFlags:        proto.Bool(false),
		SlowPathPps:            proto.Uint32(0),
		SynCookieMode:          apiv1.SynCookieMode_SYN_COOKIE_MODE_OFF.Enum(),
		SynCookieSynPps:        proto.Uint32(90000),
		SynCookieTotalSynPps:   proto.Uint32(0),
		SynCookieTtlSeconds:    proto.Uint32(900),
		Allowlist:              &apiv1.CidrList{Cidrs: []string{"10.0.0.0/8", "172.16.0.0/12"}},
		Policy:                 policy("192.0.2.0/24", monitor, "203.0.113.0/24", monitor),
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

	// The total threshold: lower is stricter, and 0 never challenges.
	total := func(startupPPS, override uint32) uint32 {
		base := startup()
		base.SynCookieTotalSynPps = proto.Uint32(startupPPS)
		return EffectiveSettings(base, &apiv1.ScrubSettings{SynCookieTotalSynPps: proto.Uint32(override)}, true).GetSynCookieTotalSynPps()
	}
	for _, tc := range [][3]uint32{{1000, 10, 1000}, {1000, 2000, 2000}, {1000, 0, 0}, {0, 2000, 0}} {
		if got := total(tc[0], tc[1]); got != tc[2] {
			t.Errorf("total SYN threshold %d, override %d while relaxing: %d, want %d", tc[0], tc[1], got, tc[2])
		}
	}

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

func TestRelaxedPolicyComparesCoverage(t *testing.T) {
	for name, tc := range map[string]struct{ startup, override, want *apiv1.PolicyList }{
		"wider override":     {policy("10.1.0.0/16", block), policy("10.0.0.0/8", block), policy("10.1.0.0/16", block)},
		"narrower override":  {policy("10.0.0.0/8", block), policy("10.1.0.0/16", block), policy("10.1.0.0/16", block)},
		"monitored inside":   {policy("10.0.0.0/8", block), policy("10.0.0.0/8", block, "10.1.0.0/16", monitor), policy("10.0.0.0/8", block, "10.1.0.0/16", monitor)},
		"monitored by flags": {policy("10.0.0.0/8", monitor), policy("10.1.0.0/16", block), policy("10.0.0.0/8", monitor, "10.1.0.0/16", monitor)},
		"disjoint":           {policy("10.0.0.0/8", block), policy("192.0.2.0/24", block), policy()},
		"other family":       {policy("::/0", block), policy("0.0.0.0/0", block), policy()},
	} {
		if got := relaxedPolicy(tc.startup, tc.override); !proto.Equal(got, tc.want) {
			t.Errorf("%s: got %v, want %v", name, got, tc.want)
		}
	}
}

// What the flags exempt must fit in the kernel maps next to a full override.
func TestRelaxedListsFitTheMaps(t *testing.T) {
	over := &apiv1.ScrubSettings{Allowlist: &apiv1.CidrList{}, Policy: &apiv1.PolicyList{}}
	for i := range MaxPrefixes {
		cidr := fmt.Sprintf("1.0.%d.%d/32", i/256, i%256)
		over.Allowlist.Cidrs = append(over.Allowlist.Cidrs, cidr)
		over.Policy.Entries = append(over.Policy.Entries, &apiv1.PolicyEntry{Cidr: cidr, Action: monitor})
	}
	over.Allowlist.Cidrs = append(over.Allowlist.Cidrs, "2001:db8::/32")
	got := EffectiveSettings(startup(), over, true)
	allow := got.GetAllowlist().GetCidrs()
	if len(allow) != MaxPrefixes+1 || !slices.Contains(allow, "10.0.0.0/8") || !slices.Contains(allow, "2001:db8::/32") {
		t.Errorf("%d allowlist entries, startup kept: %v", len(allow), slices.Contains(allow, "10.0.0.0/8"))
	}
	if p := PolicyMap(got.GetPolicy()); len(p) != MaxPrefixes || p["192.0.2.0/24"] != monitor {
		t.Errorf("%d policy entries, startup entry %v", len(p), p["192.0.2.0/24"])
	}
}

func TestCheckBroadPrefixes(t *testing.T) {
	for cidr, ok := range map[string]bool{
		"10.0.0.0/8": true, "8.0.0.0/7": false, "0.0.0.0/0": false, "2001:db8::/32": true, "2000::/16": true, "2000::/3": false, "::/0": false,
	} {
		for name, s := range map[string]*apiv1.ScrubSettings{
			"allowlist": {Allowlist: &apiv1.CidrList{Cidrs: []string{cidr}}},
			"block":     {Policy: policy(cidr, block)},
			"monitor":   {Policy: policy(cidr, monitor)},
		} {
			if err := CheckBroadPrefixes(s); (err == nil) != ok {
				t.Errorf("%s %s: err = %v", name, cidr, err)
			}
		}
	}
}
