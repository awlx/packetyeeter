//go:build linux && e2e_ebpf

// Checks that settings changed at runtime reach the XDP program. Requires root
// and `make bpf`:
//
//	sudo -E go test -tags e2e_ebpf -run TestScrubSettingsKernel -v ./pkg/collector/
package collector

import (
	"net"
	"testing"

	apiv1 "PacketYeeter/api/proto/v1"
	pyebpf "PacketYeeter/pkg/collector/ebpf"

	"google.golang.org/protobuf/proto"
)

func TestScrubSettingsKernel(t *testing.T) {
	requireRoot(t)
	c := scrubTestCollector(t, func(c *Config) { c.SynCookies, c.AllowlistCIDRs, c.PolicyRules = pyebpf.SynCookiesOff, "", "" })
	l := pyebpf.NewLoader(pyebpf.LoaderConfig{Mode: pyebpf.ModeScrub, Interface: "lo"})
	if err := l.Load(); err != nil {
		t.Fatalf("load eBPF: %v", err)
	}
	t.Cleanup(l.Close)
	c.Maps = l.GetMaps()
	c.settings = newSettingsEngine(c.Maps, c.startupSettings(), false, c.allowNet, c.disallowNet)
	p := l.Program("xdp_scrub")

	apply := func(s *apiv1.ScrubSettings) {
		t.Helper()
		if _, errs := c.settings.Apply(&apiv1.ScrubSettingsUpdate{Overrides: s}); errs != nil {
			t.Fatalf("Apply: %v", errs)
		}
	}
	// dropped sends pkt n times and reports whether the last one was dropped.
	dropped := func(pkt []byte, n uint32) bool {
		t.Helper()
		return runProg(t, p, pkt, n) == xdpDrop
	}
	expect := func(what string, got, want bool) {
		t.Helper()
		if got != want {
			t.Errorf("%s: dropped = %v, want %v", what, got, want)
		}
	}
	src := func(last byte) net.IP { return net.IPv4(198, 51, 100, last).To4() }
	xmas4 := vIPv4(6, src(1), vDst4, vTCP(1001, tcpFIN|tcpPSH|tcpURG))
	xmas6 := vIPv6(6, vScan6, vDst6, vTCP(1001, tcpFIN|tcpPSH|tcpURG))

	// Each check uses its own sources: the rate windows last a second.
	expect("xmas v4 at startup", dropped(xmas4, 1), true)
	expect("xmas v6 at startup", dropped(xmas6, 1), true)
	expect("50 UDP at startup", dropped(vIPv4(17, src(2), vDst4, vUDP()), 50), false)

	apply(&apiv1.ScrubSettings{
		DropBadTcpFlags:  proto.Bool(false),
		UdpPpsPerSource:  proto.Uint32(20),
		IcmpPpsPerSource: proto.Uint32(200000),
		UdpFragmentMode:  apiv1.UdpFragmentMode_UDP_FRAGMENT_MODE_DROP.Enum(),
		Allowlist:        &apiv1.CidrList{Cidrs: []string{"198.51.100.64/26"}},
		Policy: &apiv1.PolicyList{Entries: []*apiv1.PolicyEntry{
			{Cidr: "203.0.113.0/24", Action: apiv1.PolicyAction_POLICY_ACTION_BLOCK},
			{Cidr: "2001:db8:bad::/48", Action: apiv1.PolicyAction_POLICY_ACTION_BLOCK},
		}},
	})
	expect("xmas v4 with the check off", dropped(xmas4, 1), false)
	expect("xmas v6 with the check off", dropped(xmas6, 1), false)
	expect("50 UDP over 20 pps", dropped(vIPv4(17, src(3), vDst4, vUDP()), 50), true)
	expect("50 UDP v6 over 20 pps", dropped(vIPv6(17, vClean6, vDst6, vUDP()), 50), true)
	expect("1000 ICMP under 200000 pps", dropped(vIPv4(1, src(4), vDst4, vICMP(false)), 1000), false)
	expect("UDP fragment", dropped(vIPv4Frag(17, src(5), vDst4, 0x2000, vUDP()), 1), true)
	expect("50 UDP from an allowlisted source", dropped(vIPv4(17, src(70), vDst4, vUDP()), 50), false)
	expect("policy block v4", dropped(vIPv4(6, vPolBlk4, vDst4, vTCP(1, tcpACK)), 1), true)
	expect("policy block v6", dropped(vIPv6(6, vPolBlk6, vDst6, vTCP(1, tcpACK)), 1), true)

	apply(nil)
	expect("xmas v4 after revert", dropped(xmas4, 1), true)
	expect("50 UDP after revert", dropped(vIPv4(17, src(6), vDst4, vUDP()), 50), false)
	expect("1000 ICMP after revert", dropped(vIPv4(1, src(7), vDst4, vICMP(false)), 1000), true)
	expect("UDP fragment after revert", dropped(vIPv4Frag(17, src(8), vDst4, 0x2000, vUDP()), 1), false)
	expect("policy after revert", dropped(vIPv4(6, vPolBlk4, vDst4, vTCP(1, tcpACK)), 1), false)
}
