//go:build linux && e2e_ebpf

// Tests the ICMPv6 rate-limit exemptions of check_l4_v6 through
// BPF_PROG_TEST_RUN: neighbour discovery only with hop limit 255, MLD only
// with hop limit 1 from a link-local or unspecified source, ICMPv6 errors
// counted under their own higher limit, and no exemption for traffic that
// scrub mode forwards. Requires root and `make bpf`:
//
//	sudo -E go test -tags e2e_ebpf -run 'ICMPv6Exemptions' -v ./pkg/collector/
package collector

import (
	"net"
	"strings"
	"testing"

	cebpf "github.com/cilium/ebpf"
)

// icmp6Pkt builds eth + IPv6 + a four-byte ICMPv6 header (type, code,
// checksum) with the given hop limit.
func icmp6Pkt(src, dst net.IP, typ, code, hopLimit byte) []byte {
	pkt := vIPv6(58, src, dst, []byte{typ, code, 0, 0})
	pkt[21] = hopLimit
	return pkt
}

// setICMP6Limits writes the per-source limits into config_map: index 0 is the
// shared ICMP limit, index 16 the ICMPv6 error limit.
func setICMP6Limits(t *testing.T, m *cebpf.Map, icmp, icmp6err uint32) {
	t.Helper()
	for key, limit := range map[uint32]uint32{0: icmp, 16: icmp6err} {
		if err := m.Put(key, limit); err != nil {
			t.Fatalf("config_map[%d] = %d: %v", key, limit, err)
		}
	}
}

// clearRate resets the per-source ICMPv6 counter between cases.
func clearRate(t *testing.T, m *cebpf.Map, src net.IP) {
	t.Helper()
	// Exempt traffic never creates the rate entry; deleting a missing key is
	// not a failure here.
	if err := m.Delete(v6Key(src)); err != nil && !strings.Contains(err.Error(), "key does not exist") {
		t.Fatalf("delete icmp_rates_v6[%s]: %v", src, err)
	}
}

// TestXDPVerdictsICMPv6Exemptions pins down which ICMPv6 types the host-mode
// filter exempts from the per-source rate limit. Beyond the limit, only
// exempt types still pass.
func TestXDPVerdictsICMPv6Exemptions(t *testing.T) {
	const limit = 5
	linkLocal := net.ParseIP("fe80::1")
	global := net.ParseIP("2001:db8:1::30") // vClean6

	for _, monitor := range []bool{false, true} {
		coll := loadPrograms(t, "xdp_filter")
		seedMaps(t, coll, monitor)
		setICMP6Limits(t, coll.Maps["config_map"], limit, limit)
		p := coll.Programs["xdp_filter"]

		// wantDrop: the limit+1-th packet of the type drops in enforcing mode.
		for _, c := range []struct {
			name     string
			typ      byte
			src      net.IP
			hopLimit byte
			wantDrop bool
		}{
			// Neighbour discovery is exempt only with hop limit 255.
			{"ND solicitation, hop 255", 135, global, 255, false},
			{"ND solicitation, hop 64", 135, global, 64, true},
			{"ND advertisement, hop 255", 136, global, 255, false},
			{"ND redirect, hop 255", 137, global, 255, false},
			{"ND redirect, hop 64", 137, global, 64, true},
			// MLD is exempt only with hop limit 1 from a link-local or
			// unspecified source.
			{"MLD report, hop 1, link-local", 131, linkLocal, 1, false},
			{"MLD report, hop 1, unspecified", 131, net.ParseIP("::"), 1, false},
			{"MLD report, hop 2, link-local", 131, linkLocal, 2, true},
			{"MLD report, hop 1, global source", 131, global, 1, true},
			{"MLDv2 report, hop 1, link-local", 143, linkLocal, 1, false},
			{"MLDv2 report, hop 1, global source", 143, global, 1, true},
			// ICMPv6 errors are counted under their own limit, never exempt.
			{"destination unreachable", 3, global, 64, true},
			{"packet too big, hop 255", 2, global, 255, true},
			// Echo and other informational messages stay rate limited.
			{"echo request", 128, global, 64, true},
		} {
			clearRate(t, coll.Maps["icmp_rates_v6"], c.src)
			pkt := icmp6Pkt(c.src, vDst6, c.typ, 0, c.hopLimit)
			got := runProg(t, p, pkt, limit+1)
			if want := (c.wantDrop && !monitor); (got == xdpDrop) != want {
				t.Errorf("monitor=%v, %s: verdict %d, want drop=%v", monitor, c.name, got, want)
			}
		}
	}
}

// TestScrubChecksICMPv6Exemptions keeps forwarded traffic rate limited: a
// scrub node must not forward floods just because they carry exempt-looking
// ICMPv6 types.
func TestScrubChecksICMPv6Exemptions(t *testing.T) {
	const limit = 8 // quiet = limit>>3 = 0, so every packet counts
	for _, monitor := range []bool{false, true} {
		coll := loadPrograms(t, "xdp_scrub")
		seedMaps(t, coll, monitor)
		setICMP6Limits(t, coll.Maps["config_map"], limit, limit)
		p := coll.Programs["xdp_scrub"]

		// The destination is not local, so these are forwarded packets under
		// check_l4_v6, not local-delivery ones under scrub_is_nd.
		for _, c := range []struct {
			name string
			pkt  []byte
		}{
			{"ND solicitation, hop 255", icmp6Pkt(vClean6, vDst6, 135, 0, 255)},
			{"MLD report, hop 1, link-local", icmp6Pkt(net.ParseIP("fe80::1"), vDst6, 131, 0, 1)},
			{"destination unreachable", icmp6Pkt(vClean6, vDst6, 3, 0, 64)},
		} {
			clearRate(t, coll.Maps["icmp_rates_v6"], vClean6)
			clearRate(t, coll.Maps["icmp_rates_v6"], net.ParseIP("fe80::1"))
			got := runProg(t, p, c.pkt, limit+3)
			if want := !monitor; (got == xdpDrop) != want {
				t.Errorf("monitor=%v, %s: verdict %d, want drop=%v", monitor, c.name, got, want)
			}
		}
	}
}
