package ebpf

import (
	"net"
	"testing"
)

func TestLpmKeyFromNetIPv4(t *testing.T) {
	_, ipNet, err := net.ParseCIDR("203.0.113.0/24")
	if err != nil {
		t.Fatalf("ParseCIDR: %v", err)
	}

	v4, v6, err := lpmKeyFromNet(ipNet)
	if err != nil {
		t.Fatalf("lpmKeyFromNet: %v", err)
	}
	if v6 != nil {
		t.Fatalf("expected nil v6 key for IPv4 network, got %+v", v6)
	}
	if v4 == nil {
		t.Fatal("expected non-nil v4 key")
	}
	if v4.Prefixlen != 24 {
		t.Errorf("Prefixlen = %d, want 24", v4.Prefixlen)
	}
	want := [4]byte{203, 0, 113, 0}
	if v4.Data != want {
		t.Errorf("Data = %v, want %v", v4.Data, want)
	}
}

func TestLpmKeyFromNetIPv4Host(t *testing.T) {
	_, ipNet, err := net.ParseCIDR("198.51.100.7/32")
	if err != nil {
		t.Fatalf("ParseCIDR: %v", err)
	}

	v4, _, err := lpmKeyFromNet(ipNet)
	if err != nil {
		t.Fatalf("lpmKeyFromNet: %v", err)
	}
	if v4.Prefixlen != 32 {
		t.Errorf("Prefixlen = %d, want 32", v4.Prefixlen)
	}
	want := [4]byte{198, 51, 100, 7}
	if v4.Data != want {
		t.Errorf("Data = %v, want %v", v4.Data, want)
	}
}

func TestLpmKeyFromNetIPv6(t *testing.T) {
	_, ipNet, err := net.ParseCIDR("2001:db8::/32")
	if err != nil {
		t.Fatalf("ParseCIDR: %v", err)
	}

	v4, v6, err := lpmKeyFromNet(ipNet)
	if err != nil {
		t.Fatalf("lpmKeyFromNet: %v", err)
	}
	if v4 != nil {
		t.Fatalf("expected nil v4 key for IPv6 network, got %+v", v4)
	}
	if v6 == nil {
		t.Fatal("expected non-nil v6 key")
	}
	if v6.Prefixlen != 32 {
		t.Errorf("Prefixlen = %d, want 32", v6.Prefixlen)
	}
	want := [16]byte{0x20, 0x01, 0x0d, 0xb8}
	if v6.Data != want {
		t.Errorf("Data = %v, want %v", v6.Data, want)
	}
}

func TestLpmKeyFromNetNil(t *testing.T) {
	if _, _, err := lpmKeyFromNet(nil); err == nil {
		t.Fatal("expected error for nil network")
	}
}

// TestAllowlistNilMapsNoop ensures that calling the allowlist helpers on a
// Maps value with no underlying eBPF maps (e.g. before Start() has loaded
// the collector, or on unsupported platforms) is a safe no-op rather than
// a nil-pointer panic.
func TestAllowlistNilMapsNoop(t *testing.T) {
	m := &Maps{}
	_, ipNet, err := net.ParseCIDR("10.0.0.0/8")
	if err != nil {
		t.Fatalf("ParseCIDR: %v", err)
	}

	if err := m.AddAllowlistEntry(ipNet); err != nil {
		t.Errorf("AddAllowlistEntry with nil maps returned error: %v", err)
	}
	if err := m.RemoveAllowlistEntry(ipNet); err != nil {
		t.Errorf("RemoveAllowlistEntry with nil maps returned error: %v", err)
	}
	if err := m.SyncAllowlist([]*net.IPNet{ipNet}); err != nil {
		t.Errorf("SyncAllowlist with nil maps returned error: %v", err)
	}
}

func TestLpmKeyFromNetIPv6Host128(t *testing.T) {
	_, ipNet, err := net.ParseCIDR("2001:db8::1/128")
	if err != nil {
		t.Fatalf("ParseCIDR: %v", err)
	}

	v4, v6, err := lpmKeyFromNet(ipNet)
	if err != nil {
		t.Fatalf("lpmKeyFromNet: %v", err)
	}
	if v4 != nil {
		t.Fatalf("expected nil v4 key for IPv6 /128, got %+v", v4)
	}
	if v6 == nil {
		t.Fatal("expected non-nil v6 key")
	}
	if v6.Prefixlen != 128 {
		t.Errorf("Prefixlen = %d, want 128", v6.Prefixlen)
	}
	var want [16]byte
	copy(want[:], net.ParseIP("2001:db8::1").To16())
	if v6.Data != want {
		t.Errorf("Data = %v, want %v", v6.Data, want)
	}
}

func TestLpmKeyFromNetMappedIPv6Host128(t *testing.T) {
	// ::ffff:a.b.c.d/128 must converge on the plain IPv4 prefix so native IPv4
	// packets are allowlisted by the kernel map. Before the fix this produced a
	// v6 key with a ::ffff: prefix no real packet carries.
	_, ipNet, err := net.ParseCIDR("::ffff:198.51.100.7/128")
	if err != nil {
		t.Fatalf("ParseCIDR: %v", err)
	}

	v4, v6, err := lpmKeyFromNet(ipNet)
	if err != nil {
		t.Fatalf("lpmKeyFromNet: %v", err)
	}
	if v6 != nil {
		t.Fatalf("mapped /128 stayed in the IPv6 trie: %+v", v6)
	}
	if v4 == nil {
		t.Fatal("expected non-nil v4 key for mapped /128")
	}
	if v4.Prefixlen != 32 {
		t.Errorf("Prefixlen = %d, want 32", v4.Prefixlen)
	}
	want := [4]byte{198, 51, 100, 7}
	if v4.Data != want {
		t.Errorf("Data = %v, want %v", v4.Data, want)
	}
}

func TestLpmKeyFromNetMappedIPv6PrefixUnwraps(t *testing.T) {
	// A mapped prefix longer than 96 bits is exactly the corresponding plain
	// IPv4 prefix: ::ffff:198.51.100.0/120 unwraps to 198.51.100.0/24.
	_, ipNet, err := net.ParseCIDR("::ffff:198.51.100.0/120")
	if err != nil {
		t.Fatalf("ParseCIDR: %v", err)
	}

	v4, v6, err := lpmKeyFromNet(ipNet)
	if err != nil {
		t.Fatalf("lpmKeyFromNet: %v", err)
	}
	if v6 != nil {
		t.Fatalf("mapped /120 stayed in the IPv6 trie: %+v", v6)
	}
	if v4 == nil {
		t.Fatal("expected non-nil v4 key for mapped /120")
	}
	if v4.Prefixlen != 24 {
		t.Errorf("Prefixlen = %d, want 24", v4.Prefixlen)
	}
	want := [4]byte{198, 51, 100, 0}
	if v4.Data != want {
		t.Errorf("Data = %v, want %v", v4.Data, want)
	}
}

func TestLpmKeyFromNetMappedIPv6Prefix96StaysV6(t *testing.T) {
	// A prefix of 96 bits or fewer still covers the ::ffff:0:0 prefix itself
	// (or shorter) and must stay in the IPv6 trie.
	_, ipNet, err := net.ParseCIDR("::ffff:198.51.100.0/96")
	if err != nil {
		t.Fatalf("ParseCIDR: %v", err)
	}

	v4, v6, err := lpmKeyFromNet(ipNet)
	if err != nil {
		t.Fatalf("lpmKeyFromNet: %v", err)
	}
	if v4 != nil {
		t.Fatalf("mapped /96 moved to the v4 trie: %+v", v4)
	}
	if v6 == nil {
		t.Fatal("expected non-nil v6 key for mapped /96")
	}
	if v6.Prefixlen != 96 {
		t.Errorf("Prefixlen = %d, want 96", v6.Prefixlen)
	}
}
