package collector

import (
	"net"
	"testing"

	"github.com/sirupsen/logrus"
)

func TestParseAllowlistIPv6SingleIPGets128(t *testing.T) {
	nets := parseAllowlist("2001:db8::1", logrus.New())
	if len(nets) != 1 {
		t.Fatalf("got %d nets, want 1", len(nets))
	}
	ones, bits := nets[0].Mask.Size()
	if bits != 128 || ones != 128 {
		t.Fatalf("mask = /%d of %d, want /128", ones, bits)
	}
	if !nets[0].IP.Equal(net.ParseIP("2001:db8::1")) {
		t.Fatalf("IP = %v, want 2001:db8::1", nets[0].IP)
	}
}

func TestParseAllowlistIPv6PrefixKept(t *testing.T) {
	nets := parseAllowlist("2001:db8::/32", logrus.New())
	if len(nets) != 1 {
		t.Fatalf("got %d nets, want 1", len(nets))
	}
	ones, bits := nets[0].Mask.Size()
	if bits != 128 || ones != 32 {
		t.Fatalf("mask = /%d of %d, want /32 of 128", ones, bits)
	}
}

func TestParseAllowlistMappedIPv4Unwraps(t *testing.T) {
	// An IPv4-mapped IPv6 allowlist entry must land on the plain IPv4 network
	// so it flows into the kernel IPv4 allowlist trie.
	nets := parseAllowlist("::ffff:198.51.100.7", logrus.New())
	if len(nets) != 1 {
		t.Fatalf("got %d nets, want 1", len(nets))
	}
	if ip4 := nets[0].IP.To4(); ip4 == nil {
		t.Fatalf("mapped entry stayed IPv6: %v", nets[0].IP)
	}
	if !nets[0].IP.Equal(net.ParseIP("198.51.100.7")) {
		t.Fatalf("IP = %v, want 198.51.100.7", nets[0].IP)
	}
	ones, bits := nets[0].Mask.Size()
	if bits != 128 || ones != 128 {
		t.Fatalf("mask = /%d of %d, want /128", ones, bits)
	}
}
