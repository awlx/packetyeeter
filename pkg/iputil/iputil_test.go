package iputil

import (
	"net"
	"net/netip"
	"testing"
)

func TestCanonicalIPUnmapsMappedIPv6(t *testing.T) {
	mapped := net.ParseIP("::ffff:198.51.100.7")
	if mapped == nil {
		t.Fatal("ParseIP failed")
	}
	got := CanonicalIP(mapped)
	if !got.Equal(net.ParseIP("198.51.100.7")) {
		t.Fatalf("CanonicalIP(%v) = %v, want 198.51.100.7", mapped, got)
	}
	if len(got) != 4 {
		t.Errorf("CanonicalIP(%v) length = %d, want 4", mapped, len(got))
	}

	// The plain IPv4 form must land on the same canonical key.
	plain := net.ParseIP("198.51.100.7")
	if got.String() != CanonicalIP(plain).String() {
		t.Errorf("mapped and plain forms do not converge: %q vs %q", got.String(), CanonicalIP(plain).String())
	}
}

func TestCanonicalIPKeepsNativeIPv6(t *testing.T) {
	native := net.ParseIP("2001:db8::1")
	got := CanonicalIP(native)
	if !got.Equal(native) {
		t.Fatalf("CanonicalIP(%v) = %v, want unchanged", native, got)
	}
	if len(got) != 16 {
		t.Errorf("CanonicalIP(%v) length = %d, want 16", native, len(got))
	}
}

func TestCanonicalIPNil(t *testing.T) {
	if got := CanonicalIP(nil); got != nil {
		t.Fatalf("CanonicalIP(nil) = %v, want nil", got)
	}
}

func TestCanonicalIPStringRoundTrip(t *testing.T) {
	cases := []struct{ in, want string }{
		{"2001:DB8::1", "2001:db8::1"},
		{"2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1"},
		{"::ffff:198.51.100.7", "198.51.100.7"},
		{"198.051.100.7", "198.051.100.7"}, // not an IP: unchanged, ok=false
		{"", ""},
	}
	for _, tc := range cases {
		got, ok := CanonicalIPString(tc.in)
		if got != tc.want {
			t.Errorf("CanonicalIPString(%q) = %q, want %q", tc.in, got, tc.want)
		}
		switch tc.in {
		case "198.051.100.7", "":
			if ok {
				t.Errorf("CanonicalIPString(%q) ok = true, want false", tc.in)
			}
		default:
			if !ok {
				t.Errorf("CanonicalIPString(%q) ok = false, want true", tc.in)
			}
		}
	}
}

func TestCanonicalAddrUnmaps(t *testing.T) {
	a := netipParse("::ffff:203.0.113.5")
	got := CanonicalAddr(a)
	if got.Is4In6() {
		t.Fatalf("CanonicalAddr(%v) still 4-in-6", a)
	}
	if got.String() != "203.0.113.5" {
		t.Fatalf("CanonicalAddr(%v) = %v", a, got)
	}
}

func netipParse(s string) netip.Addr {
	a, err := netip.ParseAddr(s)
	if err != nil {
		panic(err)
	}
	return a
}
