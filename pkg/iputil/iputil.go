package iputil

import (
	"net"
	"net/netip"
)

// CanonicalIP returns ip in canonical form: IPv4-mapped IPv6 addresses
// (::ffff:a.b.c.d) are unwrapped to plain 4-byte IPv4, so both wire
// representations converge on the same blocklist key or entity key.
func CanonicalIP(ip net.IP) net.IP {
	if ip == nil {
		return nil
	}
	if v4 := ip.To4(); v4 != nil {
		return v4
	}
	return ip
}

// CanonicalIPString parses s as an IP address and returns its canonical
// string form (lowercase, compressed, mapped addresses unwrapped). ok is
// false when s is not an IP address, and s is returned unchanged then.
func CanonicalIPString(s string) (string, bool) {
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap().String(), true
	}
	if ip := net.ParseIP(s); ip != nil {
		return CanonicalIP(ip).String(), true
	}
	return s, false
}

// CanonicalAddr returns a in canonical form: IPv4-mapped IPv6 addresses are
// unwrapped to plain IPv4.
func CanonicalAddr(a netip.Addr) netip.Addr {
	return a.Unmap()
}
