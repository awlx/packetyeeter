package scrubrules

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	apiv1 "PacketYeeter/api/proto/v1"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// MaxPrefixes is the capacity per address family of the allowlist and policy
// maps in protector.bpf.c.
const MaxPrefixes = 1024

// NormalizeSettings validates overrides of the scrub collectors' built-in
// filters and returns a copy with canonical, sorted prefixes. A value that
// the data plane would read as something else (such as a rate limit of 0,
// which means "default" there) is an error.
func NormalizeSettings(s *apiv1.ScrubSettings) (*apiv1.ScrubSettings, error) {
	if s == nil {
		return &apiv1.ScrubSettings{}, nil
	}
	out := proto.Clone(s).(*apiv1.ScrubSettings)
	for _, f := range []struct {
		name string
		v    *uint32
	}{
		{"udp_pps_per_source", s.UdpPpsPerSource},
		{"icmp_pps_per_source", s.IcmpPpsPerSource},
		{"icmp6_error_pps_per_source", s.Icmp6ErrorPpsPerSource},
		{"syn_cookie_syn_pps", s.SynCookieSynPps},
		{"syn_cookie_ttl_seconds", s.SynCookieTtlSeconds},
	} {
		if f.v != nil && *f.v == 0 {
			return nil, fmt.Errorf("%s must be above 0", f.name)
		}
	}
	if m := s.UdpFragmentMode; m != nil && *m != apiv1.UdpFragmentMode_UDP_FRAGMENT_MODE_RATE && *m != apiv1.UdpFragmentMode_UDP_FRAGMENT_MODE_DROP {
		return nil, fmt.Errorf("udp_fragment_mode %v is not valid", *m)
	}
	if m := s.SynCookieMode; m != nil && (*m < apiv1.SynCookieMode_SYN_COOKIE_MODE_OFF || *m > apiv1.SynCookieMode_SYN_COOKIE_MODE_ON) {
		return nil, fmt.Errorf("syn_cookie_mode %v is not valid", *m)
	}
	if m := s.SynCookieStyle; m != nil && *m != apiv1.SynCookieStyle_SYN_COOKIE_STYLE_OOS && *m != apiv1.SynCookieStyle_SYN_COOKIE_STYLE_RESET {
		return nil, fmt.Errorf("syn_cookie_style %v is not valid", *m)
	}
	if s.Allowlist != nil {
		entries, err := normalizePrefixes("allowlist", s.Allowlist.GetCidrs(), func(c string) string { return c })
		if err != nil {
			return nil, err
		}
		out.Allowlist = &apiv1.CidrList{}
		for _, e := range entries {
			out.Allowlist.Cidrs = append(out.Allowlist.Cidrs, e.prefix.String())
		}
	}
	if s.Policy != nil {
		entries, err := normalizePrefixes("policy", s.Policy.GetEntries(), (*apiv1.PolicyEntry).GetCidr)
		if err != nil {
			return nil, err
		}
		out.Policy = &apiv1.PolicyList{}
		for _, e := range entries {
			if a := e.item.GetAction(); a != apiv1.PolicyAction_POLICY_ACTION_BLOCK && a != apiv1.PolicyAction_POLICY_ACTION_MONITOR {
				return nil, fmt.Errorf("policy %s: action %v is not valid", e.prefix, a)
			}
			out.Policy.Entries = append(out.Policy.Entries, &apiv1.PolicyEntry{Cidr: e.prefix.String(), Action: e.item.GetAction()})
		}
	}
	return out, nil
}

type prefixItem[T any] struct {
	prefix netip.Prefix
	item   T
}

func normalizePrefixes[T any](field string, items []T, cidr func(T) string) ([]prefixItem[T], error) {
	out := make([]prefixItem[T], 0, len(items))
	seen := map[netip.Prefix]bool{}
	var v4, v6 int
	for _, it := range items {
		p, err := ParseSourcePrefix(cidr(it))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", field, err)
		}
		if seen[p] {
			return nil, fmt.Errorf("%s: %s appears twice", field, p)
		}
		seen[p] = true
		if p.Addr().Is4() {
			v4++
		} else {
			v6++
		}
		out = append(out, prefixItem[T]{p, it})
	}
	if v4 > MaxPrefixes || v6 > MaxPrefixes {
		return nil, fmt.Errorf("%s: %d IPv4 and %d IPv6 prefixes, at most %d per family", field, v4, v6, MaxPrefixes)
	}
	slices.SortFunc(out, func(a, b prefixItem[T]) int { return comparePrefixes(a.prefix, b.prefix) })
	return out, nil
}

func comparePrefixes(a, b netip.Prefix) int {
	return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
}

// ParseSourcePrefix parses a CIDR or, like the -allowlist and -policy flags, a
// single address, and clears its host bits.
func ParseSourcePrefix(s string) (netip.Prefix, error) {
	var p netip.Prefix
	if strings.Contains(s, "/") {
		var err error
		if p, err = netip.ParsePrefix(s); err != nil {
			return netip.Prefix{}, err
		}
	} else {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		if a.Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("%q has a zone", s)
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if p.Addr().Is4In6() {
		return netip.Prefix{}, fmt.Errorf("%q is an IPv4-mapped IPv6 prefix; use the IPv4 form", s)
	}
	return p.Masked(), nil
}

// UpdateSettings returns cur with every field present in set replaced and the
// fields named in unset removed. The arguments are not changed.
func UpdateSettings(cur, set *apiv1.ScrubSettings, unset []string) (*apiv1.ScrubSettings, error) {
	set, err := NormalizeSettings(set)
	if err != nil {
		return nil, err
	}
	out := &apiv1.ScrubSettings{}
	if cur != nil {
		out = proto.Clone(cur).(*apiv1.ScrubSettings)
	}
	dst, src := out.ProtoReflect(), set.ProtoReflect()
	for _, name := range unset {
		fd := dst.Descriptor().Fields().ByName(protoreflect.Name(name))
		if fd == nil {
			return nil, fmt.Errorf("unknown setting %q", name)
		}
		if src.Has(fd) {
			return nil, fmt.Errorf("%s is both set and cleared", name)
		}
		dst.Clear(fd)
	}
	src.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		dst.Set(fd, v)
		return true
	})
	return out, nil
}

// EffectiveSettings returns what a collector should run with. startup must
// have every field set. With relaxOnly, an override counts only as far as it
// filters less than startup: the kill switch must not leave stricter filters
// in place, but must not undo a relaxed one either.
func EffectiveSettings(startup, overrides *apiv1.ScrubSettings, relaxOnly bool) *apiv1.ScrubSettings {
	out := proto.Clone(startup).(*apiv1.ScrubSettings)
	if overrides == nil {
		return out
	}
	o := proto.Clone(overrides).(*apiv1.ScrubSettings)
	if relaxOnly {
		dropStricter(startup, o)
	}
	dst := out.ProtoReflect()
	o.ProtoReflect().Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		dst.Set(fd, v)
		return true
	})
	return out
}

func dropStricter(startup, o *apiv1.ScrubSettings) {
	// Higher limits pass more. 0 means unlimited where unlimited is set.
	higher := func(v **uint32, base uint32, unlimited bool) {
		if *v == nil || (unlimited && **v == 0) {
			return
		}
		if **v < base || (unlimited && base == 0) {
			*v = nil
		}
	}
	higher(&o.UdpPpsPerSource, startup.GetUdpPpsPerSource(), false)
	higher(&o.IcmpPpsPerSource, startup.GetIcmpPpsPerSource(), false)
	higher(&o.Icmp6ErrorPpsPerSource, startup.GetIcmp6ErrorPpsPerSource(), false)
	higher(&o.SlowPathPps, startup.GetSlowPathPps(), true)
	higher(&o.SynCookieSynPps, startup.GetSynCookieSynPps(), false)
	higher(&o.SynCookieTotalSynPps, startup.GetSynCookieTotalSynPps(), true)
	// A SYN over the challenge cap is dropped, so a higher cap passes more.
	higher(&o.SynCookieMaxPps, startup.GetSynCookieMaxPps(), true)
	higher(&o.SynCookieTtlSeconds, startup.GetSynCookieTtlSeconds(), false)
	if o.GetUdpFragmentMode() == apiv1.UdpFragmentMode_UDP_FRAGMENT_MODE_DROP {
		o.UdpFragmentMode = nil
	}
	if o.GetDropBadTcpFlags() {
		o.DropBadTcpFlags = nil
	}
	if o.GetSynCookieMode() > startup.GetSynCookieMode() { // off < auto < on
		o.SynCookieMode = nil
	}
	// Reset fails each unverified client's first connection; oos only delays it.
	if o.GetSynCookieStyle() == apiv1.SynCookieStyle_SYN_COOKIE_STYLE_RESET {
		o.SynCookieStyle = nil
	}
	if o.Allowlist != nil {
		o.Allowlist = &apiv1.CidrList{Cidrs: mergePrefixes(startup.GetAllowlist().GetCidrs(), o.Allowlist.GetCidrs())}
	}
	if o.Policy != nil {
		o.Policy = relaxedPolicy(startup.GetPolicy(), o.Policy)
	}
}

// mergePrefixes returns the prefixes of both lists, sorted. Where a family has
// more than MaxPrefixes, it leaves out some that are only in b.
func mergePrefixes(a, b []string) []string {
	var out []string
	var v4, v6 int
	seen := map[string]bool{}
	for _, cidr := range slices.Concat(a, b) {
		n := &v4
		if strings.Contains(cidr, ":") {
			n = &v6
		}
		if seen[cidr] || *n == MaxPrefixes {
			continue
		}
		seen[cidr] = true
		*n++
		out = append(out, cidr)
	}
	slices.Sort(out)
	return out
}

// relaxedPolicy blocks only what both lists block and monitors what either
// monitors. It compares the action each list takes for a prefix, which may
// come from a wider entry.
func relaxedPolicy(startup, o *apiv1.PolicyList) *apiv1.PolicyList {
	const (
		block   = apiv1.PolicyAction_POLICY_ACTION_BLOCK
		monitor = apiv1.PolicyAction_POLICY_ACTION_MONITOR
	)
	keep := map[string]apiv1.PolicyAction{}
	base, over := parsePolicy(startup), parsePolicy(o)
	kept := func(l []prefixItem[apiv1.PolicyAction]) (cidrs []string) {
		for _, e := range l {
			a, b := policyAction(base, e.prefix), policyAction(over, e.prefix)
			cidr := e.prefix.String()
			switch {
			case a == block && b == block:
				keep[cidr] = block
			case a == monitor || b == monitor:
				keep[cidr] = monitor
			default: // blocked by one list only
				continue
			}
			cidrs = append(cidrs, cidr)
		}
		return cidrs
	}
	out := &apiv1.PolicyList{}
	for _, cidr := range mergePrefixes(kept(base), kept(over)) {
		out.Entries = append(out.Entries, &apiv1.PolicyEntry{Cidr: cidr, Action: keep[cidr]})
	}
	return out
}

// parsePolicy skips entries that are not prefixes; normalized ones all are.
func parsePolicy(l *apiv1.PolicyList) []prefixItem[apiv1.PolicyAction] {
	out := make([]prefixItem[apiv1.PolicyAction], 0, len(l.GetEntries()))
	for _, e := range l.GetEntries() {
		if p, err := netip.ParsePrefix(e.GetCidr()); err == nil {
			out = append(out, prefixItem[apiv1.PolicyAction]{p, e.GetAction()})
		}
	}
	return out
}

// policyAction returns the action l takes for all of p: that of its longest
// entry containing p, or unspecified if there is none.
func policyAction(l []prefixItem[apiv1.PolicyAction], p netip.Prefix) apiv1.PolicyAction {
	bits, action := -1, apiv1.PolicyAction_POLICY_ACTION_UNSPECIFIED
	for _, e := range l {
		if b := e.prefix.Bits(); b <= p.Bits() && b > bits && e.prefix.Contains(p.Addr()) {
			bits, action = b, e.item
		}
	}
	return action
}

// PolicyMap indexes l by prefix.
func PolicyMap(l *apiv1.PolicyList) map[string]apiv1.PolicyAction {
	out := make(map[string]apiv1.PolicyAction, len(l.GetEntries()))
	for _, e := range l.GetEntries() {
		out[e.GetCidr()] = e.GetAction()
	}
	return out
}

// BlocksSource reports whether the policy of s drops addr: the longest
// matching entry blocks it and the allowlist does not exempt it.
func BlocksSource(s *apiv1.ScrubSettings, addr netip.Addr) bool {
	for _, c := range s.GetAllowlist().GetCidrs() {
		if p, err := netip.ParsePrefix(c); err == nil && p.Contains(addr) {
			return false
		}
	}
	return policyAction(parsePolicy(s.GetPolicy()), netip.PrefixFrom(addr, addr.BitLen())) == apiv1.PolicyAction_POLICY_ACTION_BLOCK
}

const (
	minBitsV4 = 8
	minBitsV6 = 16
)

// CheckBroadPrefixes returns an error if the allowlist or policy of a
// normalized s has an entry that covers much of the address space. Each kind
// can switch off filtering, or all traffic, with one entry.
func CheckBroadPrefixes(s *apiv1.ScrubSettings) error {
	return cmp.Or(checkBroadPrefixes("allowlist", s), checkBroadPrefixes("policy", s))
}

func checkBroadPrefixes(field string, s *apiv1.ScrubSettings) error {
	cidrs := s.GetAllowlist().GetCidrs()
	if field == "policy" {
		cidrs = nil
		for _, e := range s.GetPolicy().GetEntries() {
			cidrs = append(cidrs, e.GetCidr())
		}
	}
	for _, cidr := range cidrs {
		p, err := netip.ParsePrefix(cidr)
		if err != nil {
			return fmt.Errorf("%s: %w", field, err)
		}
		limit := minBitsV6
		if p.Addr().Is4() {
			limit = minBitsV4
		}
		if p.Bits() < limit {
			return fmt.Errorf("%s: %s is broader than /%d", field, p, limit)
		}
	}
	return nil
}

// BroadSettings names the settings of a normalized s that CheckBroadPrefixes
// objects to.
func BroadSettings(s *apiv1.ScrubSettings) (names []string) {
	for _, field := range []string{"allowlist", "policy"} {
		if checkBroadPrefixes(field, s) != nil {
			names = append(names, field)
		}
	}
	return names
}

// CheckSettingsUpdate validates req apart from what it is applied to.
func CheckSettingsUpdate(req *apiv1.UpdateScrubSettingsRequest, now time.Time) error {
	set, err := UpdateSettings(nil, req.GetSet(), req.GetClear())
	if err != nil {
		return err
	}
	if proto.Size(set) == 0 && len(req.GetClear()) == 0 {
		return errors.New("nothing to change: set and clear are both empty")
	}
	expires := req.GetExpiresAt()
	if expires != nil {
		if err := expires.CheckValid(); err != nil {
			return fmt.Errorf("expires_at: %w", err)
		}
		if !now.Before(expires.AsTime()) {
			return errors.New("expires_at is in the past")
		}
		if proto.Size(set) == 0 {
			return errors.New("expires_at needs a setting in set")
		}
	}
	if err := CheckBroadPrefixes(set); err != nil && (!req.GetAllowBroadPrefixes() || expires == nil) {
		return fmt.Errorf("%w; this needs both allow_broad_prefixes and expires_at", err)
	}
	return nil
}
