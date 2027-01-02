package collector

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	apiv1 "PacketYeeter/api/proto/v1"
	"PacketYeeter/pkg/collector/ebpf"
	"PacketYeeter/pkg/scrubrules"

	"github.com/sirupsen/logrus"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// settingsMaps is the kernel side of the built-in filters, faked in tests.
type settingsMaps interface {
	SetUDPSourcePPS(pps uint32) error
	SetICMPSourcePPS(pps uint32) error
	SetICMP6ErrorSourcePPS(pps uint32) error
	SetUDPFragMode(mode uint32) error
	SetBadFlagsCheck(enabled bool) error
	SetScrubSlowPathPPS(total uint32) error
	SetSynCookies(cfg ebpf.SynCookieConfig) error
	DisableSynCookies(cfg ebpf.SynCookieConfig) error
	AddPolicyRule(rule ebpf.PolicyRule) error
	RemovePolicyRule(ipNet *net.IPNet) error
}

// settingsEngine applies the analyzer's overrides of the built-in filters on
// top of the startup flags. Unlike rules, each setting stands alone: one that
// cannot be applied is reported and retried with the next update, and does
// not hold back the others.
type settingsEngine struct {
	maps settingsMaps
	// allow and disallow change the allowlist in the kernel and userspace.
	allow, disallow func(*net.IPNet) error
	// synCookies: xdp_scrub was loaded with SYN cookie support.
	synCookies bool
	startup    *apiv1.ScrubSettings
	// analyzer is where the settings come from, once known. It must stay
	// reachable, or nobody could undo them.
	analyzer netip.Addr

	mu        sync.Mutex
	effective *apiv1.ScrubSettings // what the kernel holds
	errs      []string             // from the last Apply
}

func newSettingsEngine(m settingsMaps, startup *apiv1.ScrubSettings, synCookies bool, allow, disallow func(*net.IPNet) error) *settingsEngine {
	return &settingsEngine{
		maps:       m,
		allow:      allow,
		disallow:   disallow,
		synCookies: synCookies,
		startup:    startup,
		effective:  proto.Clone(startup).(*apiv1.ScrubSettings),
	}
}

// Apply brings the kernel to the startup settings with u's overrides (none if
// u is nil) and reports whether anything changed. Settings that already hold
// are not rewritten.
func (e *settingsEngine) Apply(u *apiv1.ScrubSettingsUpdate) (changed bool, errs []string) {
	e.mu.Lock()
	defer e.mu.Unlock()

	overrides, err := scrubrules.NormalizeSettings(u.GetOverrides())
	if err != nil {
		e.errs = []string{err.Error()}
		return false, e.errs
	}
	want := scrubrules.EffectiveSettings(e.startup, overrides, u.GetRelaxOnly())
	before := proto.Clone(e.effective)
	e.errs = nil
	fail := func(name string, err error) {
		e.errs = append(e.errs, fmt.Sprintf("%s: %v", name, err))
	}

	cur := e.effective
	if want.GetUdpPpsPerSource() != cur.GetUdpPpsPerSource() {
		if err := e.maps.SetUDPSourcePPS(want.GetUdpPpsPerSource()); err != nil {
			fail("udp_pps_per_source", err)
		} else {
			cur.UdpPpsPerSource = want.UdpPpsPerSource
		}
	}
	if want.GetIcmpPpsPerSource() != cur.GetIcmpPpsPerSource() {
		if err := e.maps.SetICMPSourcePPS(want.GetIcmpPpsPerSource()); err != nil {
			fail("icmp_pps_per_source", err)
		} else {
			cur.IcmpPpsPerSource = want.IcmpPpsPerSource
		}
	}
	if want.GetIcmp6ErrorPpsPerSource() != cur.GetIcmp6ErrorPpsPerSource() {
		if err := e.maps.SetICMP6ErrorSourcePPS(want.GetIcmp6ErrorPpsPerSource()); err != nil {
			fail("icmp6_error_pps_per_source", err)
		} else {
			cur.Icmp6ErrorPpsPerSource = want.Icmp6ErrorPpsPerSource
		}
	}
	if want.GetUdpFragmentMode() != cur.GetUdpFragmentMode() {
		mode := ebpf.UDPFragModeRate
		if want.GetUdpFragmentMode() == apiv1.UdpFragmentMode_UDP_FRAGMENT_MODE_DROP {
			mode = ebpf.UDPFragModeDrop
		}
		if err := e.maps.SetUDPFragMode(mode); err != nil {
			fail("udp_fragment_mode", err)
		} else {
			cur.UdpFragmentMode = want.UdpFragmentMode
		}
	}
	if want.GetDropBadTcpFlags() != cur.GetDropBadTcpFlags() {
		if err := e.maps.SetBadFlagsCheck(want.GetDropBadTcpFlags()); err != nil {
			fail("drop_bad_tcp_flags", err)
		} else {
			cur.DropBadTcpFlags = want.DropBadTcpFlags
		}
	}
	if want.GetSlowPathPps() != cur.GetSlowPathPps() {
		if err := e.maps.SetScrubSlowPathPPS(want.GetSlowPathPps()); err != nil {
			fail("slow_path_pps", err)
		} else {
			cur.SlowPathPps = want.SlowPathPps
		}
	}
	if err := e.applySynCookies(want); err != nil {
		fail("syn_cookies", err)
	}
	if e.cutsOffAnalyzer(want) {
		fail("allowlist and policy", fmt.Errorf("not changed: together they would block the analyzer at %s", e.analyzer))
		return !proto.Equal(before, cur), e.errs
	}
	e.applySources(want, fail)
	return !proto.Equal(before, cur), e.errs
}

// cutsOffAnalyzer reports whether want would drop the analyzer's packets,
// which the startup flags do not. Loopback traffic never meets the filters.
func (e *settingsEngine) cutsOffAnalyzer(want *apiv1.ScrubSettings) bool {
	return e.analyzer.IsValid() && !e.analyzer.IsLoopback() &&
		scrubrules.BlocksSource(want, e.analyzer) && !scrubrules.BlocksSource(e.startup, e.analyzer)
}

// setAnalyzer records the analyzer's address from its connection.
func (e *settingsEngine) setAnalyzer(a net.Addr) {
	tcp, ok := a.(*net.TCPAddr)
	if !ok {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.analyzer = tcp.AddrPort().Addr().Unmap().WithZone("")
}

func (e *settingsEngine) isAnalyzer(ip net.IP) bool {
	a, ok := netip.AddrFromSlice(ip)
	e.mu.Lock()
	defer e.mu.Unlock()
	return ok && e.analyzer.IsValid() && a.Unmap() == e.analyzer
}

func (e *settingsEngine) addAllowed(n *net.IPNet, _ bool) error { return e.allow(n) }

func (e *settingsEngine) applySynCookies(want *apiv1.ScrubSettings) error {
	cur := e.effective
	if want.GetSynCookieMode() == cur.GetSynCookieMode() &&
		want.GetSynCookieStyle() == cur.GetSynCookieStyle() &&
		want.GetSynCookieSynPps() == cur.GetSynCookieSynPps() &&
		want.GetSynCookieMaxPps() == cur.GetSynCookieMaxPps() &&
		want.GetSynCookieTotalSynPps() == cur.GetSynCookieTotalSynPps() &&
		want.GetSynCookieTtlSeconds() == cur.GetSynCookieTtlSeconds() {
		return nil
	}
	if want.GetSynCookieMode() == apiv1.SynCookieMode_SYN_COOKIE_MODE_OFF {
		if e.synCookies {
			if err := e.maps.DisableSynCookies(synCookieConfigFrom(want)); err != nil {
				return err
			}
		}
	} else {
		if !e.synCookies {
			return errors.New("cannot be turned on: the collector was started with -scrub-syn-cookies off")
		}
		if err := e.maps.SetSynCookies(synCookieConfigFrom(want)); err != nil {
			return err
		}
	}
	cur.SynCookieMode = want.SynCookieMode
	cur.SynCookieStyle = want.SynCookieStyle
	cur.SynCookieSynPps = want.SynCookieSynPps
	cur.SynCookieMaxPps = want.SynCookieMaxPps
	cur.SynCookieTotalSynPps = want.SynCookieTotalSynPps
	cur.SynCookieTtlSeconds = want.SynCookieTtlSeconds
	return nil
}

// applySources changes the allowlist and policy. An allowlist entry may exempt
// a source from a policy entry, so new exemptions come before the policy
// changes and old ones go after them. If the allowlist has no room for both,
// the old ones go first, and a failure after that puts both lists back.
func (e *settingsEngine) applySources(want *apiv1.ScrubSettings, fail func(string, error)) {
	cur, target := prefixSet(e.effective.GetAllowlist()), prefixSet(want.GetAllowlist())
	defer func() { e.effective.Allowlist = &apiv1.CidrList{Cidrs: sortedPrefixes(cur)} }()
	old, oldPolicy := maps.Clone(cur), scrubrules.PolicyMap(e.effective.GetPolicy())
	restore := func() {
		err := e.applyPolicy(oldPolicy)
		if err == nil { // else a new block may remain, which needs its exemption
			err = removePrefixes(cur, old, e.disallow)
		}
		if err = errors.Join(err, addPrefixes(cur, old, e.addAllowed)); err != nil {
			fail("allowlist and policy", fmt.Errorf("could not restore all old entries: %w", err))
			return
		}
		fail("allowlist and policy", errors.New("not changed: old entries restored"))
	}

	full := addPrefixes(cur, target, e.addAllowed) != nil
	if full {
		// Most likely the map is full: make room first after all.
		err := errors.Join(removePrefixes(cur, target, e.disallow), addPrefixes(cur, target, e.addAllowed))
		if err != nil {
			fail("allowlist", err)
			restore()
			return
		}
	}
	if err := e.applyPolicy(scrubrules.PolicyMap(want.GetPolicy())); err != nil {
		fail("policy", err)
		if full {
			restore()
		} else {
			fail("allowlist", errors.New("old entries kept, because the policy could not be changed"))
		}
		return
	}
	if err := removePrefixes(cur, target, e.disallow); err != nil {
		fail("allowlist", err)
	}
}

func prefixSet(l *apiv1.CidrList) map[string]bool {
	out := make(map[string]bool, len(l.GetCidrs()))
	for _, c := range l.GetCidrs() {
		out[c] = true
	}
	return out
}

func (e *settingsEngine) applyPolicy(target map[string]apiv1.PolicyAction) error {
	cur := scrubrules.PolicyMap(e.effective.GetPolicy())
	add := func(n *net.IPNet, a apiv1.PolicyAction) error {
		action := ebpf.PolicyBlock
		if a == apiv1.PolicyAction_POLICY_ACTION_MONITOR {
			action = ebpf.PolicyMonitor
		}
		return e.maps.AddPolicyRule(ebpf.PolicyRule{Net: n, Action: action})
	}
	addErr := addPrefixes(cur, target, add)
	err := removePrefixes(cur, target, e.maps.RemovePolicyRule)
	if addErr != nil { // entries that did not fit may do so now
		err = errors.Join(err, addPrefixes(cur, target, add))
	}
	list := &apiv1.PolicyList{}
	for _, c := range sortedPrefixes(cur) {
		list.Entries = append(list.Entries, &apiv1.PolicyEntry{Cidr: c, Action: cur[c]})
	}
	e.effective.Policy = list
	return err
}

func (e *settingsEngine) snapshot() (effective *apiv1.ScrubSettings, errs []string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return proto.Clone(e.effective).(*apiv1.ScrubSettings), append([]string(nil), e.errs...)
}

// overrideCounts returns how many settings differ from the startup flags and
// how many of the last update could not be applied.
func (e *settingsEngine) overrideCounts() (overridden, failed int) {
	effective, errs := e.snapshot()
	base := e.startup.ProtoReflect()
	effective.ProtoReflect().Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		if !v.Equal(base.Get(fd)) {
			overridden++
		}
		return true
	})
	return overridden, len(errs)
}

// synCookieTTL is how long a source stays verified right now.
func (e *settingsEngine) synCookieTTL() time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	return time.Duration(e.effective.GetSynCookieTtlSeconds()) * time.Second
}

// addPrefixes adds the entries of target that cur lacks or holds with another
// value, updating cur with each one that succeeded.
func addPrefixes[V comparable](cur, target map[string]V, add func(*net.IPNet, V) error) error {
	var errs []error
	for _, cidr := range sortedPrefixes(target) {
		if v, ok := cur[cidr]; ok && v == target[cidr] {
			continue
		}
		n, err := parseIPNet(cidr)
		if err == nil {
			err = add(n, target[cidr])
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		cur[cidr] = target[cidr]
	}
	return firstError(errs)
}

// removePrefixes removes the entries of cur that target lacks.
func removePrefixes[V any](cur, target map[string]V, remove func(*net.IPNet) error) error {
	var errs []error
	for _, cidr := range sortedPrefixes(cur) {
		if _, ok := target[cidr]; ok {
			continue
		}
		n, err := parseIPNet(cidr)
		if err == nil {
			err = remove(n)
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		delete(cur, cidr)
	}
	return firstError(errs)
}

// firstError summarises errs: a full map fails for every entry, and one
// example is enough.
func firstError(errs []error) error {
	if len(errs) > 1 {
		return fmt.Errorf("%w (and %d more)", errs[0], len(errs)-1)
	}
	return errors.Join(errs...)
}

func sortedPrefixes[V any](m map[string]V) []string {
	return slices.Sorted(maps.Keys(m))
}

func parseIPNet(cidr string) (*net.IPNet, error) {
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return nil, err
	}
	// Go's IPNet renders an IPv4-mapped IPv6 prefix of /96 or shorter as
	// 0.0.0.0/0, so userspace Contains would exempt or block every IPv4
	// source while the kernel trie only holds the mapped IPv6 key. Reject it
	// loudly, as the -allowlist flag path does.
	if p.Addr().Is4In6() && p.Bits() <= 96 {
		return nil, fmt.Errorf("%s is an IPv4-mapped IPv6 prefix of /96 or shorter; it would apply to every IPv4 address in userspace; use the plain IPv4 prefix instead", cidr)
	}
	return &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}, nil
}

// prefixString is the inverse of parseIPNet.
func prefixString(n *net.IPNet) string {
	bits, _ := n.Mask.Size()
	a, _ := netip.AddrFromSlice(n.IP)
	return netip.PrefixFrom(a, bits).String()
}

func synCookieConfigFrom(s *apiv1.ScrubSettings) ebpf.SynCookieConfig {
	cfg := ebpf.SynCookieConfig{
		Mode:        ebpf.SynCookiesOff,
		Style:       ebpf.SynCookieStyleOOS,
		SynPPS:      s.GetSynCookieSynPps(),
		MaxPPS:      s.GetSynCookieMaxPps(),
		TotalSynPPS: s.GetSynCookieTotalSynPps(),
		TTL:         time.Duration(s.GetSynCookieTtlSeconds()) * time.Second,
	}
	switch s.GetSynCookieMode() {
	case apiv1.SynCookieMode_SYN_COOKIE_MODE_AUTO:
		cfg.Mode = ebpf.SynCookiesAuto
	case apiv1.SynCookieMode_SYN_COOKIE_MODE_ON:
		cfg.Mode = ebpf.SynCookiesOn
	}
	if s.GetSynCookieStyle() == apiv1.SynCookieStyle_SYN_COOKIE_STYLE_RESET {
		cfg.Style = ebpf.SynCookieStyleReset
	}
	return cfg
}

// startupSettings describes the collector's flags, with every field set.
func (c *Collector) startupSettings() *apiv1.ScrubSettings {
	frag := apiv1.UdpFragmentMode_UDP_FRAGMENT_MODE_RATE
	if c.Config.UDPFragMode == ebpf.UDPFragModeDrop {
		frag = apiv1.UdpFragmentMode_UDP_FRAGMENT_MODE_DROP
	}
	mode := apiv1.SynCookieMode_SYN_COOKIE_MODE_OFF
	switch c.Config.SynCookies {
	case ebpf.SynCookiesAuto:
		mode = apiv1.SynCookieMode_SYN_COOKIE_MODE_AUTO
	case ebpf.SynCookiesOn:
		mode = apiv1.SynCookieMode_SYN_COOKIE_MODE_ON
	}
	style := apiv1.SynCookieStyle_SYN_COOKIE_STYLE_OOS
	if c.Config.SynCookieStyle == ebpf.SynCookieStyleReset {
		style = apiv1.SynCookieStyle_SYN_COOKIE_STYLE_RESET
	}
	s := &apiv1.ScrubSettings{
		UdpPpsPerSource:        proto.Uint32(ebpf.DefaultUDPSourcePPS),
		IcmpPpsPerSource:       proto.Uint32(ebpf.DefaultICMPSourcePPS),
		Icmp6ErrorPpsPerSource: proto.Uint32(ebpf.DefaultICMP6ErrorSourcePPS),
		UdpFragmentMode:        frag.Enum(),
		DropBadTcpFlags:        proto.Bool(true),
		SlowPathPps:            proto.Uint32(c.Config.ScrubSlowPathPPS),
		SynCookieMode:          mode.Enum(),
		SynCookieStyle:         style.Enum(),
		SynCookieSynPps:        proto.Uint32(c.Config.SynCookieSynPPS),
		SynCookieMaxPps:        proto.Uint32(c.Config.SynCookieMaxPPS),
		SynCookieTotalSynPps:   proto.Uint32(c.Config.SynCookieTotalSynPPS),
		SynCookieTtlSeconds:    proto.Uint32(uint32(c.Config.SynCookieTTL / time.Second)),
		Allowlist:              &apiv1.CidrList{},
		Policy:                 &apiv1.PolicyList{},
	}
	allowed := map[string]bool{}
	c.allowedNetsMu.RLock()
	for _, n := range c.allowedNets {
		allowed[prefixString(n)] = true
	}
	c.allowedNetsMu.RUnlock()
	s.Allowlist.Cidrs = sortedPrefixes(allowed)

	policy := map[string]apiv1.PolicyAction{}
	for _, r := range c.policyRules {
		action := apiv1.PolicyAction_POLICY_ACTION_BLOCK
		if r.Action == ebpf.PolicyMonitor {
			action = apiv1.PolicyAction_POLICY_ACTION_MONITOR
		}
		policy[prefixString(r.Net)] = action // the last entry wins, as in the kernel map
	}
	for _, cidr := range sortedPrefixes(policy) {
		s.Policy.Entries = append(s.Policy.Entries, &apiv1.PolicyEntry{Cidr: cidr, Action: policy[cidr]})
	}
	return s
}

// allowNet adds n to the kernel and userspace allowlists.
func (c *Collector) allowNet(n *net.IPNet) error {
	if err := c.Maps.AddAllowlistEntry(n); err != nil {
		return err
	}
	c.allowedNetsMu.Lock()
	defer c.allowedNetsMu.Unlock()
	c.allowedNets = append(c.allowedNets, n)
	return nil
}

func (c *Collector) disallowNet(n *net.IPNet) error {
	if err := c.Maps.RemoveAllowlistEntry(n); err != nil {
		return err
	}
	name := prefixString(n)
	c.allowedNetsMu.Lock()
	defer c.allowedNetsMu.Unlock()
	c.allowedNets = slices.DeleteFunc(c.allowedNets, func(have *net.IPNet) bool { return prefixString(have) == name })
	return nil
}

// tunedSynCookies returns the SYN cookie mode to install for a TUNE rule that
// asks for mode: SynCookiesNode if this node cannot or must not follow it. With relaxOnly, a rule may only
// challenge less than the node does.
func (e *settingsEngine) tunedSynCookies(mode ebpf.SynCookieMode, relaxOnly bool) (ebpf.SynCookieMode, error) {
	var want apiv1.SynCookieMode // off < auto < on
	switch mode {
	case ebpf.SynCookiesAuto:
		want = apiv1.SynCookieMode_SYN_COOKIE_MODE_AUTO
	case ebpf.SynCookiesOn:
		want = apiv1.SynCookieMode_SYN_COOKIE_MODE_ON
	default:
		return mode, nil
	}
	if !e.synCookies {
		return ebpf.SynCookiesNode, errors.New("the collector was started with -scrub-syn-cookies off")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if relaxOnly && want > e.effective.GetSynCookieMode() {
		return ebpf.SynCookiesNode, nil
	}
	if mode == ebpf.SynCookiesAuto && e.effective.GetSynCookieSynPps() == 0 {
		return ebpf.SynCookiesNode, errors.New("AUTO needs syn_cookie_syn_pps above 0")
	}
	return mode, nil
}

func (c *Collector) applySettings(u *apiv1.ScrubSettingsUpdate) {
	changed, errs := c.settings.Apply(u)
	if len(errs) > 0 {
		c.Logger.WithField("errors", errs).Warn("Could not apply all filter settings from the analyzer")
	}
	if changed {
		effective, _ := c.settings.snapshot()
		c.Logger.WithFields(logrus.Fields{
			"settings":   effective.String(),
			"relax_only": u.GetRelaxOnly(),
		}).Info("Filter settings changed by the analyzer")
	}
}

// maxReportedErrors is how many setting errors the analyzer accepts in a
// report (maxScrubStatusErrors).
const maxReportedErrors = 32

// sendScrubStatus tells the analyzer what this node runs with, so the API can
// show it. An older analyzer ignores the signal: it carries no IP.
func (c *Collector) sendScrubStatus() {
	effective, errs := c.settings.snapshot()
	errs = append(errs, c.tuneProblems...)
	errs = errs[:min(len(errs), maxReportedErrors)]
	v4, v6 := c.rules.Counts()
	c.sendSignal(&apiv1.Signal{
		Id:        "scrub-status",
		Timestamp: timestamppb.Now(),
		Type:      apiv1.SignalType_SIGNAL_SCRUB_STATUS,
		Source:    apiv1.SignalSource_SOURCE_EBPF,
		ScrubStatus: &apiv1.ScrubStatus{
			Node:            nodeName(),
			Startup:         c.settings.startup,
			Effective:       effective,
			SettingErrors:   errs,
			DryRun:          c.Config.DryRun,
			ActiveRulesIpv4: uint32(v4),
			ActiveRulesIpv6: uint32(v6),
			RuleError:       c.lastRuleError,
		},
	})
}
