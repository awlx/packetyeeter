package collector

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"google.golang.org/protobuf/proto"

	apiv1 "PacketYeeter/api/proto/v1"
	"PacketYeeter/pkg/collector/ebpf"
)

// fakeSettingsMaps records every write in order.
type fakeSettingsMaps struct {
	log      []string
	fail     map[string]error // by call, e.g. "udp 5"
	prefixes map[string]bool  // allowlist and policy entries, by kind and prefix
	capacity int              // 0: unlimited
}

func (f *fakeSettingsMaps) call(format string, args ...any) error {
	c := fmt.Sprintf(format, args...)
	f.log = append(f.log, c)
	return f.fail[c]
}

func (f *fakeSettingsMaps) put(kind string, n *net.IPNet, suffix string) error {
	if err := f.call("+%s %s%s", kind, n, suffix); err != nil {
		return err
	}
	key := kind + n.String()
	if f.capacity > 0 && !f.prefixes[key] && len(f.prefixes) >= f.capacity {
		return errors.New("map full")
	}
	if f.prefixes == nil {
		f.prefixes = map[string]bool{}
	}
	f.prefixes[key] = true
	return nil
}

func (f *fakeSettingsMaps) del(kind string, n *net.IPNet) error {
	if err := f.call("-%s %s", kind, n); err != nil {
		return err
	}
	delete(f.prefixes, kind+n.String())
	return nil
}

func (f *fakeSettingsMaps) SetUDPSourcePPS(v uint32) error        { return f.call("udp %d", v) }
func (f *fakeSettingsMaps) SetICMPSourcePPS(v uint32) error       { return f.call("icmp %d", v) }
func (f *fakeSettingsMaps) SetICMP6ErrorSourcePPS(v uint32) error { return f.call("icmp6err %d", v) }
func (f *fakeSettingsMaps) SetUDPFragMode(v uint32) error         { return f.call("frag %d", v) }
func (f *fakeSettingsMaps) SetBadFlagsCheck(v bool) error         { return f.call("flags %v", v) }
func (f *fakeSettingsMaps) SetScrubSlowPathPPS(v uint32) error    { return f.call("slow %d", v) }
func (f *fakeSettingsMaps) SetSynCookies(c ebpf.SynCookieConfig) error {
	return f.call("cookies %s %s %d %d %d %s", c.Mode, c.Style, c.SynPPS, c.TotalSynPPS, c.MaxPPS, c.TTL)
}
func (f *fakeSettingsMaps) DisableSynCookies(ebpf.SynCookieConfig) error {
	return f.call("cookies off")
}
func (f *fakeSettingsMaps) AddPolicyRule(r ebpf.PolicyRule) error {
	return f.put("policy", r.Net, "="+r.Action.String())
}
func (f *fakeSettingsMaps) RemovePolicyRule(n *net.IPNet) error { return f.del("policy", n) }

func scrubTestCollector(t *testing.T, mods ...func(*Config)) *Collector {
	t.Helper()
	cfg := Config{
		Mode: ebpf.ModeScrub, Interface: "out", InsideInterface: "in",
		ScrubSlowPathPPS: 100000,
		SynCookies:       ebpf.SynCookiesAuto, SynCookieSynPPS: 10000, SynCookieTTL: 10 * time.Minute,
		AllowlistCIDRs: "10.0.0.0/8",
		PolicyRules:    "203.0.113.0/24=block",
	}
	for _, m := range mods {
		m(&cfg)
	}
	logger := logrus.New()
	logger.SetOutput(io.Discard)
	c, err := New(cfg, logger)
	if err != nil {
		t.Fatal(err)
	}
	c.Maps = &ebpf.Maps{}
	return c
}

func testSettings(t *testing.T, mods ...func(*Config)) (*settingsEngine, *fakeSettingsMaps) {
	t.Helper()
	c := scrubTestCollector(t, mods...)
	f := &fakeSettingsMaps{prefixes: map[string]bool{"allow10.0.0.0/8": true, "policy203.0.113.0/24": true}}
	return newSettingsEngine(f, c.startupSettings(), c.synCookiesEnabled(),
		func(n *net.IPNet) error { return f.put("allow", n, "") },
		func(n *net.IPNet) error { return f.del("allow", n) }), f
}

func applyOverrides(e *settingsEngine, s *apiv1.ScrubSettings) (bool, []string) {
	return e.Apply(&apiv1.ScrubSettingsUpdate{Overrides: s})
}

func wantCalls(t *testing.T, f *fakeSettingsMaps, want ...string) {
	t.Helper()
	if len(f.log)+len(want) > 0 && !reflect.DeepEqual(f.log, want) {
		t.Errorf("calls:\n got %q\nwant %q", f.log, want)
	}
	f.log = nil
}

func TestSettingsApplyAndRevert(t *testing.T) {
	e, f := testSettings(t)
	if changed, errs := e.Apply(nil); changed || errs != nil {
		t.Fatalf("no overrides: changed=%v errs=%v", changed, errs)
	}
	wantCalls(t, f)

	over := &apiv1.ScrubSettings{
		UdpPpsPerSource:        proto.Uint32(500),
		IcmpPpsPerSource:       proto.Uint32(50),
		Icmp6ErrorPpsPerSource: proto.Uint32(2000),
		UdpFragmentMode:        apiv1.UdpFragmentMode_UDP_FRAGMENT_MODE_DROP.Enum(),
		DropBadTcpFlags:        proto.Bool(false),
		SlowPathPps:            proto.Uint32(0),
		SynCookieMode:          apiv1.SynCookieMode_SYN_COOKIE_MODE_ON.Enum(),
		Allowlist:              &apiv1.CidrList{Cidrs: []string{"192.0.2.0/24"}},
		Policy: &apiv1.PolicyList{Entries: []*apiv1.PolicyEntry{
			{Cidr: "203.0.113.0/24", Action: apiv1.PolicyAction_POLICY_ACTION_MONITOR},
			{Cidr: "2001:db8::/32", Action: apiv1.PolicyAction_POLICY_ACTION_BLOCK},
		}},
	}
	if changed, errs := applyOverrides(e, over); !changed || errs != nil {
		t.Fatalf("changed=%v errs=%v", changed, errs)
	}
	wantCalls(t, f, "udp 500", "icmp 50", "icmp6err 2000", "frag 1", "flags false", "slow 0", "cookies on oos 10000 0 0 10m0s",
		"+allow 192.0.2.0/24",
		"+policy 2001:db8::/32=block", "+policy 203.0.113.0/24=monitor",
		"-allow 10.0.0.0/8")
	if n, failed := e.overrideCounts(); n != 9 || failed != 0 {
		t.Errorf("overrideCounts = %d, %d, want 9, 0", n, failed)
	}

	// The analyzer repeats the settings every minute.
	if changed, errs := applyOverrides(e, over); changed || errs != nil {
		t.Fatalf("repeat: changed=%v errs=%v", changed, errs)
	}
	wantCalls(t, f)

	// An older analyzer sends no settings at all.
	if changed, errs := e.Apply(nil); !changed || errs != nil {
		t.Fatalf("revert: changed=%v errs=%v", changed, errs)
	}
	wantCalls(t, f, "udp 2500", "icmp 100", "icmp6err 1000", "frag 0", "flags true", "slow 100000", "cookies auto oos 10000 0 0 10m0s",
		"+allow 10.0.0.0/8",
		"+policy 203.0.113.0/24=block", "-policy 2001:db8::/32",
		"-allow 192.0.2.0/24")
	if eff, _ := e.snapshot(); !proto.Equal(eff, e.startup) {
		t.Errorf("effective after revert = %v, want startup", eff)
	}
}

func TestSettingsFailureIsReportedAndRetried(t *testing.T) {
	e, f := testSettings(t)
	f.fail = map[string]error{"udp 500": errors.New("boom")}
	over := &apiv1.ScrubSettings{UdpPpsPerSource: proto.Uint32(500), IcmpPpsPerSource: proto.Uint32(50)}

	_, errs := applyOverrides(e, over)
	if len(errs) != 1 || !strings.Contains(errs[0], "udp_pps_per_source: boom") {
		t.Fatalf("errs = %v", errs)
	}
	eff, _ := e.snapshot()
	if eff.GetUdpPpsPerSource() != 2500 || eff.GetIcmpPpsPerSource() != 50 {
		t.Errorf("effective = %v, want the failed limit unchanged and the other applied", eff)
	}
	if _, failed := e.overrideCounts(); failed != 1 {
		t.Errorf("failed = %d, want 1", failed)
	}

	f.fail, f.log = nil, nil
	if _, errs := applyOverrides(e, over); errs != nil {
		t.Fatalf("retry: %v", errs)
	}
	wantCalls(t, f, "udp 500")
}

func TestSettingsRejectInvalidOverrides(t *testing.T) {
	e, f := testSettings(t)
	if _, errs := applyOverrides(e, &apiv1.ScrubSettings{UdpPpsPerSource: proto.Uint32(0), IcmpPpsPerSource: proto.Uint32(5)}); len(errs) != 1 {
		t.Fatalf("errs = %v, want one", errs)
	}
	wantCalls(t, f)
	if _, errs := applyOverrides(e, &apiv1.ScrubSettings{Icmp6ErrorPpsPerSource: proto.Uint32(0)}); len(errs) != 1 {
		t.Fatalf("icmp6 error limit errs = %v, want one", errs)
	}
	wantCalls(t, f)
}

// parseIPNet must refuse IPv4-mapped IPv6 prefixes of /96 or shorter: Go's
// IPNet renders them as 0.0.0.0/0, so userspace Contains would exempt or block
// every IPv4 source. Longer mapped prefixes are unambiguous and unwrap in the
// kernel trie.
func TestParseIPNetMappedPrefixes(t *testing.T) {
	for _, cidr := range []string{"::ffff:198.51.100.0/96", "::ffff:198.51.100.0/64"} {
		if _, err := parseIPNet(cidr); err == nil {
			t.Errorf("parseIPNet(%q) accepted a mapped prefix of /96 or shorter", cidr)
		}
	}
	if _, err := parseIPNet("::ffff:198.51.100.0/120"); err != nil {
		t.Fatalf("parseIPNet(/120): %v", err)
	}
}

func TestSettingsSynCookies(t *testing.T) {
	on := &apiv1.ScrubSettings{SynCookieMode: apiv1.SynCookieMode_SYN_COOKIE_MODE_ON.Enum()}
	off := &apiv1.ScrubSettings{SynCookieMode: apiv1.SynCookieMode_SYN_COOKIE_MODE_OFF.Enum()}

	e, f := testSettings(t)
	if _, errs := applyOverrides(e, off); errs != nil {
		t.Fatal(errs)
	}
	wantCalls(t, f, "cookies off")

	// The total threshold alone, as pushed during an attack, and back to 0.
	e, f = testSettings(t)
	for _, tc := range []struct {
		pps  uint32
		call string
	}{{400000, "cookies auto oos 10000 400000 0 10m0s"}, {0, "cookies auto oos 10000 0 0 10m0s"}} {
		f.log = nil
		_, errs := applyOverrides(e, &apiv1.ScrubSettings{SynCookieTotalSynPps: proto.Uint32(tc.pps)})
		if eff, _ := e.snapshot(); errs != nil || eff.GetSynCookieTotalSynPps() != tc.pps {
			t.Fatalf("total of %d pps not in force: %v", tc.pps, errs)
		}
		wantCalls(t, f, tc.call)
	}

	// Started with off: the program has no SYN cookie code to turn on.
	e, f = testSettings(t, func(c *Config) { c.SynCookies = ebpf.SynCookiesOff })
	_, errs := applyOverrides(e, on)
	if len(errs) != 1 || !strings.Contains(errs[0], "-scrub-syn-cookies off") {
		t.Errorf("errs = %v", errs)
	}
	if eff, _ := e.snapshot(); eff.GetSynCookieMode() != apiv1.SynCookieMode_SYN_COOKIE_MODE_OFF {
		t.Errorf("mode = %v, want off", eff.GetSynCookieMode())
	}
	wantCalls(t, f)
}

func TestSettingsReplaceFullAllowlist(t *testing.T) {
	e, f := testSettings(t)
	f.capacity = 2 // the startup allowlist and policy entry fill it
	if _, errs := applyOverrides(e, &apiv1.ScrubSettings{Allowlist: &apiv1.CidrList{Cidrs: []string{"192.0.2.0/24"}}}); errs != nil {
		t.Fatalf("errs = %v, want the new entry to fit once the old one is gone", errs)
	}
	if !f.prefixes["allow192.0.2.0/24"] || f.prefixes["allow10.0.0.0/8"] {
		t.Errorf("prefixes = %v", f.prefixes)
	}
}

// Replacing the entries of a full allowlist removes the old ones first. If the
// update then fails, they must come back.
func TestSettingsRestoreFullAllowlistOnFailure(t *testing.T) {
	block := func(cidr string) *apiv1.PolicyList {
		return &apiv1.PolicyList{Entries: []*apiv1.PolicyEntry{{Cidr: cidr, Action: apiv1.PolicyAction_POLICY_ACTION_BLOCK}}}
	}
	for name, tc := range map[string]struct {
		over *apiv1.ScrubSettings
		fail string
	}{
		"allowlist does not fit": {over: &apiv1.ScrubSettings{
			Allowlist: &apiv1.CidrList{Cidrs: []string{"192.0.2.0/24", "198.51.100.0/24"}},
			Policy:    block("203.0.113.0/25"),
		}},
		"allowlist entry refused": {fail: "+allow 192.0.2.0/24", over: &apiv1.ScrubSettings{
			Allowlist: &apiv1.CidrList{Cidrs: []string{"192.0.2.0/24"}},
			Policy:    block("203.0.113.0/25"),
		}},
		"policy entry refused": {fail: "+policy 203.0.113.0/25=block", over: &apiv1.ScrubSettings{
			Allowlist: &apiv1.CidrList{Cidrs: []string{"192.0.2.0/24"}},
			Policy:    block("203.0.113.0/25"),
		}},
		"policy entry not removed": {fail: "-policy 203.0.113.0/24", over: &apiv1.ScrubSettings{
			Allowlist: &apiv1.CidrList{Cidrs: []string{"192.0.2.0/24"}},
			Policy:    &apiv1.PolicyList{},
		}},
	} {
		t.Run(name, func(t *testing.T) {
			e, f := testSettings(t)
			before := maps.Clone(f.prefixes)
			f.capacity = len(before)
			f.fail = map[string]error{tc.fail: errors.New("boom")}
			changed, errs := applyOverrides(e, tc.over)
			if changed || len(errs) != 2 {
				t.Errorf("changed = %v, errs = %q, want no change and two errors", changed, errs)
			}
			if !maps.Equal(f.prefixes, before) {
				t.Errorf("prefixes = %v, want %v", f.prefixes, before)
			}
			if eff, _ := e.snapshot(); !proto.Equal(eff, e.startup) {
				t.Errorf("effective = %v, want startup", eff)
			}

			// The next command tries again.
			f.fail, f.capacity = nil, 0
			if _, errs := applyOverrides(e, tc.over); errs != nil || f.prefixes["allow10.0.0.0/8"] || !f.prefixes["allow192.0.2.0/24"] {
				t.Errorf("retry: errs = %q, prefixes = %v", errs, f.prefixes)
			}
		})
	}
}

// If a new block cannot be taken back, its exemption stays, and what still fits
// of the old allowlist returns.
func TestSettingsKeepExemptionOfStuckBlock(t *testing.T) {
	e, f := testSettings(t, func(c *Config) { c.AllowlistCIDRs = "10.0.0.0/8,172.16.0.0/12" })
	f.prefixes["allow172.16.0.0/12"] = true
	allowRoom := func(kind string) error { // the allowlist alone holds two entries
		n := 0
		for k := range f.prefixes {
			if strings.HasPrefix(k, kind) {
				n++
			}
		}
		if n >= 2 {
			return errors.New("map full")
		}
		return nil
	}
	e.allow = func(n *net.IPNet) error {
		if err := allowRoom("allow"); err != nil && !f.prefixes["allow"+n.String()] {
			return err
		}
		return f.put("allow", n, "")
	}
	f.fail = map[string]error{
		"+policy 198.51.100.0/24=block": errors.New("boom"),
		"-policy 192.0.2.0/24":          errors.New("stuck"),
	}
	_, errs := applyOverrides(e, &apiv1.ScrubSettings{
		Allowlist: &apiv1.CidrList{Cidrs: []string{"192.0.2.10/32"}},
		Policy: &apiv1.PolicyList{Entries: []*apiv1.PolicyEntry{
			{Cidr: "192.0.2.0/24", Action: apiv1.PolicyAction_POLICY_ACTION_BLOCK},
			{Cidr: "198.51.100.0/24", Action: apiv1.PolicyAction_POLICY_ACTION_BLOCK},
		}},
	})
	eff, _ := e.snapshot()
	if got, want := eff.GetAllowlist().GetCidrs(), []string{"10.0.0.0/8", "192.0.2.10/32"}; !reflect.DeepEqual(got, want) {
		t.Errorf("allowlist = %v, want %v", got, want)
	}
	if len(errs) != 2 || !strings.Contains(errs[1], "stuck") {
		t.Errorf("errs = %q, want the failed policy and the failed restore", errs)
	}
}

func TestSettingsChangeUserspaceAllowlist(t *testing.T) {
	c := scrubTestCollector(t)
	c.rules = newRuleEngine(newFakeRuleMaps())
	c.settings = newSettingsEngine(&fakeSettingsMaps{}, c.startupSettings(), true, c.allowNet, c.disallowNet)

	c.executeCommand(&apiv1.Command{
		Type:  apiv1.CommandType_COMMAND_SET_RULES,
		Rules: &apiv1.RuleSetDelta{Replace: true},
		Settings: &apiv1.ScrubSettingsUpdate{Overrides: &apiv1.ScrubSettings{
			Allowlist: &apiv1.CidrList{Cidrs: []string{"192.0.2.0/24", "2001:db8::/32"}},
		}},
	})
	for ip, want := range map[string]bool{"10.1.1.1": false, "192.0.2.9": true, "2001:db8::9": true} {
		if got := c.checkAllowlist(net.ParseIP(ip)); got != want {
			t.Errorf("checkAllowlist(%s) = %v, want %v", ip, got, want)
		}
	}
}

func TestScrubStatusReportsOutcome(t *testing.T) {
	c := scrubTestCollector(t, func(c *Config) { c.SynCookies = ebpf.SynCookiesOff; c.DryRun = true })
	c.rules = newRuleEngine(newFakeRuleMaps())
	c.settings = newSettingsEngine(&fakeSettingsMaps{}, c.startupSettings(), false, c.allowNet, c.disallowNet)
	status := func(cmd *apiv1.Command) *apiv1.ScrubStatus {
		t.Helper()
		cmd.Type = apiv1.CommandType_COMMAND_SET_RULES
		c.executeCommand(cmd)
		sig := <-c.signalQueue
		if sig.GetType() != apiv1.SignalType_SIGNAL_SCRUB_STATUS || sig.Ip != nil {
			t.Fatalf("signal = %v", sig)
		}
		return sig.GetScrubStatus()
	}

	rule := testRule("a", "192.0.2.0/24", 1)
	rule.ExpiresAt.Seconds = time.Now().Add(time.Hour).Unix()
	st := status(&apiv1.Command{
		Rules: &apiv1.RuleSetDelta{Replace: true, Upsert: []*apiv1.Rule{rule}},
		Settings: &apiv1.ScrubSettingsUpdate{Overrides: &apiv1.ScrubSettings{
			UdpPpsPerSource: proto.Uint32(7),
			SynCookieMode:   apiv1.SynCookieMode_SYN_COOKIE_MODE_ON.Enum(),
		}},
	})
	if st.GetActiveRulesIpv4() != 1 || st.GetRuleError() != "" || !st.GetDryRun() {
		t.Errorf("status = %v", st)
	}
	if st.GetStartup().GetUdpPpsPerSource() != 2500 || st.GetEffective().GetUdpPpsPerSource() != 7 || len(st.GetSettingErrors()) != 1 {
		t.Errorf("settings in status = %v", st)
	}

	st = status(&apiv1.Command{Rules: &apiv1.RuleSetDelta{Replace: true, Upsert: []*apiv1.Rule{rule, rule}}})
	if !strings.Contains(st.GetRuleError(), "twice") || st.GetActiveRulesIpv4() != 1 {
		t.Errorf("status after a rejected set = %v", st)
	}
	st = status(&apiv1.Command{Rules: &apiv1.RuleSetDelta{Replace: true}})
	if st.GetRuleError() != "" || st.GetActiveRulesIpv4() != 0 || len(st.GetSettingErrors()) != 0 {
		t.Errorf("status after recovery = %v", st)
	}
}

func TestSettingsKeepAnalyzerReachable(t *testing.T) {
	block := func(cidr string) *apiv1.ScrubSettings {
		return &apiv1.ScrubSettings{UdpPpsPerSource: proto.Uint32(7), Policy: &apiv1.PolicyList{Entries: []*apiv1.PolicyEntry{
			{Cidr: cidr, Action: apiv1.PolicyAction_POLICY_ACTION_BLOCK},
		}}}
	}
	e, f := testSettings(t)
	e.setAnalyzer(&net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 9090}) // 16-byte form
	if _, errs := applyOverrides(e, block("0.0.0.0/0")); len(errs) != 1 || !strings.Contains(errs[0], "192.0.2.10") {
		t.Fatalf("errs = %v, want the analyzer's address", errs)
	}
	wantCalls(t, f, "udp 7") // the rest applies; allowlist and policy stay

	// Exempting the analyzer makes the same policy safe.
	over := block("0.0.0.0/0")
	over.Allowlist = &apiv1.CidrList{Cidrs: []string{"192.0.2.10/32"}}
	if _, errs := applyOverrides(e, over); errs != nil {
		t.Fatalf("errs = %v", errs)
	}
	// Dropping only the exemption would cut it off again.
	if _, errs := applyOverrides(e, block("0.0.0.0/0")); len(errs) != 1 || !f.prefixes["allow192.0.2.10/32"] {
		t.Fatalf("errs = %v, prefixes = %v", errs, f.prefixes)
	}
	if _, errs := e.Apply(nil); errs != nil || f.prefixes["policy0.0.0.0/0"] {
		t.Fatalf("clearing: errs = %v, prefixes = %v", errs, f.prefixes)
	}

	e, _ = testSettings(t)
	e.setAnalyzer(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if _, errs := applyOverrides(e, block("0.0.0.0/0")); errs != nil {
		t.Fatalf("local analyzer: errs = %v", errs)
	}
}

// A source must keep its exemption for as long as a policy entry blocks it.
func TestSettingsKeepExemptionsUntilPolicyIsGone(t *testing.T) {
	over := &apiv1.ScrubSettings{
		Allowlist: &apiv1.CidrList{Cidrs: []string{"10.0.0.0/8", "192.0.2.10/32"}},
		Policy: &apiv1.PolicyList{Entries: []*apiv1.PolicyEntry{
			{Cidr: "0.0.0.0/0", Action: apiv1.PolicyAction_POLICY_ACTION_BLOCK},
		}},
	}
	e, f := testSettings(t)
	if _, errs := applyOverrides(e, over); errs != nil {
		t.Fatal(errs)
	}
	f.log = nil
	f.fail = map[string]error{"-policy 0.0.0.0/0": errors.New("boom")}
	if _, errs := e.Apply(nil); len(errs) != 2 || !f.prefixes["allow192.0.2.10/32"] {
		t.Fatalf("failed removal: errs = %v, prefixes = %v", errs, f.prefixes)
	}
	f.fail, f.log = nil, nil
	if _, errs := e.Apply(nil); errs != nil {
		t.Fatal(errs)
	}
	wantCalls(t, f, "-policy 0.0.0.0/0", "-allow 192.0.2.10/32")

	// Without its exemption, a new block must not go in.
	f.fail = map[string]error{"+allow 192.0.2.10/32": errors.New("boom")}
	if _, errs := applyOverrides(e, over); len(errs) != 2 || f.prefixes["policy0.0.0.0/0"] {
		t.Fatalf("failed exemption: errs = %v, prefixes = %v", errs, f.prefixes)
	}
}

func TestAnalyzerAddressIsNotBlocked(t *testing.T) {
	c := scrubTestCollector(t)
	e, _ := testSettings(t)
	c.settings = e
	e.setAnalyzer(&net.TCPAddr{IP: net.IPv4(198, 51, 100, 7)})
	for ip, want := range map[string]bool{"198.51.100.7": true, "198.51.100.8": false, "::1": false} {
		if got := e.isAnalyzer(net.ParseIP(ip)); got != want {
			t.Errorf("isAnalyzer(%s) = %v", ip, got)
		}
	}
	// Reaching the maps, which are not loaded here, would log an error.
	var out strings.Builder
	c.Logger.SetOutput(&out)
	c.executeCommand(&apiv1.Command{Type: apiv1.CommandType_COMMAND_BLOCK_IP, Ip: net.ParseIP("198.51.100.7").To4()})
	if !strings.Contains(out.String(), "Ignoring a block") {
		t.Errorf("log = %q", out.String())
	}
}
