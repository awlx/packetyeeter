package analyzer

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	apiv1 "PacketYeeter/api/proto/v1"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func updateSettings(t *testing.T, a *Analyzer, set *apiv1.ScrubSettings, unset ...string) *apiv1.UpdateScrubSettingsResponse {
	t.Helper()
	resp, err := a.UpdateScrubSettings(context.Background(), &apiv1.UpdateScrubSettingsRequest{Set: set, Clear: unset})
	if err != nil {
		t.Fatalf("UpdateScrubSettings: %v", err)
	}
	return resp
}

func TestSettingsReachScrubCollectors(t *testing.T) {
	a := newRuleAnalyzer(t)
	scrub, _ := addCollector(t, a, "scrub")
	host, _ := addCollector(t, a, "host")

	resp := updateSettings(t, a, &apiv1.ScrubSettings{UdpPpsPerSource: proto.Uint32(500), DropBadTcpFlags: proto.Bool(false)})
	if resp.GetCollectors() != 1 || resp.GetOverrides().GetUdpPpsPerSource() != 500 {
		t.Fatalf("response = %v", resp)
	}
	s := scrub.waitForCommand(t).GetSettings()
	if s.GetRelaxOnly() || s.GetOverrides().GetUdpPpsPerSource() != 500 || s.GetOverrides().DropBadTcpFlags == nil {
		t.Fatalf("sent settings = %v", s)
	}
	host.expectNoCommand(t)

	// A later change keeps the other override; clear drops one.
	updateSettings(t, a, &apiv1.ScrubSettings{IcmpPpsPerSource: proto.Uint32(5)}, "drop_bad_tcp_flags")
	got := scrub.waitForCommand(t).GetSettings().GetOverrides()
	if want := (&apiv1.ScrubSettings{UdpPpsPerSource: proto.Uint32(500), IcmpPpsPerSource: proto.Uint32(5)}); !proto.Equal(got, want) {
		t.Fatalf("overrides = %v, want %v", got, want)
	}

	// Pushing rules must not drop the overrides.
	push(t, a, "ctl", dropRule("x"))
	if got := scrub.waitForCommand(t).GetSettings().GetOverrides(); got.GetUdpPpsPerSource() != 500 {
		t.Fatalf("overrides after a push = %v", got)
	}
}

func TestSettingsRelaxOnlyWhenNotEnforcing(t *testing.T) {
	for name, stop := range map[string]func(*Analyzer){
		"dry run":     func(a *Analyzer) { a.Config.DryRun = true },
		"kill switch": func(a *Analyzer) { a.enforcement.Stop("test") },
	} {
		t.Run(name, func(t *testing.T) {
			a := newRuleAnalyzer(t)
			stop(a)
			scrub, _ := addCollector(t, a, "scrub")
			updateSettings(t, a, &apiv1.ScrubSettings{UdpPpsPerSource: proto.Uint32(1)})
			if s := scrub.waitForCommand(t).GetSettings(); !s.GetRelaxOnly() {
				t.Fatalf("settings = %v, want relax_only", s)
			}
			resp, err := a.GetScrubSettings(context.Background(), nil)
			if err != nil || resp.GetEnforcing() || resp.GetOverrides().GetUdpPpsPerSource() != 1 {
				t.Fatalf("GetScrubSettings = %v, %v", resp, err)
			}
		})
	}
}

func TestUpdateSettingsRejectsInvalid(t *testing.T) {
	a := newRuleAnalyzer(t)
	updateSettings(t, a, &apiv1.ScrubSettings{UdpPpsPerSource: proto.Uint32(500)})
	soon := timestamppb.New(time.Now().Add(time.Hour))
	everything := &apiv1.ScrubSettings{Allowlist: &apiv1.CidrList{Cidrs: []string{"0.0.0.0/0"}}}
	for name, req := range map[string]*apiv1.UpdateScrubSettingsRequest{
		"broad":            {Set: everything},
		"broad, no expiry": {Set: everything, AllowBroadPrefixes: true},
		"broad, no flag":   {Set: everything, ExpiresAt: soon},
		"past expiry":      {Set: &apiv1.ScrubSettings{UdpPpsPerSource: proto.Uint32(9)}, ExpiresAt: timestamppb.New(time.Now().Add(-time.Second))},
		"empty":            {},
		"empty set":        {Set: &apiv1.ScrubSettings{}},
		"zero limit":       {Set: &apiv1.ScrubSettings{IcmpPpsPerSource: proto.Uint32(9), UdpPpsPerSource: proto.Uint32(0)}},
		"unknown clear":    {Clear: []string{"udp_pps"}},
		"bad prefix":       {Set: &apiv1.ScrubSettings{Allowlist: &apiv1.CidrList{Cidrs: []string{"nope"}}}},
	} {
		if _, err := a.UpdateScrubSettings(context.Background(), req); status.Code(err) != codes.InvalidArgument {
			t.Errorf("%s: err = %v, want InvalidArgument", name, err)
		}
	}
	if got := a.settings.get(); !proto.Equal(got, &apiv1.ScrubSettings{UdpPpsPerSource: proto.Uint32(500)}) {
		t.Fatalf("rejected updates changed the overrides: %v", got)
	}
}

func TestGetSettingsReportsCollectorStatus(t *testing.T) {
	a := newRuleAnalyzer(t)
	register := func(role string) (string, *collectorStream) {
		cs := &collectorStream{stream: newFakeCollectorStream()}
		id := a.registerCollector(context.Background(), cs)
		a.handleRoleSignal(id, cs, roleSignal(role))
		return id, cs
	}
	report := func(id string, cs *collectorStream, st *apiv1.ScrubStatus) {
		a.handleScrubStatus(id, cs, &apiv1.Signal{Type: apiv1.SignalType_SIGNAL_SCRUB_STATUS, ScrubStatus: st})
	}
	id, cs := register("scrub")
	hostID, host := register("host")

	report(hostID, host, &apiv1.ScrubStatus{Node: "host"})
	report(id, cs, &apiv1.ScrubStatus{Node: "n1", ActiveRulesIpv4: 3})
	report(id, cs, &apiv1.ScrubStatus{Node: strings.Repeat("x", maxScrubStatusBytes+1)})
	report(id, cs, nil)
	report(id, cs, &apiv1.ScrubStatus{SettingErrors: make([]string, maxScrubStatusErrors+1)})
	report(id, cs, &apiv1.ScrubStatus{Effective: &apiv1.ScrubSettings{Allowlist: &apiv1.CidrList{Cidrs: []string{"\x1b[2J"}}}})
	report(id, cs, &apiv1.ScrubStatus{Startup: &apiv1.ScrubSettings{Policy: &apiv1.PolicyList{Entries: []*apiv1.PolicyEntry{{}}}}})

	resp, err := a.GetScrubSettings(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.GetCollectors()) != 1 {
		t.Fatalf("collectors = %v, want only the scrub one", resp.GetCollectors())
	}
	c := resp.GetCollectors()[0]
	if c.GetId() != id || c.GetStatus().GetNode() != "n1" || c.GetStatus().GetActiveRulesIpv4() != 3 || c.GetReportedAt() == nil {
		t.Fatalf("collector = %v", c)
	}
}

func persistingSettings(t *testing.T, dir string) *Analyzer {
	t.Helper()
	a := newRuleAnalyzer(t)
	a.Config.RuleStateDir = dir
	a.restoreSettings()
	return a
}

func TestSettingsSurviveRestart(t *testing.T) {
	dir := t.TempDir()
	want := &apiv1.ScrubSettings{
		SlowPathPps: proto.Uint32(0),
		Allowlist:   &apiv1.CidrList{}, // present but empty: allow nothing
	}
	updateSettings(t, persistingSettings(t, dir), want)

	info, err := os.Stat(filepath.Join(dir, settingsStateFile))
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("mode = %o, want 600", perm)
	}
	if got := persistingSettings(t, dir).settings.get(); !proto.Equal(got, want) {
		t.Fatalf("restored %v, want %v", got, want)
	}

	a := newTestAnalyzer(t)
	a.Config.RuleStateDir = dir
	a.restoreSettings()
	if proto.Size(a.settings.get()) != 0 || a.settingsPersister != nil {
		t.Fatal("settings restored with the rule API off")
	}
}

func TestCorruptSettingsAreMovedAside(t *testing.T) {
	for name, data := range map[string]string{
		"not json":      "{nope",
		"bad version":   `{"version":9,"settings":{}}`,
		"unknown field": `{"version":1,"settings":{"nope":1}}`,
		"invalid value": `{"version":1,"settings":{"udpPpsPerSource":0}}`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, settingsStateFile)
			if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
			a := persistingSettings(t, dir)
			if got := a.settings.get(); proto.Size(got) != 0 {
				t.Fatalf("restored %v from a corrupt file", got)
			}
			if aside, _ := filepath.Glob(path + ".corrupt-*"); len(aside) != 1 {
				t.Fatalf("corrupt file not kept: %v", aside)
			}
			updateSettings(t, a, &apiv1.ScrubSettings{UdpPpsPerSource: proto.Uint32(7)})
			if got := persistingSettings(t, dir).settings.get().GetUdpPpsPerSource(); got != 7 {
				t.Fatalf("after recovery udp limit = %d", got)
			}
		})
	}
}

// A file that cannot be read must not be overwritten by the next change.
func TestUnreadableSettingsAreMovedAside(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, settingsStateFile)
	if err := os.Mkdir(path, 0o700); err != nil { // fails to read, even as root
		t.Fatal(err)
	}
	a := persistingSettings(t, dir)
	if aside, _ := filepath.Glob(path + ".corrupt-*"); len(aside) != 1 {
		t.Fatalf("unreadable file not kept: %v", aside)
	}
	updateSettings(t, a, &apiv1.ScrubSettings{UdpPpsPerSource: proto.Uint32(7)})
	if got := persistingSettings(t, dir).settings.get().GetUdpPpsPerSource(); got != 7 {
		t.Fatalf("after recovery udp limit = %d", got)
	}
}

func TestFailedSaveIsReturned(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "gone")
	a := persistingAnalyzer(t, dir)
	a.restoreSettings()
	resp := updateSettings(t, a, &apiv1.ScrubSettings{UdpPpsPerSource: proto.Uint32(7)})
	if resp.GetSaveError() == "" || resp.GetOverrides().GetUdpPpsPerSource() != 7 {
		t.Errorf("settings response = %v, want the change and a save error", resp)
	}
	rules, err := a.UpdateRules(context.Background(), &apiv1.UpdateRulesRequest{Scope: "a", Upsert: []*apiv1.Rule{dropRule("x")}})
	if err != nil || rules.GetSaveError() == "" {
		t.Errorf("rules response = %v, %v, want a save error", rules, err)
	}
}

func TestSettingsExpire(t *testing.T) {
	dir := t.TempDir()
	a := persistingSettings(t, dir)
	until := time.Now().Add(time.Hour)
	updateSettings(t, a, &apiv1.ScrubSettings{UdpPpsPerSource: proto.Uint32(7), SlowPathPps: proto.Uint32(8)})
	resp, err := a.UpdateScrubSettings(context.Background(), &apiv1.UpdateScrubSettingsRequest{
		Set: &apiv1.ScrubSettings{
			UdpPpsPerSource: proto.Uint32(9),
			Allowlist:       &apiv1.CidrList{Cidrs: []string{"0.0.0.0/0"}},
		},
		ExpiresAt:          timestamppb.New(until),
		AllowBroadPrefixes: true,
	})
	if err != nil || len(resp.GetExpiresAt()) != 2 || !resp.GetExpiresAt()["allowlist"].AsTime().Equal(until) {
		t.Fatalf("response = %v, %v", resp, err)
	}

	for name, store := range map[string]*settingsStore{"live": &a.settings, "restored": &persistingSettings(t, dir).settings} {
		if got, _ := store.snapshot(until.Add(-time.Second)); got.GetUdpPpsPerSource() != 9 || got.Allowlist == nil {
			t.Errorf("%s: before the expiry = %v", name, got)
		}
		got, expires := store.snapshot(until)
		if !proto.Equal(got, &apiv1.ScrubSettings{SlowPathPps: proto.Uint32(8)}) || len(expires) != 0 {
			t.Errorf("%s: after the expiry = %v, %v", name, got, expires)
		}
	}

	// Setting a field again without an expiry makes it stay.
	b := persistingSettings(t, t.TempDir())
	if _, _, err := b.settings.update(&apiv1.ScrubSettings{UdpPpsPerSource: proto.Uint32(1)}, nil, until, time.Now()); err != nil {
		t.Fatal(err)
	}
	updateSettings(t, b, &apiv1.ScrubSettings{UdpPpsPerSource: proto.Uint32(2)})
	if got, _ := b.settings.snapshot(until.Add(time.Hour)); got.GetUdpPpsPerSource() != 2 {
		t.Errorf("override without an expiry ended: %v", got)
	}
}

// A restored broad prefix needs what UpdateScrubSettings asks for: an expiry and
// the explicit flag.
func TestRestoreChecksBroadPrefixes(t *testing.T) {
	const (
		allow  = `"settings":{"udpPpsPerSource":7,"allowlist":{"cidrs":["0.0.0.0/0"]}}`
		policy = `"settings":{"udpPpsPerSource":7,"policy":{"entries":[{"cidr":"::/0","action":"POLICY_ACTION_BLOCK"}]}}`
		later  = `"2999-01-01T00:00:00Z"`
		past   = `"2001-01-01T00:00:00Z"`
	)
	for name, tc := range map[string]struct {
		file     string
		restored bool // else moved aside as a whole
		kept     bool // the broad list
	}{
		"allowlist":             {allow + `,"allow_broad_prefixes":["allowlist"],"expires":{"allowlist":` + later + `}`, true, true},
		"policy":                {policy + `,"allow_broad_prefixes":["policy"],"expires":{"policy":` + later + `}`, true, true},
		"expired":               {allow + `,"allow_broad_prefixes":["allowlist"],"expires":{"allowlist":` + past + `}`, true, false},
		"no expiry":             {allow + `,"allow_broad_prefixes":["allowlist"]`, false, false},
		"policy, no expiry":     {policy + `,"allow_broad_prefixes":["policy"]`, false, false},
		"expiry of another":     {allow + `,"allow_broad_prefixes":["allowlist"],"expires":{"udp_pps_per_source":` + later + `}`, false, false},
		"no flag":               {allow + `,"expires":{"allowlist":` + later + `}`, false, false},
		"flag of another":       {allow + `,"allow_broad_prefixes":["policy"],"expires":{"allowlist":` + later + `}`, false, false},
		"narrow needs no flags": {`"settings":{"udpPpsPerSource":7,"allowlist":{"cidrs":["10.0.0.0/8"]}}`, true, true},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, settingsStateFile)
			if err := os.WriteFile(path, []byte(`{"version":1,`+tc.file+`}`), 0o600); err != nil {
				t.Fatal(err)
			}
			got := persistingSettings(t, dir).settings.get()
			if restored := got.GetUdpPpsPerSource() == 7; restored != tc.restored {
				t.Errorf("restored = %v, want %v: %v", restored, tc.restored, got)
			}
			if kept := got.Allowlist != nil || got.Policy != nil; kept != tc.kept {
				t.Errorf("broad list kept = %v, want %v: %v", kept, tc.kept, got)
			}
			if aside, _ := filepath.Glob(path + ".corrupt-*"); (len(aside) == 0) != tc.restored {
				t.Errorf("moved aside: %v", aside)
			}
		})
	}
}

func TestRuleAccessNeedsNamedClients(t *testing.T) {
	ctx := context.Background()
	calls := map[string]func(*Analyzer) error{
		"ListRules": func(a *Analyzer) error { _, err := a.ListRules(ctx, nil); return err },
		"UpdateRules": func(a *Analyzer) error {
			_, err := a.UpdateRules(ctx, &apiv1.UpdateRulesRequest{Scope: "a", Upsert: []*apiv1.Rule{dropRule("x")}})
			return err
		},
		"GetScrubSettings": func(a *Analyzer) error { _, err := a.GetScrubSettings(ctx, nil); return err },
		"UpdateScrubSettings": func(a *Analyzer) error {
			_, err := a.UpdateScrubSettings(ctx, &apiv1.UpdateScrubSettingsRequest{Set: &apiv1.ScrubSettings{UdpPpsPerSource: proto.Uint32(9)}})
			return err
		},
	}
	for name, call := range calls {
		a := newTestAnalyzer(t)
		a.Config.EnableRuleAPI = true
		if err := call(a); status.Code(err) != codes.PermissionDenied || !strings.Contains(err.Error(), "-control-client-names") {
			t.Errorf("%s on an open listener: err = %v, want PermissionDenied", name, err)
		}
		a.Config.ControlClientNames = []string{"controller"} // the interceptor checks the name
		if err := call(a); err != nil {
			t.Errorf("%s with named clients: %v", name, err)
		}
	}

	// Controllers in use before these calls keep working.
	a := newTestAnalyzer(t)
	a.Config.EnableRuleAPI = true
	push(t, a, "a", dropRule("x"))
}

func TestUnlistedScrubCollectorLearnsNothing(t *testing.T) {
	a := newRuleAnalyzer(t)
	allowScrubNames(a)
	push(t, a, "a", dropRule("x"))
	updateSettings(t, a, &apiv1.ScrubSettings{UdpPpsPerSource: proto.Uint32(7)})

	listed, listedStream := registerTrusted(t, a, "")
	unlisted, unlistedStream := registerRole(t, a, "")
	for _, cs := range []*collectorStream{listed, unlisted} {
		a.handleRoleSignal("c", cs, &apiv1.Signal{Metadata: map[string]string{"role": "scrub"}})
	}
	if cmd := listedStream.waitForCommand(t); len(cmd.GetRules().GetUpsert()) != 1 || cmd.GetSettings().GetOverrides().GetUdpPpsPerSource() != 7 {
		t.Fatalf("listed collector received %v", cmd)
	}
	cmd := unlistedStream.waitForCommand(t)
	if !cmd.GetRules().GetReplace() || len(cmd.GetRules().GetUpsert()) != 0 || cmd.GetSettings() != nil {
		t.Fatalf("unlisted collector received %v, want an empty rule set", cmd)
	}
	if ack := push(t, a, "a", dropRule("y")); ack.GetCollectors() != 1 {
		t.Errorf("push reached %d collectors, want 1", ack.GetCollectors())
	}
	unlistedStream.expectNoCommand(t)

	for _, cs := range []*collectorStream{listed, unlisted} {
		a.handleScrubStatus("c", cs, &apiv1.Signal{ScrubStatus: &apiv1.ScrubStatus{Node: "n"}})
	}
	resp, err := a.GetScrubSettings(context.Background(), nil)
	if err != nil || len(resp.GetCollectors()) != 2 {
		t.Fatalf("GetScrubSettings = %v, %v", resp, err)
	}
	for _, c := range resp.GetCollectors() {
		if (c.GetStatus() != nil) != c.GetTrusted() {
			t.Errorf("collector %v: want a report from the listed one only", c)
		}
	}
}

func TestScrubStatusIsBounded(t *testing.T) {
	long := strings.Repeat("é", 4096)
	r, err := newScrubStatusReport(&apiv1.ScrubStatus{Node: long, RuleError: long, SettingErrors: []string{long}})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.encoded) > 4*maxScrubStatusText {
		t.Errorf("report takes %d bytes", len(r.encoded))
	}

	a := newRuleAnalyzer(t)
	big := &scrubStatusReport{encoded: make([]byte, maxScrubStatusBytes)}
	kept := 0
	for range maxScrubStatusTotal/maxScrubStatusBytes + 5 {
		cs := &collectorStream{stream: newFakeCollectorStream()}
		a.registerCollector(context.Background(), cs)
		if a.storeScrubStatus(cs, big) == nil {
			kept++
			if err := a.storeScrubStatus(cs, big); err != nil {
				t.Fatalf("replacing a report failed: %v", err)
			}
		}
	}
	if kept != maxScrubStatusTotal/maxScrubStatusBytes {
		t.Errorf("kept %d reports", kept)
	}
}

func TestLogBudget(t *testing.T) {
	var b logBudget
	now := time.Now()
	allowed := 0
	for range 1000 {
		if b.allow(now) {
			allowed++
		}
	}
	if allowed != 32 {
		t.Errorf("burst = %d, want 32", allowed)
	}
	if !b.allow(now.Add(time.Second)) || b.allow(now.Add(time.Second)) {
		t.Error("want one more line per second")
	}
}

func TestWatchHidesSettingsOnOpenListener(t *testing.T) {
	a := newWatchAnalyzer(t, Config{EnableRuleAPI: true})
	if _, _, err := a.settings.update(&apiv1.ScrubSettings{UdpPpsPerSource: proto.Uint32(7)}, nil, time.Time{}, time.Now()); err != nil {
		t.Fatal(err)
	}
	w := startWatch(t, a, "ctl", nil, 8)
	push(t, a, "a", dropRule("x"))
	if cmd := w.next(t).GetCommand(); len(cmd.GetRules().GetUpsert()) != 1 || cmd.GetSettings() != nil {
		t.Fatalf("published %v, want the rules without settings", cmd)
	}
}
