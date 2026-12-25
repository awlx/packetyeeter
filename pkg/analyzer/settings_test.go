package analyzer

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	apiv1 "PacketYeeter/api/proto/v1"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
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
	for name, req := range map[string]*apiv1.UpdateScrubSettingsRequest{
		"empty":         {},
		"empty set":     {Set: &apiv1.ScrubSettings{}},
		"zero limit":    {Set: &apiv1.ScrubSettings{IcmpPpsPerSource: proto.Uint32(9), UdpPpsPerSource: proto.Uint32(0)}},
		"unknown clear": {Clear: []string{"udp_pps"}},
		"bad prefix":    {Set: &apiv1.ScrubSettings{Allowlist: &apiv1.CidrList{Cidrs: []string{"nope"}}}},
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
