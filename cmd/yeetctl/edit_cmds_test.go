package main

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	apiv1 "PacketYeeter/api/proto/v1"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type editAnalyzer struct {
	fakeAnalyzer
	list     *apiv1.ListRulesResponse
	settings *apiv1.GetScrubSettingsResponse
	rulesReq *apiv1.UpdateRulesRequest
	setReq   *apiv1.UpdateScrubSettingsRequest
	saveErr  string
}

func (f *editAnalyzer) ListRules(_ context.Context, req *apiv1.ListRulesRequest) (*apiv1.ListRulesResponse, error) {
	resp := proto.Clone(f.list).(*apiv1.ListRulesResponse)
	if !req.GetIncludeCounters() {
		resp.Counters = nil
	}
	resp.RuleSets = slices.DeleteFunc(resp.RuleSets, func(rs *apiv1.RuleSet) bool {
		return req.GetScope() != "" && rs.GetScope() != req.GetScope()
	})
	return resp, nil
}

func (f *editAnalyzer) UpdateRules(_ context.Context, req *apiv1.UpdateRulesRequest) (*apiv1.UpdateRulesResponse, error) {
	if slices.Contains(req.GetRemove(), "nope") {
		return nil, status.Error(codes.NotFound, `no such rule: "ctl/nope"`)
	}
	f.rulesReq = req
	return &apiv1.UpdateRulesResponse{Collectors: 2, SaveError: f.saveErr}, nil
}

func (f *editAnalyzer) GetScrubSettings(context.Context, *apiv1.GetScrubSettingsRequest) (*apiv1.GetScrubSettingsResponse, error) {
	return f.settings, nil
}

func (f *editAnalyzer) UpdateScrubSettings(_ context.Context, req *apiv1.UpdateScrubSettingsRequest) (*apiv1.UpdateScrubSettingsResponse, error) {
	f.setReq = req
	return &apiv1.UpdateScrubSettingsResponse{Overrides: req.GetSet(), Collectors: 2, SaveError: f.saveErr}, nil
}

func settingsCLI(args []string, o, e *bytes.Buffer) int { return settingsCmd(args, o, e) }

func sub(verb string, args ...string) []string { return append([]string{verb}, withBuf(args...)...) }

func contains(t *testing.T, out string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(out, w) {
			t.Errorf("output missing %q:\n%s", w, out)
		}
	}
}

func TestRulesList(t *testing.T) {
	exp := timestamppb.New(time.Now().Add(time.Hour))
	f := &editAnalyzer{list: &apiv1.ListRulesResponse{RuleSets: []*apiv1.RuleSet{
		{Scope: "a", Rules: []*apiv1.Rule{{Id: "dns", DstPrefix: "192.0.2.0/24", Action: apiv1.RuleAction_RULE_ACTION_DROP, ExpiresAt: exp}}},
		{Scope: "b", Rules: []*apiv1.Rule{{Id: "ok", DstPrefix: "2001:db8::/64", Action: apiv1.RuleAction_RULE_ACTION_PASS, ExpiresAt: exp}}},
	}}}
	serve(t, f)

	code, out, errOut := run(rulesCLI, sub("list")...)
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
	contains(t, out, "not enforcing", `Scope "a": 1 rule (1 DROP)`, `"dns"`, `Scope "b": 1 rule (1 PASS)`)

	// One scope's JSON is what rules push reads.
	code, out, _ = run(rulesCLI, sub("list", "-json", "-scope", "a")...)
	if code != 0 {
		t.Fatalf("json exit %d", code)
	}
	if code, _, errOut = run(rulesCLI, pushArgs(writeFile(t, "rules.json", out))...); code != 0 {
		t.Fatalf("push of listed rules: exit %d, stderr %q", code, errOut)
	}
	if got := f.pushedSets(); len(got) != 1 || !proto.Equal(got[0], f.list.RuleSets[0]) {
		t.Fatalf("pushed back %v", got)
	}
}

func TestRulesListCounters(t *testing.T) {
	rule := func(id string, a apiv1.RuleAction) *apiv1.Rule {
		return &apiv1.Rule{Id: id, DstPrefix: "192.0.2.0/24", Action: a}
	}
	f := &editAnalyzer{list: &apiv1.ListRulesResponse{
		RuleSets: []*apiv1.RuleSet{{Scope: "a", Rules: []*apiv1.Rule{
			rule("dns", apiv1.RuleAction_RULE_ACTION_DROP),
			rule("new", apiv1.RuleAction_RULE_ACTION_DROP),
			rule("tune", apiv1.RuleAction_RULE_ACTION_TUNE),
		}}},
		Counters: []*apiv1.ScrubRuleCounters{
			{CollectorId: "x", Rules: []*apiv1.RuleCounters{{Scope: "a", RuleId: "dns", MatchedPackets: 10, MatchedBytes: 100, DroppedPackets: 10, DroppedBytes: 100, HardwarePackets: 7}}},
			{CollectorId: "y", DryRun: true, Rules: []*apiv1.RuleCounters{{Scope: "a", RuleId: "dns", MatchedPackets: 5, MatchedBytes: 50}}},
		},
	}}
	serve(t, f)

	_, out, _ := run(rulesCLI, sub("list")...)
	if strings.Contains(out, "matched") || strings.Contains(out, "counters") {
		t.Errorf("counters shown without -counters:\n%s", out)
	}
	_, out, errOut := run(rulesCLI, sub("list", "-counters")...)
	contains(t, out, "matched 15 packets (150 bytes), dropped 10 packets (100 bytes) on 2 collector(s); 1 of them in -dry-run, which drops nothing; the network card dropped 7 of the packets\n")
	if n := strings.Count(out, "no counters reported"); n != 1 {
		t.Errorf("%d rules without counters, want only the new one:\n%s%s", n, out, errOut)
	}
	_, out, _ = run(rulesCLI, sub("list", "-counters", "-json", "-scope", "a")...)
	resp := &apiv1.ListRulesResponse{}
	if err := protojson.Unmarshal([]byte(out), resp); err != nil || len(resp.GetCounters()) != 2 {
		t.Errorf("json: %v, %v", err, resp)
	}
}

func TestRulesUpsertAndRemove(t *testing.T) {
	f := &editAnalyzer{}
	serve(t, f)
	exp := time.Now().Add(time.Hour)
	file := writeFile(t, "rules.json", ruleSetJSON("ctl", exp, dropRule("dns", "192.0.2.0/24", exp)))

	code, out, errOut := run(rulesCLI, sub("upsert", file)...)
	if code != 0 || f.rulesReq.GetScope() != "ctl" || len(f.rulesReq.GetUpsert()) != 1 {
		t.Fatalf("exit %d, stderr %q, request %v", code, errOut, f.rulesReq)
	}
	contains(t, out, `Upserted 1 rule (1 DROP) in scope "ctl"; 2 scrub collector(s)`)

	code, out, errOut = run(rulesCLI, sub("remove", "-scope", "ctl", "a", "b")...)
	if code != 0 || !slices.Equal(f.rulesReq.GetRemove(), []string{"a", "b"}) {
		t.Fatalf("exit %d, stderr %q, request %v", code, errOut, f.rulesReq)
	}
	contains(t, out, `Removed a, b from scope "ctl"`)

	f.rulesReq = nil
	empty := writeFile(t, "empty.json", ruleSetJSON("ctl", exp))
	for name, tc := range map[string]struct {
		args []string
		code int
		want string
	}{
		"remove without scope": {sub("remove", "a"), 2, "-scope is required"},
		"remove nothing":       {sub("remove", "-scope", "ctl"), 2, "usage"},
		"unknown rule":         {sub("remove", "-scope", "ctl", "nope"), 1, "no such rule"},
		"upsert empty":         {sub("upsert", empty), 2, "no rules"},
	} {
		if code, _, errOut := run(rulesCLI, tc.args...); code != tc.code || !strings.Contains(errOut, tc.want) {
			t.Errorf("%s: exit %d (want %d), stderr %q (want %q)", name, code, tc.code, errOut, tc.want)
		}
	}
	if f.rulesReq != nil {
		t.Fatalf("invalid request sent: %v", f.rulesReq)
	}
}

func TestSettingsGet(t *testing.T) {
	startup := &apiv1.ScrubSettings{UdpPpsPerSource: proto.Uint32(2500), SynCookieMode: apiv1.SynCookieMode_SYN_COOKIE_MODE_AUTO.Enum(), Allowlist: &apiv1.CidrList{}}
	effective := proto.Clone(startup).(*apiv1.ScrubSettings)
	effective.UdpPpsPerSource = proto.Uint32(500)
	f := &editAnalyzer{settings: &apiv1.GetScrubSettingsResponse{
		Enforcing: true,
		Overrides: &apiv1.ScrubSettings{UdpPpsPerSource: proto.Uint32(500)},
		Collectors: []*apiv1.ScrubCollector{
			{Id: "c1", ReportedAt: timestamppb.Now(), Status: &apiv1.ScrubStatus{
				Node: "n1", Startup: startup, Effective: effective, DryRun: true, ActiveRulesIpv4: 3, SettingErrors: []string{"boom"},
			}},
			{Id: "c2"},
			{Id: "c3", Status: &apiv1.ScrubStatus{Effective: &apiv1.ScrubSettings{Allowlist: &apiv1.CidrList{Cidrs: []string{"\x1b[2J"}}}}},
		},
	}}
	serve(t, f)
	code, out, errOut := run(settingsCLI, sub("get")...)
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
	contains(t, out, `Collector c1 (node "n1"`, "500 (startup: 2500)", "auto\n", "none\n", "3 IPv4, 0 IPv6", "dry-run", `error: "boom"`, "Collector c2: no status")
	if strings.Contains(out, "\x1b") {
		t.Errorf("escape sequence reached the terminal: %q", out)
	}
	if strings.Contains(out, "not enforcing") {
		t.Errorf("unexpected warning:\n%s", out)
	}

	code, out, _ = run(settingsCLI, sub("get", "-json")...)
	var got apiv1.GetScrubSettingsResponse
	if err := protojson.Unmarshal([]byte(out), &got); code != 0 || err != nil || !proto.Equal(&got, f.settings) {
		t.Fatalf("json: exit %d, %v\n%s", code, err, out)
	}
}

func TestSettingsUpdate(t *testing.T) {
	f := &editAnalyzer{}
	serve(t, f)
	file := writeFile(t, "settings.json", `{"udpPpsPerSource":500,"synCookieMode":"SYN_COOKIE_MODE_OFF"}`)

	if code, out, errOut := run(settingsCLI, sub("update", "-dry-run", file)...); code != 0 || f.setReq != nil || !strings.Contains(out, "udpPpsPerSource") {
		t.Fatalf("dry run: exit %d, stderr %q, sent %v", code, errOut, f.setReq)
	}
	code, out, errOut := run(settingsCLI, sub("update", "-clear", "allowlist, policy", file)...)
	if code != 0 || f.setReq.GetSet().GetUdpPpsPerSource() != 500 || !slices.Equal(f.setReq.GetClear(), []string{"allowlist", "policy"}) {
		t.Fatalf("exit %d, stderr %q, request %v", code, errOut, f.setReq)
	}
	contains(t, out, "2 scrub collector(s)", "udp_pps_per_source", "500")

	f.setReq = nil
	for name, tc := range map[string]struct {
		args []string
		code int
		want string
	}{
		"nothing":       {sub("update"), 2, "usage"},
		"unknown field": {sub("update", writeFile(t, "s.json", `{"nope":1}`)), 1, "parse"},
		"zero limit":    {sub("update", writeFile(t, "s.json", `{"udpPpsPerSource":0}`)), 1, "udp_pps_per_source"},
		"unknown clear": {sub("update", "-clear", "nope"), 1, "nope"},
	} {
		if code, _, errOut := run(settingsCLI, tc.args...); code != tc.code || !strings.Contains(errOut, tc.want) {
			t.Errorf("%s: exit %d (want %d), stderr %q (want %q)", name, code, tc.code, errOut, tc.want)
		}
	}
	if f.setReq != nil {
		t.Fatalf("invalid request sent: %v", f.setReq)
	}
}

func TestEditsReportFailedSave(t *testing.T) {
	serve(t, &editAnalyzer{saveErr: "disk full"})
	code, out, errOut := run(settingsCLI, sub("update", "-clear", "policy")...)
	if code != 1 || !strings.Contains(out, "Updated") || !strings.Contains(errOut, "disk full") {
		t.Errorf("settings: exit %d, output %q, stderr %q", code, out, errOut)
	}
	code, out, errOut = run(rulesCLI, sub("remove", "-json", "-scope", "ctl", "a")...)
	if code != 1 || !strings.Contains(out, "disk full") || !strings.Contains(errOut, "live") {
		t.Errorf("rules: exit %d, output %q, stderr %q", code, out, errOut)
	}
}

func TestSettingsUpdateBroadAndExpiry(t *testing.T) {
	f := &editAnalyzer{}
	serve(t, f)
	file := writeFile(t, "settings.json", `{"allowlist":{"cidrs":["0.0.0.0/0"]}}`)
	for _, args := range [][]string{{file}, {"-allow-broad-prefixes", file}, {"-expires-in", "1h", file}, {"-expires-in", "-1h", file}} {
		if code, _, errOut := run(settingsCLI, sub("update", args...)...); code != 1 || f.setReq != nil {
			t.Errorf("%v: exit %d, stderr %q", args, code, errOut)
		}
	}
	code, _, errOut := run(settingsCLI, sub("update", "-allow-broad-prefixes", "-expires-in", "1h", file)...)
	left := time.Until(f.setReq.GetExpiresAt().AsTime())
	if code != 0 || !f.setReq.GetAllowBroadPrefixes() || left > time.Hour || left < 59*time.Minute {
		t.Fatalf("exit %d, stderr %q, request %v", code, errOut, f.setReq)
	}
}
