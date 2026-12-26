package analyzer

import (
	"context"
	"testing"
	"time"

	apiv1 "PacketYeeter/api/proto/v1"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func listRules(t *testing.T, a *Analyzer, scope string) *apiv1.ListRulesResponse {
	t.Helper()
	resp, err := a.ListRules(context.Background(), &apiv1.ListRulesRequest{Scope: scope})
	if err != nil {
		t.Fatalf("ListRules: %v", err)
	}
	return resp
}

// scopedIDs returns scope/id of every listed rule.
func scopedIDs(resp *apiv1.ListRulesResponse) []string {
	var ids []string
	for _, rs := range resp.GetRuleSets() {
		for _, r := range rs.GetRules() {
			ids = append(ids, rs.GetScope()+"/"+r.GetId())
		}
	}
	return ids
}

func expireRule(a *Analyzer, scope, id string) {
	a.rules.mu.Lock()
	defer a.rules.mu.Unlock()
	a.rules.scopes[scope][scope+ruleScopeSep+id].ExpiresAt = timestamppb.New(time.Now().Add(-time.Second))
}

func TestListRules(t *testing.T) {
	a := newRuleAnalyzer(t)
	if got := listRules(t, a, ""); len(got.GetRuleSets()) != 0 || !got.GetEnforcing() {
		t.Fatalf("empty list = %v", got)
	}
	push(t, a, "b", dropRule("x"))
	push(t, a, "a", dropRule("y"), dropRule("x"), dropRule("old"))
	expireRule(a, "a", "old")

	assertIDs(t, "all", scopedIDs(listRules(t, a, "")), []string{"a/x", "a/y", "b/x"})
	assertIDs(t, "scope b", scopedIDs(listRules(t, a, "b")), []string{"b/x"})
	assertIDs(t, "unknown scope", scopedIDs(listRules(t, a, "zz")), nil)

	// A listed set pushes back as is, and callers get copies.
	set := listRules(t, a, "a").GetRuleSets()[0]
	push(t, a, set.GetScope(), set.GetRules()...)
	assertIDs(t, "after push back", scopedIDs(listRules(t, a, "a")), []string{"a/x", "a/y"})

	// With enforcement off the stored rules stay visible.
	a.Config.DryRun = true
	if got := listRules(t, a, ""); got.GetEnforcing() || len(scopedIDs(got)) != 3 {
		t.Fatalf("dry-run list = %v", got)
	}
}

func TestUpdateRules(t *testing.T) {
	a := newRuleAnalyzer(t)
	push(t, a, "a", dropRule("x"), dropRule("y"))
	push(t, a, "b", dropRule("x"))
	scrub, _ := addCollector(t, a, "scrub")

	resp, err := a.UpdateRules(context.Background(), &apiv1.UpdateRulesRequest{
		Scope:  "a",
		Upsert: []*apiv1.Rule{testRule("y", "203.0.113.0/24", apiv1.RuleAction_RULE_ACTION_PASS), dropRule("z")},
		Remove: []string{"x"},
	})
	if err != nil || resp.GetCollectors() != 1 {
		t.Fatalf("UpdateRules = %v, %v", resp, err)
	}
	delta := rulesDelta(t, scrub.waitForCommand(t))
	assertIDs(t, "sent", upsertIDs(delta), []string{"a/y", "a/z", "b/x"})
	for _, r := range delta.GetUpsert() {
		if r.GetId() == "a/y" && r.GetDstPrefix() != "203.0.113.0/24" {
			t.Fatalf("a/y was not replaced: %v", r)
		}
	}
}

func TestUpdateRulesIsAllOrNothing(t *testing.T) {
	a := newRuleAnalyzer(t)
	push(t, a, "a", dropRule("x"), dropRule("old"))
	push(t, a, "b", dropRule("other"))
	expireRule(a, "a", "old")
	scrub, _ := addCollector(t, a, "scrub")

	for name, tc := range map[string]struct {
		req  *apiv1.UpdateRulesRequest
		want codes.Code
	}{
		"no scope":           {&apiv1.UpdateRulesRequest{Upsert: []*apiv1.Rule{dropRule("n")}}, codes.InvalidArgument},
		"nothing":            {&apiv1.UpdateRulesRequest{Scope: "a"}, codes.InvalidArgument},
		"unknown id":         {&apiv1.UpdateRulesRequest{Scope: "a", Upsert: []*apiv1.Rule{dropRule("n")}, Remove: []string{"x", "nope"}}, codes.NotFound},
		"other scope's rule": {&apiv1.UpdateRulesRequest{Scope: "a", Remove: []string{"other"}}, codes.NotFound},
		"expired id":         {&apiv1.UpdateRulesRequest{Scope: "a", Remove: []string{"old"}}, codes.NotFound},
		"removed twice":      {&apiv1.UpdateRulesRequest{Scope: "a", Remove: []string{"x", "x"}}, codes.InvalidArgument},
		"upsert and remove":  {&apiv1.UpdateRulesRequest{Scope: "a", Upsert: []*apiv1.Rule{dropRule("x")}, Remove: []string{"x"}}, codes.InvalidArgument},
		"upserted twice":     {&apiv1.UpdateRulesRequest{Scope: "a", Upsert: []*apiv1.Rule{dropRule("n"), dropRule("n")}}, codes.InvalidArgument},
		"mapped prefix":      {&apiv1.UpdateRulesRequest{Scope: "a", Upsert: []*apiv1.Rule{testRule("n", "::ffff:192.0.2.0/120", apiv1.RuleAction_RULE_ACTION_DROP)}}, codes.InvalidArgument},
		"invalid rule":       {&apiv1.UpdateRulesRequest{Scope: "a", Upsert: []*apiv1.Rule{testRule("n", "bad", apiv1.RuleAction_RULE_ACTION_DROP)}, Remove: []string{"x"}}, codes.InvalidArgument},
	} {
		if _, err := a.UpdateRules(context.Background(), tc.req); status.Code(err) != tc.want {
			t.Errorf("%s: err = %v, want %v", name, err, tc.want)
		}
	}
	assertIDs(t, "rules", scopedIDs(listRules(t, a, "")), []string{"a/x", "b/other"})
	scrub.expectNoCommand(t)
}

func TestUpdatedRulesSurviveRestart(t *testing.T) {
	dir := t.TempDir()
	a := persistingAnalyzer(t, dir)
	push(t, a, "a", dropRule("x"), dropRule("y"))
	if _, err := a.UpdateRules(context.Background(), &apiv1.UpdateRulesRequest{Scope: "a", Remove: []string{"x"}}); err != nil {
		t.Fatal(err)
	}
	assertIDs(t, "restored", desiredIDs(persistingAnalyzer(t, dir)), []string{"a/y"})
}

func TestRuleAPIMethodsDisabledByDefault(t *testing.T) {
	a := newTestAnalyzer(t)
	ctx := context.Background()
	for name, call := range map[string]func() error{
		"ListRules":           func() error { _, err := a.ListRules(ctx, nil); return err },
		"UpdateRules":         func() error { _, err := a.UpdateRules(ctx, nil); return err },
		"GetScrubSettings":    func() error { _, err := a.GetScrubSettings(ctx, nil); return err },
		"UpdateScrubSettings": func() error { _, err := a.UpdateScrubSettings(ctx, nil); return err },
	} {
		if err := call(); status.Code(err) != codes.PermissionDenied {
			t.Errorf("%s: err = %v, want PermissionDenied", name, err)
		}
	}
}
