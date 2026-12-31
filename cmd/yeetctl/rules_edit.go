package main

import (
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	apiv1 "PacketYeeter/api/proto/v1"

	"google.golang.org/grpc"
)

func rulesListCmd(args []string, stdout, stderr io.Writer) int {
	const cmd = "rules list"
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	af := addAnalyzerFlags(fs, true)
	scope := fs.String("scope", "", "Only list this scope")
	jsonOut := fs.Bool("json", false, "Print the ListRulesResponse as JSON; with -scope, print that scope's RuleSet, ready for rules push")
	counters := fs.Bool("counters", false, "Also show what each rule matched and dropped, summed over the scrub collectors; with -json, always print the ListRulesResponse, which has them per collector")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: yeetctl rules list [flags]")
		return 2
	}
	client, ctx, done, err := af.client(stderr)
	if err != nil {
		return exitCode(stderr, cmd, err)
	}
	defer done()
	resp, err := client.ListRules(ctx, &apiv1.ListRulesRequest{Scope: *scope, IncludeCounters: *counters},
		grpc.MaxCallRecvMsgSize(maxSettingsBytes)) // counters come per collector
	if err != nil {
		return exitCode(stderr, cmd, rpcError("ListRules", err))
	}
	if *jsonOut {
		var b []byte
		if *scope == "" || *counters {
			b, err = indentJSON(resp)
		} else {
			rs := &apiv1.RuleSet{Scope: *scope}
			if len(resp.GetRuleSets()) > 0 {
				rs = resp.GetRuleSets()[0]
			}
			b, err = indentJSON(rs)
		}
		if err != nil {
			return exitCode(stderr, cmd, err)
		}
		stdout.Write(b)
		return 0
	}
	if !resp.GetEnforcing() {
		fmt.Fprintln(stdout, "The analyzer is not enforcing: collectors only hold the PASS and COUNT_UNESTABLISHED rules.")
	}
	if len(resp.GetRuleSets()) == 0 {
		fmt.Fprintln(stdout, "No rules.")
	}
	totals := sumCounters(resp.GetCounters())
	for _, rs := range resp.GetRuleSets() {
		fmt.Fprintf(stdout, "Scope %q: %s\n", rs.GetScope(), describeRules(rs.GetRules()))
		for _, r := range rs.GetRules() {
			b, err := compactJSON(r)
			if err != nil {
				return exitCode(stderr, cmd, err)
			}
			fmt.Fprintf(stdout, "  %s\n", b)
			if *counters && r.GetAction() != apiv1.RuleAction_RULE_ACTION_TUNE {
				fmt.Fprintf(stdout, "    %s\n", describeCounters(totals[[2]string{rs.GetScope(), r.GetId()}]))
			}
		}
	}
	return 0
}

type counterTotals struct {
	collectors, dryRun    int
	matched, matchedBytes uint64
	dropped, droppedBytes uint64
	hardware              uint64
}

// sumCounters adds up the collectors' counters by scope and rule id.
func sumCounters(reports []*apiv1.ScrubRuleCounters) map[[2]string]counterTotals {
	out := map[[2]string]counterTotals{}
	for _, c := range reports {
		for _, r := range c.GetRules() {
			k := [2]string{r.GetScope(), r.GetRuleId()}
			t := out[k]
			t.collectors++
			if c.GetDryRun() {
				t.dryRun++
			}
			t.matched += r.GetMatchedPackets()
			t.matchedBytes += r.GetMatchedBytes()
			t.dropped += r.GetDroppedPackets()
			t.droppedBytes += r.GetDroppedBytes()
			t.hardware += r.GetHardwarePackets()
			out[k] = t
		}
	}
	return out
}

func describeCounters(t counterTotals) string {
	if t.collectors == 0 {
		return "no counters reported"
	}
	s := fmt.Sprintf("matched %d packets (%d bytes), dropped %d packets (%d bytes) on %d collector(s)",
		t.matched, t.matchedBytes, t.dropped, t.droppedBytes, t.collectors)
	if t.dryRun > 0 {
		s += fmt.Sprintf("; %d of them in -dry-run, which drops nothing", t.dryRun)
	}
	if t.hardware > 0 {
		s += fmt.Sprintf("; the network card dropped %d of the packets", t.hardware)
	}
	return s
}

// rulesUpdateCmd implements `rules upsert <file>` and `rules remove <id>...`.
func rulesUpdateCmd(verb string, args []string, stdout, stderr io.Writer) int {
	cmd := "rules " + verb
	operands := map[string]string{"upsert": "<file|->", "remove": "<id>..."}[verb]
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	af := addAnalyzerFlags(fs, true)
	scope := fs.String("scope", "", "Scope to change; for upsert, overrides the file's scope")
	jsonOut := fs.Bool("json", false, "Print the UpdateRulesResponse as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() == 0 || (verb == "upsert" && fs.NArg() != 1) {
		fmt.Fprintf(stderr, "usage: yeetctl %s [flags] %s\n", cmd, operands)
		return 2
	}

	req := &apiv1.UpdateRulesRequest{Scope: *scope}
	if verb == "upsert" {
		rs, err := loadRuleSet(fs.Arg(0), *scope)
		if err != nil {
			return exitCode(stderr, cmd, err)
		}
		if err := validateRuleSet(rs, time.Now()); err != nil {
			return exitCode(stderr, cmd, err)
		}
		if len(rs.GetRules()) == 0 {
			return exitCode(stderr, cmd, usageError{"the rule set has no rules to upsert"})
		}
		req.Scope, req.Upsert = rs.GetScope(), rs.GetRules()
	} else {
		if *scope == "" {
			return exitCode(stderr, cmd, usageError{"-scope is required"})
		}
		req.Remove = fs.Args()
	}

	client, ctx, done, err := af.client(stderr)
	if err != nil {
		return exitCode(stderr, cmd, err)
	}
	defer done()
	resp, err := client.UpdateRules(ctx, req)
	if err != nil {
		return exitCode(stderr, cmd, rpcError("UpdateRules", err))
	}
	if *jsonOut {
		b, err := indentJSON(resp)
		if err != nil {
			return exitCode(stderr, cmd, err)
		}
		stdout.Write(b)
		return savedCode(stderr, cmd, resp.GetSaveError())
	}
	what := "Removed " + strings.Join(req.GetRemove(), ", ") + " from"
	if verb == "upsert" {
		what = "Upserted " + describeRules(req.GetUpsert()) + " in"
	}
	fmt.Fprintf(stdout, "%s scope %q; %d scrub collector(s) were sent the result\n", what, req.GetScope(), resp.GetCollectors())
	warnUntracked(stderr, req.GetUpsert(), resp.GetCollectors(), resp.GetConnectionCollectors())
	return savedCode(stderr, cmd, resp.GetSaveError())
}

// savedCode returns the exit code of an accepted change: 1, with an
// explanation, if the analyzer could not save it.
func savedCode(stderr io.Writer, cmd, saveError string) int {
	if saveError == "" {
		return 0
	}
	return exitCode(stderr, cmd, fmt.Errorf("the change is live, but the analyzer could not save it and will undo it when it restarts: %q", saveError))
}
