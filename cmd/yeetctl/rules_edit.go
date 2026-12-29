package main

import (
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	apiv1 "PacketYeeter/api/proto/v1"
)

func rulesListCmd(args []string, stdout, stderr io.Writer) int {
	const cmd = "rules list"
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	af := addAnalyzerFlags(fs, true)
	scope := fs.String("scope", "", "Only list this scope")
	jsonOut := fs.Bool("json", false, "Print the ListRulesResponse as JSON; with -scope, print that scope's RuleSet, ready for rules push")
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
	resp, err := client.ListRules(ctx, &apiv1.ListRulesRequest{Scope: *scope})
	if err != nil {
		return exitCode(stderr, cmd, rpcError("ListRules", err))
	}
	if *jsonOut {
		var b []byte
		if *scope == "" {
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
	for _, rs := range resp.GetRuleSets() {
		fmt.Fprintf(stdout, "Scope %q: %s\n", rs.GetScope(), describeRules(rs.GetRules()))
		for _, r := range rs.GetRules() {
			b, err := compactJSON(r)
			if err != nil {
				return exitCode(stderr, cmd, err)
			}
			fmt.Fprintf(stdout, "  %s\n", b)
		}
	}
	return 0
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
