package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	apiv1 "PacketYeeter/api/proto/v1"
	"PacketYeeter/pkg/grpctls"
	"PacketYeeter/pkg/scrubrules"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Every scrub collector's settings come in one message, which can pass gRPC's
// 4 MiB default with many collectors and long allowlists.
const maxSettingsBytes = 1 << 30

func settingsCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "get":
			return settingsGetCmd(args[1:], stdout, stderr)
		case "update":
			return settingsUpdateCmd(args[1:], stdout, stderr)
		}
	}
	fmt.Fprintln(stderr, "usage: yeetctl settings get [flags]")
	fmt.Fprintln(stderr, "       yeetctl settings update [flags] [-clear name,...] [file|-]")
	return 2
}

func settingsGetCmd(args []string, stdout, stderr io.Writer) int {
	const cmd = "settings get"
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	af := addAnalyzerFlags(fs, true)
	jsonOut := fs.Bool("json", false, "Print the GetScrubSettingsResponse as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: yeetctl settings get [flags]")
		return 2
	}
	client, ctx, done, err := af.client(stderr)
	if err != nil {
		return exitCode(stderr, cmd, err)
	}
	defer done()
	resp, err := client.GetScrubSettings(ctx, &apiv1.GetScrubSettingsRequest{}, grpc.MaxCallRecvMsgSize(maxSettingsBytes))
	if err != nil {
		return exitCode(stderr, cmd, rpcError("GetScrubSettings", err))
	}
	if *jsonOut {
		b, err := indentJSON(resp)
		if err != nil {
			return exitCode(stderr, cmd, err)
		}
		stdout.Write(b)
		return 0
	}
	writeSettings(stdout, resp)
	return 0
}

func writeSettings(w io.Writer, resp *apiv1.GetScrubSettingsResponse) {
	if !resp.GetEnforcing() {
		fmt.Fprintln(w, "The analyzer is not enforcing: collectors only apply overrides that filter less.")
	}
	fmt.Fprintln(w, "Overrides:")
	n := 0
	eachSetting(resp.GetOverrides(), func(name, value string) {
		n++
		fmt.Fprintf(w, "  %-24s %s%s\n", name, value, untilText(resp.GetExpiresAt()[name]))
	})
	if n == 0 {
		fmt.Fprintln(w, "  none")
	}
	for _, c := range resp.GetCollectors() {
		st := c.GetStatus()
		if st == nil {
			fmt.Fprintf(w, "\nCollector %s: no status reported (starting, an older release, or not on a -scrub-client-names that is set)\n", c.GetId())
			continue
		}
		fmt.Fprintf(w, "\nCollector %s (node %q, reported %s)\n", c.GetId(), st.GetNode(), c.GetReportedAt().AsTime().UTC().Format(time.RFC3339))
		if !c.GetTrusted() {
			fmt.Fprintln(w, "  its certificate is not on -scrub-client-names, so this report may be made up")
		}
		if st.GetDryRun() {
			fmt.Fprintln(w, "  dry-run: nothing is dropped")
		}
		if !c.GetSupportsTuning() {
			fmt.Fprintln(w, "  older release: is not sent TUNE rules")
		}
		fmt.Fprintf(w, "  %-24s %d IPv4, %d IPv6\n", "active rules", st.GetActiveRulesIpv4(), st.GetActiveRulesIpv6())
		startup := map[string]string{}
		eachSetting(st.GetStartup(), func(name, value string) { startup[name] = value })
		eachSetting(st.GetEffective(), func(name, value string) {
			if s := startup[name]; s != value {
				value += " (startup: " + s + ")"
			}
			fmt.Fprintf(w, "  %-24s %s\n", name, value)
		})
		for _, e := range st.GetSettingErrors() {
			fmt.Fprintf(w, "  error: %q\n", e)
		}
		if e := st.GetRuleError(); e != "" {
			fmt.Fprintf(w, "  rule set rejected: %q\n", e)
		}
	}
}

func untilText(t *timestamppb.Timestamp) string {
	if t == nil {
		return ""
	}
	return " (until " + t.AsTime().UTC().Format(time.RFC3339) + ")"
}

// eachSetting calls f for every field present in s, in field order.
func eachSetting(s *apiv1.ScrubSettings, f func(name, value string)) {
	m := s.ProtoReflect()
	fields := m.Descriptor().Fields()
	for i := range fields.Len() {
		fd := fields.Get(i)
		if m.Has(fd) {
			f(string(fd.Name()), settingValue(s, fd, m.Get(fd)))
		}
	}
}

func settingValue(s *apiv1.ScrubSettings, fd protoreflect.FieldDescriptor, v protoreflect.Value) string {
	switch fd.Name() {
	case "allowlist":
		var out []string
		for _, c := range s.GetAllowlist().GetCidrs() {
			out = append(out, printable(c))
		}
		return listOrNone(out)
	case "policy":
		var out []string
		for _, e := range s.GetPolicy().GetEntries() {
			action := strings.ToLower(strings.TrimPrefix(e.GetAction().String(), "POLICY_ACTION_"))
			out = append(out, printable(e.GetCidr())+"="+action)
		}
		return listOrNone(out)
	}
	if ed := fd.Enum(); ed != nil {
		if val := ed.Values().ByNumber(v.Enum()); val != nil {
			name := string(val.Name())
			return strings.ToLower(name[strings.LastIndex(name, "_")+1:])
		}
	}
	return v.String()
}

// printable quotes s if it holds anything but printable characters. Settings
// come from collectors, which must not control the operator's terminal.
func printable(s string) string {
	if q := strconv.Quote(s); q != `"`+s+`"` {
		return q
	}
	return s
}

func listOrNone(l []string) string {
	if len(l) == 0 {
		return "none"
	}
	return strings.Join(l, ",")
}

func settingsUpdateCmd(args []string, stdout, stderr io.Writer) int {
	const cmd = "settings update"
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	af := addAnalyzerFlags(fs, true)
	unset := fs.String("clear", "", "Comma-separated settings to stop overriding, so collectors return to their startup flags")
	expiresIn := fs.Duration("expires-in", 0, "End the settings in the file after this long, e.g. 2h (0: when cleared)")
	broad := fs.Bool("allow-broad-prefixes", false, "Accept allowlist and policy prefixes shorter than /8 (IPv4) or /16 (IPv6); needs -expires-in")
	dryRun := fs.Bool("dry-run", false, "Validate locally and print the request, without calling the analyzer")
	jsonOut := fs.Bool("json", false, "Print the UpdateScrubSettingsResponse as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	now := time.Now()
	req := &apiv1.UpdateScrubSettingsRequest{Clear: grpctls.ParseNames(*unset), AllowBroadPrefixes: *broad}
	if *expiresIn != 0 {
		req.ExpiresAt = timestamppb.New(now.Add(*expiresIn))
	}
	if fs.NArg() > 1 || (fs.NArg() == 0 && len(req.Clear) == 0) {
		fmt.Fprintln(stderr, "usage: yeetctl settings update [flags] [-clear name,...] [file|-]")
		return 2
	}
	if fs.NArg() == 1 {
		data, err := readInput(fs.Arg(0))
		if err != nil {
			return exitCode(stderr, cmd, err)
		}
		req.Set = &apiv1.ScrubSettings{}
		if err := protojson.Unmarshal(data, req.Set); err != nil {
			return exitCode(stderr, cmd, fmt.Errorf("parse %s as ScrubSettings: %w", fs.Arg(0), err))
		}
	}
	if err := scrubrules.CheckSettingsUpdate(req, now); err != nil {
		return exitCode(stderr, cmd, err)
	}
	if *dryRun {
		fmt.Fprintln(stderr, "Dry run: not sent")
		b, err := protojson.MarshalOptions{Multiline: true}.Marshal(req)
		if err != nil {
			return exitCode(stderr, cmd, err)
		}
		fmt.Fprintf(stdout, "%s\n", b)
		return 0
	}
	client, ctx, done, err := af.client(stderr)
	if err != nil {
		return exitCode(stderr, cmd, err)
	}
	defer done()
	resp, err := client.UpdateScrubSettings(ctx, req)
	if err != nil {
		return exitCode(stderr, cmd, rpcError("UpdateScrubSettings", err))
	}
	if *jsonOut {
		b, err := indentJSON(resp)
		if err != nil {
			return exitCode(stderr, cmd, err)
		}
		stdout.Write(b)
		return savedCode(stderr, cmd, resp.GetSaveError())
	}
	fmt.Fprintf(stdout, "Updated; %d scrub collector(s) were sent the settings. Overrides now:\n", resp.GetCollectors())
	n := 0
	eachSetting(resp.GetOverrides(), func(name, value string) {
		n++
		fmt.Fprintf(stdout, "  %-24s %s%s\n", name, value, untilText(resp.GetExpiresAt()[name]))
	})
	if n == 0 {
		fmt.Fprintln(stdout, "  none")
	}
	fmt.Fprintln(stdout, "Run `yeetctl settings get` to see what each collector applied.")
	return savedCode(stderr, cmd, resp.GetSaveError())
}

// client dials the analyzer and returns a context with the -timeout deadline;
// done releases both.
func (f *analyzerFlags) client(stderr io.Writer) (apiv1.AnalyzerServiceClient, context.Context, func(), error) {
	conn, err := f.dial(stderr)
	if err != nil {
		return nil, nil, nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), f.timeout)
	return apiv1.NewAnalyzerServiceClient(conn), ctx, func() { cancel(); conn.Close() }, nil
}
