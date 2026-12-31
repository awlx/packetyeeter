package integration_test

import (
	"context"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "PacketYeeter/api/proto/v1"
	"PacketYeeter/pkg/analyzer"
)

func TestRuleCountersOverGRPC(t *testing.T) {
	a := startTestAnalyzer(t, func(cfg *analyzer.Config) {
		cfg.EnableRuleAPI, cfg.InsecureRuleAPI, cfg.EnableWatchAPI = true, true, true
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := grpc.NewClient(a.Config.ListenAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client := apiv1.NewAnalyzerServiceClient(conn)
	if _, err := client.PushRules(ctx, &apiv1.RuleSet{Scope: "ctl", Rules: []*apiv1.Rule{dropRule("r", "203.0.113.1/32")}}); err != nil {
		t.Fatal(err)
	}
	watch, err := client.WatchDecisions(ctx, &apiv1.WatchRequest{Subscriber: "test"})
	if err != nil {
		t.Fatal(err)
	}
	decisions := make(chan *apiv1.ScrubRuleCounters, 100)
	go func() {
		for {
			d, err := watch.Recv()
			if err != nil {
				return
			}
			if c := d.GetRuleCounters(); c != nil {
				decisions <- c
			}
		}
	}()

	collector := connectScrubCollector(t, ctx, client)
	recvRules(t, collector)
	sig := &apiv1.Signal{Type: apiv1.SignalType_SIGNAL_SCRUB_RULE_COUNTERS, RuleCounters: &apiv1.ScrubRuleCounters{
		CountedAt: timestamppb.Now(),
		Rules:     []*apiv1.RuleCounters{{Scope: "ctl", RuleId: "r", Since: timestamppb.Now(), MatchedPackets: 7, DroppedPackets: 5}},
	}}
	// Repeated, as the watch may not be subscribed yet.
	eventually(t, 10*time.Second, func() bool {
		if err := collector.Send(sig); err != nil {
			t.Fatal(err)
		}
		select {
		case c := <-decisions:
			if c.GetNode() != "scrub-test" || c.GetRules()[0].GetMatchedPackets() != 7 {
				t.Fatalf("decision %v", c)
			}
			return true
		case <-time.After(50 * time.Millisecond):
			return false
		}
	})
	eventually(t, 10*time.Second, func() bool {
		resp, err := client.ListRules(ctx, &apiv1.ListRulesRequest{IncludeCounters: true})
		if err != nil {
			t.Fatal(err)
		}
		return len(resp.GetCounters()) == 1 && resp.GetCounters()[0].GetRules()[0].GetDroppedPackets() == 5
	})
}
