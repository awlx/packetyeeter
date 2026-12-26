package aidetection

import (
	"net"
	"testing"
	"time"

	"PacketYeeter/pkg/analyzer/reputation"
)

func TestObserveOnlySignalsOnlyFeedCampaigns(t *testing.T) {
	rep := reputation.New(time.Hour, 0.95, 100)
	t.Cleanup(rep.Stop)
	e := New(Config{Workers: 1, BufferSize: 8, Reputation: rep})
	windows := map[string][]Signal{}
	summaries := map[string]*signalWindowSummary{}

	const asn = "AS64500"
	ip := net.ParseIP("198.51.100.50")
	for range 100 {
		e.processSignal(Signal{Type: SignalUDPFlood, Source: SourceUDP, IP: ip, ASN: asn, Weight: 50000,
			Timestamp: time.Now(), ObserveOnly: true}, windows, summaries)
	}
	if len(windows) != 0 || len(summaries) != 0 {
		t.Errorf("observe-only signals entered the detection windows: %d, %d", len(windows), len(summaries))
	}
	for key, typ := range map[string]reputation.EntityType{ip.String(): reputation.TypeIP, asn: reputation.TypeASN} {
		if got := rep.GetScore(key, typ); got != 0 {
			t.Errorf("reputation of %s = %v, want 0", key, got)
		}
	}
	if p := e.GetBehavioralProfile("ip:" + ip.String()); p != nil {
		t.Errorf("observe-only signals made a profile: %+v", p)
	}
	if len(e.campaigns.campaigns) == 0 {
		t.Error("observe-only signals did not reach the campaigns")
	}
}
