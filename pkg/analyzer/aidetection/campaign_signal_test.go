package aidetection

import (
	"net"
	"testing"
	"time"

	"PacketYeeter/pkg/analyzer/reputation"
)

func TestRecordCampaignSignalOnlyFeedsCampaigns(t *testing.T) {
	rep := reputation.New(time.Hour, 0.95, 100)
	t.Cleanup(rep.Stop)
	e := New(Config{Workers: 1, BufferSize: 8, Reputation: rep})

	const asn, n = "AS64500", 100
	ip := net.ParseIP("198.51.100.50")
	for range n { // far more than the queue holds
		e.RecordCampaignSignal(Signal{Type: SignalUDPFlood, Source: SourceUDP, IP: ip, ASN: asn, Weight: 50000})
	}
	if got := e.totalQueueDepth(); got != 0 {
		t.Errorf("%d signals took a place in the detection queue", got)
	}
	for key, typ := range map[string]reputation.EntityType{ip.String(): reputation.TypeIP, asn: reputation.TypeASN} {
		if got := rep.GetScore(key, typ); got != 0 {
			t.Errorf("reputation of %s = %v, want 0", key, got)
		}
	}
	if p := e.GetBehavioralProfile("ip:" + ip.String()); p != nil {
		t.Errorf("campaign signals made a profile: %+v", p)
	}
	if len(e.campaigns.campaigns) == 0 {
		t.Fatal("no campaign recorded")
	}
	for key, c := range e.campaigns.campaigns {
		if got := c.events.Len(); got != n {
			t.Errorf("campaign %s has %d signals, want %d", key, got, n)
		}
	}
}
