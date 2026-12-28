package analyzer

import (
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	apiv1 "PacketYeeter/api/proto/v1"
	"PacketYeeter/pkg/analyzer/aidetection"
	"PacketYeeter/pkg/analyzer/reputation"
	"PacketYeeter/pkg/metrics"
	"PacketYeeter/pkg/ratelimit"
)

var packetEvidence = []apiv1.SignalType{
	apiv1.SignalType_SIGNAL_BAD_FLAGS,
	apiv1.SignalType_SIGNAL_INCOMPLETE_HANDSHAKE,
	apiv1.SignalType_SIGNAL_UDP_FLOOD,
	apiv1.SignalType_SIGNAL_ICMP_FLOOD,
	apiv1.SignalType_SIGNAL_SYN_FLOOD,
	apiv1.SignalType_SIGNAL_TCP_METADATA,
	apiv1.SignalType_SIGNAL_EGRESS_VOLUME,
}

func packetSignal(t apiv1.SignalType, ip string, verified bool) *apiv1.Signal {
	addr := net.ParseIP(ip)
	if v4 := addr.To4(); v4 != nil {
		addr = v4
	}
	return &apiv1.Signal{
		Type:           t,
		Source:         apiv1.SignalSource_SOURCE_EBPF,
		Ip:             addr,
		Weight:         5000,
		SourceVerified: verified,
	}
}

// However much of it a scrub node reports, evidence about a source that did
// not answer a SYN cookie blocks nothing anywhere, and leaves no state that a
// later decision about the source could rest on.
func TestUnprovenScrubEvidenceNeverBlocks(t *testing.T) {
	for _, trusted := range []bool{true, false} {
		for _, ip := range []string{"198.51.100.40", "2001:db8::40"} {
			t.Run(fmt.Sprintf("trusted=%v/%s", trusted, ip), func(t *testing.T) {
				a := newSplitAnalyzer(t, zeroRefillIP(10), zeroRefillIP(10))
				enableBroadcastGate(a)
				peer, peerFake := registerTrusted(t, a, "scrub")
				host, hostFake := registerRole(t, a, "host")
				scrub, fake := registerRole(t, a, "scrub")
				if trusted {
					scrub, fake = registerTrusted(t, a, "scrub")
				}

				for _, typ := range packetEvidence {
					for range 50 {
						a.processSignal(packetSignal(typ, ip, false), scrub)
					}
				}
				fake.expectNoCommand(t)
				peerFake.expectNoCommand(t)
				hostFake.expectNoCommand(t)
				for name, rep := range map[string]*reputation.Engine{"shared": a.Reputation, "trusted": a.ScrubReputation} {
					if got := rep.GetScore(ip, reputation.TypeIP); got != 0 {
						t.Errorf("%s reputation = %v, want 0", name, got)
					}
				}
				if a.scrubEvidence.has(net.ParseIP(ip)) {
					t.Error("unproven report admits Broadcast blocks to scrub collectors")
				}

				// The full budget is left for evidence that does count.
				for range 10 {
					a.processSignal(packetSignal(apiv1.SignalType_SIGNAL_BAD_FLAGS, ip, true), peer)
				}
				peerFake.expectNoCommand(t)
				if trusted {
					return
				}
				// The host shares the limiter with untrusted scrub streams
				// and has spent 10 of it through peer above.
				a.processSignal(packetSignal(apiv1.SignalType_SIGNAL_BAD_FLAGS, ip, false), host)
				if got := hostFake.waitForCommand(t); got.GetReason() != "Rate limit exceeded" {
					t.Fatalf("host got %v, want its own rate-limit block", got)
				}
			})
		}
	}
}

// Proven evidence blocks as before, on the origin and by fan-out.
func TestProvenScrubEvidenceBlocks(t *testing.T) {
	a := newSplitAnalyzer(t, zeroRefillIP(10), zeroRefillIP(10))
	scrub, fake := registerTrusted(t, a, "scrub")
	_, peerFake := registerTrusted(t, a, "scrub")
	for range 11 {
		a.processSignal(packetSignal(apiv1.SignalType_SIGNAL_BAD_FLAGS, "198.51.100.41", true), scrub)
	}
	for _, f := range []*fakeCollectorStream{fake, peerFake} {
		if got := f.waitForCommand(t); got.GetType() != apiv1.CommandType_COMMAND_BLOCK_IP {
			t.Fatalf("got %v, want a block", got)
		}
	}
}

// A bad reputation earned earlier, by whatever evidence, must not let a
// spoofed packet renew the block of an address.
func TestUnprovenScrubReportDoesNotRenewBlocks(t *testing.T) {
	const ip = "198.51.100.44"
	for _, trusted := range []bool{true, false} {
		t.Run(fmt.Sprintf("trusted=%v", trusted), func(t *testing.T) {
			a := newSplitAnalyzer(t, zeroRefillIP(10), zeroRefillIP(10))
			_, peerFake := registerTrusted(t, a, "scrub")
			scrub, fake := registerRole(t, a, "scrub")
			if trusted {
				scrub, fake = registerTrusted(t, a, "scrub")
			}
			a.Reputation.Penalize(ip, reputation.TypeIP, 80, "earlier evidence")
			a.ScrubReputation.Penalize(ip, reputation.TypeIP, 80, "earlier evidence")

			a.processSignal(packetSignal(apiv1.SignalType_SIGNAL_BAD_FLAGS, ip, false), scrub)
			fake.expectNoCommand(t)
			peerFake.expectNoCommand(t)

			// Control: the same report with proof blocks.
			a.processSignal(packetSignal(apiv1.SignalType_SIGNAL_BAD_FLAGS, ip, true), scrub)
			if got := fake.waitForCommand(t); got.GetType() != apiv1.CommandType_COMMAND_BLOCK_IP {
				t.Fatalf("got %v, want a block", got)
			}
		})
	}
}

// Many made-up sources of one network must not use up its shared ASN budget,
// which would block a real source of that network on its first report.
func TestUnprovenScrubEvidenceLeavesASNBudget(t *testing.T) {
	const asn = "AS64500"
	a := newSplitAnalyzer(t, zeroRefillASN(10), zeroRefillASN(10))
	scrub, _ := registerTrusted(t, a, "scrub")
	host, _ := registerRole(t, a, "host")
	withheld := testutil.ToFloat64(metrics.ScrubUnprovenBlocksWithheld)
	counted := testutil.ToFloat64(metrics.ScrubUnprovenSignals.WithLabelValues("SIGNAL_BAD_FLAGS"))

	a.unprovenRateLimiter.Stop()
	a.unprovenRateLimiter = newSplitAnalyzer(t, zeroRefillASN(10), zeroRefillASN(10)).RateLimiter
	for i := range 100 {
		ip := net.IPv4(203, 0, 113, byte(i)).To4()
		a.observeUnproven(packetSignal(apiv1.SignalType_SIGNAL_BAD_FLAGS, ip.String(), false), ip, asn)
	}
	victim := net.ParseIP("203.0.113.200").To4()
	for name, cs := range map[string]*collectorStream{"scrub": scrub, "host": host} {
		if limited, _ := a.checkRateLimitFor(cs, victim, asn); limited {
			t.Errorf("%s: another source of the ASN is rate limited", name)
		}
	}
	if got := testutil.ToFloat64(metrics.ScrubUnprovenBlocksWithheld) - withheld; got != 90 {
		t.Errorf("withheld blocks = %v, want 90", got)
	}
	if got := testutil.ToFloat64(metrics.ScrubUnprovenSignals.WithLabelValues("SIGNAL_BAD_FLAGS")) - counted; got != 100 {
		t.Errorf("unproven signals = %v, want 100", got)
	}
}

func TestUnprovenScrubEvidenceClassification(t *testing.T) {
	const flags, http = apiv1.SignalType_SIGNAL_BAD_FLAGS, apiv1.SignalType_SIGNAL_HTTP_REQUEST
	const xdp, spoe, haproxy, unset = apiv1.SignalSource_SOURCE_EBPF, apiv1.SignalSource_SOURCE_SPOE,
		apiv1.SignalSource_SOURCE_HAPROXY, apiv1.SignalSource_SOURCE_UNKNOWN
	for _, tc := range []struct {
		role     string
		typ      apiv1.SignalType
		source   apiv1.SignalSource
		verified bool
		want     bool
	}{
		{"scrub", flags, xdp, false, true},
		{"scrub", flags, unset, false, true},
		{"scrub", flags, xdp, true, false},
		{"scrub", http, spoe, false, false},
		{"scrub", flags, haproxy, false, false},
		{"scrub", http, unset, false, true},
		{"scrub", http, xdp, false, true},
		{"host", flags, xdp, false, false},
		{"", flags, xdp, false, false}, // collectors older than the role signal
	} {
		cs := &collectorStream{}
		if tc.role != "" {
			cs.setRole(tc.role)
		}
		sig := &apiv1.Signal{Type: tc.typ, Source: tc.source, SourceVerified: tc.verified}
		if got := unprovenScrubEvidence(cs, sig); got != tc.want {
			t.Errorf("role %q %v from %v verified=%v: unproven = %v, want %v", tc.role, tc.typ, tc.source, tc.verified, got, tc.want)
		}
	}
	if unprovenScrubEvidence(nil, &apiv1.Signal{}) {
		t.Error("nil stream is unproven")
	}
}

func TestSignalTypeLabelIsBounded(t *testing.T) {
	if got := signalTypeLabel(apiv1.SignalType_SIGNAL_UDP_FLOOD); got != "SIGNAL_UDP_FLOOD" {
		t.Errorf("label = %q", got)
	}
	if got := signalTypeLabel(apiv1.SignalType(9999)); got != "other" {
		t.Errorf("unknown type label = %q, want other", got)
	}
}

// Unproven evidence reaches the attack campaigns, also once its source or
// network is over the rate limit, and leaves no score or detection behind.
func TestUnprovenScrubEvidenceFeedsCampaignsOverRateLimit(t *testing.T) {
	const signals = 40
	a := newSplitAnalyzer(t, zeroRefillIP(10), zeroRefillIP(10))
	a.unprovenRateLimiter.Stop()
	a.unprovenRateLimiter = ratelimit.NewLimiter(zeroRefillIP(1))
	campaigns := make(chan aidetection.CampaignDetection, 16)
	cfg := aidetection.DefaultConfig()
	cfg.Reputation = a.Reputation
	cfg.Campaign.MinSignals = signals // reached only if tripped signals count
	cfg.OnCampaign = func(d aidetection.CampaignDetection) {
		select {
		case campaigns <- d:
		default:
		}
	}
	a.AIEngine = aidetection.New(cfg)
	a.AIEngine.RegisterDetectionHandler(a)
	a.AIEngine.Start()
	t.Cleanup(a.AIEngine.Stop)
	scrub, fake := registerTrusted(t, a, "scrub")
	withheld := testutil.ToFloat64(metrics.ScrubUnprovenBlocksWithheld)

	const ip = "198.51.100.42"
	for i := range signals {
		sig := packetSignal(apiv1.SignalType_SIGNAL_UDP_FLOOD, ip, false)
		sig.Metadata = map[string]string{"dest_ip": fmt.Sprintf("203.0.113.%d", i+1)}
		a.processSignal(sig, scrub)
	}
	if got := testutil.ToFloat64(metrics.ScrubUnprovenBlocksWithheld) - withheld; got != signals-1 {
		t.Fatalf("withheld = %v, want %d: the limiter did not trip", got, signals-1)
	}
	select {
	case d := <-campaigns:
		if d.SignalCount != signals {
			t.Errorf("campaign has %d signals, want %d", d.SignalCount, signals)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("no campaign observed")
	}
	if got := a.Reputation.GetScore(ip, reputation.TypeIP); got != 0 {
		t.Errorf("reputation = %v, want 0", got)
	}
	fake.expectNoCommand(t)
}

// An HTTP request that does not come from HAProxy is no proof of a connection
// and must not take the HTTP path, which can block.
func TestScrubHTTPRequestNeedsHAProxySource(t *testing.T) {
	a := newSplitAnalyzer(t, zeroRefillIP(1), zeroRefillIP(1))
	scrub, fake := registerTrusted(t, a, "scrub")
	sig := packetSignal(apiv1.SignalType_SIGNAL_HTTP_REQUEST, "198.51.100.45", false)
	sig.HttpContext = &apiv1.HTTPContext{Method: "GET", Host: "example.com", Path: "/", UserAgent: "curl/8.0"}
	for range 5 {
		a.processSignal(sig, scrub)
	}
	fake.expectNoCommand(t)

	sig.Source = apiv1.SignalSource_SOURCE_SPOE
	for range 2 {
		a.processSignal(sig, scrub)
	}
	if got := fake.waitForCommand(t); got.GetType() != apiv1.CommandType_COMMAND_BLOCK_IP {
		t.Fatalf("HAProxy evidence: got %v, want a block", got)
	}
}
