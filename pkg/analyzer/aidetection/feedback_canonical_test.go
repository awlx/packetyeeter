package aidetection

import (
	"testing"
	"time"
)

func TestFeedbackAllowlistCanonicalizesIPv6(t *testing.T) {
	f := NewFeedbackLoop(FeedbackConfig{
		MaxOutcomes:     10,
		AllowlistTTL:    time.Hour,
		PersistencePath: "",
	})

	// Add via the canonical lower-case compressed spelling; lookups must
	// converge regardless of how the address was spelled.
	f.RecordOutcome(DetectionOutcome{
		IP:      "2001:db8::1",
		Outcome: OutcomeFalsePositive,
		ASN:     "Unknown",
	})

	cases := []string{"2001:db8::1", "2001:DB8::1", "2001:0db8:0000:0000:0000:0000:0000:0001"}
	for _, ip := range cases {
		if !f.IsAllowlisted(ip) {
			t.Errorf("IsAllowlisted(%q) = false, want true", ip)
		}
	}
	if f.IsAllowlisted("2001:db8::2") {
		t.Error("IsAllowlisted matched a different address")
	}

	// Removal with a different spelling removes the canonical entry.
	f.RemoveFromAllowlist("2001:DB8::1")
	if f.IsAllowlisted("2001:db8::1") {
		t.Error("RemoveFromAllowlist did not remove the canonical entry")
	}
}

func TestFeedbackAllowlistCanonicalizesMappedIPv4(t *testing.T) {
	f := NewFeedbackLoop(FeedbackConfig{
		MaxOutcomes:     10,
		AllowlistTTL:    time.Hour,
		PersistencePath: "",
	})

	f.RecordOutcome(DetectionOutcome{
		IP:      "::ffff:198.51.100.7",
		Outcome: OutcomeFalsePositive,
		ASN:     "Unknown",
	})

	if !f.IsAllowlisted("198.51.100.7") {
		t.Error("mapped entry did not converge on the plain IPv4 form")
	}
}
