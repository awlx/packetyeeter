package analyzer

import (
	"net"
	"testing"

	apiv1 "PacketYeeter/api/proto/v1"
)

// Signals carrying IPv4-mapped IPv6 bytes must block and report the plain
// IPv4 form, so collector block maps and entity keys use one representation.
func TestProcessSignalCanonicalizesMappedSignalIP(t *testing.T) {
	a := newSplitAnalyzer(t, zeroRefillIP(10), zeroRefillIP(10))
	scrub, fake := registerTrusted(t, a, "scrub")

	sig := packetSignal(apiv1.SignalType_SIGNAL_BAD_FLAGS, "unused", true)
	sig.Ip = net.ParseIP("::ffff:198.51.100.42").To16()

	for range 11 {
		a.processSignal(sig, scrub)
	}
	cmd := fake.waitForCommand(t)
	if cmd.GetType() != apiv1.CommandType_COMMAND_BLOCK_IP {
		t.Fatalf("got %v, want a block", cmd.GetType())
	}
	got := net.IP(cmd.GetIp())
	if len(got) != 4 || got.String() != "198.51.100.42" {
		t.Fatalf("block command Ip = %v (%d bytes), want plain 198.51.100.42", got, len(got))
	}
}

// Native 16-byte IPv6 signals keep their form end to end.
func TestProcessSignalKeepsNativeIPv6SignalIP(t *testing.T) {
	a := newSplitAnalyzer(t, zeroRefillIP(10), zeroRefillIP(10))
	scrub, fake := registerTrusted(t, a, "scrub")

	sig := packetSignal(apiv1.SignalType_SIGNAL_BAD_FLAGS, "unused", true)
	sig.Ip = net.ParseIP("2001:db8::42").To16()

	for range 11 {
		a.processSignal(sig, scrub)
	}
	cmd := fake.waitForCommand(t)
	if cmd.GetType() != apiv1.CommandType_COMMAND_BLOCK_IP {
		t.Fatalf("got %v, want a block", cmd.GetType())
	}
	got := net.IP(cmd.GetIp())
	if len(got) != 16 || got.String() != "2001:db8::42" {
		t.Fatalf("block command Ip = %v (%d bytes), want 2001:db8::42", got, len(got))
	}
}
