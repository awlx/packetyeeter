package ebpf

import (
	"testing"
	"time"
)

func TestSetMonitorModeNilConfigMapNoop(t *testing.T) {
	m := &Maps{}

	if err := m.SetMonitorMode(true); err != nil {
		t.Fatalf("SetMonitorMode(true) with nil ConfigMap returned error: %v", err)
	}
	if !m.DryRun {
		t.Error("DryRun = false, want true after SetMonitorMode(true)")
	}

	if err := m.SetMonitorMode(false); err != nil {
		t.Fatalf("SetMonitorMode(false) with nil ConfigMap returned error: %v", err)
	}
	if m.DryRun {
		t.Error("DryRun = true, want false after SetMonitorMode(false)")
	}
}

func TestParseUDPFragMode(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want uint32
		ok   bool
	}{
		{in: "", want: UDPFragModeRate, ok: true},
		{in: "rate", want: UDPFragModeRate, ok: true},
		{in: "drop", want: UDPFragModeDrop, ok: true},
		{in: "block", ok: false},
	} {
		got, err := ParseUDPFragMode(tc.in)
		if tc.ok {
			if err != nil {
				t.Fatalf("ParseUDPFragMode(%q): %v", tc.in, err)
			}
			if got != tc.want {
				t.Fatalf("ParseUDPFragMode(%q)=%d, want %d", tc.in, got, tc.want)
			}
			continue
		}
		if err == nil {
			t.Fatalf("ParseUDPFragMode(%q) expected error", tc.in)
		}
	}
}

func TestSetUDPFragModeNilConfigMapNoop(t *testing.T) {
	m := &Maps{}
	if err := m.SetUDPFragMode(UDPFragModeRate); err != nil {
		t.Fatalf("SetUDPFragMode with nil ConfigMap: %v", err)
	}
	if err := m.SetUDPFragMode(99); err == nil {
		t.Fatal("expected invalid mode error even with nil map")
	}
}

func TestHandshakeGate(t *testing.T) {
	const s = time.Second
	for _, tc := range []struct {
		minSYNs, sample uint32
		maxAge          time.Duration
		limit, windows  uint32
	}{
		{0, 1, 4 * s, 0, 0},
		{8, 0, 4 * s, 8, 20},
		{8, 1, 4 * s, 8, 20},
		// The gate counts sampled SYNs only.
		{8, 4, 4 * s, 2, 20},
		{8, 1024, 4 * s, 1, 20},
		{8, 1, time.Hour, 8, 3369},
		{8, 1, 1000 * time.Hour, 8, 0x7FFF},
	} {
		if limit, windows := handshakeGate(tc.minSYNs, tc.sample, tc.maxAge); limit != tc.limit || windows != tc.windows {
			t.Errorf("handshakeGate(%d, %d, %s) = %d, %d, want %d, %d", tc.minSYNs, tc.sample, tc.maxAge, limit, windows, tc.limit, tc.windows)
		}
	}
}
