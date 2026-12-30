package ebpf

import "testing"

func TestTuneEncoding(t *testing.T) {
	n := func(v uint32) *uint32 { return &v }
	for _, tc := range []struct {
		name string
		d    tuneDefaults
		in   RuleTuning
		want ruleTune
	}{
		{"nothing set", tuneDefaults{8, 8, 16}, RuleTuning{}, ruleTune{}},
		{"track all", tuneDefaults{}, RuleTuning{HandshakeMinSYNs: n(0)}, ruleTune{HandshakeGate: 1}},
		{"gate", tuneDefaults{}, RuleTuning{HandshakeMinSYNs: n(24)}, ruleTune{HandshakeGate: 25}},
		{"largest gate", tuneDefaults{}, RuleTuning{HandshakeMinSYNs: n(1000)}, ruleTune{HandshakeGate: 1001}},
		{"gate counts sampled SYNs", tuneDefaults{handshakeSample: 8}, RuleTuning{HandshakeMinSYNs: n(24)}, ruleTune{HandshakeGate: 4}},
		{"drops only", tuneDefaults{}, RuleTuning{FingerprintDropSample: 16}, ruleTune{FingerprintSample: 5<<4 | 1}},
		{"drops, forwarded sampled more by flag", tuneDefaults{fingerprintSample: 64}, RuleTuning{FingerprintDropSample: 16}, ruleTune{FingerprintSample: 7<<4 | 7}},
		{"forwarded applies to drops", tuneDefaults{}, RuleTuning{FingerprintSample: 1024}, ruleTune{FingerprintSample: 11<<4 | 11}},
		{"forwarded only, drops by flag", tuneDefaults{fingerprintDropSample: 16}, RuleTuning{FingerprintSample: 1}, ruleTune{FingerprintSample: 5<<4 | 1}},
		{"all, where the flag samples both", tuneDefaults{fingerprintSample: 64, fingerprintDropSample: 1}, RuleTuning{FingerprintSample: 1}, ruleTune{FingerprintSample: 1<<4 | 1}},
		{"cookies off", tuneDefaults{}, RuleTuning{SynCookies: SynCookiesOff}, ruleTune{SynCookieMode: 1}},
		{"cookies auto", tuneDefaults{}, RuleTuning{SynCookies: SynCookiesAuto}, ruleTune{SynCookieMode: 2}},
		{"cookies on", tuneDefaults{}, RuleTuning{SynCookies: SynCookiesOn}, ruleTune{SynCookieMode: 3}},
	} {
		got, err := tc.d.encode(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("%s: %+v, %v; want %+v", tc.name, got, err, tc.want)
		}
	}
	for name, in := range map[string]RuleTuning{
		"gate":    {HandshakeMinSYNs: n(1001)},
		"sample":  {FingerprintSample: 3},
		"cookies": {SynCookies: "maybe"},
	} {
		if _, err := (tuneDefaults{}).encode(in); err == nil {
			t.Errorf("%s: invalid value accepted", name)
		}
	}
}

func TestRuleTuningReduce(t *testing.T) {
	n := func(v uint32) *uint32 { return &v }
	in := RuleTuning{HandshakeMinSYNs: n(24), FingerprintDropSample: 16, OnlyReduce: true}
	if got := in.Reduce(40, 8, 256); *got.HandshakeMinSYNs != 40 || got.FingerprintDropSample != 256 || got.FingerprintSample != 0 {
		t.Errorf("higher flags: %+v, %d SYNs", got, *got.HandshakeMinSYNs)
	}
	if got := in.Reduce(0, 1, 1); *got.HandshakeMinSYNs != 24 || got.FingerprintDropSample != 16 {
		t.Errorf("lower flags: %+v", got)
	}
	in.OnlyReduce = false
	if got := in.Reduce(40, 8, 256); *got.HandshakeMinSYNs != 24 || got.FingerprintDropSample != 16 {
		t.Errorf("not asked for: %+v", got)
	}
}
