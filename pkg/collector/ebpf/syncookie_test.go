package ebpf

import (
	"net"
	"testing"
	"time"
)

func TestParseSynCookieFlags(t *testing.T) {
	for in, want := range map[string]SynCookieMode{"": SynCookiesOff, "off": SynCookiesOff, "auto": SynCookiesAuto, "on": SynCookiesOn} {
		if got, err := ParseSynCookieMode(in); err != nil || got != want {
			t.Errorf("ParseSynCookieMode(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := ParseSynCookieMode("yes"); err == nil {
		t.Error("ParseSynCookieMode(yes) succeeded")
	}
	for in, want := range map[string]SynCookieStyle{"": SynCookieStyleOOS, "oos": SynCookieStyleOOS, "reset": SynCookieStyleReset} {
		if got, err := ParseSynCookieStyle(in); err != nil || got != want {
			t.Errorf("ParseSynCookieStyle(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := ParseSynCookieStyle("proxy"); err == nil {
		t.Error("ParseSynCookieStyle(proxy) succeeded")
	}
}

func TestSynCookieConfigValues(t *testing.T) {
	got, err := synCookieConfigValues(SynCookieConfig{Mode: SynCookiesAuto, Style: SynCookieStyleReset, SynPPS: 10000, TotalSynPPS: 400000, TTL: 90 * time.Second, MaxPPS: 20000}, 8)
	if err != nil {
		t.Fatal(err)
	}
	want := map[uint32]uint32{configKeySCMode: scModeAuto, configKeySCSynPPS: 1250, configKeySCTotalPPS: 50000, configKeySCTTL: 90, configKeySCStyle: scStyleReset, configKeySCMaxPPS: 20000}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("config_map[%d] = %d, want %d", k, got[k], v)
		}
	}
	// A per-CPU share never rounds down to 0.
	if got, err := synCookieConfigValues(SynCookieConfig{Mode: SynCookiesAuto, SynPPS: 3, TTL: time.Minute}, 8); err != nil || got[configKeySCSynPPS] != 1 {
		t.Errorf("3 pps over 8 CPUs: %d, %v; want 1", got[configKeySCSynPPS], err)
	}
	for total, want := range map[uint32]uint32{0: 0, 3: 1} {
		got, err := synCookieConfigValues(SynCookieConfig{Mode: SynCookiesAuto, SynPPS: 1, TotalSynPPS: total, TTL: time.Minute}, 8)
		if v, ok := got[configKeySCTotalPPS]; err != nil || !ok || v != want {
			t.Errorf("total of %d pps over 8 CPUs: %d, %v; want %d", total, v, err, want)
		}
	}
	if got, err := synCookieConfigValues(SynCookieConfig{Mode: SynCookiesOn, TTL: time.Minute}, 8); err != nil ||
		got[configKeySCMode] != scModeOn || got[configKeySCStyle] != scStyleOOS || got[configKeySCMaxPPS] != 0 {
		t.Errorf("on: %v, %v", got, err)
	}
	for name, cfg := range map[string]SynCookieConfig{
		"off":        {Mode: SynCookiesOff, TTL: time.Minute},
		"auto 0 pps": {Mode: SynCookiesAuto, TTL: time.Minute},
		"ttl < 1s":   {Mode: SynCookiesOn, TTL: time.Millisecond},
		"bad style":  {Mode: SynCookiesOn, Style: "proxy", TTL: time.Minute},
	} {
		if _, err := synCookieConfigValues(cfg, 8); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSumSynCookieStats(t *testing.T) {
	n := len(SynCookieEventNames)
	perIndex := make([][]uint64, 2*n)
	for i := range perIndex {
		perIndex[i] = []uint64{1, uint64(i)}
	}
	s := sumSynCookieStats(perIndex)
	if s[0][0] != 1 || s[0][2] != 3 || s[1][0] != 1+uint64(n) || s[1][n-1] != uint64(2*n) {
		t.Errorf("unexpected sums %v", s)
	}
}

func TestVerificationCovers(t *testing.T) {
	const s = uint64(time.Second)
	for name, tc := range map[string]struct {
		verified, since uint64
		want            bool
	}{
		"verified before the traffic":   {10 * s, 20 * s, true},
		"verified as the traffic began": {20 * s, 20 * s, true},
		"verified after it began":       {20*s + 1, 20 * s, false},
		"just not expired":              {10 * s, 70*s - 1, true},
		"expired":                       {10 * s, 70 * s, false},
	} {
		if got := verificationCovers(tc.verified, tc.since, 60); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
	if verificationCovers(1, 1, 0) {
		t.Error("covered with a TTL of 0")
	}
}

func TestSourceVerifiedWithoutMaps(t *testing.T) {
	if ok, err := (&Maps{}).SourceVerified(net.IPv4(192, 0, 2, 1), 1); ok || err != nil {
		t.Fatalf("SourceVerified = %v, %v", ok, err)
	}
}
