package collector

import (
	"io"
	"net"
	"strings"
	"testing"

	"PacketYeeter/pkg/collector/ebpf"

	"github.com/sirupsen/logrus"
)

func quietLogger() *logrus.Logger {
	l := logrus.New()
	l.SetOutput(io.Discard)
	return l
}

// A CIDR the kernel maps cannot take must stop the start-up, not be logged.
func TestApplySafetySettingsFailures(t *testing.T) {
	good := &net.IPNet{IP: net.IPv4(192, 0, 2, 0).To4(), Mask: net.CIDRMask(24, 32)}
	bad := &net.IPNet{IP: good.IP, Mask: net.IPMask{0xff}}
	for name, tc := range map[string]struct {
		allow   []*net.IPNet
		policy  []ebpf.PolicyRule
		wantErr string
	}{
		"nothing set": {},
		"all apply":   {allow: []*net.IPNet{good}, policy: []ebpf.PolicyRule{{Net: good, Action: ebpf.PolicyBlock}}},
		"allowlist":   {allow: []*net.IPNet{bad, good}, wantErr: "-allowlist"},
		"policy":      {policy: []ebpf.PolicyRule{{Net: bad, Action: ebpf.PolicyBlock}, {Net: good, Action: ebpf.PolicyBlock}}, wantErr: "-policy"},
	} {
		t.Run(name, func(t *testing.T) {
			c := &Collector{Logger: quietLogger(), Maps: &ebpf.Maps{}, allowedNets: tc.allow, policyRules: tc.policy}
			err := c.applySafetySettings()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("applySafetySettings: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want one naming %s", err, tc.wantErr)
			}
		})
	}
}
