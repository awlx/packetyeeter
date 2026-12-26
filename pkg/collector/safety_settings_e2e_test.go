//go:build linux && e2e_ebpf

// Checks against the real kernel maps that a collector whose safety settings
// do not apply never attaches. Needs root and `make bpf`:
//
//	sudo -E go test -tags e2e_ebpf -run TestSafetySettings -v ./pkg/collector/
package collector

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	pyebpf "PacketYeeter/pkg/collector/ebpf"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// cidrs returns n distinct IPv4 /32s, each followed by suffix.
func cidrs(n int, suffix string) string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("10.0.%d.%d/32%s", i>>8, i&0xff, suffix)
	}
	return strings.Join(out, ",")
}

func TestSafetySettingsTooManyCIDRs(t *testing.T) {
	requireRoot(t)
	requireIPCommand(t)
	setupDummyInterface(t)

	for name, tc := range map[string]struct {
		cfg     Config
		wantErr string
	}{
		"allowlist": {Config{AllowlistCIDRs: cidrs(1100, "")}, "-allowlist"},
		"policy":    {Config{PolicyRules: cidrs(1100, "=monitor")}, "-policy"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := tc.cfg
			cfg.Interface = testDummyIface
			cfg.AnalyzerAddr = "127.0.0.1:1"
			cfg.MetricsAddr = "127.0.0.1:0"
			cfg.SPOEAddr = "127.0.0.1:0"
			c, err := New(cfg, quietLogger())
			if err != nil {
				t.Fatal(err)
			}
			err = c.Start(context.Background())
			if err == nil {
				c.Stop()
				t.Fatal("collector started without the full configuration")
			}
			defer c.Loader.Close()
			if !strings.Contains(err.Error(), tc.wantErr) || !errors.Is(err, unix.ENOSPC) {
				t.Fatalf("err = %v, want ENOSPC naming %s", err, tc.wantErr)
			}
			link, err := netlink.LinkByName(testDummyIface)
			if err != nil {
				t.Fatal(err)
			}
			if xdp := link.Attrs().Xdp; xdp != nil && xdp.Attached {
				t.Fatal("XDP is attached after a failed start")
			}
		})
	}
}

func TestSafetySettingsDryRunNotWritable(t *testing.T) {
	requireRoot(t)
	config, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Array, KeySize: 4, ValueSize: 4, MaxEntries: 4})
	if err != nil {
		t.Fatal(err)
	}
	defer config.Close()
	c := &Collector{Config: Config{DryRun: true}, Logger: quietLogger(), Maps: &pyebpf.Maps{ConfigMap: config}}
	if err := c.applySafetySettings(); err != nil {
		t.Fatalf("writable config_map: %v", err)
	}
	if err := config.Freeze(); err != nil {
		t.Fatal(err)
	}
	if err := c.applySafetySettings(); err == nil || !strings.Contains(err.Error(), "-dry-run") {
		t.Fatalf("err = %v, want one naming -dry-run", err)
	}
}
