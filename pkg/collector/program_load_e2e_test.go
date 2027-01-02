//go:build linux && e2e_ebpf

package collector

import "testing"

// TestAllProgramsLoad loads every program exactly as the loader's mode
// program sets do. This is the check that would have caught the Linux
// 5.15/6.8 verifier rejection of tc_ingress_syn_monitor from PR #185
// feedback item 1: any kernel whose verifier no longer accepts the object
// fails here, before rollout.
func TestAllProgramsLoad(t *testing.T) {
	for _, mode := range []struct {
		name  string
		progs []string
	}{
		{"host", []string{"xdp_filter", "tc_ingress_syn_monitor", "tc_egress_synack_monitor"}},
		{"scrub", []string{"xdp_scrub", "xdp_pass_inside"}},
	} {
		t.Run(mode.name, func(t *testing.T) {
			coll := loadPrograms(t, mode.progs...)
			for _, name := range mode.progs {
				if coll.Programs[name] == nil {
					t.Fatalf("program %s missing after load", name)
				}
			}
		})
	}
}
