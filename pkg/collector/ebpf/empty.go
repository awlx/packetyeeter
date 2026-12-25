package ebpf

import (
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
)

// configKeyScrubEmpty is the config_map index of the bitmask of tables whose
// lookups xdp_scrub skips (CONFIG_KEY_SCRUB_EMPTY in protector.bpf.c).
const configKeyScrubEmpty uint32 = 13

// Mirrors of the SCRUB_EMPTY_* bits.
const (
	emptyAllowlistV4 uint32 = 1 << iota
	emptyAllowlistV6
	emptyPolicyV4
	emptyPolicyV6
	emptyBlockedV4
	emptyBlockedV6
	emptyRulesV4
	emptyRulesV6
)

// insertInto runs put, which adds to the table behind bit, after making sure
// XDP looks that table up. Every insert into a table with an empty bit must go
// through here: XDP ignores entries added while the bit is set.
func (m *Maps) insertInto(bit uint32, put func() error) error {
	m.emptyMu.Lock()
	defer m.emptyMu.Unlock()
	if err := m.setEmptyLocked(m.emptyTables &^ bit); err != nil {
		return err
	}
	return put()
}

func (m *Maps) setEmptyLocked(bits uint32) error {
	if bits == m.emptyTables || m.ConfigMap == nil {
		return nil
	}
	if err := m.ConfigMap.Put(configKeyScrubEmpty, bits); err != nil {
		return fmt.Errorf("update empty-table flags: %w", err)
	}
	m.emptyTables = bits
	return nil
}

// MarkEmptyTables lets xdp_scrub skip the lookups of the tables that hold no
// entries right now. The next insert into one of them turns its lookup back on.
// Called again, it also turns on the lookups of tables that something other
// than this process filled, such as bpftool.
func (m *Maps) MarkEmptyTables() error {
	m.emptyMu.Lock()
	defer m.emptyMu.Unlock()

	bits := m.emptyTables
	var errs []error
	for _, t := range []struct {
		bit uint32
		m   *ebpf.Map
	}{
		{emptyAllowlistV4, m.AllowListV4},
		{emptyAllowlistV6, m.AllowListV6},
		{emptyPolicyV4, m.PolicyV4},
		{emptyPolicyV6, m.PolicyV6},
		{emptyBlockedV4, m.BlockedIPs},
		{emptyBlockedV6, m.BlockedIPsV6},
	} {
		if t.m == nil {
			continue
		}
		empty, err := mapEmpty(t.m)
		if err != nil {
			errs = append(errs, err)
		}
		if err == nil && empty {
			bits |= t.bit
		} else {
			bits &^= t.bit
		}
	}
	// The rule tries sit behind a map-in-map; SwapRuleTrie knows their size.
	if m.RulesV4 != nil && !m.rulesInstalled[0] {
		bits |= emptyRulesV4
	}
	if m.RulesV6 != nil && !m.rulesInstalled[1] {
		bits |= emptyRulesV6
	}
	return errors.Join(append(errs, m.setEmptyLocked(bits))...)
}

func mapEmpty(m *ebpf.Map) (bool, error) {
	key, err := m.NextKeyBytes(nil)
	if err != nil {
		return false, fmt.Errorf("check whether %s is empty: %w", m, err)
	}
	return key == nil, nil
}
