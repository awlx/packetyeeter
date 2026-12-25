package ebpf

import (
	"errors"
	"fmt"
	"net"

	"github.com/cilium/ebpf"
)

// PolicyAction mirrors the POLICY_* constants in protector.bpf.c.
type PolicyAction uint32

const (
	// PolicyBlock always drops matching traffic outright (subject to the
	// same global dry-run/monitor override as every other kernel-space
	// detection, so a new policy can be dry-run before it takes effect).
	PolicyBlock PolicyAction = 1
	// PolicyMonitor forces monitor-mode (log-only, never drop) for
	// matching sources, even when the collector is otherwise enforcing.
	// Useful for known-good-but-not-quite-allowlisted ranges, or for
	// staging a new block policy's blast radius before enabling it.
	PolicyMonitor PolicyAction = 2
)

func (a PolicyAction) String() string {
	switch a {
	case PolicyBlock:
		return "block"
	case PolicyMonitor:
		return "monitor"
	default:
		return "unknown"
	}
}

// ParsePolicyAction parses the string form used in -policy flag values and
// policy config files ("block" or "monitor", case-insensitive).
func ParsePolicyAction(s string) (PolicyAction, error) {
	switch s {
	case "block", "BLOCK", "Block":
		return PolicyBlock, nil
	case "monitor", "MONITOR", "Monitor":
		return PolicyMonitor, nil
	default:
		return 0, fmt.Errorf("unknown policy action %q (want \"block\" or \"monitor\")", s)
	}
}

// PolicyFamilyNames indexes policy_block_stats (POLICY_STATS_* in
// protector.bpf.c).
var PolicyFamilyNames = []string{"ipv4", "ipv6"}

// PolicyCounter mirrors struct policy_counter in protector.bpf.c.
type PolicyCounter struct {
	Packets uint64
	Bytes   uint64
}

// ReadPolicyBlockStats returns policy_block_stats summed over CPUs, indexed
// like PolicyFamilyNames.
func (m *Maps) ReadPolicyBlockStats() ([]PolicyCounter, error) {
	if m.PolicyBlockStats == nil {
		return nil, errors.New("policy_block_stats map not loaded")
	}
	totals := make([]PolicyCounter, len(PolicyFamilyNames))
	for i := range totals {
		var perCPU []PolicyCounter
		if err := m.PolicyBlockStats.Lookup(uint32(i), &perCPU); err != nil {
			return nil, fmt.Errorf("read policy_block_stats[%d]: %w", i, err)
		}
		totals[i] = sumPolicyCounters(perCPU)
	}
	return totals, nil
}

func sumPolicyCounters(perCPU []PolicyCounter) PolicyCounter {
	var total PolicyCounter
	for _, v := range perCPU {
		total.Packets += v.Packets
		total.Bytes += v.Bytes
	}
	return total
}

// PolicyRule is a single per-CIDR policy engine entry.
type PolicyRule struct {
	Net    *net.IPNet
	Action PolicyAction
}

// policyEntry mirrors `struct policy_entry` in protector.bpf.c.
type policyEntry struct {
	Action uint32
}

// SetPolicies adds rules to the kernel-space policy engine maps. It populates
// them at startup from the -policy flag; runtime changes use AddPolicyRule and
// RemovePolicyRule.
func (m *Maps) SetPolicies(rules []PolicyRule) error {
	var firstErr error
	for _, rule := range rules {
		if err := m.AddPolicyRule(rule); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// AddPolicyRule adds rule, replacing the action of an existing entry for the
// same prefix.
func (m *Maps) AddPolicyRule(rule PolicyRule) error {
	v4, v6, err := lpmKeyFromNet(rule.Net)
	if err != nil {
		return err
	}

	value := policyEntry{Action: uint32(rule.Action)}

	if v4 != nil {
		if m.PolicyV4 == nil {
			return nil
		}
		if err := m.insertInto(emptyPolicyV4, func() error { return m.PolicyV4.Put(v4, value) }); err != nil {
			return fmt.Errorf("failed to add policy rule %s (%s) to kernel IPv4 policy map: %w", rule.Net, rule.Action, err)
		}
		return nil
	}

	if m.PolicyV6 == nil {
		return nil
	}
	if err := m.insertInto(emptyPolicyV6, func() error { return m.PolicyV6.Put(v6, value) }); err != nil {
		return fmt.Errorf("failed to add policy rule %s (%s) to kernel IPv6 policy map: %w", rule.Net, rule.Action, err)
	}
	return nil
}

// RemovePolicyRule deletes the entry for ipNet. It is not an error for the
// entry to already be absent.
func (m *Maps) RemovePolicyRule(ipNet *net.IPNet) error {
	v4, v6, err := lpmKeyFromNet(ipNet)
	if err != nil {
		return err
	}
	table, key := m.PolicyV4, any(v4)
	if v4 == nil {
		table, key = m.PolicyV6, any(v6)
	}
	if table == nil {
		return nil
	}
	if err := table.Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("failed to remove policy rule %s: %w", ipNet, err)
	}
	return nil
}
