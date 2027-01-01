package ebpf

import (
	"net"
	"sync"
	"sync/atomic"

	"github.com/cilium/ebpf"
)

type Maps struct {
	BlockedIPs          *ebpf.Map
	BlockedIPsV6        *ebpf.Map
	PendingHandshakes   *ebpf.Map
	PendingHandshakesV6 *ebpf.Map
	ICMPRates           *ebpf.Map
	ICMPRatesV6         *ebpf.Map
	BadFlags            *ebpf.Map
	BadFlagsV6          *ebpf.Map
	ConfigMap           *ebpf.Map
	UDPRates            *ebpf.Map
	UDPRatesV6          *ebpf.Map
	AllowListV4         *ebpf.Map
	AllowListV6         *ebpf.Map
	PolicyV4            *ebpf.Map
	PolicyV6            *ebpf.Map
	PolicyBlockStats    *ebpf.Map // Per-CPU POLICY_BLOCK matches by family
	Events              *ebpf.Map // Perf Event Array
	Incidents           *ebpf.Map // Structured incident logging perf event array
	EgressBytes         *ebpf.Map // Cumulative egress bytes per IPv4 client
	EgressBytesV6       *ebpf.Map // Cumulative egress bytes per IPv6 client
	ScrubStats          *ebpf.Map // Per-CPU scrub verdict and slow-path counters
	TxPorts             *ebpf.Map // Scrub-mode redirect targets (inside port)
	LocalAddrsV4        *ebpf.Map // Scrub node's own addresses, never forwarded
	LocalAddrsV6        *ebpf.Map
	ScrubRules          *ebpf.Map // Rule bodies by slot
	RuleBuckets         *ebpf.Map // Per-slot rate-limit windows
	RuleCounterSlots    *ebpf.Map // Per-CPU packets and bytes by rule slot
	RulesV4             *ebpf.Map // Map-in-map: two IPv4 rule tries, one live
	RulesV6             *ebpf.Map
	RuleHostsV4         *ebpf.Map // The same for rules on single addresses
	RuleHostsV6         *ebpf.Map
	FingerprintsA       *ebpf.Map // Scrub fingerprints, filled while the generation is odd
	FingerprintsB       *ebpf.Map // ... and while it is even
	FingerprintsNoSrcA  *ebpf.Map // The same without sources, for what found no room there; nil without exact totals
	FingerprintsNoSrcB  *ebpf.Map
	FingerprintsDstA    *ebpf.Map // Totals per destination, for what found no room there either
	FingerprintsDstB    *ebpf.Map
	FPOverflow          *ebpf.Map // Per-CPU packets not fingerprinted (maps full)
	SynCookieStats      *ebpf.Map // Per-CPU SYN cookie events by family
	SynCookieVerifiedV4 *ebpf.Map // Sources that answered a SYN cookie challenge
	SynCookieVerifiedV6 *ebpf.Map
	ScrubConnStats      *ebpf.Map     // Per-CPU connection tracking events by family
	RulesTrieSpecV4     *ebpf.MapSpec // Template for replacement tries
	RulesTrieSpecV6     *ebpf.MapSpec
	RuleHostSpecV4      *ebpf.MapSpec
	RuleHostSpecV6      *ebpf.MapSpec
	AllowedNets         []*net.IPNet // Userspace check
	DryRun              bool

	emptyMu        sync.Mutex // held across every insert into a table with an empty bit
	emptyTables    uint32     // bits last written to config_map
	rulesWord      uint32     // word last written at configKeyScrubRules
	rulesInstalled [2]bool    // IPv4, IPv6: there are live rules
	tuneDefaults   tuneDefaults
	// IPv4, IPv6: a live TUNE rule challenges SYNs, whatever the node does.
	rulesChallenge [2]atomic.Bool

	ruleSummaries [RuleSlots]ruleSummary // of the bodies in ScrubRules

	// Guards the two below, and rule_counters while a slot changes hands.
	ruleCountMu sync.Mutex
	// The action whose packets each slot counts, 0 if none yet, and the matches
	// by action of the rules that had a slot before.
	ruleCountActions [RuleSlots]uint8
	ruleMatchesPast  [RuleActionCountUnestablished + 1]uint64
}
