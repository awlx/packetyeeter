//go:build linux

package ebpf

import (
	"bytes"
	"crypto/rand"
	"embed"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"time"

	"PacketYeeter/pkg/nic"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

//go:embed c/protector.bpf.*
var bpfFS embed.FS

// LoaderConfig selects the programs to load and where to attach them.
type LoaderConfig struct {
	Mode         Mode
	Interface    string // the protected host's interface, or the outside port in scrub mode
	InsideIface  string // scrub mode only
	XDPMode      XDPMode
	AllowGeneric bool         // scrub mode only
	Fingerprints bool         // scrub mode only
	SynCookies   bool         // scrub mode only
	HandshakeLRU HandshakeLRU // scrub mode only; zero value is auto
	Connections  uint32       // scrub mode only; connections tracked per family, 0 is off

	ConnectionFloodPPS uint32 // the largest flood the connection maps are sized for

	// Scrub mode only: where rules only count packets of no connection, judge
	// one in this many. A power of two; 0 and 1 are all.
	ConnectionCountSample uint32

	// Scrub mode only: track one in this many handshakes and count one in
	// this many packets in the fingerprints. Powers of two; 0 and 1 are all.
	HandshakeSample   uint32
	FingerprintSample uint32
	// The same for the fingerprints of dropped packets; the higher of the two
	// applies to them.
	FingerprintDropSample uint32
	// Count packets that find the fingerprint map full with less detail,
	// instead of only as overflow.
	FingerprintExactTotals bool // scrub mode only

	// Scrub mode only: of sources sending at most this many SYNs per second,
	// only one in 16 handshakes is tracked; 0 tracks all.
	HandshakeMinSYNs uint32
	// How long a handshake may stay in the map before the collector removes
	// it. Must not be set too low when HandshakeMinSYNs is used: ACKs do not
	// look for handshakes older than this.
	HandshakeMaxAge time.Duration

	RouteCache bool // scrub mode only
}

type Loader struct {
	cfg        LoaderConfig
	handshakes HandshakeSizing
	conns      ConnectionSizing
	coll       *ebpf.Collection
	maps       *Maps
	links      []link.Link // XDP
	iface      string
	scrubLink  link.Link
	outsideIdx int
	scrubPorts []ScrubPort

	// TC Filter objects
	ingressFilter *netlink.BpfFilter
	egressFilter  *netlink.BpfFilter
}

func NewLoader(cfg LoaderConfig) *Loader {
	if cfg.Mode == "" {
		cfg.Mode = ModeHost
	}
	if cfg.XDPMode == "" {
		cfg.XDPMode = XDPModeAuto
	}
	return &Loader{
		cfg:   cfg,
		iface: cfg.Interface,
	}
}

// sizeScrubHandshakes applies SizeScrubHandshakes to both families alike.
func (l *Loader) sizeScrubHandshakes(spec *ebpf.CollectionSpec, names ...string) error {
	possible, err := ebpf.PossibleCPU()
	if err != nil {
		return fmt.Errorf("count possible CPUs: %w", err)
	}
	// On failure assume all possible CPUs are online: that only costs
	// per-CPU capacity on hotplug-capable hosts. The collector logs it.
	online, onlineErr := OnlineCPUs()
	if onlineErr != nil {
		online = possible
	}
	l.handshakes = SizeScrubHandshakes(l.cfg.HandshakeLRU, possible, online)
	l.handshakes.OnlineErr = onlineErr
	for _, name := range names {
		m, ok := spec.Maps[name]
		if !ok {
			return fmt.Errorf("BPF object has no %s map", name)
		}
		m.MaxEntries = l.handshakes.Entries
		if l.handshakes.PerCPU {
			m.Flags |= unix.BPF_F_NO_COMMON_LRU
		} else {
			m.Flags &^= unix.BPF_F_NO_COMMON_LRU
		}
	}
	return nil
}

// HandshakeSizing reports the scrub handshake map layout Load chose; zero
// outside scrub mode.
func (l *Loader) HandshakeSizing() HandshakeSizing { return l.handshakes }

// ConnectionSizing reports the connection maps Load chose; zero when off.
func (l *Loader) ConnectionSizing() ConnectionSizing { return l.conns }

// Only the mode's own programs are loaded, so scrub-only code can never make
// host mode fail verification, and vice versa.
var modePrograms = map[Mode][]string{
	ModeHost:  {"xdp_filter", "tc_ingress_syn_monitor", "tc_egress_synack_monitor"},
	ModeScrub: {"xdp_scrub", "xdp_pass_inside"},
}

func (l *Loader) Load() error {
	bpfObj, err := bpfFS.ReadFile("c/protector.bpf.o")
	if err != nil {
		return fmt.Errorf("failed to read embedded BPF object: %w", err)
	}

	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(bpfObj))
	if err != nil {
		return fmt.Errorf("failed to load BPF spec: %w", err)
	}
	keep, ok := modePrograms[l.cfg.Mode]
	if !ok {
		return fmt.Errorf("unknown mode %q", l.cfg.Mode)
	}
	for name := range spec.Programs {
		if !slices.Contains(keep, name) {
			delete(spec.Programs, name)
		}
	}
	// Each mode tracks handshakes in its own map pair; the other pair is
	// preallocated and large, so it is not created at all.
	handshakes, handshakesV6 := "pending_handshakes", "pending_handshakes_v6"
	unused := []string{"scrub_handshakes", "scrub_handshakes_v6"}
	if l.cfg.Mode == ModeScrub {
		handshakes, handshakesV6 = "scrub_handshakes", "scrub_handshakes_v6"
		unused = []string{"pending_handshakes", "pending_handshakes_v6"}
	}
	for _, name := range unused {
		delete(spec.Maps, name)
	}
	if l.cfg.Mode == ModeScrub {
		if err := l.sizeScrubHandshakes(spec, handshakes, handshakesV6); err != nil {
			return err
		}
	}

	// The fingerprint maps preallocate per-CPU values (2 MiB per CPU for the
	// first two, 1 MiB for the others); shrink those that are not used.
	var unusedFPs []string
	if l.cfg.Mode != ModeScrub || !l.cfg.Fingerprints {
		unusedFPs = append(unusedFPs, "fingerprints_a", "fingerprints_b")
	}
	if len(unusedFPs) > 0 || !l.cfg.FingerprintExactTotals {
		unusedFPs = append(unusedFPs, "fingerprints_nosrc_a", "fingerprints_nosrc_b", "fingerprints_dst_a", "fingerprints_dst_b")
	}
	for _, name := range unusedFPs {
		if m, ok := spec.Maps[name]; ok {
			m.MaxEntries = 1
		}
	}

	if l.cfg.Mode == ModeScrub {
		if err := l.configureScrubSpec(spec); err != nil {
			return err
		}
	} else {
		for _, name := range []string{"rate_gate", "route_cache", "rule_counters"} { // only xdp_scrub uses them
			if m, ok := spec.Maps[name]; ok {
				m.MaxEntries = 1
			}
		}
	}

	// Disabled, the verifier prunes the cookie code and these maps stay
	// unused; the verified-source LRUs alone preallocate tens of MiB.
	if l.cfg.Mode == ModeScrub && l.cfg.SynCookies {
		if err := requireScrubSyncookieHelpers(spec); err != nil {
			return err
		}
		if err := checkSynCookieSupport(); err != nil {
			return err
		}
		v, ok := spec.Variables["scrub_syncookies"]
		if !ok {
			return errors.New("BPF object has no scrub_syncookies variable")
		}
		if err := v.Set(uint32(1)); err != nil {
			return fmt.Errorf("enable SYN cookies: %w", err)
		}
	} else {
		for _, name := range []string{"syncookie_verified_v4", "syncookie_verified_v6", "syncookie_seen", "syncookie_syn_rate", "syncookie_active"} {
			if m, ok := spec.Maps[name]; ok {
				m.MaxEntries = 1
			}
		}
	}

	if l.cfg.Mode == ModeScrub {
		var seed [8]byte
		if _, err := rand.Read(seed[:]); err != nil {
			return fmt.Errorf("seed connection tracking: %w", err)
		}
		l.conns = SizeConnections(l.cfg.Connections, l.cfg.ConnectionFloodPPS)
		if err := configureConnections(spec, l.conns, binary.NativeEndian.Uint64(seed[:])); err != nil {
			return err
		}
	}

	l.coll, err = ebpf.NewCollection(spec)
	if err != nil {
		return fmt.Errorf("failed to create BPF collection: %v", err)
	}

	l.maps = &Maps{
		tuneDefaults: tuneDefaults{
			handshakeSample:       l.cfg.HandshakeSample,
			fingerprintSample:     l.cfg.FingerprintSample,
			fingerprintDropSample: l.cfg.FingerprintDropSample,
		},
		BlockedIPs:          l.coll.Maps["blocked_ips"],
		BlockedIPsV6:        l.coll.Maps["blocked_ips_v6"],
		PendingHandshakes:   l.coll.Maps[handshakes],
		PendingHandshakesV6: l.coll.Maps[handshakesV6],
		ICMPRates:           l.coll.Maps["icmp_rates"],
		ICMPRatesV6:         l.coll.Maps["icmp_rates_v6"],
		BadFlags:            l.coll.Maps["bad_flags"],
		BadFlagsV6:          l.coll.Maps["bad_flags_v6"],
		ConfigMap:           l.coll.Maps["config_map"],
		UDPRates:            l.coll.Maps["udp_rates"],
		UDPRatesV6:          l.coll.Maps["udp_rates_v6"],
		AllowListV4:         l.coll.Maps["allowlist_v4"],
		AllowListV6:         l.coll.Maps["allowlist_v6"],
		PolicyV4:            l.coll.Maps["policy_v4"],
		PolicyV6:            l.coll.Maps["policy_v6"],
		PolicyBlockStats:    l.coll.Maps["policy_block_stats"],
		Events:              l.coll.Maps["events"],
		Incidents:           l.coll.Maps["incidents"],
		EgressBytes:         l.coll.Maps["egress_bytes"],
		EgressBytesV6:       l.coll.Maps["egress_bytes_v6"],
		ScrubStats:          l.coll.Maps["scrub_stats"],
		TxPorts:             l.coll.Maps["tx_ports"],
		LocalAddrsV4:        l.coll.Maps["local_addrs_v4"],
		LocalAddrsV6:        l.coll.Maps["local_addrs_v6"],
		ScrubRules:          l.coll.Maps["scrub_rules"],
		RuleBuckets:         l.coll.Maps["rule_buckets"],
		RuleCounterSlots:    l.coll.Maps["rule_counters"],
		RulesV4:             l.coll.Maps["rules_v4"],
		RulesV6:             l.coll.Maps["rules_v6"],
		RuleHostsV4:         l.coll.Maps["rule_hosts_v4"],
		RuleHostsV6:         l.coll.Maps["rule_hosts_v6"],
		FingerprintsA:       l.coll.Maps["fingerprints_a"],
		FingerprintsB:       l.coll.Maps["fingerprints_b"],
		FPOverflow:          l.coll.Maps["fingerprint_overflow"],
		SynCookieStats:      l.coll.Maps["syncookie_stats"],
		SynCookieVerifiedV4: l.coll.Maps["syncookie_verified_v4"],
		SynCookieVerifiedV6: l.coll.Maps["syncookie_verified_v6"],
		ScrubConnStats:      l.coll.Maps["scrub_conn_stats"],
		RulesTrieSpecV4:     innerSpec(spec, "rules_v4"),
		RulesTrieSpecV6:     innerSpec(spec, "rules_v6"),
		RuleHostSpecV4:      innerSpec(spec, "rule_hosts_v4"),
		RuleHostSpecV6:      innerSpec(spec, "rule_hosts_v6"),
	}
	if l.cfg.FingerprintExactTotals {
		l.maps.FingerprintsNoSrcA = l.coll.Maps["fingerprints_nosrc_a"]
		l.maps.FingerprintsNoSrcB = l.coll.Maps["fingerprints_nosrc_b"]
		l.maps.FingerprintsDstA = l.coll.Maps["fingerprints_dst_a"]
		l.maps.FingerprintsDstB = l.coll.Maps["fingerprints_dst_b"]
	}

	return nil
}

// scrubRateEntries sizes the per-source rate maps in scrub mode, where
// rate_gate keeps one-packet sources out of them: enough for a million sources
// over an eighth of their limit at once, with a third of host mode's memory.
const scrubRateEntries = 1 << 20

// scrubHashKeys mirrors HASH_KEYS in protector.bpf.c.
const scrubHashKeys = 10

func (l *Loader) configureScrubSpec(spec *ebpf.CollectionSpec) error {
	for _, name := range []string{"udp_rates", "udp_rates_v6", "icmp_rates", "icmp_rates_v6"} {
		m, ok := spec.Maps[name]
		if !ok {
			return fmt.Errorf("BPF object has no %s map", name)
		}
		m.MaxEntries = scrubRateEntries
	}
	hsMask, err := sampleMask(l.cfg.HandshakeSample)
	if err != nil {
		return fmt.Errorf("handshake sampling: %w", err)
	}
	fpMask, err := sampleMask(l.cfg.FingerprintSample)
	if err != nil {
		return fmt.Errorf("fingerprint sampling: %w", err)
	}
	fpDropMask, err := sampleMask(max(l.cfg.FingerprintDropSample, l.cfg.FingerprintSample))
	if err != nil {
		return fmt.Errorf("sampling fingerprints of drops: %w", err)
	}
	connMask, err := sampleMask(l.cfg.ConnectionCountSample)
	if err != nil {
		return fmt.Errorf("sampling packets of no connection: %w", err)
	}
	hsGate, hsGateWindows := handshakeGate(l.cfg.HandshakeMinSYNs, l.cfg.HandshakeSample, l.cfg.HandshakeMaxAge)
	var routeCache uint32
	if l.cfg.RouteCache {
		routeCache = 1
	} else if m, ok := spec.Maps["route_cache"]; ok {
		m.MaxEntries = 1
	}
	var exactTotals uint32
	if l.cfg.FingerprintExactTotals {
		exactTotals = 1
	}
	var keys [scrubHashKeys]uint64
	if err := binary.Read(rand.Reader, binary.NativeEndian, &keys); err != nil {
		return fmt.Errorf("scrub hash keys: %w", err)
	}
	for name, value := range map[string]any{
		"scrub_hs_sample_mask":      hsMask,
		"scrub_hs_gate":             hsGate,
		"scrub_hs_gate_windows":     hsGateWindows,
		"scrub_hash_keys":           keys,
		"scrub_fp_sample_mask":      fpMask,
		"scrub_fp_drop_sample_mask": fpDropMask,
		"scrub_fp_exact_totals":     exactTotals,
		"scrub_conn_sample_mask":    connMask,
		"scrub_route_cache":         routeCache,
	} {
		v, ok := spec.Variables[name]
		if !ok {
			return fmt.Errorf("BPF object has no %s variable", name)
		}
		if err := v.Set(value); err != nil {
			return fmt.Errorf("set %s: %w", name, err)
		}
	}
	return nil
}

// requireScrubSyncookieHelpers refuses to enable SYN cookies for an object
// compiled without the Linux 6.6 helper declarations. libbpf headers older
// than 1.3 do not declare the uapi helpers (ids 204-207); the Makefile then
// compiles the object with YEET_NO_SYNCOOKIE, and loading it with cookies
// enabled would run challenges that can never succeed.
func requireScrubSyncookieHelpers(spec *ebpf.CollectionSpec) error {
	v, ok := spec.Variables["scrub_syncookie_helpers"]
	if !ok {
		return errors.New("BPF object has no scrub_syncookie_helpers variable")
	}
	var compiled uint8
	if err := v.Get(&compiled); err != nil {
		return fmt.Errorf("read scrub_syncookie_helpers: %w", err)
	}
	if compiled != 1 {
		return errors.New("-scrub-syn-cookies needs an eBPF object built with libbpf >= 1.3, whose headers declare the Linux 6.6 SYN cookie helpers; rebuild the object")
	}
	return nil
}

// checkSynCookieSupport refuses SYN cookies on kernels that cannot generate
// them in XDP, instead of loading a program whose challenges always fail.
func checkSynCookieSupport() error {
	for _, fn := range []asm.BuiltinFunc{
		asm.FnTcpRawGenSyncookieIpv4, asm.FnTcpRawGenSyncookieIpv6,
		asm.FnTcpRawCheckSyncookieIpv4, asm.FnTcpRawCheckSyncookieIpv6,
	} {
		if err := features.HaveProgramHelper(ebpf.XDP, fn); err != nil {
			return fmt.Errorf("-scrub-syn-cookies needs Linux 6.0 or later (XDP helper %s unavailable): %w", fn, err)
		}
	}
	// Without CONFIG_SYN_COOKIES the helpers exist but always fail.
	if _, err := os.Stat("/proc/sys/net/ipv4/tcp_syncookies"); err != nil {
		return fmt.Errorf("-scrub-syn-cookies needs a kernel built with CONFIG_SYN_COOKIES: %w", err)
	}
	return nil
}

func innerSpec(spec *ebpf.CollectionSpec, outer string) *ebpf.MapSpec {
	if m, ok := spec.Maps[outer]; ok && m.InnerMap != nil {
		return m.InnerMap.Copy()
	}
	return nil
}

func xdpAttachFlags(mode XDPMode) link.XDPAttachFlags {
	switch mode {
	case XDPModeNative:
		return link.XDPDriverMode
	case XDPModeGeneric:
		return link.XDPGenericMode
	default:
		return 0
	}
}

func (l *Loader) Attach() error {
	if l.cfg.Mode == ModeScrub {
		return l.attachScrub()
	}

	iface, err := net.InterfaceByName(l.iface)
	if err != nil {
		return fmt.Errorf("interface %s not found: %w", l.iface, err)
	}

	// 1. Attach XDP
	xdpProg := l.coll.Programs["xdp_filter"]
	xdpLink, err := link.AttachXDP(link.XDPOptions{
		Program:   xdpProg,
		Interface: iface.Index,
		Flags:     xdpAttachFlags(l.cfg.XDPMode),
	})
	if err != nil {
		return fmt.Errorf("failed to attach XDP: %w", err)
	}
	l.links = append(l.links, xdpLink)

	// 2. Attach TC
	qdisc := &netlink.GenericQdisc{
		QdiscAttrs: netlink.QdiscAttrs{
			LinkIndex: iface.Index,
			Handle:    netlink.MakeHandle(0xffff, 0),
			Parent:    netlink.HANDLE_CLSACT,
		},
		QdiscType: "clsact",
	}
	netlink.QdiscAdd(qdisc) // Ignore error

	// Ingress
	ingressProg := l.coll.Programs["tc_ingress_syn_monitor"]
	l.ingressFilter = &netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: iface.Index,
			Parent:    netlink.MakeHandle(0xffff, 0xfff2),
			Protocol:  unix.ETH_P_ALL,
			Priority:  1,
		},
		Fd:           ingressProg.FD(),
		Name:         "tc_ingress_syn_monitor",
		DirectAction: true,
	}
	if err := netlink.FilterAdd(l.ingressFilter); err != nil {
		return fmt.Errorf("failed to attach TC Ingress: %w", err)
	}

	// Egress
	egressProg := l.coll.Programs["tc_egress_synack_monitor"]
	l.egressFilter = &netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: iface.Index,
			Parent:    netlink.MakeHandle(0xffff, 0xfff3),
			Protocol:  unix.ETH_P_ALL,
			Priority:  1,
		},
		Fd:           egressProg.FD(),
		Name:         "tc_egress_synack_monitor",
		DirectAction: true,
	}
	if err := netlink.FilterAdd(l.egressFilter); err != nil {
		return fmt.Errorf("failed to attach TC Egress: %w", err)
	}

	return nil
}

// attachScrub wires the inside port first, so xdp_scrub never runs without a
// redirect target.
func (l *Loader) attachScrub() error {
	outside, err := net.InterfaceByName(l.cfg.Interface)
	if err != nil {
		return fmt.Errorf("outside interface %s not found: %w", l.cfg.Interface, err)
	}
	inside, err := net.InterfaceByName(l.cfg.InsideIface)
	if err != nil {
		return fmt.Errorf("inside interface %s not found: %w", l.cfg.InsideIface, err)
	}
	if outside.Index == inside.Index {
		return fmt.Errorf("outside and inside interface are both %s", outside.Name)
	}

	insideLink, insideGeneric, err := l.attachXDPWithMode(l.coll.Programs["xdp_pass_inside"], inside, false)
	if err != nil {
		return fmt.Errorf("inside interface %s does not accept XDP: %w", inside.Name, err)
	}
	l.links = append(l.links, insideLink)

	if err := l.maps.TxPorts.Put(uint32(inside.Index), uint32(inside.Index)); err != nil {
		return fmt.Errorf("add inside interface %s to tx_ports: %w", inside.Name, err)
	}

	// Native redirects into a port without native XDP have no ndo_xdp_xmit
	// (or, on ixgbe/i40e, no XDP TX rings) and are dropped, so a generic
	// inside port keeps the outside generic too.
	scrubLink, outsideGeneric, err := l.attachXDPWithMode(l.coll.Programs["xdp_scrub"], outside, insideGeneric)
	if err != nil {
		return fmt.Errorf("attach xdp_scrub to %s: %w", outside.Name, err)
	}
	l.links = append(l.links, scrubLink)
	l.scrubLink = scrubLink
	l.outsideIdx = outside.Index
	l.scrubPorts = []ScrubPort{
		scrubPort("outside", outside, outsideGeneric),
		scrubPort("inside", inside, insideGeneric),
	}
	return nil
}

// ScrubPort is how one scrub-mode port ended up attached.
type ScrubPort struct {
	Role     string
	Name     string
	Generic  bool
	Features *nic.DevFeatures // nil when the kernel cannot report them
	// FeaturesErr is set when Features is nil.
	FeaturesErr error
}

func scrubPort(role string, iface *net.Interface, generic bool) ScrubPort {
	p := ScrubPort{Role: role, Name: iface.Name, Generic: generic}
	// Queried after attaching: veth, ixgbe and i40e only advertise
	// ndo-xmit once an XDP program is on the port.
	f, err := nic.QueryDevFeatures(iface.Index)
	if err == nil {
		p.Features = &f
	} else {
		p.FeaturesErr = err
	}
	return p
}

// ScrubPorts reports the attach mode and driver XDP features of the outside
// and inside port, in that order; empty outside scrub mode.
func (l *Loader) ScrubPorts() []ScrubPort {
	return l.scrubPorts
}

// attachXDPWithMode refuses generic XDP in scrub mode unless allowed, because
// it is far too slow to scrub at line rate and the kernel would otherwise fall
// back to it silently.
// preferGeneric skips the native attempt in auto mode; it is only set once
// another port already fell back, which requires AllowGeneric.
func (l *Loader) attachXDPWithMode(prog *ebpf.Program, iface *net.Interface, preferGeneric bool) (link.Link, bool, error) {
	opts := link.XDPOptions{Program: prog, Interface: iface.Index}
	generic := func() (link.Link, bool, error) {
		opts.Flags = link.XDPGenericMode
		lnk, err := link.AttachXDP(opts)
		return lnk, true, err
	}
	switch l.cfg.XDPMode {
	case XDPModeGeneric:
		if !l.cfg.AllowGeneric {
			return nil, false, errors.New("generic XDP requires -allow-generic")
		}
		return generic()
	case XDPModeNative:
		opts.Flags = link.XDPDriverMode
		lnk, err := link.AttachXDP(opts)
		return lnk, false, err
	}

	if preferGeneric && l.cfg.AllowGeneric {
		return generic()
	}
	opts.Flags = link.XDPDriverMode
	lnk, err := link.AttachXDP(opts)
	if err != nil && l.cfg.AllowGeneric {
		return generic()
	}
	if err != nil {
		return nil, false, fmt.Errorf("native XDP unavailable (pass -allow-generic for labs): %w", err)
	}
	return lnk, false, nil
}

// ScrubAttached reports whether xdp_scrub is still attached to the outside port.
func (l *Loader) ScrubAttached() error {
	if l.scrubLink == nil {
		return errors.New("xdp_scrub not attached")
	}
	info, err := l.scrubLink.Info()
	if err != nil {
		return fmt.Errorf("query xdp_scrub link: %w", err)
	}
	xdp := info.XDP()
	if xdp == nil || int(xdp.Ifindex) != l.outsideIdx {
		return errors.New("xdp_scrub link detached from outside interface")
	}
	return nil
}

func (l *Loader) Close() {
	if l.ingressFilter != nil {
		netlink.FilterDel(l.ingressFilter)
	}
	if l.egressFilter != nil {
		netlink.FilterDel(l.egressFilter)
	}
	// Reverse attach order: in scrub mode xdp_scrub must detach before
	// xdp_pass_inside, or redirects to the inside port are dropped by drivers
	// that need an XDP program on the target (ixgbe, i40e, veth).
	for i := len(l.links) - 1; i >= 0; i-- {
		l.links[i].Close()
	}
	if l.coll != nil {
		l.coll.Close()
	}
}

// Program returns a loaded program by name, e.g. for BPF_PROG_TEST_RUN.
func (l *Loader) Program(name string) *ebpf.Program {
	if l.coll == nil {
		return nil
	}
	return l.coll.Programs[name]
}

func (l *Loader) GetMaps() *Maps {
	return l.maps
}
