package ebpf

import (
	"errors"
	"fmt"
	"time"

	"github.com/cilium/ebpf"
)

// configKeyMonitorMode is the config_map array index checked by the XDP
// program (as `key_monitor = 1` in protector.bpf.c) before every enforcement
// drop (bad flags, SYN-flood blocklist, ICMP/UDP rate limits, allowlist).
const configKeyMonitorMode uint32 = 1

// configKeyEgressAccounting is the config_map array index checked by the TC
// egress program (as CONFIG_KEY_EGRESS_ACCOUNTING in protector.bpf.c) before
// adding a packet's length to the per-client egress byte counter. It defaults
// to 0 so the accounting is inert until an operator enables it.
const configKeyEgressAccounting uint32 = 3

// configKeyUDPFragMode is the config_map array index for fragmented UDP /
// IPv6 fragment handling (CONFIG_KEY_UDP_FRAG_MODE in protector.bpf.c).
const configKeyUDPFragMode uint32 = 4

// UDP fragment policy modes written to config_map[configKeyUDPFragMode].
const (
	// UDPFragModeRate is the default: do not hard-drop solely for
	// fragmentation; apply the normal UDP rate limit instead.
	UDPFragModeRate uint32 = 0
	// UDPFragModeDrop is the legacy unconditional drop of fragmented UDP
	// (IPv4) and IPv6 Fragment extension headers.
	UDPFragModeDrop uint32 = 1
)

// ParseUDPFragMode accepts operator-facing mode names.
func ParseUDPFragMode(s string) (uint32, error) {
	switch s {
	case "", "rate":
		return UDPFragModeRate, nil
	case "drop":
		return UDPFragModeDrop, nil
	default:
		return 0, fmt.Errorf("invalid udp-frag-mode %q (want rate|drop)", s)
	}
}

// SetEgressAccounting toggles per-client egress byte accounting in the TC
// egress program. When disabled the program still performs one array lookup
// per egress packet but touches neither egress byte map, so the per-client
// LRU maps stay empty and cost nothing.
//
// It is a safe no-op (not an error) when ConfigMap is nil, e.g. on unsupported
// platforms or before the collector has finished loading eBPF.
func (m *Maps) SetEgressAccounting(enabled bool) error {
	if m.ConfigMap == nil {
		return nil
	}

	var value uint32
	if enabled {
		value = 1
	}

	return m.ConfigMap.Put(configKeyEgressAccounting, value)
}

// SetUDPFragMode configures fragmented UDP / IPv6 fragment handling.
// See UDPFragModeRate and UDPFragModeDrop. No-op when ConfigMap is nil.
func (m *Maps) SetUDPFragMode(mode uint32) error {
	if mode != UDPFragModeRate && mode != UDPFragModeDrop {
		return fmt.Errorf("invalid udp frag mode %d", mode)
	}
	if m.ConfigMap == nil {
		return nil
	}
	return m.ConfigMap.Put(configKeyUDPFragMode, mode)
}

// SetMonitorMode toggles the collector's kernel-space dry-run/monitor mode.
// When enabled is true, the XDP program's `is_monitor` check causes every
// enforcement path to log/count matching traffic without ever returning
// XDP_DROP. This is independent of the analyzer's own -dry-run flag, which
// only suppresses BLOCK commands sent back to the collector over gRPC - it
// has no effect on the collector's own kernel-level detections.
//
// It is a safe no-op (not an error) when ConfigMap is nil, e.g. on
// unsupported platforms or before the collector has finished loading eBPF.
func (m *Maps) SetMonitorMode(enabled bool) error {
	m.DryRun = enabled

	if m.ConfigMap == nil {
		return nil
	}

	var value uint32
	if enabled {
		value = 1
	}

	return m.ConfigMap.Put(configKeyMonitorMode, value)
}

// Mode selects which XDP program the collector runs.
type Mode string

const (
	// ModeHost protects the local host with xdp_filter and the TC programs.
	ModeHost Mode = "host"
	// ModeScrub forwards clean redirected traffic from an outside to an
	// inside port with xdp_scrub.
	ModeScrub Mode = "scrub"
)

func ParseMode(s string) (Mode, error) {
	switch Mode(s) {
	case "", ModeHost:
		return ModeHost, nil
	case ModeScrub:
		return ModeScrub, nil
	default:
		return "", fmt.Errorf("invalid mode %q (want host|scrub)", s)
	}
}

// XDPMode selects how XDP programs are attached.
type XDPMode string

const (
	// XDPModeAuto lets the kernel pick, which may silently fall back to
	// generic XDP.
	XDPModeAuto    XDPMode = "auto"
	XDPModeNative  XDPMode = "native"
	XDPModeGeneric XDPMode = "generic"
)

func ParseXDPMode(s string) (XDPMode, error) {
	switch XDPMode(s) {
	case "", XDPModeAuto:
		return XDPModeAuto, nil
	case XDPModeNative:
		return XDPModeNative, nil
	case XDPModeGeneric:
		return XDPModeGeneric, nil
	default:
		return "", fmt.Errorf("invalid xdp-mode %q (want auto|native|generic)", s)
	}
}

// configKeyScrubSlowPPS is the config_map index for the per-CPU slow-path
// packet budget (CONFIG_KEY_SCRUB_SLOW_PPS in protector.bpf.c).
const configKeyScrubSlowPPS uint32 = 5

// scrubSlowPathPerCPU splits a node-wide packets-per-second budget evenly over
// CPUs, rounding up so a non-zero budget never becomes unlimited (0).
func scrubSlowPathPerCPU(total uint32, cpus int) uint32 {
	if total == 0 || cpus <= 1 {
		return total
	}
	return 1 + (total-1)/uint32(cpus)
}

// SetScrubSlowPathPPS limits the packets xdp_scrub hands to the kernel to
// roughly total per second across all CPUs (0 = unlimited). The kernel
// enforces it per CPU, so traffic concentrated on one RX queue hits its share
// sooner. No-op when ConfigMap is nil.
func (m *Maps) SetScrubSlowPathPPS(total uint32) error {
	if m.ConfigMap == nil {
		return nil
	}
	cpus, err := ebpf.PossibleCPU()
	if err != nil {
		return fmt.Errorf("count CPUs: %w", err)
	}
	return m.ConfigMap.Put(configKeyScrubSlowPPS, scrubSlowPathPerCPU(total, cpus))
}

// config_map indices of the per-source rate limits and the TCP flag check
// (CONFIG_KEY_* in protector.bpf.c).
const (
	configKeyICMPLimit   uint32 = 0
	configKeyUDPLimit    uint32 = 2
	configKeyBadFlagsOff uint32 = 12
	// CONFIG_KEY_ICMP6_ERR_LIMIT in protector.bpf.c: ICMPv6 error messages
	// (types 1-4) get their own, higher limit because path and PMTU errors
	// are legitimate bursts.
	configKeyICMP6ErrLimit uint32 = 16
)

// Default per-source rate limits, mirroring DEFAULT_*_LIMIT in
// protector.bpf.c.
const (
	DefaultICMPSourcePPS uint32 = 100
	DefaultUDPSourcePPS  uint32 = 2500
	// DEFAULT_ICMP6_ERR_LIMIT in protector.bpf.c.
	DefaultICMP6ErrorSourcePPS uint32 = 1000
)

// SetICMPSourcePPS sets the ICMP/ICMPv6 packets per second one source may
// send. 0 is rejected: the kernel would read it as the default.
func (m *Maps) SetICMPSourcePPS(pps uint32) error {
	return m.putSourceLimit(configKeyICMPLimit, pps)
}

// SetUDPSourcePPS is SetICMPSourcePPS for UDP.
func (m *Maps) SetUDPSourcePPS(pps uint32) error {
	return m.putSourceLimit(configKeyUDPLimit, pps)
}

// SetICMP6ErrorSourcePPS sets the per-source limit for ICMPv6 error messages
// (types 1-4). Errors share the ICMP limit's rate map, so a source flooding
// both is stopped by whichever limit it crosses first.
func (m *Maps) SetICMP6ErrorSourcePPS(pps uint32) error {
	return m.putSourceLimit(configKeyICMP6ErrLimit, pps)
}

func (m *Maps) putSourceLimit(key, pps uint32) error {
	if pps == 0 {
		return errors.New("per-source rate limit must be above 0")
	}
	if m.ConfigMap == nil {
		return errors.New("config_map not loaded")
	}
	return m.ConfigMap.Put(key, pps)
}

// SetBadFlagsCheck turns the SYN+FIN / Xmas / NULL TCP flag check on or off.
func (m *Maps) SetBadFlagsCheck(enabled bool) error {
	if m.ConfigMap == nil {
		return errors.New("config_map not loaded")
	}
	var off uint32
	if !enabled {
		off = 1
	}
	return m.ConfigMap.Put(configKeyBadFlagsOff, off)
}

// MaxSample bounds the scrub sampling rates: beyond it a source or bucket
// needs hundreds of thousands of packets to show up at all.
const MaxSample = 1024

// sampleMask turns "one in n" into the mask XDP tests a random number with.
func sampleMask(n uint32) (uint32, error) {
	if n == 0 {
		return 0, nil
	}
	if n&(n-1) != 0 || n > MaxSample {
		return 0, fmt.Errorf("sampling rate must be a power of two from 1 to %d, got %d", MaxSample, n)
	}
	return n - 1, nil
}

// ValidateSample checks a "one in n" sampling rate; 0 means every packet.
func ValidateSample(n uint32) error {
	_, err := sampleMask(n)
	return err
}

// MaxHandshakeMinSYNs keeps the SYNs a source can send unnoticed well below
// any useful flood threshold.
const MaxHandshakeMinSYNs = 1000

// ValidateHandshakeMinSYNs checks LoaderConfig.HandshakeMinSYNs.
func ValidateHandshakeMinSYNs(n uint32) error {
	if n > MaxHandshakeMinSYNs {
		return fmt.Errorf("must be at most %d, got %d", MaxHandshakeMinSYNs, n)
	}
	return nil
}

// handshakeGate returns scrub_hs_gate and scrub_hs_gate_windows. The gate only
// counts sampled SYNs, so its limit shrinks with the sampling rate.
func handshakeGate(minSYNs, sample uint32, maxAge time.Duration) (limit, windows uint32) {
	if minSYNs == 0 {
		return 0, 0
	}
	// Marks are up to a window older than the last handshake inserted under
	// them. The rest is for a collector that polls late; the 15 bits of a mark
	// cannot tell ages beyond 0x7FFF, where every marked slot is looked up.
	const spare = 16
	return max(minSYNs/max(sample, 1), 1), uint32(min(uint64(max(maxAge, 0))>>rateGateWindowShift+1+spare, 0x7FFF))
}

// rateGateWindowShift mirrors rate_gate_window in protector.bpf.c.
const rateGateWindowShift = 30
