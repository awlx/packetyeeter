package collector

import (
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"PacketYeeter/pkg/collector/ebpf"
	"PacketYeeter/pkg/collector/hwdrop"
	"PacketYeeter/pkg/metrics"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

// Defaults of the scrub-only flags, so host mode can warn when they are set.
const (
	DefaultReadyzDrain = 5 * time.Second
	// 0: the data plane keeps filtering without the analyzer, so losing the
	// stream only marks the node degraded (metrics, /readyz body).
	DefaultReadyzAnalyzerGrace = 0
	DefaultScrubSlowPathPPS    = 100000
	DefaultSynCookieSynPPS     = 10000
	DefaultSynCookieTTL        = 10 * time.Minute
)

func (c *Collector) synCookiesEnabled() bool {
	return c.Config.Mode == ebpf.ModeScrub && c.Config.SynCookies != "" && c.Config.SynCookies != ebpf.SynCookiesOff
}

// sourceVerified reports whether ip answered this node's SYN cookie before
// the traffic seen since sinceNS (kernel monotonic). A scrub node sees no
// replies, so nothing else tells it that a source address is real. Anything
// that keeps it from finding out counts as not verified. Only the map poller
// may call it (warnMapWalk).
func (c *Collector) sourceVerified(ip net.IP, sinceNS uint64) bool {
	if !c.synCookiesEnabled() || c.Maps == nil {
		return false
	}
	ok, err := c.Maps.SourceVerified(ip, sinceNS)
	if err != nil {
		c.warnMapWalk("Failed to check whether a source answered a SYN cookie; reporting it as unverified", err)
	}
	return ok
}

// reportBudget bounds the sources one poll reports for one kind of evidence
// and address family. Sources that answered a SYN cookie have a share of their
// own, so made-up ones, which the analyzer never blocks and which therefore
// keep coming, cannot crowd them out.
type reportBudget struct {
	proven, unproven int
	checks           int // sources to look up before giving up on this poll
}

const reportChecksPerSource = 16

func (c *Collector) newReportBudget(sources int) *reportBudget {
	b := &reportBudget{unproven: sources, checks: math.MaxInt}
	if c.synCookiesEnabled() {
		b.proven = sources
		b.checks = sources * reportChecksPerSource
	}
	return b
}

func (b *reportBudget) spent() bool {
	return b.checks <= 0 || (b.proven <= 0 && b.unproven <= 0)
}

// admit says whether ip may still be reported in this poll, and whether it
// was verified when the traffic since sinceNS was seen.
func (b *reportBudget) admit(c *Collector, ip net.IP, sinceNS uint64) (verified, ok bool) {
	if b.spent() {
		return false, false
	}
	b.checks--
	share := &b.unproven
	if verified = c.sourceVerified(ip, sinceNS); verified {
		share = &b.proven
	}
	if *share <= 0 {
		return verified, false
	}
	*share--
	return verified, true
}

func (c *Collector) synCookieConfig() ebpf.SynCookieConfig {
	return ebpf.SynCookieConfig{
		Mode:        c.Config.SynCookies,
		Style:       c.Config.SynCookieStyle,
		SynPPS:      c.Config.SynCookieSynPPS,
		TTL:         c.Config.SynCookieTTL,
		MaxPPS:      c.Config.SynCookieMaxPPS,
		TotalSynPPS: c.Config.SynCookieTotalSynPPS,
	}
}

// validateModeConfig rejects flag combinations that would otherwise be
// silently ignored. Settings that are harmless but unused yield warnings.
func validateModeConfig(cfg Config) (warnings []string, err error) {
	if cfg.Mode != ebpf.ModeScrub {
		switch {
		case cfg.InsideInterface != "":
			return nil, errors.New("-inside-if is only valid with -mode scrub")
		case cfg.AllowGeneric:
			return nil, errors.New("-allow-generic is only valid with -mode scrub")
		case cfg.SynCookies != "" && cfg.SynCookies != ebpf.SynCookiesOff:
			return nil, errors.New("-scrub-syn-cookies is only valid with -mode scrub")
		case cfg.ScrubConnections != 0:
			return nil, errors.New("-scrub-connections is only valid with -mode scrub")
		}
		if cfg.ReadyzDrain != 0 && cfg.ReadyzDrain != DefaultReadyzDrain {
			warnings = append(warnings, "-readyz-drain has no effect in host mode")
		}
		if cfg.ReadyzAnalyzerGrace != 0 && cfg.ReadyzAnalyzerGrace != DefaultReadyzAnalyzerGrace {
			warnings = append(warnings, "-readyz-analyzer-grace has no effect in host mode")
		}
		if cfg.ScrubSlowPathPPS != 0 && cfg.ScrubSlowPathPPS != DefaultScrubSlowPathPPS {
			warnings = append(warnings, "-scrub-slow-path-pps has no effect in host mode")
		}
		if cfg.FingerprintInterval != 0 && cfg.FingerprintInterval != DefaultFingerprintInterval {
			warnings = append(warnings, "-fingerprint-interval has no effect in host mode")
		}
		if cfg.FingerprintTop != 0 && cfg.FingerprintTop != DefaultFingerprintTop {
			warnings = append(warnings, "-fingerprint-top has no effect in host mode")
		}
		if cfg.SynCookieStyle != "" && cfg.SynCookieStyle != ebpf.SynCookieStyleOOS {
			warnings = append(warnings, "-scrub-syn-cookie-style has no effect in host mode")
		}
		if cfg.SynCookieSynPPS != 0 && cfg.SynCookieSynPPS != DefaultSynCookieSynPPS {
			warnings = append(warnings, "-scrub-syn-cookie-syn-pps has no effect in host mode")
		}
		if cfg.SynCookieTotalSynPPS != 0 {
			warnings = append(warnings, "-scrub-syn-cookie-total-syn-pps has no effect in host mode")
		}
		if cfg.SynCookieMaxPPS != 0 {
			warnings = append(warnings, "-scrub-syn-cookie-max-pps has no effect in host mode")
		}
		if cfg.SynCookieTTL != 0 && cfg.SynCookieTTL != DefaultSynCookieTTL {
			warnings = append(warnings, "-scrub-syn-cookie-ttl has no effect in host mode")
		}
		if cfg.ScrubHandshakeLRU != "" && cfg.ScrubHandshakeLRU != ebpf.HandshakeLRUAuto {
			warnings = append(warnings, "-scrub-handshake-lru has no effect in host mode")
		}
		if cfg.ScrubHandshakeSample > 1 {
			warnings = append(warnings, "-scrub-handshake-sample has no effect in host mode")
		}
		if cfg.FingerprintSample > 1 {
			warnings = append(warnings, "-fingerprint-sample has no effect in host mode")
		}
		if cfg.FingerprintDropSample > 1 {
			warnings = append(warnings, "-fingerprint-drop-sample has no effect in host mode")
		}
		if cfg.ScrubHandshakeMinSYNs != 0 {
			warnings = append(warnings, "-scrub-handshake-min-syns has no effect in host mode")
		}
		if cfg.FingerprintExactTotals {
			warnings = append(warnings, "-fingerprint-exact-totals has no effect in host mode")
		}
		if cfg.ScrubConnectionCountSample > 1 {
			warnings = append(warnings, "-scrub-connection-count-sample has no effect in host mode")
		}
		if cfg.ScrubRouteCache {
			warnings = append(warnings, "-scrub-route-cache has no effect in host mode")
		}
		if cfg.ScrubHWPredrop {
			warnings = append(warnings, "-scrub-hw-predrop has no effect in host mode")
		}
		if cfg.ScrubHWPredropMinPPS != 0 {
			warnings = append(warnings, "-scrub-hw-predrop-min-pps has no effect in host mode")
		}
		return warnings, nil
	}
	if cfg.ScrubConnectionCountSample > 1 && cfg.ScrubConnections == 0 {
		warnings = append(warnings, "-scrub-connection-count-sample has no effect without -scrub-connections")
	}
	return warnings, validateScrubConfig(cfg)
}

func validateScrubConfig(cfg Config) error {
	switch {
	case cfg.InsideInterface == "":
		return errors.New("scrub mode requires -inside-if")
	case cfg.InsideInterface == cfg.Interface:
		return errors.New("-inside-if must differ from -i (the outside port)")
	case cfg.XDPMode == ebpf.XDPModeGeneric && !cfg.AllowGeneric:
		return errors.New("-xdp-mode generic in scrub mode requires -allow-generic")
	case cfg.EgressAccounting:
		return errors.New("-egress-accounting is not available in scrub mode (no TC programs)")
	case cfg.ReadyzAnalyzerGrace < 0:
		return fmt.Errorf("-readyz-analyzer-grace must be 0 (analyzer not required) or positive, got %s", cfg.ReadyzAnalyzerGrace)
	case cfg.FingerprintInterval < 0 || (cfg.FingerprintInterval > 0 && cfg.FingerprintInterval < time.Second):
		return fmt.Errorf("-fingerprint-interval must be 0 (off) or at least 1s, got %s", cfg.FingerprintInterval)
	case cfg.FingerprintInterval > 0 && cfg.FingerprintTop < 1:
		return fmt.Errorf("-fingerprint-top must be at least 1, got %d", cfg.FingerprintTop)
	case cfg.ScrubConnections != 0 &&
		(cfg.ScrubConnections < ebpf.MinScrubConnections || cfg.ScrubConnections > ebpf.MaxScrubConnections):
		return fmt.Errorf("-scrub-connections must be 0 (off) or between %d and %d, got %d",
			ebpf.MinScrubConnections, ebpf.MaxScrubConnections, cfg.ScrubConnections)
	case cfg.ScrubConnections != 0 && cfg.ScrubConnectionFloodPPS > ebpf.MaxConnectionFloodPPS:
		return fmt.Errorf("-scrub-connection-flood-pps must be at most %d, got %d",
			ebpf.MaxConnectionFloodPPS, cfg.ScrubConnectionFloodPPS)
	case cfg.SynCookies == ebpf.SynCookiesAuto && cfg.SynCookieSynPPS == 0:
		return errors.New("-scrub-syn-cookies auto needs -scrub-syn-cookie-syn-pps above 0")
	case cfg.SynCookies != "" && cfg.SynCookies != ebpf.SynCookiesOff &&
		(cfg.SynCookieTTL < time.Second || cfg.SynCookieTTL/time.Second > math.MaxUint32):
		return fmt.Errorf("-scrub-syn-cookie-ttl must be between 1s and %ds, got %s", uint32(math.MaxUint32), cfg.SynCookieTTL)
	}
	if _, err := ebpf.ParseHandshakeLRU(string(cfg.ScrubHandshakeLRU)); err != nil {
		return err
	}
	if err := ebpf.ValidateSample(cfg.ScrubHandshakeSample); err != nil {
		return fmt.Errorf("-scrub-handshake-sample: %w", err)
	}
	if err := ebpf.ValidateSample(cfg.FingerprintSample); err != nil {
		return fmt.Errorf("-fingerprint-sample: %w", err)
	}
	if err := ebpf.ValidateSample(cfg.FingerprintDropSample); err != nil {
		return fmt.Errorf("-fingerprint-drop-sample: %w", err)
	}
	if err := ebpf.ValidateSample(cfg.ScrubConnectionCountSample); err != nil {
		return fmt.Errorf("-scrub-connection-count-sample: %w", err)
	}
	if err := ebpf.ValidateHandshakeMinSYNs(cfg.ScrubHandshakeMinSYNs); err != nil {
		return fmt.Errorf("-scrub-handshake-min-syns: %w", err)
	}
	return nil
}

type sysctlReader func(name string) (string, error)

func procSysctl(name string) (string, error) {
	b, err := os.ReadFile("/proc/sys/" + name)
	return strings.TrimSpace(string(b)), err
}

func readSysctlInt(read sysctlReader, name string) (int, error) {
	v, err := read(name)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(v)
}

// checkForwarding requires kernel forwarding because the slow path and the
// fail-open behaviour (collector stopped or crashed) both rely on the kernel
// forwarding redirected traffic. bpf_fib_lookup checks the ingress (outside)
// port's setting, the kernel's IPv6 forwarding path the global one.
//
// procfs keeps dots in interface names (conf/eth0.100); only sysctl(8) key
// notation rewrites them to slashes.
func checkForwarding(read sysctlReader, outside string, ipv6 bool) error {
	names := []string{"net/ipv4/ip_forward", "net/ipv4/conf/" + outside + "/forwarding"}
	if ipv6 {
		names = append(names, "net/ipv6/conf/all/forwarding", "net/ipv6/conf/"+outside+"/forwarding")
	}
	for _, name := range names {
		v, err := readSysctlInt(read, name)
		if err != nil {
			return fmt.Errorf("read %s: %w", name, err)
		}
		if v != 1 {
			return fmt.Errorf("/proc/sys/%s must be 1, is %d", name, v)
		}
	}
	return nil
}

// checkScrubSysctls also rejects strict reverse-path filtering on the outside
// port: attack sources are spoofed, so it would drop slow-path packets.
func checkScrubSysctls(read sysctlReader, outside string, ipv6 bool) error {
	if err := checkForwarding(read, outside, ipv6); err != nil {
		return err
	}
	all, err := readSysctlInt(read, "net/ipv4/conf/all/rp_filter")
	if err != nil {
		return fmt.Errorf("read rp_filter: %w", err)
	}
	port, err := readSysctlInt(read, "net/ipv4/conf/"+outside+"/rp_filter")
	if err != nil {
		return fmt.Errorf("read rp_filter for %s: %w", outside, err)
	}
	// The kernel applies the larger of the two values.
	if max(all, port) == 1 {
		return fmt.Errorf("strict rp_filter on %s: set /proc/sys/net/ipv4/conf/{all,%s}/rp_filter to 0 or 2", outside, outside)
	}
	return nil
}

// ipv6Env abstracts the interface and route lookups needIPv6Forwarding uses.
type ipv6Env struct {
	addrs func(iface string) ([]net.IP, error)
	// routeDsts lists the destinations of the IPv6 routes leaving through
	// iface; nil stands for a default route.
	routeDsts func(iface string) ([]*net.IPNet, error)
}

var systemIPv6Env = ipv6Env{addrs: interfaceIPs, routeDsts: ipv6RouteDsts}

func interfaceIPs(name string) ([]net.IP, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return nil, err
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			ips = append(ips, ipn.IP)
		}
	}
	return ips, nil
}

// needIPv6Forwarding decides whether IPv6 forwarding is required: whenever the
// node can route IPv6 out of the inside port (link-local next hops leave no
// global address on either port) or has a global IPv6 address on either port.
// Without forwarding, bpf_fib_lookup returns NOT_FWDED and the kernel drops
// the transit traffic. Turning it on unconditionally would stop SLAAC on
// management interfaces of IPv4-only nodes.
func needIPv6Forwarding(env ipv6Env, outside, inside string) (bool, error) {
	for _, name := range []string{outside, inside} {
		ips, err := env.addrs(name)
		if err != nil {
			return false, fmt.Errorf("list addresses of %s: %w", name, err)
		}
		for _, ip := range ips {
			if ip.To4() == nil && ip.IsGlobalUnicast() {
				return true, nil
			}
		}
	}
	dsts, err := env.routeDsts(inside)
	if err != nil {
		return false, fmt.Errorf("list IPv6 routes via %s: %w", inside, err)
	}
	for _, dst := range dsts {
		if dst == nil || dst.IP.IsUnspecified() {
			return true, nil
		}
		if !dst.IP.IsLinkLocalUnicast() && !dst.IP.IsMulticast() {
			return true, nil
		}
	}
	return false, nil
}

// checkForwardingSysctls only works out whether IPv6 forwarding is needed when
// it is off: /readyz and every scrape run this, and the route dump can be a
// full BGP table.
func (c *Collector) checkForwardingSysctls(check func(ipv6 bool) error) error {
	if check(true) == nil {
		return nil
	}
	ipv6, err := needIPv6Forwarding(systemIPv6Env, c.Config.Interface, c.Config.InsideInterface)
	if err != nil {
		return err
	}
	return check(ipv6)
}

func (c *Collector) preflightScrub() error {
	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		return fmt.Errorf("uname: %w", err)
	}
	if err := ebpf.CheckKernelRelease(unix.ByteSliceToString(uts.Release[:]), ebpf.ScrubMinKernel); err != nil {
		return err
	}
	return c.checkForwardingSysctls(func(ipv6 bool) error {
		return checkScrubSysctls(procSysctl, c.Config.Interface, ipv6)
	})
}

func checkInsidePort(name string, inTxPorts func(ifindex int) (bool, error)) error {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return err
	}
	if iface.Flags&net.FlagUp == 0 {
		return fmt.Errorf("%s is down", name)
	}
	if iface.Flags&net.FlagRunning == 0 {
		return fmt.Errorf("%s has no carrier", name)
	}
	ok, err := inTxPorts(iface.Index)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%s (ifindex %d) is not in tx_ports", name, iface.Index)
	}
	return nil
}

type readinessCheck struct {
	name  string
	check func() error
}

func (c *Collector) scrubReadinessChecks() []readinessCheck {
	checks := []readinessCheck{
		{"xdp_scrub", c.Loader.ScrubAttached},
		{"inside port", func() error { return checkInsidePort(c.Config.InsideInterface, c.Maps.HasTxPort) }},
		{"forwarding", func() error {
			return c.checkForwardingSysctls(func(ipv6 bool) error {
				return checkForwarding(procSysctl, c.Config.Interface, ipv6)
			})
		}},
	}
	if c.Config.ReadyzAnalyzerGrace > 0 {
		checks = append(checks, readinessCheck{"analyzer", c.analyzerReady.check})
	}
	return checks
}

// analyzerReadiness tracks the analyzer stream. Without it the node gets no
// new rules or blocks but keeps filtering with what it has, so by default it
// only reports the node degraded; -readyz-analyzer-grace opts into gating.
//
// A stream counts as up only once it has delivered and applied a rule set:
// the analyzer accepts a stream before it decides to keep it (it refuses
// collectors over -max-collectors right after) and sends the rules after
// the collector announces its role, so an open stream alone proves nothing.
type analyzerReadiness struct {
	grace time.Duration
	now   func() time.Time

	mu        sync.Mutex
	connected bool      // a stream is open, synced or not
	up        bool      // the open stream has applied a rule set
	everUp    bool      // some stream has applied a rule set since start-up
	downSince time.Time // start-up until the first synced stream
}

func newAnalyzerReadiness(grace time.Duration) *analyzerReadiness {
	return &analyzerReadiness{grace: grace, now: time.Now, downSince: time.Now()}
}

// status reports whether the stream is up and, if not, for how long it has
// been down (since start-up if no stream ever synced).
func (a *analyzerReadiness) status() (up bool, down time.Duration) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.up {
		return true, 0
	}
	return false, a.now().Sub(a.downSince)
}

// degraded is non-nil while the stream is down, whether or not readiness
// depends on it.
func (a *analyzerReadiness) degraded() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.up {
		return nil
	}
	return fmt.Errorf("analyzer %s", a.downReasonLocked())
}

func (a *analyzerReadiness) downReasonLocked() string {
	down := a.now().Sub(a.downSince).Truncate(time.Second)
	switch {
	case !a.everUp && a.connected:
		return fmt.Sprintf("stream connected, no rules received yet (%s)", down)
	case !a.everUp:
		return fmt.Sprintf("stream not connected yet (%s)", down)
	case a.connected:
		return fmt.Sprintf("stream down for %s (reconnected, no rules received yet)", down)
	}
	return fmt.Sprintf("stream down for %s", down)
}

// set records a stream opening (true) or ending (false). A new stream is not
// up until markSynced. Only the loss of a synced stream restarts the outage
// clock: attempts the analyzer refuses or drops before sending rules must
// not keep the node ready by resetting it on every redial.
func (a *analyzerReadiness) set(connected bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !connected && a.up {
		a.downSince = a.now()
	}
	a.connected = connected
	a.up = false
}

// markSynced records that the open stream delivered a rule set the node
// applied (an empty replacement set counts).
func (a *analyzerReadiness) markSynced() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.connected {
		return
	}
	a.up = true
	a.everUp = true
}

func (a *analyzerReadiness) check() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case a.up:
		return nil
	case !a.everUp:
		// No rules have been received since start-up.
		return errors.New(a.downReasonLocked())
	}
	if a.now().Sub(a.downSince) < a.grace {
		return nil
	}
	return errors.New(a.downReasonLocked())
}

func (c *Collector) scrubReady() error {
	if c.draining.Load() {
		return errors.New("draining for shutdown")
	}
	for _, rc := range c.readinessChecks {
		if err := rc.check(); err != nil {
			return fmt.Errorf("%s: %w", rc.name, err)
		}
	}
	return nil
}

// degraded may be nil. A degraded node still answers 200: the first line
// stays "ready" so status-code and body checks keep working.
func readyzHandler(ready, degraded func() error) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if err := ready(); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			fmt.Fprintf(w, "not ready: %v\n", err)
			return
		}
		fmt.Fprintln(w, "ready")
		if degraded != nil {
			if err := degraded(); err != nil {
				fmt.Fprintf(w, "degraded: %v\n", err)
			}
		}
	}
}

// syncLocalAddrs is polled rather than driven by netlink events: until a new
// address lands in local_addrs, the FIB lookup already hands its traffic to
// the kernel (counted as slow_path{reason="not_fwded"}); the map only limits
// it to the policy and blocklist checks.
func (c *Collector) syncLocalAddrs() error {
	ips, err := nodeIPs()
	if err != nil {
		return err
	}
	return c.Maps.SyncLocalAddrs(ips)
}

func nodeIPs() ([]net.IP, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, fmt.Errorf("list local addresses: %w", err)
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			ips = append(ips, ipn.IP)
		}
	}
	return ips, nil
}

// reportLocalAddrsSync logs a poll-time sync failure only when it changes, and
// once on recovery, so a persistent problem does not log on every poll.
func (c *Collector) reportLocalAddrsSync(err error) {
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	if msg == c.lastLocalAddrsErr {
		return
	}
	if err != nil {
		c.Logger.WithError(err).Warn("Failed to sync local_addrs")
	} else {
		c.Logger.Info("local_addrs sync recovered")
	}
	c.lastLocalAddrsErr = msg
}

// scrubVerdictDrop is the index of drop in ebpf.ScrubVerdictNames.
const scrubVerdictDrop = 1

// scrubMetrics reads the kernel counters at scrape time, so the exported
// counters are exact rather than sampled by a poll loop.
type scrubMetrics struct {
	stats       func() (ebpf.ScrubStats, error)
	ready       func() error
	analyzer    func() (up bool, down time.Duration) // nil: not exported
	ruleMatches func() (map[uint8]uint64, error)
	ruleCounts  func() (v4, v6 int)
	settings    func() (overridden, failed int)
	synCookies  func() (ebpf.SynCookieStats, error) // nil: SYN cookies off
	verified    func() (v4, v6 int, err error)
	connections func() (ebpf.ConnectionStats, error) // nil: connections not tracked
	hardware    hardwareCounts                       // nil: no drops in the network card
	logger      *logrus.Logger
}

func (s *scrubMetrics) Describe(ch chan<- *prometheus.Desc) {
	ch <- metrics.ScrubPacketsDesc
	ch <- metrics.ScrubBytesDesc
	ch <- metrics.ScrubSlowPathDesc
	ch <- metrics.ScrubTTLExpiredDesc
	ch <- metrics.ScrubSlowPathLimitedDesc
	ch <- metrics.ScrubReadyDesc
	ch <- metrics.ScrubAnalyzerStreamUpDesc
	ch <- metrics.ScrubAnalyzerStreamDownDesc
	ch <- metrics.ScrubRuleMatchesDesc
	ch <- metrics.ScrubRulesActiveDesc
	ch <- metrics.ScrubSettingsOverriddenDesc
	ch <- metrics.ScrubSettingsFailedDesc
	ch <- metrics.ScrubSynCookieDesc
	ch <- metrics.ScrubSynCookieVerifiedDesc
	ch <- metrics.ScrubConnectionPacketsDesc
	describeHardware(ch)
}

func (s *scrubMetrics) Collect(ch chan<- prometheus.Metric) {
	ready := 0.0
	if s.ready() == nil {
		ready = 1
	}
	ch <- prometheus.MustNewConstMetric(metrics.ScrubReadyDesc, prometheus.GaugeValue, ready)
	if s.analyzer != nil {
		up, down := s.analyzer()
		v := 0.0
		if up {
			v = 1
		}
		ch <- prometheus.MustNewConstMetric(metrics.ScrubAnalyzerStreamUpDesc, prometheus.GaugeValue, v)
		ch <- prometheus.MustNewConstMetric(metrics.ScrubAnalyzerStreamDownDesc, prometheus.GaugeValue, down.Seconds())
	}

	if s.ruleCounts != nil {
		v4, v6 := s.ruleCounts()
		ch <- prometheus.MustNewConstMetric(metrics.ScrubRulesActiveDesc, prometheus.GaugeValue, float64(v4), "ipv4")
		ch <- prometheus.MustNewConstMetric(metrics.ScrubRulesActiveDesc, prometheus.GaugeValue, float64(v6), "ipv6")
	}
	if s.settings != nil {
		overridden, failed := s.settings()
		ch <- prometheus.MustNewConstMetric(metrics.ScrubSettingsOverriddenDesc, prometheus.GaugeValue, float64(overridden))
		ch <- prometheus.MustNewConstMetric(metrics.ScrubSettingsFailedDesc, prometheus.GaugeValue, float64(failed))
	}
	// What the card dropped is missing from the kernel's counters.
	var hw [2]hwdrop.Counts
	if s.hardware != nil {
		hw = s.hardware.Totals()
		collectHardware(ch, hw, s.hardware.Status())
	}
	if s.ruleMatches != nil {
		if matches, err := s.ruleMatches(); err != nil {
			s.logger.WithError(err).Warn("Failed to read rule match counters")
		} else {
			matches[ebpf.RuleActionDrop] += hw[0].Packets + hw[1].Packets
			for action, name := range ebpf.RuleActionNames {
				ch <- prometheus.MustNewConstMetric(metrics.ScrubRuleMatchesDesc, prometheus.CounterValue, float64(matches[action]), name)
			}
		}
	}

	s.collectSynCookies(ch)
	s.collectConnections(ch)

	st, err := s.stats()
	if err != nil {
		s.logger.WithError(err).Warn("Failed to read scrub counters")
		return
	}
	for f, n := range hw {
		drop := &st.Verdicts[scrubVerdictDrop][f]
		drop.Packets += n.Packets
		drop.Bytes += n.FrameBytes // xdp_scrub's scrub_count adds up whole frames too
	}
	for v, verdict := range ebpf.ScrubVerdictNames {
		for f, family := range ebpf.ScrubFamilyNames {
			c := st.Verdicts[v][f]
			ch <- prometheus.MustNewConstMetric(metrics.ScrubPacketsDesc, prometheus.CounterValue, float64(c.Packets), verdict, family)
			ch <- prometheus.MustNewConstMetric(metrics.ScrubBytesDesc, prometheus.CounterValue, float64(c.Bytes), verdict, family)
		}
	}
	for r, reason := range ebpf.ScrubSlowReasonNames {
		ch <- prometheus.MustNewConstMetric(metrics.ScrubSlowPathDesc, prometheus.CounterValue, float64(st.SlowPath[r]), reason)
	}
	ch <- prometheus.MustNewConstMetric(metrics.ScrubTTLExpiredDesc, prometheus.CounterValue, float64(st.SlowPath[ebpf.ScrubSlowTTL]))
	ch <- prometheus.MustNewConstMetric(metrics.ScrubSlowPathLimitedDesc, prometheus.CounterValue, float64(st.SlowLimited))
}

func (s *scrubMetrics) collectConnections(ch chan<- prometheus.Metric) {
	if s.connections == nil {
		return
	}
	st, err := s.connections()
	if err != nil {
		s.logger.WithError(err).Warn("Failed to read connection counters")
		return
	}
	for f := range st {
		for ev, event := range ebpf.ConnectionEventNames {
			ch <- prometheus.MustNewConstMetric(metrics.ScrubConnectionPacketsDesc, prometheus.CounterValue, float64(st[f][ev]), ebpf.ScrubFamilyNames[f], event)
		}
	}
}

func (s *scrubMetrics) collectSynCookies(ch chan<- prometheus.Metric) {
	if s.synCookies == nil {
		return
	}
	if st, err := s.synCookies(); err != nil {
		s.logger.WithError(err).Warn("Failed to read SYN cookie counters")
	} else {
		for f, family := range ebpf.ScrubFamilyNames[:len(st)] {
			for ev, event := range ebpf.SynCookieEventNames {
				ch <- prometheus.MustNewConstMetric(metrics.ScrubSynCookieDesc, prometheus.CounterValue, float64(st[f][ev]), family, event)
			}
		}
	}
	if v4, v6, err := s.verified(); err != nil {
		s.logger.WithError(err).Warn("Failed to count verified sources")
	} else {
		ch <- prometheus.MustNewConstMetric(metrics.ScrubSynCookieVerifiedDesc, prometheus.GaugeValue, float64(v4), "ipv4")
		ch <- prometheus.MustNewConstMetric(metrics.ScrubSynCookieVerifiedDesc, prometheus.GaugeValue, float64(v6), "ipv6")
	}
}
