package collector

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	apiv1 "PacketYeeter/api/proto/v1"
	"PacketYeeter/pkg/collector/ebpf"
	"PacketYeeter/pkg/collector/haproxy/spoe"
	"PacketYeeter/pkg/collector/hwdrop"
	"PacketYeeter/pkg/geoip"
	"PacketYeeter/pkg/grpctls"
	"PacketYeeter/pkg/metrics"
	"PacketYeeter/pkg/nic"
	"PacketYeeter/pkg/scrubrules"

	"github.com/cilium/ebpf/perf"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/peer"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Config holds collector configuration
type Config struct {
	Interface       string
	AnalyzerAddr    string
	AnalyzerTLS     grpctls.ClientConfig // zero value is plaintext
	MetricsAddr     string
	SPOEAddr        string // e.g., ":9876"
	SocketPath      string
	GeoIPASNPath    string
	AllowlistCIDRs  string // Comma-separated CIDRs
	PolicyRules     string // Comma-separated CIDR=action rules (action = block|monitor)
	BlockDuration   time.Duration
	PollInterval    time.Duration // How often to poll eBPF maps and send to analyzer
	SignalQueueSize int           // Collector signal queue size (default 10000)
	DryRun          bool          // If true, the collector's own kernel-space detections (bad flags, SYN flood, ICMP/UDP rate limits) log/count but never drop traffic

	// EgressAccounting enables the eBPF TC egress per-client byte counters that
	// feed the analyzer's sustained-download detection. Off by default: it adds
	// a map lookup and an atomic add per egress packet, and the detection it
	// feeds is only meaningful for workloads that serve bulk downloads.
	EgressAccounting bool
	// EgressMinBytes is the smallest per-poll byte delta that produces a
	// signal. It exists to keep ordinary browsing traffic off the signal
	// queue; sustained transfers clear it easily.
	EgressMinBytes uint64

	// UDPFragMode controls fragmented UDP / IPv6 fragment handling in XDP.
	// Use ebpf.UDPFragModeRate (default) or ebpf.UDPFragModeDrop.
	UDPFragMode uint32

	Mode            ebpf.Mode // zero value is host mode
	InsideInterface string    // scrub mode: forwarding target; Interface is the outside port
	XDPMode         ebpf.XDPMode
	AllowGeneric    bool
	// ReadyzDrain is how long a scrub node reports not-ready before detaching
	// on shutdown, so the controller can move traffic away first.
	ReadyzDrain time.Duration
	// ReadyzAnalyzerGrace, when > 0, makes /readyz require the analyzer
	// stream, tolerating a break this long. 0 (default) only reports the
	// node degraded.
	ReadyzAnalyzerGrace time.Duration

	// HandshakeTimeout is how long a SYN may go without the client's ACK
	// before it is reported as an incomplete handshake. 0 means
	// DefaultHandshakeTimeout.
	HandshakeTimeout time.Duration
	// ScrubSlowPathPPS caps the packets per second xdp_scrub hands to the
	// kernel, across all CPUs (0 = unlimited).
	ScrubSlowPathPPS uint32
	// FingerprintInterval is how often scrub fingerprints are read and sent
	// (0 = off: XDP does not count them).
	FingerprintInterval time.Duration
	// FingerprintTop is how many buckets per destination are sent.
	FingerprintTop int

	// SynCookies makes xdp_scrub answer SYNs from unverified sources with a
	// SYN cookie instead of forwarding them (zero value: off).
	SynCookies           ebpf.SynCookieMode
	SynCookieStyle       ebpf.SynCookieStyle
	SynCookieSynPPS      uint32        // auto mode: per-destination SYNs/s that start challenges
	SynCookieTTL         time.Duration // how long a source stays verified
	SynCookieTotalSynPPS uint32        // auto mode: SYNs/s to all quiet destinations together that challenge all, 0 = off
	SynCookieMaxPPS      uint32        // challenges per second across all CPUs, 0 = unlimited

	// ScrubHandshakeLRU picks per-CPU or common LRU lists for the scrub
	// handshake maps (zero value: auto).
	ScrubHandshakeLRU ebpf.HandshakeLRU

	// ScrubConnections is how many TCP connections per family the node keeps,
	// so that rules can drop packets of no known connection (0 = off).
	ScrubConnections uint32

	// ScrubConnectionFloodPPS is the largest flood, in packets per second,
	// during which connections that were already open are still learned.
	ScrubConnectionFloodPPS uint32

	// ScrubConnectionCountSample makes COUNT_UNESTABLISHED rules judge one in
	// that many packets, unless a DROP_UNESTABLISHED rule is for the same
	// destination; counts are scaled back up. A power of two; 0 or 1 is all.
	ScrubConnectionCountSample uint32

	// ScrubHandshakeSample and FingerprintSample make xdp_scrub track one in
	// that many handshakes and count one in that many packets in the
	// fingerprints; reports are scaled back up. Powers of two; 0 or 1 is all.
	ScrubHandshakeSample uint32
	FingerprintSample    uint32
	// FingerprintDropSample is FingerprintSample for dropped packets; the
	// higher of the two applies to them.
	FingerprintDropSample uint32
	// ScrubHandshakeMinSYNs is up to how many SYNs per second a source counts
	// as quiet. Only one in 16 handshakes of quiet sources is tracked, and not
	// scaled up. 0 tracks all.
	ScrubHandshakeMinSYNs uint32
	// FingerprintExactTotals counts packets that find the fingerprint map
	// full with less detail, so that the totals per destination stay right.
	FingerprintExactTotals bool
	// ScrubRouteCache lets xdp_scrub reuse a destination's route for up to
	// 67 ms instead of looking it up for every packet.
	ScrubRouteCache bool
	// ScrubHWPredrop also drops the packets of DROP rules in the network card,
	// for rules that drop at least ScrubHWPredropMinPPS (0: all it can match).
	ScrubHWPredrop       bool
	ScrubHWPredropMinPPS uint64
}

// Collector is a thin relay layer that:
// 1. Loads eBPF programs and exposes maps
// 2. Streams raw events to the analyzer
// 3. Handles SPOE requests by forwarding to analyzer
// 4. Executes block/unblock commands from analyzer
type prevRate struct {
	lastTime uint64
	count    uint64
}

type Collector struct {
	Config Config

	// Components
	Loader *ebpf.Loader
	Maps   *ebpf.Maps
	GeoIP  *geoip.Provider
	Logger *logrus.Logger
	// allowedNetsMu guards allowedNets: executeCommand mutates it on the
	// command-stream goroutine while checkAllowlist reads it from the map
	// polling, perf-event, and SPOE goroutines.
	allowedNetsMu  sync.RWMutex
	allowedNets    []*net.IPNet
	policyRules    []ebpf.PolicyRule
	perfReader     *perf.Reader
	incidentReader *perf.Reader

	// gRPC connection to analyzer
	analyzerCreds  credentials.TransportCredentials
	analyzerConn   *grpc.ClientConn
	analyzerClient apiv1.AnalyzerServiceClient
	signalStream   apiv1.AnalyzerService_StreamSignalsClient
	connected      atomic.Bool
	reconnectCh    chan struct{}

	// Signal queue (ring buffer)
	signalQueue chan *apiv1.Signal
	ruleReports chan *apiv1.Signal // see ruleReportQueue

	dropLogMu    sync.Mutex
	dropLogLast  time.Time
	dropLogCount int

	// Previous rates to compute pps across windows (monotonic timestamps)
	prevICMPRates   map[uint32]prevRate
	prevUDPRates    map[uint32]prevRate
	prevICMPRatesV6 map[[16]byte]prevRate
	prevUDPRatesV6  map[[16]byte]prevRate
	// Newest kernel timestamp seen in any rate map. The prev* maps above only
	// hold flooding sources, so pruneStaleState cannot derive "now" from them
	// alone.
	rateClock uint64

	mapWalker ebpf.MapWalker
	// Per-message rate limit for map walk failures; pollMaps goroutine only.
	walkErrLogged map[string]walkErrLog

	// Last-alerted timestamps for bad TCP flag scans, so repeated polls
	// don't re-emit a signal for the same kernel-observed event.
	prevBadFlagsSeen   map[uint32]uint64
	prevBadFlagsSeenV6 map[[16]byte]uint64

	// Last cumulative egress byte counters, so each poll reports only what the
	// client moved during that poll rather than the counter's whole history.
	prevEgressBytes   map[uint32]prevEgress
	prevEgressBytesV6 map[[16]byte]prevEgress
	lastEgressPoll    time.Time
	now               func() time.Time

	// SYN timestamp cache for eBPF <-> SPOE correlation
	synCache        sync.Map // netip.Addr -> time.Time
	synCacheTTL     time.Duration
	synCacheEnabled bool

	incidentLog incidentLog

	// SPOE agent
	spoeAgent *spoe.CollectorAgent

	// Metrics server
	metricsServer *http.Server

	// Management API
	managementListener net.Listener

	draining atomic.Bool
	rules    *ruleEngine     // scrub mode only
	settings *settingsEngine // scrub mode only
	// lastRuleError is why the last rule set was rejected, empty once one
	// applied. Only the command goroutine touches it.
	lastRuleError string
	// ruleReportMu serialises reportRuleCounters and guards ruleCountersSent:
	// the last report had rules.
	ruleReportMu     sync.Mutex
	ruleCountersSent bool
	// tuneProblems are the TUNE options of the installed rules that this node
	// could not follow; same goroutine.
	tuneProblems    []string
	hw              *hwdrop.Manager // nil without -scrub-hw-predrop
	fingerprints    *fingerprinter  // scrub mode with -fingerprint-interval only
	collectorID     string
	readinessChecks []readinessCheck
	analyzerReady   *analyzerReadiness
	// lastLocalAddrsErr is only touched by pollMaps.
	lastLocalAddrsErr string

	// Lifecycle
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	mu     sync.Mutex
}

// New creates a new Collector
func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func New(cfg Config, logger *logrus.Logger) (*Collector, error) {
	if cfg.HandshakeTimeout < 0 {
		return nil, fmt.Errorf("-handshake-timeout must not be negative, got %s", cfg.HandshakeTimeout)
	}
	warnings, err := validateModeConfig(cfg)
	if err != nil {
		return nil, err
	}
	analyzerCreds, err := grpctls.NewClientCredentials(cfg.AnalyzerTLS, logger)
	if err != nil {
		return nil, fmt.Errorf("analyzer TLS: %w", err)
	}
	for _, w := range warnings {
		logger.Warn(w)
	}
	c := &Collector{
		Config:             cfg,
		Logger:             logger,
		analyzerCreds:      analyzerCreds,
		reconnectCh:        make(chan struct{}, 1),
		analyzerReady:      newAnalyzerReadiness(cfg.ReadyzAnalyzerGrace),
		signalQueue:        make(chan *apiv1.Signal, max(cfg.SignalQueueSize, 10000)), // Ring buffer default 10k
		ruleReports:        make(chan *apiv1.Signal, ruleReportQueue),
		synCacheTTL:        60 * time.Second, // TTL for SYN timestamp cache
		synCacheEnabled:    cfg.Mode != ebpf.ModeScrub,
		prevICMPRates:      make(map[uint32]prevRate),
		prevUDPRates:       make(map[uint32]prevRate),
		prevICMPRatesV6:    make(map[[16]byte]prevRate),
		prevUDPRatesV6:     make(map[[16]byte]prevRate),
		prevBadFlagsSeen:   make(map[uint32]uint64),
		prevBadFlagsSeenV6: make(map[[16]byte]uint64),
		prevEgressBytes:    make(map[uint32]prevEgress),
		prevEgressBytesV6:  make(map[[16]byte]prevEgress),
		now:                time.Now,
	}
	c.mapWalker.Logger = logger

	// Load GeoIP database
	if cfg.GeoIPASNPath != "" {
		geoIPProvider, err := geoip.New(cfg.GeoIPASNPath, "")
		if err != nil {
			logger.WithError(err).Warn("Failed to load GeoIP database")
		} else {
			c.GeoIP = geoIPProvider
		}
	}

	// Parse allowlist CIDRs
	if cfg.AllowlistCIDRs != "" {
		c.allowedNets = parseAllowlist(cfg.AllowlistCIDRs, logger)
		logger.WithField("count", len(c.allowedNets)).Info("Loaded allowlist CIDRs")
	}

	// Parse per-CIDR policy engine rules
	if cfg.PolicyRules != "" {
		rules, err := parsePolicyRules(cfg.PolicyRules)
		if err != nil {
			logger.WithError(err).Warn("Failed to parse -policy rules; ignoring invalid entries")
		}
		c.policyRules = rules
		logger.WithField("count", len(c.policyRules)).Info("Loaded policy engine rules")
	}

	return c, nil
}

// Start starts the collector
func (c *Collector) Start(ctx context.Context) error {
	c.ctx, c.cancel = context.WithCancel(ctx)
	c.removeStaleHardwareDrops()

	// Host mode has no SYN cookie challenge of its own: a transparent
	// XDP-layer syncookie would require silently splicing the client's
	// already-"established" connection into a fresh kernel-level handshake,
	// which is not achievable without protocol-breaking hacks (the client
	// would see an unexpected second SYN-ACK). It relies on the kernel's own
	// implementation via net.ipv4.tcp_syncookies, combined with the
	// incomplete-handshake detection and blocked_ips enforcement. Warn loudly
	// if the sysctl looks disabled. Scrub nodes, which do not terminate TCP,
	// can challenge sources instead (-scrub-syn-cookies).
	scrub := c.Config.Mode == ebpf.ModeScrub
	if scrub {
		if err := c.preflightScrub(); err != nil {
			return fmt.Errorf("scrub mode start-up check failed: %w", err)
		}
	} else {
		c.checkKernelSynCookies()
	}

	// Load eBPF programs
	c.Logger.Info("Loading eBPF programs...")
	c.Loader = ebpf.NewLoader(ebpf.LoaderConfig{
		Mode:         c.Config.Mode,
		Interface:    c.Config.Interface,
		InsideIface:  c.Config.InsideInterface,
		XDPMode:      c.Config.XDPMode,
		AllowGeneric: c.Config.AllowGeneric,
		Fingerprints: scrub && c.Config.FingerprintInterval > 0,
		SynCookies:   c.synCookiesEnabled(),
		HandshakeLRU: c.Config.ScrubHandshakeLRU,
		Connections:  c.Config.ScrubConnections,

		ConnectionFloodPPS:    c.Config.ScrubConnectionFloodPPS,
		ConnectionCountSample: c.Config.ScrubConnectionCountSample,

		HandshakeSample:   c.Config.ScrubHandshakeSample,
		FingerprintSample: c.Config.FingerprintSample,

		FingerprintDropSample: c.Config.FingerprintDropSample,
		HandshakeMinSYNs:      c.Config.ScrubHandshakeMinSYNs,
		HandshakeMaxAge:       c.handshakeTimeout() + c.Config.PollInterval,

		RouteCache: c.Config.ScrubRouteCache,

		FingerprintExactTotals: c.Config.FingerprintExactTotals,
	})
	if err := c.Loader.Load(); err != nil {
		return fmt.Errorf("failed to load eBPF: %w", err)
	}
	c.Maps = c.Loader.GetMaps()
	if scrub {
		hs := c.Loader.HandshakeSizing()
		if hs.OnlineErr != nil {
			c.Logger.WithError(hs.OnlineErr).WithField("assumed_online_cpus", hs.Online).
				Warn("Could not count online CPUs; sizing scrub handshake maps for all possible CPUs")
		}
		mode := c.Config.ScrubHandshakeLRU
		if mode == "" {
			mode = ebpf.HandshakeLRUAuto
		}
		c.Logger.WithFields(logrus.Fields{
			"mode":          mode,
			"est_memory":    fmt.Sprintf("%.0f MiB", float64(hs.EstimatedBytes())/(1<<20)),
			"entries":       hs.Entries,
			"per_cpu_lru":   hs.PerCPU,
			"per_cpu_share": hs.PerCPUShare(),
			"possible_cpus": hs.Possible,
			"online_cpus":   hs.Online,
		}).Info("Scrub handshake maps sized")
		if cs := c.Loader.ConnectionSizing(); cs.Connections > 0 {
			c.Logger.WithFields(logrus.Fields{
				"connections":  cs.Connections,
				"seen_packets": cs.SeenPackets(),
				"count_sample": max(int(c.Config.ScrubConnectionCountSample), 1),
				"est_memory":   fmt.Sprintf("%.0f MiB", float64(cs.EstimatedBytes())/(1<<20)),
			}).Info("Tracking connections for destinations with an UNESTABLISHED rule")
		}
	}

	if err := c.applySafetySettings(); err != nil {
		return err
	}

	// Enable per-client egress byte accounting on the TC egress path. This
	// feeds the analyzer's sustained-download detection and is off by default
	// because it costs a map lookup and an atomic add per egress packet.
	if c.Config.EgressAccounting {
		if err := c.Maps.SetEgressAccounting(true); err != nil {
			c.Logger.WithError(err).Warn("Failed to enable egress byte accounting; sustained-download detection will see no volume")
		} else {
			c.Logger.WithField("min_bytes", c.Config.EgressMinBytes).Info("Egress byte accounting enabled")
		}
	}

	// Fragmented UDP / IPv6 fragment policy. Default is RATE (no hard-drop
	// solely for fragmentation). DROP restores the legacy unconditional drop.
	fragMode := c.Config.UDPFragMode
	if fragMode != ebpf.UDPFragModeRate && fragMode != ebpf.UDPFragModeDrop {
		fragMode = ebpf.UDPFragModeRate
	}
	if err := c.Maps.SetUDPFragMode(fragMode); err != nil {
		c.Logger.WithError(err).Warn("Failed to set UDP fragment mode; kernel default applies")
	} else {
		modeName := "rate"
		if fragMode == ebpf.UDPFragModeDrop {
			modeName = "drop"
		}
		c.Logger.WithField("udp_frag_mode", modeName).Info("UDP fragment policy configured")
	}

	// Attach only once the maps hold the configuration, so no packet is ever
	// judged against an empty allowlist or without monitor mode.
	if scrub {
		if err := c.Maps.SetScrubSlowPathPPS(c.Config.ScrubSlowPathPPS); err != nil {
			return fmt.Errorf("failed to set -scrub-slow-path-pps: %w", err)
		}
		if err := c.Maps.SetUDPSourcePPS(ebpf.DefaultUDPSourcePPS); err != nil {
			return fmt.Errorf("failed to set the UDP rate limit: %w", err)
		}
		if err := c.Maps.SetICMPSourcePPS(ebpf.DefaultICMPSourcePPS); err != nil {
			return fmt.Errorf("failed to set the ICMP rate limit: %w", err)
		}
		if err := c.Maps.SetICMP6ErrorSourcePPS(ebpf.DefaultICMP6ErrorSourcePPS); err != nil {
			return fmt.Errorf("failed to set the ICMPv6 error rate limit: %w", err)
		}
		if err := c.syncLocalAddrs(); err != nil {
			return fmt.Errorf("failed to populate local_addrs: %w", err)
		}
		if c.synCookiesEnabled() {
			if err := c.Maps.SetSynCookies(c.synCookieConfig()); err != nil {
				return fmt.Errorf("failed to configure -scrub-syn-cookies: %w", err)
			}
			c.Logger.WithFields(logrus.Fields{
				"mode":          c.Config.SynCookies,
				"style":         c.Config.SynCookieStyle,
				"syn_pps":       c.Config.SynCookieSynPPS,
				"ttl":           c.Config.SynCookieTTL,
				"total_syn_pps": c.Config.SynCookieTotalSynPPS,
				"max_pps":       c.Config.SynCookieMaxPPS,
				"dry_run":       c.Config.DryRun,
			}).Info("SYN cookie challenges enabled")
		}
		if !c.synCookiesEnabled() || c.Config.DryRun {
			c.Logger.Info("No source can prove its address without SYN cookie challenges (-scrub-syn-cookies, not in -dry-run): " +
				"the analyzer blocks no address on this node's packet evidence")
		}
		if c.Config.FingerprintInterval > 0 {
			host, err := os.Hostname()
			if err != nil {
				c.Logger.WithError(err).Warn("Failed to read hostname; fingerprints carry an empty collector_id")
			}
			c.collectorID = host
			c.fingerprints = newFingerprinter(c.Maps)
			if err := c.fingerprints.start(); err != nil {
				return fmt.Errorf("failed to enable fingerprints: %w", err)
			}
		}
	}
	if scrub {
		c.markEmptyTables()
	}
	if err := c.Loader.Attach(); err != nil {
		return fmt.Errorf("failed to attach eBPF: %w", err)
	}
	if scrub {
		c.readinessChecks = c.scrubReadinessChecks()
		c.rules = newRuleEngine(c.Maps)
		c.rules.conns = c.Config.ScrubConnections > 0
		c.startHardwareDrops()
		c.settings = newSettingsEngine(c.Maps, c.startupSettings(), c.synCookiesEnabled(), c.allowNet, c.disallowNet)
		c.Logger.WithFields(logrus.Fields{
			"outside": c.Config.Interface,
			"inside":  c.Config.InsideInterface,
		}).Info("xdp_scrub attached: forwarding clean traffic from outside to inside port")
		c.logScrubPorts()
	} else {
		c.Logger.Info("eBPF programs loaded and attached")
	}

	if err := c.startManagement(); err != nil {
		return err
	}

	// Start perf event reader for TCP metadata (timestamps, entropy)
	if err := c.startPerfEventReader(); err != nil {
		c.Logger.WithError(err).Warn("Failed to start perf event reader, clock skew and entropy analysis will be unavailable")
	}

	// Start perf event reader for structured kernel-space incident logging
	// (policy blocks, rate-limit drops, bad-flags drops, etc.)
	if err := c.startIncidentReader(); err != nil {
		c.Logger.WithError(err).Warn("Failed to start incident event reader, structured incident logging will be unavailable")
	}

	// Start analyzer connection manager (handles reconnection)
	c.wg.Add(1)
	go c.manageAnalyzerConnection()

	// Start signal sender (drains queue and sends to analyzer)
	c.wg.Add(1)
	go c.signalSender()

	// Start SPOE agent with callbacks. Scrub nodes see no HTTP: replies
	// bypass them and nothing terminates there.
	if !scrub {
		spoeAddr := c.Config.SPOEAddr
		if spoeAddr == "" {
			spoeAddr = ":9876"
		}
		c.spoeAgent = spoe.NewCollectorAgent(spoeAddr, c.checkAllowlist, spoe.CollectorCallbacks{
			EmitSignal:      c.emitSignal,
			GetSynTimestamp: c.getSynTimestamp, // Pass SYN lookup function
			QueueLen:        func() int { return len(c.signalQueue) },
		})
	}

	// Start map poller (streams raw events to analyzer)
	c.wg.Add(1)
	go c.pollMaps()

	// Start SYN cache cleanup
	c.wg.Add(1)
	go c.cleanupSynCache()

	// Start SPOE
	if c.spoeAgent != nil {
		c.wg.Add(1)
		go func() {
			defer c.wg.Done()
			if err := c.spoeAgent.Start(); err != nil {
				c.Logger.WithError(err).Error("SPOE agent error")
			}
		}()
	}

	// Start block GC (cleanup expired blocks)
	c.wg.Add(1)
	go c.runBlockGC()

	if c.rules != nil {
		c.wg.Add(1)
		go c.runRuleExpiry()
	}
	if c.fingerprints != nil {
		c.wg.Add(1)
		go c.runFingerprints()
	}

	// Start metrics endpoint (SPOE metrics only)
	c.metricsServer = c.startCollectorMetricsServer()
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		c.Logger.WithField("addr", c.Config.MetricsAddr).Info("Starting metrics server")
		if err := c.metricsServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			c.Logger.WithError(err).Error("Metrics server error")
		}
	}()

	c.Logger.Info("Collector started")
	return nil
}

// applySafetySettings writes -dry-run, -allowlist and -policy to the kernel
// maps. The caller must not attach if it fails: the node would drop traffic the
// operator exempted, or enforce while believed to be in dry-run.
func (c *Collector) applySafetySettings() error {
	// This is independent of the analyzer's own -dry-run flag: it governs
	// whether the collector's own kernel-level detections (bad flags, SYN-flood
	// blocklist, ICMP/UDP rate limits) actually drop traffic.
	if c.Config.DryRun {
		if err := c.Maps.SetMonitorMode(true); err != nil {
			return fmt.Errorf("failed to apply -dry-run: %w", err)
		}
		c.Logger.Warn("Collector running in DRY-RUN / monitor mode: kernel-space detections will log but not drop traffic")
	}

	// XDP/TC bypass allowlisted CIDRs directly, instead of relying solely on
	// the userspace block-decision path.
	if len(c.allowedNets) > 0 {
		if err := c.Maps.SyncAllowlist(c.allowedNets); err != nil {
			return fmt.Errorf("failed to apply -allowlist (%d CIDRs): %w", len(c.allowedNets), err)
		}
	}

	// Operator block/monitor overrides per CIDR.
	if len(c.policyRules) > 0 {
		if err := c.Maps.SetPolicies(c.policyRules); err != nil {
			return fmt.Errorf("failed to apply -policy (%d rules): %w", len(c.policyRules), err)
		}
		c.Logger.WithField("count", len(c.policyRules)).Info("Kernel-space policy engine rules active")
	}
	return nil
}

const (
	analyzerReconnectInitial = time.Second
	analyzerReconnectMax     = 30 * time.Second
	analyzerConnectionStable = 30 * time.Second
)

func analyzerReconnectBackoff(current, connectedFor time.Duration) (delay, next time.Duration) {
	if current <= 0 || connectedFor >= analyzerConnectionStable {
		current = analyzerReconnectInitial
	}
	return current, min(current*2, analyzerReconnectMax)
}

// waitAnalyzerReconnect sleeps interruptibly before another connection
// attempt. Returning false means the collector is shutting down.
func (c *Collector) waitAnalyzerReconnect(delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-c.ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// manageAnalyzerConnection handles connecting and reconnecting to the analyzer.
func (c *Collector) manageAnalyzerConnection() {
	defer c.wg.Done()

	backoff := analyzerReconnectInitial

	for {
		select {
		case <-c.ctx.Done():
			return
		default:
		}

		// Connect to analyzer
		if err := c.connectToAnalyzer(); err != nil {
			delay, next := analyzerReconnectBackoff(backoff, 0)
			c.Logger.WithError(err).WithField("retry_in", delay).Error("Failed to connect to analyzer")
			if !c.waitAnalyzerReconnect(delay) {
				return
			}
			backoff = next
			continue
		}

		connectedAt := time.Now()
		c.connected.Store(true)
		c.analyzerReady.set(true)
		c.Logger.Info("Connected to analyzer")

		// Receive commands until error
		c.receiveCommands()

		// Connection lost
		c.connected.Store(false)
		c.analyzerReady.set(false)
		delay, next := analyzerReconnectBackoff(backoff, time.Since(connectedAt))
		c.Logger.WithField("retry_in", delay).Warn("Lost connection to analyzer, reconnecting...")
		if !c.waitAnalyzerReconnect(delay) {
			return
		}
		backoff = next
	}
}

// connectToAnalyzer establishes connection and stream to the analyzer
func (c *Collector) connectToAnalyzer() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	// Close existing connection if any
	if c.analyzerConn != nil {
		c.analyzerConn.Close()
		c.analyzerConn = nil
		c.analyzerClient = nil
		c.signalStream = nil
	}

	c.Logger.WithFields(logrus.Fields{
		"addr": c.Config.AnalyzerAddr,
		"tls":  c.Config.AnalyzerTLS.Enabled(),
		"mtls": c.Config.AnalyzerTLS.CertFile != "",
	}).Info("Connecting to analyzer...")

	// Create connection with keepalive
	ctx, cancel := context.WithTimeout(c.ctx, 10*time.Second)
	defer cancel()

	conn, err := grpc.DialContext(ctx, c.Config.AnalyzerAddr,
		grpc.WithTransportCredentials(c.analyzerCreds),
		grpc.WithBlock(),
		// Otherwise a TLS failure surfaces only as "context deadline exceeded".
		grpc.WithReturnConnectionError(),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{
			Time:                10 * time.Second,
			Timeout:             3 * time.Second,
			PermitWithoutStream: true,
		}),
	)
	if err != nil {
		return fmt.Errorf("failed to dial analyzer: %w", err)
	}

	c.analyzerConn = conn
	c.analyzerClient = apiv1.NewAnalyzerServiceClient(conn)

	// Start bidirectional stream
	stream, err := c.analyzerClient.StreamSignals(c.ctx)
	if err != nil {
		conn.Close()
		c.analyzerConn = nil
		c.analyzerClient = nil
		return fmt.Errorf("failed to start signal stream: %w", err)
	}
	// The analyzer only sends runtime rules to collectors that announce scrub
	// mode, so this goes out before any queued signal.
	if err := c.sendSignalWithTimeout(stream, c.roleSignal(), 5*time.Second); err != nil {
		conn.Close()
		c.analyzerConn = nil
		c.analyzerClient = nil
		return fmt.Errorf("failed to announce collector role: %w", err)
	}
	c.signalStream = stream

	return nil
}

func (c *Collector) roleSignal() *apiv1.Signal {
	role := "host"
	if c.Config.Mode == ebpf.ModeScrub {
		role = "scrub"
	}
	metadata := map[string]string{"role": role, "node": nodeName(), scrubrules.FeatureTune: "true"}
	if c.Config.ScrubConnections > 0 {
		metadata["connections"] = "true"
	}
	return &apiv1.Signal{
		Id:        "collector-role",
		Timestamp: timestamppb.Now(),
		Type:      apiv1.SignalType_SIGNAL_UNKNOWN,
		Source:    apiv1.SignalSource_SOURCE_EBPF,
		Metadata:  metadata,
	}
}

func nodeName() string {
	node, err := os.Hostname()
	if err != nil {
		return "unknown"
	}
	return node
}

// checkAllowlist checks if an IP is in the allowlist
func (c *Collector) checkAllowlist(ip net.IP) bool {
	if ip.IsLoopback() {
		return true
	}
	c.allowedNetsMu.RLock()
	defer c.allowedNetsMu.RUnlock()
	for _, subnet := range c.allowedNets {
		if subnet.Contains(ip) {
			return true
		}
	}
	return false
}

// startManagement starts the management socket, if there is one. If that fails,
// Start ends without a Stop, and the network card must not go on dropping.
func (c *Collector) startManagement() error {
	if c.Config.SocketPath == "" {
		return nil
	}
	if err := c.startManagementSocket(); err != nil {
		c.stopHardwareDrops()
		return fmt.Errorf("failed to start management socket: %w", err)
	}
	return nil
}

// Stop stops the collector gracefully
func (c *Collector) Stop() {
	c.Logger.Info("Stopping collector...")
	if c.Config.Mode == ebpf.ModeScrub && c.Config.ReadyzDrain > 0 {
		c.draining.Store(true)
		c.Logger.WithField("drain", c.Config.ReadyzDrain).Info("Reporting not ready before detaching xdp_scrub")
		time.Sleep(c.Config.ReadyzDrain)
	}
	c.cancel()
	// Early, since main ends the process if this takes too long, and filters
	// left in the network card would go on dropping.
	c.stopHardwareDrops()

	c.mu.Lock()
	if c.signalStream != nil {
		c.signalStream.CloseSend()
	}
	if c.analyzerConn != nil {
		c.analyzerConn.Close()
	}
	c.mu.Unlock()

	if c.spoeAgent != nil {
		c.spoeAgent.Stop()
	}

	c.stopManagementSocket()

	// Stop perf event reader
	if c.perfReader != nil {
		c.perfReader.Close()
	}

	// Stop incident event reader
	if c.incidentReader != nil {
		c.incidentReader.Close()
	}

	// Shutdown metrics server
	if c.metricsServer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := c.metricsServer.Shutdown(ctx); err != nil {
			c.Logger.WithError(err).Warn("Metrics server shutdown error")
		}
	}

	// Wait for goroutines with timeout. The map-polling and event goroutines
	// still use the eBPF maps and the mmapped GeoIP DB, so those must stay
	// open until the goroutines have drained (closing the GeoIP reader while
	// a Lookup is in flight munmaps memory under it and segfaults).
	done := make(chan struct{})
	go func() {
		c.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		c.Logger.Info("Collector stopped gracefully")
	case <-time.After(10 * time.Second):
		c.Logger.Warn("Shutdown timeout waiting for goroutines")
	}

	if c.Loader != nil {
		c.Loader.Close()
	}
	if c.GeoIP != nil {
		c.GeoIP.Close()
	}
}

// receiveCommands receives block/unblock commands from analyzer
// Returns when the stream breaks (caller should reconnect)
func (c *Collector) receiveCommands() {
	for {
		c.mu.Lock()
		stream := c.signalStream
		c.mu.Unlock()

		if stream == nil {
			return
		}

		cmd, err := stream.Recv()
		if err != nil {
			if c.ctx.Err() != nil {
				return // Context cancelled, shutting down
			}
			c.Logger.WithError(err).Error("Error receiving command from analyzer")
			return // Return to trigger reconnect
		}

		if p, ok := peer.FromContext(stream.Context()); ok && c.settings != nil {
			c.settings.setAnalyzer(p.Addr)
		}
		c.executeCommand(cmd)
	}
}

// executeCommand executes a block/unblock command
func (c *Collector) executeCommand(cmd *apiv1.Command) {
	ip := net.IP(cmd.Ip)
	logger := c.Logger.WithFields(logrus.Fields{
		"command": cmd.Type.String(),
		"ip":      ip.String(),
		"reason":  cmd.Reason,
	})

	switch cmd.Type {
	case apiv1.CommandType_COMMAND_BLOCK_IP:
		if c.settings != nil && c.settings.isAnalyzer(ip) {
			logger.Warn("Ignoring a block of the analyzer's own address")
			return
		}
		if err := c.Maps.BlockIP(ip, cmd.Reason, logrus.Fields{
			"source":   cmd.Source,
			"duration": cmd.DurationSeconds,
		}); err != nil {
			logger.WithError(err).Error("Failed to block IP by analyzer command")
			return
		}
		logger.Info("Blocked IP by analyzer command")
		metrics.HAProxyBlocks.Inc()

	case apiv1.CommandType_COMMAND_UNBLOCK_IP:
		if err := c.Maps.UnblockIP(ip); err != nil {
			logger.WithError(err).Warn("Failed to unblock IP by analyzer command")
			return
		}
		logger.Info("Unblocked IP by analyzer command")

	case apiv1.CommandType_COMMAND_ALLOWLIST_IP:
		// Add IP to allowlist dynamically
		var ipNet *net.IPNet
		if ip.To4() != nil {
			ipNet = &net.IPNet{IP: ip, Mask: net.CIDRMask(32, 32)}
		} else {
			ipNet = &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)}
		}
		c.allowedNetsMu.Lock()
		c.allowedNets = append(c.allowedNets, ipNet)
		c.allowedNetsMu.Unlock()
		if err := c.Maps.AddAllowlistEntry(ipNet); err != nil {
			logger.WithError(err).Warn("Failed to add IP to kernel-space allowlist")
		}
		logger.WithField("cidr", ipNet.String()).Info("Added IP to allowlist by analyzer command")

	case apiv1.CommandType_COMMAND_SET_RULES:
		c.applyRuleCommand(cmd)

	case apiv1.CommandType_COMMAND_REMOVE_ALLOWLIST_IP:
		// Remove IP from allowlist
		c.allowedNetsMu.Lock()
		filtered := make([]*net.IPNet, 0, len(c.allowedNets))
		removed := make([]*net.IPNet, 0, 1)
		for _, n := range c.allowedNets {
			if !n.IP.Equal(ip) {
				filtered = append(filtered, n)
				continue
			}
			removed = append(removed, n)
		}
		c.allowedNets = filtered
		c.allowedNetsMu.Unlock()
		for _, n := range removed {
			if err := c.Maps.RemoveAllowlistEntry(n); err != nil {
				logger.WithError(err).Warn("Failed to remove IP from kernel-space allowlist")
			}
		}
		logger.Info("Removed IP from allowlist by analyzer command")

	default:
		logger.Warn("Unknown command type")
	}
}

// pollMaps polls eBPF maps and sends raw data to analyzer
func (c *Collector) pollMaps() {
	defer c.wg.Done()

	interval := c.pollInterval()

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	c.Logger.WithField("interval", interval).Info("Starting eBPF map poller")

	for {
		select {
		case <-c.ctx.Done():
			return
		case <-ticker.C:
			c.Logger.Debug("Polling eBPF maps for signals")
			c.sendPendingHandshakes()
			freshness := c.rateFreshness()
			c.sendICMPRates(freshness)
			c.sendUDPRates(freshness)
			c.sendBadFlagsAlerts()
			c.sendEgressVolume()
			c.pruneStaleState()
			if c.Config.Mode == ebpf.ModeScrub {
				c.reportLocalAddrsSync(c.syncLocalAddrs())
			}
		}
	}
}

// startPerfEventReader initializes and starts the perf event reader for TCP metadata
func (c *Collector) startPerfEventReader() error {
	if c.Maps == nil || c.Maps.Events == nil {
		return fmt.Errorf("events map not available")
	}

	reader, err := perf.NewReader(c.Maps.Events, 4096*16) // 64KB buffer
	if err != nil {
		return fmt.Errorf("failed to create perf reader: %w", err)
	}

	c.perfReader = reader
	c.wg.Add(1)
	go c.readPerfEvents()

	c.Logger.Info("Started perf event reader for TCP metadata (timestamps, entropy)")
	return nil
}

// readPerfEvents reads and processes perf events from eBPF
func (c *Collector) readPerfEvents() {
	defer c.wg.Done()

	var record perf.Record
	for {
		select {
		case <-c.ctx.Done():
			return
		default:
		}

		if err := c.perfReader.ReadInto(&record); err != nil {
			if c.ctx.Err() != nil {
				return // Shutting down
			}
			c.Logger.WithError(err).Debug("Error reading perf event")
			continue
		}
		if record.LostSamples > 0 {
			c.recordPerfLostSamples("tcp_metadata", record.LostSamples)
			continue
		}

		c.processPerfEvent(record.RawSample)
	}
}

// processPerfEvent processes a single perf event containing TCP metadata
func (c *Collector) processPerfEvent(data []byte) {
	meta, err := ebpf.DecodeEventMetadata(data)
	if err != nil {
		metrics.PerfShortRecords.WithLabelValues("tcp_metadata").Inc()
		c.Logger.WithError(err).Debug("Failed to parse perf event")
		return
	}

	addr := meta.SourceAddr()
	ip := net.IP(addr.AsSlice())

	// Skip allowlisted IPs
	if c.checkAllowlist(ip) {
		return
	}

	// If this is a SYN packet (type=1), store timestamp for later correlation with SPOE
	// TCP flags: SYN=0x02, check if SYN is set and ACK is not (to distinguish from SYN-ACK)
	if c.synCacheEnabled && meta.Type == 1 && (meta.TcpFlags&0x02) != 0 && (meta.TcpFlags&0x10) == 0 {
		c.storeSynTimestamp(addr)
		if c.Logger.IsLevelEnabled(logrus.DebugLevel) {
			c.Logger.WithFields(logrus.Fields{
				"ip":        ip.String(),
				"tcp_flags": fmt.Sprintf("0x%02x", meta.TcpFlags),
			}).Debug("Stored SYN timestamp for eBPF-SPOE correlation")
		}
	}

	// Only process events with timestamp or entropy data
	if meta.HasTimestamp == 0 && meta.EntropyScore == 0 {
		return
	}

	// Get GeoIP
	asn, org := "", ""
	if c.GeoIP != nil {
		asn, org = c.GeoIP.Lookup(ip)
	}

	// Create signal with TCP metadata
	signal := &apiv1.Signal{
		Id:        tcpMetaSignalID(addr, meta.Seq),
		Timestamp: timestamppb.Now(),
		Type:      apiv1.SignalType_SIGNAL_TCP_METADATA,
		Source:    apiv1.SignalSource_SOURCE_EBPF,
		Ip:        ip,
		Asn:       asn,
		Org:       org,
		Weight:    1.0,
		TcpContext: &apiv1.TCPContext{
			TcpTimestamp: meta.TsVal,
			EntropyScore: uint32(meta.EntropyScore),
			Ttl:          uint32(meta.TTL),
			WindowSize:   uint32(meta.Window),
			Mss:          uint32(meta.Mss),
			TcpFlags:     uint32(meta.TcpFlags),
		},
	}

	c.sendSignal(signal)
}

// startIncidentReader initializes and starts the perf event reader for
// structured kernel-space incident logging (policy blocks, blocked-IP
// drops, rate-limit drops, bad-flags drops, fragment drops).
func (c *Collector) startIncidentReader() error {
	if c.Maps == nil || c.Maps.Incidents == nil {
		return fmt.Errorf("incidents map not available")
	}

	reader, err := perf.NewReader(c.Maps.Incidents, 4096*16) // 64KB buffer
	if err != nil {
		return fmt.Errorf("failed to create incident perf reader: %w", err)
	}

	c.incidentReader = reader
	c.wg.Add(2)
	go c.readIncidentEvents()
	go c.reportIncidentSummaries()

	c.Logger.Info("Started perf event reader for structured incident logging")
	return nil
}

// readIncidentEvents reads and processes incident events from eBPF
func (c *Collector) readIncidentEvents() {
	defer c.wg.Done()

	var record perf.Record
	for {
		select {
		case <-c.ctx.Done():
			return
		default:
		}

		if err := c.incidentReader.ReadInto(&record); err != nil {
			if c.ctx.Err() != nil {
				return // Shutting down
			}
			c.Logger.WithError(err).Debug("Error reading incident event")
			continue
		}
		if record.LostSamples > 0 {
			c.recordPerfLostSamples("incidents", record.LostSamples)
			continue
		}

		c.processIncidentEvent(record.RawSample)
	}
}

func (c *Collector) recordPerfLostSamples(reader string, lost uint64) {
	if lost == 0 {
		return
	}
	metrics.PerfLostSamples.WithLabelValues(reader).Add(float64(lost))
	c.Logger.WithFields(logrus.Fields{
		"reader":       reader,
		"lost_samples": lost,
	}).Warn("Kernel perf-ring samples lost")
}

// processIncidentEvent decodes a single structured incident event, counts
// it, and logs the first incident of each reason per summary interval. This
// is purely a local audit-trail/metrics feature: it does not generate an
// analyzer signal, since the underlying drop conditions (bad flags, ICMP/UDP
// rate limits) already have dedicated signal types.
func (c *Collector) processIncidentEvent(data []byte) {
	inc, err := ebpf.DecodeIncidentEvent(data)
	if err != nil {
		metrics.PerfShortRecords.WithLabelValues("incidents").Inc()
		c.Logger.WithError(err).Debug("Failed to parse incident event")
		return
	}

	slot := incidentReasonSlot(inc.Reason)
	c.incidentLog.counter(slot).Inc()
	if !c.incidentLog.firstInInterval(slot) {
		return
	}

	c.Logger.WithFields(logrus.Fields{
		"ip":               inc.SourceAddr().Unmap().String(),
		"reason":           ebpf.IncidentReasonName(slot),
		"kernel_timestamp": inc.Timestamp,
	}).Warn("Kernel-space enforcement incident")
}

func (c *Collector) storeSynTimestamp(addr netip.Addr) {
	c.synCache.Store(addr.Unmap(), time.Now())
}

// getSynTimestamp retrieves and removes the SYN timestamp for an IP
// Returns the timestamp and true if found, otherwise zero time and false
func (c *Collector) getSynTimestamp(ip net.IP) (time.Time, bool) {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return time.Time{}, false
	}
	val, ok := c.synCache.LoadAndDelete(addr.Unmap())
	if !ok {
		return time.Time{}, false
	}
	ts, ok := val.(time.Time)
	return ts, ok
}

// cleanupSynCache periodically removes expired entries from the SYN cache
func (c *Collector) cleanupSynCache() {
	defer c.wg.Done()
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-c.ctx.Done():
			return
		case <-ticker.C:
			now := time.Now()
			expired := 0
			c.synCache.Range(func(key, value interface{}) bool {
				ts, ok := value.(time.Time)
				if ok && now.Sub(ts) > c.synCacheTTL {
					c.synCache.Delete(key)
					expired++
				}
				return true
			})
			if expired > 0 {
				c.Logger.WithField("expired", expired).Debug("Cleaned up expired SYN timestamps")
			}
		}
	}
}

// handshakeRTTNanos returns the SYN->SYN-ACK round-trip for a pending handshake
// and whether it is valid. Entries still awaiting a SYN-ACK have SynAckTime==0,
// so the unsigned SynAckTime-BeginTime subtraction underflows into a huge value
// that, cast to int64, poisons the aggregated handshake RTT.
func handshakeRTTNanos(synAckTime, beginTime uint64) (int64, bool) {
	if synAckTime <= beginTime {
		return 0, false
	}
	return int64(synAckTime - beginTime), true
}

// avgRTTNanos averages accumulated handshake RTTs, returning 0 when no handshake
// in the batch had a valid (completed) RTT rather than dividing by zero.
func avgRTTNanos(totalRTT int64, rttCount int) int64 {
	if rttCount <= 0 {
		return 0
	}
	return totalRTT / int64(rttCount)
}

const DefaultHandshakeTimeout = 3 * time.Second

func (c *Collector) handshakeTimeout() time.Duration {
	if c.Config.HandshakeTimeout > 0 {
		return c.Config.HandshakeTimeout
	}
	return DefaultHandshakeTimeout
}

func monotonicNowNS() (uint64, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0, err
	}
	if ts.Sec < 0 || ts.Nsec < 0 {
		return 0, fmt.Errorf("invalid monotonic timestamp: %d.%09d", ts.Sec, ts.Nsec)
	}
	return uint64(ts.Sec)*uint64(time.Second) + uint64(ts.Nsec), nil
}

func pendingHandshakeExpired(nowNS, beginNS uint64, timeout time.Duration) bool {
	if beginNS == 0 || nowNS < beginNS {
		return false
	}
	return nowNS-beginNS >= uint64(timeout)
}

func pendingHandshakeRate(count int, interval time.Duration) float64 {
	if count <= 0 {
		return 0
	}
	if interval <= 0 {
		interval = time.Second
	}
	return float64(count) / interval.Seconds()
}

// minSampledHandshakes is how many sampled handshakes of one source must be
// pending before their number is scaled up. Scaling a single one would report
// up to 1024 for one lost ACK, over the analyzer's default block threshold.
const minSampledHandshakes = 4

// estimatePending turns a source's tracked pending handshakes into the number
// to report when XDP tracks one in sample.
func estimatePending(tracked int, sample uint32) int {
	if sample <= 1 || tracked < minSampledHandshakes {
		return tracked
	}
	return tracked * int(sample)
}

func (c *Collector) handshakeSample() uint32 {
	if c.Config.Mode != ebpf.ModeScrub {
		return 1
	}
	return c.Config.ScrubHandshakeSample
}

// markEmptyTables is only an optimisation, so failures are not fatal: XDP
// keeps looking the tables up.
func (c *Collector) markEmptyTables() {
	if err := c.Maps.MarkEmptyTables(); err != nil {
		c.Logger.WithError(err).Warn("Failed to flag empty scrub tables; xdp_scrub keeps looking them up")
	}
}

// sendPendingHandshakes sends incomplete TCP handshakes to analyzer
// once they have remained incomplete for the handshake timeout. Consumed
// entries are deleted so map polling cannot turn one missed final ACK into a
// fresh signal every second.
func (c *Collector) sendPendingHandshakes() {
	if c.Maps == nil || c.Maps.PendingHandshakes == nil {
		return
	}

	nowNS, err := monotonicNowNS()
	if err != nil {
		c.Logger.WithError(err).Error("Failed to read monotonic clock for pending handshakes")
		return
	}
	timeout := c.handshakeTimeout()

	// Aggregate by source IP
	type ipStats struct {
		count    int
		oldest   uint64 // earliest BeginTime in the batch
		rttCount int    // handshakes in the batch with a valid (completed) RTT
		totalRTT int64
		ports    map[uint16]bool
	}
	addPending := func(stats *ipStats, val ebpf.HandshakeStatusGeneric, dport uint16) {
		stats.count++
		if stats.oldest == 0 || val.BeginTime < stats.oldest {
			stats.oldest = val.BeginTime
		}
		if rtt, ok := handshakeRTTNanos(val.SynAckTime, val.BeginTime); ok {
			stats.totalRTT += rtt
			stats.rttCount++
		}
		stats.ports[dport] = true
	}
	ipv4Stats := make(map[uint32]*ipStats)
	const maxBatchSize = 1000 // Limit signals per poll to prevent overwhelming analyzer
	var expiredKeys []ebpf.TcpSessionKey
	var expiredVals []ebpf.HandshakeStatusGeneric
	selectedIPv4 := make(map[uint32]struct{})
	budget := c.newReportBudget(maxBatchSize)

	err = ebpf.Walk(&c.mapWalker, c.Maps.PendingHandshakes, func(key ebpf.TcpSessionKey, val ebpf.HandshakeStatusGeneric) bool {
		if !pendingHandshakeExpired(nowNS, val.BeginTime, timeout) {
			return true
		}
		if _, ok := selectedIPv4[key.Saddr]; !ok {
			if _, ok := budget.admit(c, ipv4FromKey(key.Saddr), val.BeginTime); !ok {
				return true
			}
			selectedIPv4[key.Saddr] = struct{}{}
		}
		expiredKeys = append(expiredKeys, key)
		expiredVals = append(expiredVals, val)
		return true
	})
	if err != nil {
		c.warnMapWalk("Failed to iterate IPv4 pending handshakes", err)
	}

	// Only entries this poll actually deleted are counted: a key that vanished
	// in between was completed (or evicted) by the kernel and must not be
	// reported as incomplete.
	missing, err := ebpf.DeleteKeys(&c.mapWalker, c.Maps.PendingHandshakes, expiredKeys, func(i int) {
		saddr := expiredKeys[i].Saddr
		stats, ok := ipv4Stats[saddr]
		if !ok {
			stats = &ipStats{ports: make(map[uint16]bool)}
			ipv4Stats[saddr] = stats
		}
		addPending(stats, expiredVals[i], expiredKeys[i].Dport)
	})
	if err != nil {
		c.warnMapWalk("Failed to consume expired IPv4 pending handshakes", err)
	}
	if missing > 0 {
		c.Logger.WithField("count", missing).Debug("Expired IPv4 pending handshakes already gone before consume")
	}

	// Send aggregated signals (one per IP)
	for saddr, stats := range ipv4Stats {
		ipBytes := make([]byte, 4)
		binary.LittleEndian.PutUint32(ipBytes, saddr)
		ipAddr := net.IP(ipBytes)

		// Skip allowlisted IPs
		if c.checkAllowlist(ipAddr) {
			continue
		}

		asn, org := "", ""
		if c.GeoIP != nil {
			asn, org = c.GeoIP.Lookup(ipAddr)
		}

		observationWindow := c.Config.PollInterval
		if observationWindow <= 0 {
			observationWindow = time.Second
		}
		pending := estimatePending(stats.count, c.handshakeSample())
		weight := pendingHandshakeRate(pending, observationWindow)
		if weight > 50000 {
			weight = 50000
		}
		signal := &apiv1.Signal{
			Id:        fmt.Sprintf("tcp-agg-%d", saddr),
			Timestamp: timestamppb.Now(),
			Type:      apiv1.SignalType_SIGNAL_INCOMPLETE_HANDSHAKE,
			Source:    apiv1.SignalSource_SOURCE_EBPF,
			Ip:        ipBytes,
			Asn:       asn,
			Org:       org,
			Weight:    weight, // Use weight to convey count (clamped)
			TcpContext: &apiv1.TCPContext{
				SynCount:       uint32(pending),
				HandshakeRttNs: avgRTTNanos(stats.totalRTT, stats.rttCount), // Average RTT over completed handshakes
			},
			Metadata: map[string]string{
				"aggregate_snapshot": "true",
				"handshake_timeout":  timeout.String(),
				"observation_window": observationWindow.String(),
				"pending_count":      fmt.Sprintf("%d", pending),
				"unique_ports":       fmt.Sprintf("%d", len(stats.ports)),
			},
			SourceVerified: c.sourceVerified(ipAddr, stats.oldest),
		}

		c.sendSignal(signal)
	}

	if len(ipv4Stats) > 0 {
		c.Logger.WithField("count", len(ipv4Stats)).Debug("Sent pending handshake signals (IPv4)")
	}

	// Also send IPv6 (aggregated)
	if c.Maps.PendingHandshakesV6 == nil {
		return
	}

	type ipv6Key [16]byte
	ipv6Stats := make(map[ipv6Key]*ipStats)
	var expiredKeys6 []ebpf.TcpSessionKeyV6
	var expiredVals6 []ebpf.HandshakeStatusGeneric
	selectedIPv6 := make(map[ipv6Key]struct{})
	budget = c.newReportBudget(maxBatchSize)

	err = ebpf.Walk(&c.mapWalker, c.Maps.PendingHandshakesV6, func(key ebpf.TcpSessionKeyV6, val ebpf.HandshakeStatusGeneric) bool {
		if !pendingHandshakeExpired(nowNS, val.BeginTime, timeout) {
			return true
		}
		k := ipv6Key(key.Saddr)
		if _, ok := selectedIPv6[k]; !ok {
			if _, ok := budget.admit(c, net.IP(key.Saddr[:]), val.BeginTime); !ok {
				return true
			}
			selectedIPv6[k] = struct{}{}
		}
		expiredKeys6 = append(expiredKeys6, key)
		expiredVals6 = append(expiredVals6, val)
		return true
	})
	if err != nil {
		c.warnMapWalk("Failed to iterate IPv6 pending handshakes", err)
	}

	missing, err = ebpf.DeleteKeys(&c.mapWalker, c.Maps.PendingHandshakesV6, expiredKeys6, func(i int) {
		k := ipv6Key(expiredKeys6[i].Saddr)
		stats, ok := ipv6Stats[k]
		if !ok {
			stats = &ipStats{ports: make(map[uint16]bool)}
			ipv6Stats[k] = stats
		}
		addPending(stats, expiredVals6[i], expiredKeys6[i].Dport)
	})
	if err != nil {
		c.warnMapWalk("Failed to consume expired IPv6 pending handshakes", err)
	}
	if missing > 0 {
		c.Logger.WithField("count", missing).Debug("Expired IPv6 pending handshakes already gone before consume")
	}

	for saddr, stats := range ipv6Stats {
		ipAddr := net.IP(saddr[:])

		// Skip allowlisted IPs
		if c.checkAllowlist(ipAddr) {
			continue
		}

		asn, org := "", ""
		if c.GeoIP != nil {
			asn, org = c.GeoIP.Lookup(ipAddr)
		}

		// Normalize identically to the v4 branch so v4 and v6 handshake
		// weights are comparable.
		observationWindow := c.Config.PollInterval
		if observationWindow <= 0 {
			observationWindow = time.Second
		}
		pending := estimatePending(stats.count, c.handshakeSample())
		weight := pendingHandshakeRate(pending, observationWindow)
		if weight > 50000 {
			weight = 50000
		}
		signal := &apiv1.Signal{
			Id:        fmt.Sprintf("tcp6-agg-%x", saddr),
			Timestamp: timestamppb.Now(),
			Type:      apiv1.SignalType_SIGNAL_INCOMPLETE_HANDSHAKE,
			Source:    apiv1.SignalSource_SOURCE_EBPF,
			Ip:        saddr[:],
			Asn:       asn,
			Org:       org,
			Weight:    weight,
			TcpContext: &apiv1.TCPContext{
				SynCount:       uint32(pending),
				HandshakeRttNs: avgRTTNanos(stats.totalRTT, stats.rttCount),
			},
			Metadata: map[string]string{
				"aggregate_snapshot": "true",
				"handshake_timeout":  timeout.String(),
				"observation_window": observationWindow.String(),
				"pending_count":      fmt.Sprintf("%d", pending),
				"unique_ports":       fmt.Sprintf("%d", len(stats.ports)),
			},
			SourceVerified: c.sourceVerified(ipAddr, stats.oldest),
		}

		c.sendSignal(signal)
	}
}

// sendICMPRates sends ICMP rate data to analyzer
func (c *Collector) sendICMPRates(freshness rateFreshness) {
	if c.Maps == nil {
		return
	}

	sentCount := 0
	totalPPS := 0.0
	budget := c.newReportBudget(rateMaxBatchSize)

	if c.Maps.ICMPRates != nil {
		err := ebpf.Walk(&c.mapWalker, c.Maps.ICMPRates, func(ip uint32, rate ebpf.ICMPRate) bool {
			if budget.spent() {
				return false
			}
			if rate.Count == 0 {
				return true
			}
			c.observeRateClock(rate.LastTime)
			pps, since, flood := floodPPS(c.prevICMPRates, ip, rate, freshness)
			if !flood {
				return true
			}
			if p, sent := c.emitFloodSignal(ipv4FromKey(ip), pps, since, rate,
				apiv1.SignalType_SIGNAL_ICMP_FLOOD, "icmp", budget); sent {
				totalPPS += p
				sentCount++
			}
			return true
		})
		if err != nil {
			c.warnMapWalk("Failed to walk IPv4 ICMP rate map", err)
		}
	}

	// IPv6: the XDP program populates icmp_rates_v6 identically to the v4 map;
	// without this loop IPv6 ICMP floods never reach the analyzer. It carries
	// its own per-poll budget (separate from the v4 sentCount) so a concurrent
	// IPv4 flood that fills the v4 batch cannot starve IPv6 emission this poll.
	sentCountV6 := 0
	budget = c.newReportBudget(rateMaxBatchSize)
	if c.Maps.ICMPRatesV6 != nil {
		err := ebpf.Walk(&c.mapWalker, c.Maps.ICMPRatesV6, func(key [16]byte, rate ebpf.ICMPRate) bool {
			if budget.spent() {
				return false
			}
			if rate.Count == 0 {
				return true
			}
			c.observeRateClock(rate.LastTime)
			pps, since, flood := floodPPS(c.prevICMPRatesV6, key, rate, freshness)
			if !flood {
				return true
			}
			if p, sent := c.emitFloodSignal(net.IP(key[:]), pps, since, rate,
				apiv1.SignalType_SIGNAL_ICMP_FLOOD, "icmp6", budget); sent {
				totalPPS += p
				sentCountV6++
			}
			return true
		})
		if err != nil {
			c.warnMapWalk("Failed to walk IPv6 ICMP rate map", err)
		}
	}

	if metrics.ICMPTotalRate != nil {
		metrics.ICMPTotalRate.Set(totalPPS)
	}
	if sent := sentCount + sentCountV6; sent > 0 {
		c.Logger.WithField("count", sent).Debug("Sent ICMP flood signals")
	}
}

// sendUDPRates sends UDP rate data to analyzer
func (c *Collector) sendUDPRates(freshness rateFreshness) {
	if c.Maps == nil {
		return
	}

	sentCount := 0
	totalPPS := 0.0
	budget := c.newReportBudget(rateMaxBatchSize)

	if c.Maps.UDPRates != nil {
		err := ebpf.Walk(&c.mapWalker, c.Maps.UDPRates, func(ip uint32, rate ebpf.ICMPRate) bool {
			if budget.spent() {
				return false
			}
			if rate.Count == 0 {
				return true
			}
			c.observeRateClock(rate.LastTime)
			pps, since, flood := floodPPS(c.prevUDPRates, ip, rate, freshness)
			if !flood {
				return true
			}
			if p, sent := c.emitFloodSignal(ipv4FromKey(ip), pps, since, rate,
				apiv1.SignalType_SIGNAL_UDP_FLOOD, "udp", budget); sent {
				totalPPS += p
				sentCount++
			}
			return true
		})
		if err != nil {
			c.warnMapWalk("Failed to walk IPv4 UDP rate map", err)
		}
	}

	// IPv6: mirror the v4 path over udp_rates_v6, which the XDP program
	// populates the same way; otherwise IPv6 UDP floods are never reported. Its
	// own per-poll budget (separate from the v4 sentCount) keeps a concurrent
	// IPv4 flood from starving IPv6 emission this poll.
	sentCountV6 := 0
	budget = c.newReportBudget(rateMaxBatchSize)
	if c.Maps.UDPRatesV6 != nil {
		err := ebpf.Walk(&c.mapWalker, c.Maps.UDPRatesV6, func(key [16]byte, rate ebpf.ICMPRate) bool {
			if budget.spent() {
				return false
			}
			if rate.Count == 0 {
				return true
			}
			c.observeRateClock(rate.LastTime)
			pps, since, flood := floodPPS(c.prevUDPRatesV6, key, rate, freshness)
			if !flood {
				return true
			}
			if p, sent := c.emitFloodSignal(net.IP(key[:]), pps, since, rate,
				apiv1.SignalType_SIGNAL_UDP_FLOOD, "udp6", budget); sent {
				totalPPS += p
				sentCountV6++
			}
			return true
		})
		if err != nil {
			c.warnMapWalk("Failed to walk IPv6 UDP rate map", err)
		}
	}

	if metrics.UDPTotalRate != nil {
		metrics.UDPTotalRate.Set(totalPPS)
	}
	if sent := sentCount + sentCountV6; sent > 0 {
		c.Logger.WithField("count", sent).Debug("Sent UDP flood signals")
	}
}

// sendBadFlagsAlerts polls the kernel bad_flags/bad_flags_v6 maps (populated
// by the XDP program whenever it detects and drops a SYN+FIN, Xmas, or NULL
// scan packet) and emits a SIGNAL_BAD_FLAGS signal for each newly observed
// scan. Without this, these detections were previously invisible outside
// the kernel: the analyzer already fully supports SIGNAL_BAD_FLAGS, but
// nothing ever produced it.
func (c *Collector) sendBadFlagsAlerts() {
	if c.Maps == nil {
		return
	}

	const maxBatchSize = 1000
	sentCount := 0
	budget := c.newReportBudget(maxBatchSize)

	if c.Maps.BadFlags != nil {
		err := ebpf.Walk(&c.mapWalker, c.Maps.BadFlags, func(ip uint32, info ebpf.BadFlagsInfo) bool {
			if budget.spent() {
				return false
			}
			if info.LastSeen == 0 {
				return true
			}
			if prev, ok := c.prevBadFlagsSeen[ip]; ok && info.LastSeen <= prev {
				return true
			}

			ipAddr := ipv4FromKey(ip)
			if c.checkAllowlist(ipAddr) {
				c.prevBadFlagsSeen[ip] = info.LastSeen
				return true
			}
			verified, ok := budget.admit(c, ipAddr, info.LastSeen)
			if !ok {
				return true // not marked as seen, so a later poll reports it
			}
			c.prevBadFlagsSeen[ip] = info.LastSeen

			asn, org := "", ""
			if c.GeoIP != nil {
				asn, org = c.GeoIP.Lookup(ipAddr)
			}

			c.sendSignal(&apiv1.Signal{
				Id:        fmt.Sprintf("bad-flags-%d-%d", ip, info.LastSeen),
				Timestamp: timestamppb.Now(),
				Type:      apiv1.SignalType_SIGNAL_BAD_FLAGS,
				Source:    apiv1.SignalSource_SOURCE_EBPF,
				Ip:        ipAddr,
				Asn:       asn,
				Org:       org,
				Weight:    10,
				Metadata: map[string]string{
					"scan_type": ebpf.BadFlagsScanName(info.ScanType),
					"flags_raw": fmt.Sprintf("0x%02x", info.FlagsRaw),
				},
				SourceVerified: verified,
			})
			sentCount++
			return true
		})
		if err != nil {
			c.warnMapWalk("Failed to walk IPv4 bad flags map", err)
		}
	}

	budget = c.newReportBudget(maxBatchSize)
	if c.Maps.BadFlagsV6 != nil {
		err := ebpf.Walk(&c.mapWalker, c.Maps.BadFlagsV6, func(saddr [16]byte, info ebpf.BadFlagsInfo) bool {
			if budget.spent() {
				return false
			}
			if info.LastSeen == 0 {
				return true
			}
			if prev, ok := c.prevBadFlagsSeenV6[saddr]; ok && info.LastSeen <= prev {
				return true
			}

			addr := saddr // escapes; copy only past the dedupe gate
			ipAddr := net.IP(addr[:])
			if c.checkAllowlist(ipAddr) {
				c.prevBadFlagsSeenV6[saddr] = info.LastSeen
				return true
			}
			verified, ok := budget.admit(c, ipAddr, info.LastSeen)
			if !ok {
				return true // not marked as seen, so a later poll reports it
			}
			c.prevBadFlagsSeenV6[saddr] = info.LastSeen

			asn, org := "", ""
			if c.GeoIP != nil {
				asn, org = c.GeoIP.Lookup(ipAddr)
			}

			c.sendSignal(&apiv1.Signal{
				Id:        fmt.Sprintf("bad-flags-v6-%s-%d", ipAddr.String(), info.LastSeen),
				Timestamp: timestamppb.Now(),
				Type:      apiv1.SignalType_SIGNAL_BAD_FLAGS,
				Source:    apiv1.SignalSource_SOURCE_EBPF,
				Ip:        ipAddr,
				Asn:       asn,
				Org:       org,
				Weight:    10,
				Metadata: map[string]string{
					"scan_type": ebpf.BadFlagsScanName(info.ScanType),
					"flags_raw": fmt.Sprintf("0x%02x", info.FlagsRaw),
				},
				SourceVerified: verified,
			})
			sentCount++
			return true
		})
		if err != nil {
			c.warnMapWalk("Failed to walk IPv6 bad flags map", err)
		}
	}

	if sentCount > 0 {
		c.Logger.WithField("count", sentCount).Debug("Sent bad TCP flags signals")
	}
}

func computePPS[K comparable](prev map[K]prevRate, ip K, rate ebpf.ICMPRate) float64 {
	if prev == nil {
		return float64(rate.Count)
	}
	pr, ok := prev[ip]
	storePrevRate(prev, ip, rate)
	return ppsFromWindow(pr, ok, rate)
}

const bpfRateWindow = time.Second

type rateFreshness struct {
	nowNS  uint64
	maxAge time.Duration
	known  bool
}

func newRateFreshness(nowNS uint64, pollInterval time.Duration) rateFreshness {
	return rateFreshness{nowNS: nowNS, maxAge: bpfRateWindow + pollInterval, known: true}
}

func (f rateFreshness) stale(lastTime uint64) bool {
	if !f.known || lastTime >= f.nowNS {
		return false
	}
	return f.nowNS-lastTime > uint64(f.maxAge)
}

func (c *Collector) rateFreshness() rateFreshness {
	nowNS, err := monotonicNowNS()
	if err != nil {
		c.warnMapWalk("Failed to read monotonic clock for rate maps", err)
		return rateFreshness{}
	}
	return newRateFreshness(nowNS, c.pollInterval())
}

func (c *Collector) pollInterval() time.Duration {
	if c.Config.PollInterval <= 0 {
		return time.Second
	}
	return c.Config.PollInterval
}

// floodPPS returns the source's rate, when the window it was counted in
// started (kernel monotonic ns) and whether it is a flood.
func floodPPS[K comparable](prev map[K]prevRate, ip K, rate ebpf.ICMPRate, freshness rateFreshness) (pps float64, since uint64, flood bool) {
	if freshness.stale(rate.LastTime) {
		delete(prev, ip)
		return 0, 0, false
	}
	last := prev[ip]
	pps = computePPS(prev, ip, rate)
	since = rate.LastTime
	if pps > float64(rate.Count) { // the count of the previous window
		since = last.lastTime
	}
	return pps, since, pps >= rateMinFloodPPS
}

// storePrevRate keeps a sample only when it could matter next poll. A stored
// sample changes ppsFromWindow's answer only on a window roll, and then yields
// the stored count; a sub-threshold count can never pass the flood gate, and
// without it the current count (smaller still, since the window rolled) is
// used instead. Dropping it is therefore invisible to signalling, and keeps a
// spoofed-source flood from filling these maps with millions of sources.
func storePrevRate[K comparable](prev map[K]prevRate, ip K, rate ebpf.ICMPRate) {
	if float64(rate.Count) >= rateMinFloodPPS {
		prev[ip] = prevRate{lastTime: rate.LastTime, count: rate.Count}
	} else {
		delete(prev, ip)
	}
}

type walkErrLog struct {
	at         time.Time
	suppressed int
}

const walkErrLogInterval = time.Minute

// warnMapWalk rate-limits per message: on pre-5.6 kernels the per-key
// fallback can abort on every poll while a flood churns the LRU maps.
func (c *Collector) warnMapWalk(msg string, err error) {
	now := time.Now()
	if c.walkErrLogged == nil {
		c.walkErrLogged = make(map[string]walkErrLog)
	}
	l, seen := c.walkErrLogged[msg]
	if seen && now.Sub(l.at) < walkErrLogInterval {
		l.suppressed++
		c.walkErrLogged[msg] = l
		return
	}
	entry := c.Logger.WithError(err)
	if l.suppressed > 0 {
		entry = entry.WithField("suppressed", l.suppressed)
	}
	entry.Warn(msg)
	c.walkErrLogged[msg] = walkErrLog{at: now}
}

func (c *Collector) observeRateClock(t uint64) {
	if t > c.rateClock {
		c.rateClock = t
	}
}

func ipv4FromKey(k uint32) net.IP {
	b := make(net.IP, 4)
	binary.LittleEndian.PutUint32(b, k)
	return b
}

// ppsFromWindow derives a pps estimate from the current and previous window
// samples.
func ppsFromWindow(pr prevRate, ok bool, rate ebpf.ICMPRate) float64 {
	if !ok {
		return float64(rate.Count)
	}
	if rate.LastTime == pr.lastTime {
		return float64(rate.Count)
	}
	if rate.LastTime > pr.lastTime && rate.Count < pr.count {
		// Window rolled; use previous window's peak count
		return float64(pr.count)
	}
	return float64(rate.Count)
}

// The kernel rate/bad-flags maps are LRU_HASH and self-evict under churn, but
// the userspace bookkeeping maps that shadow them (prevICMPRates, prevUDPRates,
// their IPv6 variants, and prevBadFlagsSeen/prevBadFlagsSeenV6) are plain Go
// maps that would otherwise grow for the process lifetime: every distinct
// source ever observed leaves an entry behind even after the kernel forgets it.
// Under a high-cardinality spoofed-source flood that is an unbounded memory
// leak, and it leaves the IPv6 shadows growing while the IPv4 ones are bounded.
//
// pruneStaleState bounds them the same way the kernel does. Entry values carry
// the kernel monotonic timestamp (bpf_ktime_get_ns) of when the source was last
// seen, so the largest timestamp across all maps approximates "now" on the
// kernel clock. Anything older than prevStateStaleWindowNs is dropped. A hard
// per-map cap is a final safety valve against adversarial cardinality bursts
// faster than the window: if a map still exceeds it, the map is reset, which at
// worst re-emits already-deduplicated signals for one poll cycle.
const (
	prevStateStaleWindowNs uint64 = 300 * 1_000_000_000 // 5 minutes of kernel monotonic time
	prevStateHardCap              = 1 << 18             // 262144 entries per map
)

func (c *Collector) pruneStaleState() {
	maxClock := c.rateClock
	for _, v := range c.prevICMPRates {
		if v.lastTime > maxClock {
			maxClock = v.lastTime
		}
	}
	for _, v := range c.prevUDPRates {
		if v.lastTime > maxClock {
			maxClock = v.lastTime
		}
	}
	for _, v := range c.prevICMPRatesV6 {
		if v.lastTime > maxClock {
			maxClock = v.lastTime
		}
	}
	for _, v := range c.prevUDPRatesV6 {
		if v.lastTime > maxClock {
			maxClock = v.lastTime
		}
	}
	for _, ts := range c.prevBadFlagsSeen {
		if ts > maxClock {
			maxClock = ts
		}
	}
	for _, ts := range c.prevBadFlagsSeenV6 {
		if ts > maxClock {
			maxClock = ts
		}
	}

	prunePrevRateMap(c.prevICMPRates, maxClock, c.Logger)
	prunePrevRateMap(c.prevUDPRates, maxClock, c.Logger)
	prunePrevRateMapV6(c.prevICMPRatesV6, maxClock, c.Logger)
	prunePrevRateMapV6(c.prevUDPRatesV6, maxClock, c.Logger)
	prunePrevSeenMap(c.prevBadFlagsSeen, maxClock, c.Logger)
	prunePrevSeenMap(c.prevBadFlagsSeenV6, maxClock, c.Logger)
	c.pruneEgressState(time.Now())
}

func prunePrevRateMap(m map[uint32]prevRate, maxClock uint64, logger *logrus.Logger) {
	if maxClock > prevStateStaleWindowNs {
		cutoff := maxClock - prevStateStaleWindowNs
		for k, v := range m {
			if v.lastTime < cutoff {
				delete(m, k)
			}
		}
	}
	if len(m) > prevStateHardCap {
		if logger != nil {
			logger.WithField("size", len(m)).Warn("prev-rate state exceeded hard cap under high cardinality; resetting")
		}
		for k := range m {
			delete(m, k)
		}
	}
}

func prunePrevRateMapV6(m map[[16]byte]prevRate, maxClock uint64, logger *logrus.Logger) {
	if maxClock > prevStateStaleWindowNs {
		cutoff := maxClock - prevStateStaleWindowNs
		for k, v := range m {
			if v.lastTime < cutoff {
				delete(m, k)
			}
		}
	}
	if len(m) > prevStateHardCap {
		if logger != nil {
			logger.WithField("size", len(m)).Warn("prev-rate v6 state exceeded hard cap under high cardinality; resetting")
		}
		for k := range m {
			delete(m, k)
		}
	}
}

func prunePrevSeenMap[K comparable](m map[K]uint64, maxClock uint64, logger *logrus.Logger) {
	if maxClock > prevStateStaleWindowNs {
		cutoff := maxClock - prevStateStaleWindowNs
		for k, ts := range m {
			if ts < cutoff {
				delete(m, k)
			}
		}
	}
	if len(m) > prevStateHardCap {
		if logger != nil {
			logger.WithField("size", len(m)).Warn("prev-seen state exceeded hard cap under high cardinality; resetting")
		}
		for k := range m {
			delete(m, k)
		}
	}
}

// floodRateParams bundles the constants shared by the ICMP/UDP rate readers.
const (
	rateMaxBatchSize = 1000   // Limit signals per poll
	rateMinFloodPPS  = 1000.0 // Avoid false positives on legitimate bursts
)

// emitFloodSignal applies the allowlist and pps-threshold gates and, if the
// source qualifies, builds and sends one flood signal. It returns the pps it
// contributed (0 when skipped) and whether a signal was sent, so v4 and v6
// callers share identical gating and cannot drift apart. since is when the
// window pps was counted in started.
func (c *Collector) emitFloodSignal(ipAddr net.IP, pps float64, since uint64, rate ebpf.ICMPRate, sigType apiv1.SignalType, idPrefix string, budget *reportBudget) (float64, bool) {
	// Threshold first: it is a float compare, the allowlist is a locked CIDR
	// scan, and nearly every entry fails the threshold during a spoofed flood.
	if pps < rateMinFloodPPS {
		return 0, false
	}
	if c.checkAllowlist(ipAddr) {
		return 0, false
	}
	// The rate-map iterators reuse a single key buffer across iterations and
	// signals are marshaled asynchronously off signalQueue, so the address must
	// be copied before it is retained; aliasing ipAddr ships every signal with
	// the last-iterated source IP. Formatting the id here (post-gate) also keeps
	// the per-entry string allocation off the sub-threshold/allowlisted paths.
	ip := append(net.IP(nil), ipAddr...)
	verified, ok := budget.admit(c, ip, since)
	if !ok {
		return 0, false
	}
	asn, org := "", ""
	if c.GeoIP != nil {
		asn, org = c.GeoIP.Lookup(ip)
	}
	c.sendSignal(&apiv1.Signal{
		Id:        idPrefix + "-" + ip.String(),
		Timestamp: timestamppb.Now(),
		Type:      sigType,
		Source:    apiv1.SignalSource_SOURCE_EBPF,
		Ip:        ip,
		Asn:       asn,
		Org:       org,
		Weight:    pps,
		Metadata: map[string]string{
			"count":     fmt.Sprintf("%d", rate.Count),
			"last_time": fmt.Sprintf("%d", rate.LastTime),
			"pps":       fmt.Sprintf("%.2f", pps),
		},
		SourceVerified: verified,
	})
	return pps, true
}

// runBlockGC garbage collects expired blocks from eBPF maps
func (c *Collector) runBlockGC() {
	defer c.wg.Done()

	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-c.ctx.Done():
			return
		case <-ticker.C:
			c.gcExpiredBlocks()
			if c.Config.Mode == ebpf.ModeScrub {
				c.markEmptyTables()
			}
		}
	}
}

// gcExpiredBlocks removes expired blocks from eBPF maps
func (c *Collector) gcExpiredBlocks() {
	if c.Maps == nil || c.Maps.BlockedIPs == nil || c.Maps.BlockedIPsV6 == nil {
		return
	}

	expired, err := c.Maps.ExpiredBlocks(ebpf.MonotonicNowNs, c.Config.BlockDuration)
	if err != nil {
		c.Logger.WithError(err).Warn("GC: Skipped block expiry pass")
		return
	}

	for _, block := range expired {
		deleted, err := c.Maps.DeleteExpiredBlock(block)
		if err != nil {
			c.Logger.WithError(err).WithField("ip", block.Addr).Warn("GC: Failed to unblock expired IP")
			continue
		}
		if deleted {
			c.Logger.WithField("ip", block.Addr).Debug("GC: Unblocked expired IP")
		}
	}
}

// sendSignal sends a signal to the analyzer (thread-safe)
func (c *Collector) sendSignal(signal *apiv1.Signal) {
	// Fast path: non-blocking enqueue.
	select {
	case c.signalQueue <- signal:
		c.recordSignalQueued()
		return
	default:
	}

	// Queue full. Make room by dropping the oldest, then retry the enqueue
	// exactly once - still non-blocking. Concurrent producers (the poll loop,
	// perf/incident readers, and synchronous SPOE callbacks all call
	// sendSignal) may refill the slot we just freed before our retry runs. The
	// previous implementation used an unconditional `c.signalQueue <- signal`
	// here, which blocks in exactly that race - stalling a synchronous SPOE
	// callback, and with it HAProxy request handling and shutdown. Instead we
	// drop THIS signal if the retry can't proceed: under sustained overload we
	// always shed load rather than apply backpressure to the caller, which is
	// the intended ring-buffer semantics.
	select {
	case <-c.signalQueue: // Drop oldest
		c.recordSignalDrop()
	default:
		// Already drained by another producer; fall through to the retry.
	}

	select {
	case c.signalQueue <- signal:
		c.recordSignalQueued()
	default:
		c.recordSignalDrop()
	}
}

func (c *Collector) recordSignalQueued() {
	ql := len(c.signalQueue)
	metrics.CollectorSignalQueueDepth.Set(float64(ql))
	if c.Logger != nil && c.Logger.IsLevelEnabled(logrus.DebugLevel) {
		c.Logger.WithField("queue_len", ql).Debug("Signal queued")
	}
}

func (c *Collector) recordSignalDrop() {
	metrics.CollectorSignalQueueDrops.Inc()
	c.dropLogMu.Lock()
	c.dropLogCount++
	if time.Since(c.dropLogLast) > 5*time.Second {
		c.Logger.WithField("drops", c.dropLogCount).Warn("Signal queue full, dropped signals")
		c.dropLogLast = time.Now()
		c.dropLogCount = 0
	}
	c.dropLogMu.Unlock()
}

// signalSendTimeout bounds how long signalSender waits for a single
// stream.Send() call to the analyzer before treating the connection as
// stuck and forcing a reconnect. Without this, a stalled/slow-reading
// analyzer can block the single sender goroutine indefinitely: the
// signal queue then fills up silently ("queuing but not processing")
// while manageAnalyzerConnection never notices anything is wrong, since
// it only detects disconnects via a failing stream.Recv().
const signalSendTimeout = 2 * time.Second

// signalSender drains the signal queue and sends to analyzer
func (c *Collector) signalSender() {
	defer c.wg.Done()

	c.Logger.Info("Signal sender goroutine started")

	depthTicker := time.NewTicker(time.Second)
	defer depthTicker.Stop()

	for {
		select {
		case <-c.ctx.Done():
			c.Logger.Info("Signal sender stopping")
			return
		case <-depthTicker.C:
			metrics.SPOEQueueDepth.Set(float64(len(c.signalQueue)))
		case signal := <-c.signalQueue:
			c.sendQueued(signal)
		case signal := <-c.ruleReports:
			c.sendQueued(signal)
		}
	}
}

func (c *Collector) sendQueued(signal *apiv1.Signal) {
	if !c.connected.Load() {
		c.Logger.Debug("Not connected to analyzer, skipping signal")
		return // Not connected, skip
	}

	// Copy the stream reference under the lock, then send
	// outside of it. Holding c.mu across the (potentially
	// blocking) Send() call would also block connectToAnalyzer
	// and Stop() from acquiring the same mutex, preventing any
	// reconnect from ever happening while a send is stuck.
	c.mu.Lock()
	stream := c.signalStream
	c.mu.Unlock()
	if stream == nil {
		return
	}

	start := time.Now()
	if err := c.sendSignalWithTimeout(stream, signal, signalSendTimeout); err != nil {
		c.Logger.WithError(err).Warn("Failed to send signal to analyzer")
		if errors.Is(err, errSignalSendTimedOut) {
			// The stream appears stuck (e.g. analyzer stopped
			// reading). Tear down the connection so
			// manageAnalyzerConnection redials immediately
			// instead of silently backlogging the queue.
			c.resetAnalyzerConnection()
		}
	} else if c.Logger.IsLevelEnabled(logrus.DebugLevel) {
		c.Logger.WithFields(logrus.Fields{
			"type": signal.Type.String(),
			"ip":   net.IP(signal.Ip).String(),
		}).Debug("Signal sent to analyzer")
	}
	metrics.SPOEProcessingLatency.Observe(time.Since(start).Seconds())
}

var errSignalSendTimedOut = errors.New("timed out sending signal to analyzer")

// sendSignalWithTimeout calls stream.Send in a goroutine and bounds how
// long we wait for it to return. gRPC's ClientStream.Send does not accept
// a per-call context/deadline, so this is the only way to detect a stuck
// send without blocking the sender goroutine forever.
func (c *Collector) sendSignalWithTimeout(stream apiv1.AnalyzerService_StreamSignalsClient, signal *apiv1.Signal, timeout time.Duration) error {
	done := make(chan error, 1)
	go func() {
		done <- stream.Send(signal)
	}()

	select {
	case err := <-done:
		return err
	case <-time.After(timeout):
		return errSignalSendTimedOut
	}
}

// resetAnalyzerConnection tears down the current analyzer connection so
// manageAnalyzerConnection's loop redials on its next iteration, instead
// of waiting for a Recv() error that may never come while Send() is
// wedged on a half-broken stream.
func (c *Collector) resetAnalyzerConnection() {
	c.mu.Lock()
	if c.analyzerConn != nil {
		c.analyzerConn.Close()
		c.analyzerConn = nil
		c.analyzerClient = nil
		c.signalStream = nil
	}
	c.mu.Unlock()
	c.connected.Store(false)
}

// SPOE callback implementations - these forward to analyzer

func (c *Collector) emitSignal(signal *apiv1.Signal) {
	c.sendSignal(signal)
}

// policyBlockMetrics reads the kernel counters at scrape time, so the
// exported counters are exact rather than sampled by a poll loop.
type policyBlockMetrics struct {
	read   func() ([]ebpf.PolicyCounter, error)
	logger *logrus.Logger
}

func (m *policyBlockMetrics) Describe(ch chan<- *prometheus.Desc) {
	ch <- metrics.PolicyBlockedPacketsDesc
	ch <- metrics.PolicyBlockedBytesDesc
}

func (m *policyBlockMetrics) Collect(ch chan<- prometheus.Metric) {
	st, err := m.read()
	if err != nil {
		m.logger.WithError(err).Warn("Failed to read policy block counters")
		return
	}
	for i, family := range ebpf.PolicyFamilyNames {
		ch <- prometheus.MustNewConstMetric(metrics.PolicyBlockedPacketsDesc, prometheus.CounterValue, float64(st[i].Packets), family)
		ch <- prometheus.MustNewConstMetric(metrics.PolicyBlockedBytesDesc, prometheus.CounterValue, float64(st[i].Bytes), family)
	}
}

// startCollectorMetricsServer creates a metrics server that only exposes SPOE-related metrics
func (c *Collector) startCollectorMetricsServer() *http.Server {
	// Create a custom registry that only includes SPOE handler metrics
	registry := prometheus.NewRegistry()

	// Register only SPOE handler/queue metrics (not analysis metrics)
	registry.MustRegister(metrics.SPOEHandlerLatency)
	registry.MustRegister(metrics.SPOEQueueDepth)
	registry.MustRegister(metrics.SPOEQueueDrops)
	registry.MustRegister(metrics.SPOEProcessingLatency)
	registry.MustRegister(metrics.KernelIncidents)
	registry.MustRegister(metrics.PerfLostSamples)
	metrics.PerfLostSamples.WithLabelValues("tcp_metadata").Add(0)
	metrics.PerfLostSamples.WithLabelValues("incidents").Add(0)

	// Egress accounting is produced by this process, so it is only ever
	// observable here -- the analyzer's registry would report a constant 0.
	registry.MustRegister(metrics.EgressVolumeSignals)
	registry.MustRegister(metrics.EgressBytesReported)
	if c.Maps != nil {
		registry.MustRegister(&policyBlockMetrics{read: c.Maps.ReadPolicyBlockStats, logger: c.Logger})
	}

	mux := http.NewServeMux()
	if c.Config.Mode == ebpf.ModeScrub {
		sm := &scrubMetrics{
			stats:       c.Maps.ReadScrubStats,
			ready:       c.scrubReady,
			analyzer:    c.analyzerReady.status,
			ruleMatches: c.Maps.RuleMatches,
			ruleCounts:  c.rules.Counts,
			settings:    c.settings.overrideCounts,
			logger:      c.Logger,
		}
		if c.hw != nil {
			sm.hardware = c.hw
		}
		if c.Config.ScrubConnections > 0 {
			sm.connections = c.Maps.ReadConnectionStats
		}
		if c.synCookiesEnabled() {
			sm.synCookies = c.Maps.ReadSynCookieStats
			sm.verified = func() (int, int, error) {
				now, err := monotonicNowNS()
				if err != nil {
					return 0, 0, err
				}
				return c.Maps.CountVerifiedSources(&c.mapWalker, now, c.settings.synCookieTTL())
			}
		}
		registry.MustRegister(sm)
		if c.fingerprints != nil {
			registry.MustRegister(&fingerprintOverflowMetric{read: c.Maps.FingerprintOverflow, logger: c.Logger})
			registry.MustRegister(metrics.ScrubFingerprintBuckets)
			registry.MustRegister(metrics.ScrubFingerprintCapped)
			registry.MustRegister(metrics.ScrubFingerprintDrainErrors)
			metrics.ScrubFingerprintCapped.WithLabelValues("bucket").Add(0)
			metrics.ScrubFingerprintCapped.WithLabelValues("destination").Add(0)
		}
		mux.Handle("/readyz", readyzHandler(c.scrubReady, c.analyzerReady.degraded))
	}
	mux.Handle("/metrics", promhttp.HandlerFor(registry, promhttp.HandlerOpts{}))

	return &http.Server{
		Addr:    c.Config.MetricsAddr,
		Handler: mux,
		// The default addr binds all interfaces; without timeouts a
		// slowloris client trickling header bytes pins goroutines and fds
		// indefinitely.
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}
}

// parseAllowlist parses comma-separated CIDR strings into IPNet slices
func parseAllowlist(cidrs string, logger *logrus.Logger) []*net.IPNet {
	if cidrs == "" {
		return nil
	}

	var nets []*net.IPNet
	for _, cidr := range strings.Split(cidrs, ",") {
		cidr = strings.TrimSpace(cidr)
		if cidr == "" {
			continue
		}

		// Handle single IPs without /prefix
		if !strings.Contains(cidr, "/") {
			if strings.Contains(cidr, ":") {
				cidr = cidr + "/128" // IPv6
			} else {
				cidr = cidr + "/32" // IPv4
			}
		}

		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			logger.WithError(err).WithField("cidr", cidr).Warn("Invalid CIDR in allowlist")
			continue
		}
		// Go's IPNet renders an IPv4-mapped IPv6 prefix of /96 or shorter as
		// 0.0.0.0/0, so userspace Contains would exempt every IPv4 source
		// while the kernel trie only holds the mapped IPv6 key. Such entries
		// are ambiguous operator input; reject them loudly instead of
		// enforcing a widening nobody asked for.
		if ones, bits := ipNet.Mask.Size(); bits == 128 && ones <= 96 &&
			ipNet.IP.To4() != nil {
			logger.WithField("cidr", cidr).Warn(
				"Mapped IPv6 allowlist prefix of /96 or shorter exempts all IPv4 in userspace; rejecting it. Use the plain IPv4 prefix instead")
			continue
		}
		nets = append(nets, ipNet)
		logger.WithField("cidr", cidr).Debug("Added to allowlist")
	}

	return nets
}

// parsePolicyRules parses -policy flag values of the form
// "CIDR=action,CIDR=action,..." (action = "block" or "monitor") into
// ebpf.PolicyRule entries. "=" is used (not ":") because IPv6 addresses
// contain colons, which would make CIDR:action ambiguous to split.
// Invalid entries are skipped with an error collected via errors.Join;
// parsing continues so a single typo doesn't silently disable every rule.
func parsePolicyRules(spec string) ([]ebpf.PolicyRule, error) {
	if spec == "" {
		return nil, nil
	}

	var rules []ebpf.PolicyRule
	var errs []error
	for _, entry := range strings.Split(spec, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}

		idx := strings.LastIndex(entry, "=")
		if idx < 0 {
			errs = append(errs, fmt.Errorf("invalid policy entry %q (want CIDR=action)", entry))
			continue
		}
		cidr := strings.TrimSpace(entry[:idx])
		actionStr := strings.TrimSpace(entry[idx+1:])

		if !strings.Contains(cidr, "/") {
			if strings.Contains(cidr, ":") {
				cidr = cidr + "/128"
			} else {
				cidr = cidr + "/32"
			}
		}

		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			errs = append(errs, fmt.Errorf("invalid CIDR %q in policy entry %q: %w", entry[:idx], entry, err))
			continue
		}

		action, err := ebpf.ParsePolicyAction(actionStr)
		if err != nil {
			errs = append(errs, fmt.Errorf("invalid policy entry %q: %w", entry, err))
			continue
		}

		rules = append(rules, ebpf.PolicyRule{Net: ipNet, Action: action})
	}

	return rules, errors.Join(errs...)
}

// logScrubPorts records how each scrub port is attached and warns about
// states that make forwarding slow or lossy (docs/scrub-hardware.md).
func (c *Collector) logScrubPorts() {
	for _, p := range c.Loader.ScrubPorts() {
		fields := logrus.Fields{"role": p.Role, "interface": p.Name, "xdp_mode": "native"}
		if p.Generic {
			fields["xdp_mode"] = "generic"
		}
		if p.Features != nil {
			fields["xdp_features"] = p.Features.XDP.String()
			fields["xdp_rx_metadata"] = p.Features.RxMetadata.String()
		} else if p.FeaturesErr != nil {
			fields["xdp_features"] = "unknown: " + p.FeaturesErr.Error()
		}
		c.Logger.WithFields(fields).Info("Scrub port attached")
		for _, w := range nic.ScrubPortWarnings(p.Role, p.Generic, p.Features) {
			c.Logger.WithFields(logrus.Fields{"role": p.Role, "interface": p.Name}).Warn(w)
		}
	}
}
