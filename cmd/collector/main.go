package main

import (
	"context"
	"flag"
	"fmt"
	"math"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/sirupsen/logrus"

	"PacketYeeter/pkg/buildinfo"
	"PacketYeeter/pkg/collector"
	"PacketYeeter/pkg/collector/ebpf"
	"PacketYeeter/pkg/grpctls"
)

func main() {
	var (
		iface           = flag.String("i", "eth0", "Network interface to attach to (the outside port in scrub mode)")
		mode            = flag.String("mode", "host", "host: protect this host; scrub: forward clean traffic from -i to -inside-if")
		insideIf        = flag.String("inside-if", "", "Scrub mode: inside port that clean traffic is forwarded to")
		xdpMode         = flag.String("xdp-mode", "auto", "XDP attach mode: auto, native or generic")
		allowGeneric    = flag.Bool("allow-generic", false, "Scrub mode: allow generic XDP (labs only, far slower)")
		readyzDrain     = flag.Duration("readyz-drain", collector.DefaultReadyzDrain, "Scrub mode: how long /readyz reports not ready on shutdown before detaching")
		readyzAnalyzer  = flag.Duration("readyz-analyzer-grace", collector.DefaultReadyzAnalyzerGrace, "Scrub mode: >0 makes /readyz require the analyzer stream, staying ready this long after it breaks; 0 = analyzer only reported as degraded")
		hsTimeout       = flag.Duration("handshake-timeout", collector.DefaultHandshakeTimeout, "How long a SYN may go without the client's ACK before it is reported as an incomplete handshake")
		slowPathPPS     = flag.Uint("scrub-slow-path-pps", collector.DefaultScrubSlowPathPPS, "Scrub mode: max packets/s handed to the kernel slow path across all CPUs, excess dropped (0 = unlimited)")
		fpInterval      = flag.Duration("fingerprint-interval", collector.DefaultFingerprintInterval, "Scrub mode: how often per-destination traffic fingerprints and rule counters are sent to the analyzer (0 = no fingerprints, rule counters every 10s)")
		fpTop           = flag.Int("fingerprint-top", collector.DefaultFingerprintTop, "Scrub mode: fingerprint buckets sent per destination and interval, busiest first")
		synCookies      = flag.String("scrub-syn-cookies", "off", "Scrub mode: answer SYNs from unverified sources with a SYN cookie instead of forwarding them: off, auto (only destinations over -scrub-syn-cookie-syn-pps) or on. Linux 6.0+")
		synCookieStyle  = flag.String("scrub-syn-cookie-style", "oos", "Scrub mode: oos (out-of-sequence SYN-ACK; the client's RST verifies it and its SYN retry passes) or reset (valid SYN-ACK; the client's ACK verifies it and the node resets that connection)")
		synCookiePPS    = flag.Uint("scrub-syn-cookie-syn-pps", collector.DefaultSynCookieSynPPS, "Scrub mode: SYNs per second to one destination, across all CPUs, that start challenges in -scrub-syn-cookies auto (held for 30s)")
		synCookieTotal  = flag.Uint("scrub-syn-cookie-total-syn-pps", 0, "Scrub mode: SYNs per second to all destinations together, without those already over -scrub-syn-cookie-syn-pps, that start challenges for all of them in -scrub-syn-cookies auto (held for 30s), for floods spread over many destinations (0 = off)")
		synCookieMax    = flag.Uint("scrub-syn-cookie-max-pps", 0, "Scrub mode: max SYN cookie challenges sent per second across all CPUs; unverified SYNs over it are dropped unanswered (0 = unlimited)")
		synCookieTTL    = flag.Duration("scrub-syn-cookie-ttl", collector.DefaultSynCookieTTL, "Scrub mode: how long a source that answered a challenge stays verified")
		handshakeLRU    = flag.String("scrub-handshake-lru", "auto", "Scrub mode: LRU lists of the handshake maps: auto (per-CPU, sized for the online CPUs; common when that needs over 1M entries), percpu or common")
		connections     = flag.Uint("scrub-connections", 0, "Scrub mode: TCP connections remembered per address family, so that DROP_UNESTABLISHED rules can drop packets of no known connection, e.g. 262144 (about 82 MiB); 0 = off")
		connFloodPPS    = flag.Uint("scrub-connection-flood-pps", ebpf.DefaultConnectionFloodPPS, "Scrub mode: with -scrub-connections, the largest flood in packets/s during which connections that were already open are still learned; costs 8 bytes per packet, rounded up to a power of two")
		connSample      = flag.Uint("scrub-connection-count-sample", 1, "Scrub mode: with -scrub-connections, judge one in this many packets for destinations whose UNESTABLISHED rules only count, and scale the counts up; connections are learned more slowly. A power of two up to 1024 (1 = all)")
		handshakeSample = flag.Uint("scrub-handshake-sample", 1, "Scrub mode: track one in this many TCP handshakes and scale the reports up; a power of two up to 1024 (1 = all)")
		fpSample        = flag.Uint("fingerprint-sample", 1, "Scrub mode: count one in this many packets in the fingerprints and scale the counts up; a power of two up to 1024 (1 = all)")
		fpDropSample    = flag.Uint("fingerprint-drop-sample", 1, "Scrub mode: like -fingerprint-sample, for dropped packets; the higher of the two applies to them (1 = as -fingerprint-sample)")
		handshakeMin    = flag.Uint("scrub-handshake-min-syns", 0, "Scrub mode: track only one in 16 handshakes of sources that send at most this many SYNs per second, up to 1000; much cheaper under SYN floods, but hides slow attackers (0 = track all)")
		fpExactTotals   = flag.Bool("fingerprint-exact-totals", false, "Scrub mode: once a flood fills the fingerprint map, count further packets with less detail instead of estimating the totals per destination; floods from random sources and ports cost more, and analyzers must be upgraded first")
		routeCache      = flag.Bool("scrub-route-cache", false, "Scrub mode: reuse a destination's route and neighbour for up to 67 ms instead of looking them up for every packet; not for nodes with source-based routing or several stateful next hops")
		hwPredrop       = flag.Bool("scrub-hw-predrop", false, "Scrub mode: also drop the packets of simple DROP rules in the network card, before they cost CPU time. mlx5 cards only; needs 'ethtool -K <outside> hw-tc-offload on'. Not in -dry-run")
		hwPredropPPS    = flag.Uint64("scrub-hw-predrop-min-pps", 0, "Scrub mode: with -scrub-hw-predrop, only move rules into the network card that drop at least this many packets/s; smaller attacks then keep their senders in the fingerprints (0 = every rule the card can match exactly)")
		analyzerAddr    = flag.String("analyzer-addr", "127.0.0.1:9090", "Analyzer gRPC address")
		analyzerTLSCA   = flag.String("analyzer-tls-ca", "", "PEM CA bundle that verifies the analyzer's certificate; enables TLS. Re-read on change")
		analyzerTLSCert = flag.String("analyzer-tls-cert", "", "PEM client certificate for mTLS to the analyzer (requires -analyzer-tls-key and -analyzer-tls-ca). Re-read on change")
		analyzerTLSKey  = flag.String("analyzer-tls-key", "", "PEM private key for -analyzer-tls-cert. Re-read on change")
		analyzerTLSName = flag.String("analyzer-tls-server-name", "", "Name to verify in the analyzer's certificate (default: host part of -analyzer-addr)")
		metricsAddr     = flag.String("metrics-addr", ":2112", "Prometheus metrics HTTP listen address")
		spoePort        = flag.Int("spoe-port", 9876, "SPOE agent port")
		socketPath      = flag.String("socket", "/var/run/packetyeeter-collector.sock", "Unix socket for CLI")
		geoIPASNPath    = flag.String("geoip-asn", "", "Path to GeoLite2-ASN.mmdb")
		allowlist       = flag.String("allowlist", "", "Comma-separated CIDRs to allowlist (e.g., 10.0.0.0/8,192.168.1.0/24)")
		policy          = flag.String("policy", "", "Comma-separated per-CIDR policy overrides as CIDR=action (action = block|monitor), e.g. 203.0.113.0/24=block,198.51.100.0/24=monitor")
		blockDuration   = flag.Duration("block-duration", 5*time.Minute, "Default block duration")
		pollInterval    = flag.Duration("poll-interval", 1*time.Second, "How often to poll eBPF maps")
		signalQueueSize = flag.Int("signal-queue-size", 10000, "Collector signal queue size")
		dryRun          = flag.Bool("dry-run", false, "Monitor mode: log/count the collector's own kernel-space detections (bad flags, SYN flood, ICMP/UDP rate limits) without dropping traffic")
		egressAccount   = flag.Bool("egress-accounting", false, "Count bytes transmitted to each client on the TC egress path and report them to the analyzer (feeds sustained-download detection)")
		egressMinBytes  = flag.Uint64("egress-min-bytes", 1<<20, "Smallest per-poll egress byte delta that produces a signal")
		udpFragMode     = flag.String("udp-frag-mode", "rate", "Fragmented UDP / IPv6 fragment policy: rate (default, rate-limit only) or drop (legacy hard-drop)")
		showVersion     = flag.Bool("version", false, "Print build version and exit")
		verbose         = flag.Bool("v", false, "Verbose logging")
	)
	flag.Parse()
	if *showVersion {
		fmt.Println(buildinfo.String())
		return
	}

	logger := logrus.New()
	if *verbose {
		logger.SetLevel(logrus.DebugLevel)
	}
	logger.SetFormatter(&logrus.TextFormatter{FullTimestamp: true})

	fragMode, err := ebpf.ParseUDPFragMode(*udpFragMode)
	if err != nil {
		logrus.WithError(err).Fatal("Invalid -udp-frag-mode")
	}
	collectorMode, err := ebpf.ParseMode(*mode)
	if err != nil {
		logrus.WithError(err).Fatal("Invalid -mode")
	}
	attachMode, err := ebpf.ParseXDPMode(*xdpMode)
	if err != nil {
		logrus.WithError(err).Fatal("Invalid -xdp-mode")
	}
	synCookieMode, err := ebpf.ParseSynCookieMode(*synCookies)
	if err != nil {
		logrus.WithError(err).Fatal("Invalid -scrub-syn-cookies")
	}
	cookieStyle, err := ebpf.ParseSynCookieStyle(*synCookieStyle)
	if err != nil {
		logrus.WithError(err).Fatal("Invalid -scrub-syn-cookie-style")
	}
	hsLRU, err := ebpf.ParseHandshakeLRU(*handshakeLRU)
	if err != nil {
		logrus.WithError(err).Fatal("Invalid -scrub-handshake-lru")
	}

	cfg := collector.Config{
		Interface:    *iface,
		AnalyzerAddr: *analyzerAddr,
		AnalyzerTLS: grpctls.ClientConfig{
			CAFile:     *analyzerTLSCA,
			CertFile:   *analyzerTLSCert,
			KeyFile:    *analyzerTLSKey,
			ServerName: *analyzerTLSName,
		},
		MetricsAddr:     *metricsAddr,
		SPOEAddr:        fmt.Sprintf(":%d", *spoePort),
		SocketPath:      *socketPath,
		GeoIPASNPath:    *geoIPASNPath,
		AllowlistCIDRs:  *allowlist,
		PolicyRules:     *policy,
		BlockDuration:   *blockDuration,
		PollInterval:    *pollInterval,
		SignalQueueSize: *signalQueueSize,
		DryRun:          *dryRun,

		EgressAccounting: *egressAccount,
		EgressMinBytes:   *egressMinBytes,
		UDPFragMode:      fragMode,

		Mode:            collectorMode,
		InsideInterface: *insideIf,
		XDPMode:         attachMode,
		AllowGeneric:    *allowGeneric,
		ReadyzDrain:     *readyzDrain,

		ReadyzAnalyzerGrace: *readyzAnalyzer,

		HandshakeTimeout: *hsTimeout,

		ScrubSlowPathPPS: uint32(min(*slowPathPPS, math.MaxUint32)),

		FingerprintInterval: *fpInterval,
		FingerprintTop:      *fpTop,

		SynCookies:           synCookieMode,
		SynCookieStyle:       cookieStyle,
		SynCookieSynPPS:      uint32(min(*synCookiePPS, math.MaxUint32)),
		SynCookieTotalSynPPS: uint32(min(*synCookieTotal, math.MaxUint32)),
		SynCookieTTL:         *synCookieTTL,
		SynCookieMaxPPS:      uint32(min(*synCookieMax, math.MaxUint32)),

		ScrubHandshakeLRU: hsLRU,
		ScrubConnections:  uint32(min(*connections, math.MaxUint32)),

		ScrubConnectionFloodPPS:    uint32(min(*connFloodPPS, math.MaxUint32)),
		ScrubConnectionCountSample: uint32(min(*connSample, math.MaxUint32)),

		ScrubHandshakeSample: uint32(min(*handshakeSample, math.MaxUint32)),
		FingerprintSample:    uint32(min(*fpSample, math.MaxUint32)),

		FingerprintDropSample: uint32(min(*fpDropSample, math.MaxUint32)),
		ScrubHandshakeMinSYNs: uint32(min(*handshakeMin, math.MaxUint32)),
		ScrubRouteCache:       *routeCache,

		ScrubHWPredrop:       *hwPredrop,
		ScrubHWPredropMinPPS: *hwPredropPPS,

		FingerprintExactTotals: *fpExactTotals,
	}

	coll, err := collector.New(cfg, logger)
	if err != nil {
		logger.WithError(err).Fatal("Failed to create collector")
	}

	// Create context for graceful shutdown
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := coll.Start(ctx); err != nil {
		logger.WithError(err).Fatal("Failed to start collector")
	}

	logger.Info("PacketYeeter Collector started - relaying to analyzer at ", *analyzerAddr)

	// Wait for shutdown signal
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	<-sigChan

	logger.Info("Shutting down collector...")
	// Do not cancel ctx here: in scrub mode Stop keeps the control plane
	// (analyzer commands, block GC, local_addrs sync) running during the
	// -readyz-drain period, and cancels it itself afterwards.

	// Stop with timeout - SPOE library doesn't gracefully handle active connections
	stopTimeout := 5 * time.Second
	if collectorMode == ebpf.ModeScrub {
		stopTimeout += *readyzDrain
	}
	done := make(chan struct{})
	go func() {
		coll.Stop()
		close(done)
	}()

	select {
	case <-done:
		logger.Info("Collector stopped gracefully")
	case <-time.After(stopTimeout):
		logger.Warn("Shutdown timeout - forcing exit")
		if cfg.ScrubHWPredrop && cfg.Mode == ebpf.ModeScrub && !cfg.DryRun {
			logger.Warn("Filters may be left in the network card and go on dropping until the next start; see docs/operations.md#drops-in-the-network-card")
		}
	}
}
