package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/sirupsen/logrus"

	"PacketYeeter/pkg/analyzer"
	"PacketYeeter/pkg/analyzer/sustained"
	"PacketYeeter/pkg/buildinfo"
	"PacketYeeter/pkg/grpctls"
)

func main() {
	var (
		listenAddr       = flag.String("listen-addr", "0.0.0.0:9090", "gRPC listen address")
		metricsAddr      = flag.String("metrics-addr", ":9091", "Prometheus metrics HTTP listen address")
		inspectAddr      = flag.String("inspect-addr", "127.0.0.1:9092", "Inspector HTTP listen address")
		inspectTrusted   = flag.String("inspect-trusted-hosts", "", "Comma-separated extra Host/Origin hostnames the inspector trusts for state-mutating requests, in addition to loopback (e.g. a reverse-proxy hostname)")
		geoIPASNPath     = flag.String("geoip-asn", "", "Path to GeoLite2-ASN.mmdb")
		geoIPCountryPath = flag.String("geoip-country", "", "Path to GeoLite2-Country.mmdb or GeoLite2-City.mmdb (optional, enables country enrichment)")
		repThreshold     = flag.Float64("reputation-threshold", 75.0, "Reputation threshold for blocking")
		repMaxEntries    = flag.Int("reputation-max-entries", 500000, "Maximum reputation entries to keep")
		repMaxAge        = flag.Duration("reputation-max-age", 24*time.Hour, "Maximum age to retain reputation entries")
		repASNMaxHosts   = flag.Int("reputation-asn-max-hosts", 5000, "Maximum distinct hosts tracked per ASN")
		// Finite defaults keep penalty mass from running away while still leaving
		// headroom above -reputation-threshold. 0 disables the cap (uncapped).
		repIPScoreCap  = flag.Float64("reputation-ip-score-cap", 200, "Max accumulated IP reputation score (0 = uncapped)")
		repJA4ScoreCap = flag.Float64("reputation-ja4-score-cap", 200, "Max accumulated JA4 reputation score (0 = uncapped)")
		repASNScoreCap = flag.Float64("reputation-asn-score-cap", 500, "Max accumulated ASN reputation score (0 = uncapped)")
		aiThreshold    = flag.Float64("ai-confidence-threshold", 0.7, "AI detection confidence threshold for blocking (greater than 0, at most 1)")
		highCard       = flag.Bool("enable-high-cardinality-metrics", false, "Enable per-IP/JA4/ASN high-cardinality metrics (may explode series)")
		enablePprof    = flag.Bool("enable-pprof", false, "Enable pprof profiling server")
		pprofAddr      = flag.String("pprof-addr", ":6060", "pprof listen address")
		ddosMinInc     = flag.Int("ddos-min-incomplete", 400, "DDoS: min incomplete handshakes per IP per 10s")
		ddosMinPattern = flag.Int("ddos-min-pattern", 800, "DDoS: min pattern signals (highfreq+conn+timing) per IP per 10s")
		ddosMinTotal   = flag.Int("ddos-min-total", 1500, "DDoS: min total signals per IP per 10s")
		ddosRequireHF  = flag.Bool("ddos-require-highfreq", true, "DDoS: require high-frequency or flood signals present")
		disableDDoS    = flag.Bool("disable-ddos-category", false, "Disable DDoS category labeling (still detects other bots)")
		aiWorkers      = flag.Int("ai-workers", 16, "AI engine worker count")
		aiQueueSize    = flag.Int("ai-queue-size", 10000, "AI engine signal queue size")
		maxCollectors  = flag.Int("max-collectors", 1024, "Maximum concurrent collector streams (bounds fan-out/goroutines on the unauthenticated signal plane)")
		ruleStateDir   = flag.String("rule-state-dir", "", "With -enable-rule-api: directory to persist scrub rules and filter settings in, so they survive an analyzer restart (empty disables)")
		autoTune       = flag.String("auto-tune", analyzer.AutoTuneOff, "Push TUNE rules for attacked destinations to scrub collectors by itself: off; log (only log the rule); record (record less about the flood); full (also challenge SYNs with SYN cookies). record and full require -scrub-client-names")
		autoTuneSYN    = flag.Uint("auto-tune-syn-pps", analyzer.DefaultAutoTunePPS, "With -auto-tune: SYNs per second to one destination, over all scrub collectors, that count as a SYN flood (0 = ignore)")
		autoTuneDrop   = flag.Uint("auto-tune-drop-pps", analyzer.DefaultAutoTunePPS, "With -auto-tune: dropped packets per second to one destination, over all scrub collectors, that count as a flood (0 = ignore)")
		enableRuleAPI  = flag.Bool("enable-rule-api", false, "Let clients push, list and edit runtime rules and built-in filter settings of scrub collectors. Requires mTLS (-tls-client-ca) and -control-client-names, or -insecure-rule-api")
		insecureRules  = flag.Bool("insecure-rule-api", false, "Lab use only: with -enable-rule-api, let every client that can connect push, list and edit rules and filter settings, without -control-client-names")
		mlModelPath    = flag.String("ml-model", "", "Path to ONNX ML model file (optional, enables ML-based confidence adjustment)")
		dryRun         = flag.Bool("dry-run", false, "Monitor mode - log detections but don't send BLOCK commands")
		enableWatch    = flag.Bool("enable-watch-api", false, "Serve the WatchDecisions stream (commands, campaign observations, scrub fingerprints) on the gRPC listener, which is unauthenticated unless mTLS (-tls-client-ca) is configured; restrict WatchDecisions with -control-client-names")
		watchMaxSubs   = flag.Int("watch-max-subscribers", 16, "Maximum concurrent WatchDecisions subscribers")
		watchBuffer    = flag.Int("watch-buffer-size", 10000, "Per-subscriber WatchDecisions buffer; the oldest decision is dropped when full")
		tlsCert        = flag.String("tls-cert", "", "PEM certificate for the gRPC listener; enables TLS (requires -tls-key). Re-read on change")
		tlsKey         = flag.String("tls-key", "", "PEM private key for -tls-cert. Re-read on change")
		tlsClientCA    = flag.String("tls-client-ca", "", "PEM CA bundle; require and verify client certificates signed by it (mTLS). Re-read on change")
		maxConnAge     = flag.Duration("grpc-max-connection-age", analyzer.DefaultGRPCMaxConnectionAge, "Close gRPC connections after this long (±10%) so clients re-handshake against the current certificates and CA bundle; 0 = never")
		maxConnGrace   = flag.Duration("grpc-max-connection-age-grace", analyzer.DefaultGRPCMaxConnectionAgeGrace, "How long open streams may continue after -grpc-max-connection-age before the connection is cut")
		controlClients = flag.String("control-client-names", "", "Comma-separated client certificate DNS SANs/CommonNames allowed to call the rule and filter settings RPCs and WatchDecisions (requires -tls-client-ca; required by -enable-rule-api; empty = any client that can connect may call WatchDecisions)")
		scrubClients   = flag.String("scrub-client-names", "", "Comma-separated client certificate DNS SANs/CommonNames of trusted scrub collectors (requires -tls-client-ca; empty = no cross-node fan-out, and rules go to any client that announces scrub mode). Only listed scrub collectors get rules and filter settings. Listed scrub collectors get rate-limit and reputation blocks only when evidence from listed scrub collectors alone crosses the threshold, and such a block goes to all of them; their signals are analyzed in full whatever the shared state says. Other collectors feed shared per-source state and are blocked on it themselves, but cannot get a source blocked on, or exempted from analysis on, a listed scrub collector through it. AI/Broadcast blocks reach every collector, see -scrub-broadcast-requires-trusted-evidence")
		scrubBcastGate = flag.Bool("scrub-broadcast-requires-trusted-evidence", false, "With -scrub-client-names: send AI/sustained-download (Broadcast) blocks to listed scrub collectors only for sources one of them reported in the last 10 minutes and that answered its SYN cookie. Off by default: scrub collectors report few L7/AI or sustained-download sources, so this keeps most such blocks off the scrub layer")

		sustainedDefaults = sustained.DefaultConfig()

		sustainedEnabled   = flag.Bool("sustained-enabled", false, "Enable sustained-download detection (volume and breadth over a sliding window)")
		sustainedEnforce   = flag.Bool("sustained-enforce", false, "Block sustained-download detections instead of only reporting them")
		sustainedWindow    = flag.Int("sustained-window-seconds", sustainedDefaults.WindowSeconds, "Sustained-download sliding window length in seconds")
		sustainedEvalEvery = flag.Int("sustained-evaluation-interval-seconds", sustainedDefaults.EvaluationIntervalSeconds, "How often sustained-download clients are evaluated")
		sustainedPublish   = flag.Int("sustained-publish-interval-seconds", sustainedDefaults.PublishIntervalSeconds, "Minimum gap between sustained-download decisions for the same client")
		sustainedMinReq    = flag.Uint64("sustained-min-requests", sustainedDefaults.MinimumRequests, "Sustained-download: minimum requests in the window")
		sustainedMinBytes  = flag.Uint64("sustained-min-bytes", sustainedDefaults.MinimumBytes, "Sustained-download: minimum egress bytes in the window (volume path only)")
		sustainedMinRes    = flag.Int("sustained-min-resources", sustainedDefaults.MinimumResources, "Sustained-download: minimum distinct resources in the window")
		sustainedMinSect   = flag.Int("sustained-min-sections", sustainedDefaults.MinimumSections, "Sustained-download: minimum distinct sections in the window")
		sustainedMaxRatio  = flag.Int("sustained-max-resources-per-section-percent", sustainedDefaults.MaximumResourcesPerSectionPercent, "Sustained-download: resources-per-section ceiling for the shape path, as a percentage")
		sustainedMaxClient = flag.Int("sustained-max-clients", sustainedDefaults.MaximumClients, "Sustained-download: maximum clients tracked concurrently")
		sustainedMaxRes    = flag.Int("sustained-max-resources-per-client", sustainedDefaults.MaximumResourcesPerClient, "Sustained-download: maximum distinct resources retained per client (0 uses the resource minimum)")
		sustainedHold      = flag.Int("sustained-hold-seconds", sustainedDefaults.HoldSeconds, "Sustained-download: how long a selected client stays selected after it stops clearing thresholds (negative disables the hold)")
		sustainedMaxHold   = flag.Int("sustained-max-hold-seconds", sustainedDefaults.MaximumHoldSeconds, "Sustained-download: hard ceiling on the enforcement hold")
		sustainedRelease   = flag.Int("sustained-release-factor-percent", sustainedDefaults.ReleaseFactorPercent, "Sustained-download: percentage of the thresholds a held client must stay above to remain held")
		sustainedRepFactor = flag.Int64("sustained-reputation-factor", sustainedDefaults.ReputationFactor, "Sustained-download: threshold multiplier applied to verified good-reputation clients")

		showVersion = flag.Bool("version", false, "Print build version and exit")
		verbose     = flag.Bool("v", false, "Verbose logging")
	)
	flag.Parse()
	if *showVersion {
		fmt.Println(buildinfo.String())
		return
	}

	if *verbose {
		logrus.SetLevel(logrus.DebugLevel)
	}
	logrus.SetFormatter(&logrus.TextFormatter{FullTimestamp: true})

	var inspectorTrustedHosts []string
	for _, h := range strings.Split(*inspectTrusted, ",") {
		if h = strings.TrimSpace(h); h != "" {
			inspectorTrustedHosts = append(inspectorTrustedHosts, h)
		}
	}

	cfg := analyzer.Config{
		ListenAddr:                   *listenAddr,
		MetricsAddr:                  *metricsAddr,
		InspectorAddr:                *inspectAddr,
		InspectorTrustedHosts:        inspectorTrustedHosts,
		GeoIPASNPath:                 *geoIPASNPath,
		GeoIPCountryPath:             *geoIPCountryPath,
		ReputationThreshold:          *repThreshold,
		ReputationMaxEntries:         *repMaxEntries,
		ReputationMaxAge:             *repMaxAge,
		ReputationASNMaxHosts:        *repASNMaxHosts,
		ReputationIPScoreCap:         *repIPScoreCap,
		ReputationJA4ScoreCap:        *repJA4ScoreCap,
		ReputationASNScoreCap:        *repASNScoreCap,
		AIConfidenceThreshold:        *aiThreshold,
		EnableHighCardinalityMetrics: *highCard,
		EnablePprof:                  *enablePprof,
		PprofAddr:                    *pprofAddr,
		DDoSIncompleteThreshold:      *ddosMinInc,
		DDoSPatternThreshold:         *ddosMinPattern,
		DDoSTotalThreshold:           *ddosMinTotal,
		DDoSRequireHighFreq:          *ddosRequireHF,
		DisableDDoSCategory:          *disableDDoS,
		AIWorkers:                    *aiWorkers,
		AIQueueSize:                  *aiQueueSize,
		MLModelPath:                  *mlModelPath,
		MaxCollectors:                *maxCollectors,
		DryRun:                       *dryRun,
		JA4DBLogExact:                os.Getenv("PACKETYEETER_JA4DB_LOG_EXACT") != "",
		EnableWatchAPI:               *enableWatch,
		WatchMaxSubscribers:          *watchMaxSubs,
		WatchBufferSize:              *watchBuffer,
		AutoTune:                     analyzer.AutoTuneConfig{Mode: *autoTune, SYNPPS: uint64(*autoTuneSYN), DropPPS: uint64(*autoTuneDrop)},
		EnableRuleAPI:                *enableRuleAPI,
		InsecureRuleAPI:              *insecureRules,
		RuleStateDir:                 *ruleStateDir,
		TLS: grpctls.ServerConfig{
			CertFile:     *tlsCert,
			KeyFile:      *tlsKey,
			ClientCAFile: *tlsClientCA,
		},
		ControlClientNames: grpctls.ParseNames(*controlClients),
		ScrubClientNames:   grpctls.ParseNames(*scrubClients),

		ScrubBroadcastRequiresTrustedEvidence: *scrubBcastGate,

		GRPCMaxConnectionAge:      *maxConnAge,
		GRPCMaxConnectionAgeGrace: *maxConnGrace,
		Sustained: sustained.Config{
			Enabled:                           *sustainedEnabled,
			Enforce:                           *sustainedEnforce,
			WindowSeconds:                     *sustainedWindow,
			EvaluationIntervalSeconds:         *sustainedEvalEvery,
			PublishIntervalSeconds:            *sustainedPublish,
			MinimumRequests:                   *sustainedMinReq,
			MinimumBytes:                      *sustainedMinBytes,
			MinimumResources:                  *sustainedMinRes,
			MinimumSections:                   *sustainedMinSect,
			MaximumResourcesPerSectionPercent: *sustainedMaxRatio,
			MaximumClients:                    *sustainedMaxClient,
			MaximumResourcesPerClient:         *sustainedMaxRes,
			HoldSeconds:                       *sustainedHold,
			MaximumHoldSeconds:                *sustainedMaxHold,
			ReleaseFactorPercent:              *sustainedRelease,
			ReputationFactor:                  *sustainedRepFactor,
		},
	}

	a, err := analyzer.New(cfg)
	if err != nil {
		logrus.WithError(err).Fatal("Failed to create analyzer")
	}

	if err := a.Start(); err != nil {
		logrus.WithError(err).Fatal("Failed to start analyzer")
	}

	logFields := logrus.Fields{"addr": *listenAddr}
	if *dryRun {
		logFields["dry_run"] = true
		logrus.WithFields(logFields).Warn("PacketYeeter Analyzer started in DRY RUN mode - detections will be logged but not blocked")
	} else {
		logrus.WithFields(logFields).Info("PacketYeeter Analyzer started")
	}

	// Wait for shutdown signal
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	<-sigChan

	logrus.Info("Shutting down analyzer...")
	a.Close()
}
