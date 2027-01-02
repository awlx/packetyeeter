package metrics

import (
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

var (
	// Counters for blocks vs detections

	UDPBlocks = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_udp_blocks_total",
		Help: "The total number of IP addresses blocked due to UDP floods",
	})

	UDPDetections = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_udp_detections_total",
		Help: "Total UDP flood detections (not necessarily blocked)",
	})

	ICMPBlocks = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_icmp_blocks_total",
		Help: "The total number of IP addresses blocked due to ICMP floods",
	})

	ICMPDetections = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_icmp_detections_total",
		Help: "Total ICMP flood detections (not necessarily blocked)",
	})

	TCPBlocks = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_tcp_blocks_total",
		Help: "The total number of IP addresses blocked due to TCP syn floods or bad flags",
	})

	TCPDetections = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_tcp_detections_total",
		Help: "Total TCP-related detections (SYN flood, bad flags, etc.)",
	})

	// HAProxyBlocks counts blocks originating from the HAProxy/SPOE (layer 7)
	// side of the pipeline, as opposed to the eBPF packet-path detections
	// counted by TCPBlocks/UDPBlocks/ICMPBlocks. The metric name predates the
	// removal of the stick-table peer listener and is kept for dashboard
	// compatibility.
	HAProxyBlocks = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_haproxy_blocks_total",
		Help: "The total number of IP addresses blocked via HAProxy SPOE/HTTP detections",
	})

	HTTPDetections = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_http_detections_total",
		Help: "Total HTTP/SPOE detections",
	})

	// Egress volume accounting (eBPF TC egress byte counters). These are the
	// inputs to sustained-download detection, exported separately from the
	// detection outcome so an operator can tell "the counters are not being
	// read" apart from "nothing crossed a threshold".
	EgressVolumeSignals = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_egress_volume_signals_total",
		Help: "Total egress volume signals emitted by the collector",
	})

	EgressBytesReported = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_egress_bytes_reported_total",
		Help: "Total bytes reported to the analyzer by the egress volume readers",
	})

	// Sustained-download detection. Decisions are labelled by selection path
	// and by whether they were enforced, so a detect-only deployment can be
	// tuned from the same series it will later enforce on.
	SustainedDecisions = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_sustained_decisions_total",
		Help: "Sustained-download decisions by selection path and outcome",
	}, []string{"path", "outcome"})

	SustainedTrackedClients = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "packetyeeter_sustained_tracked_clients",
		Help: "Clients currently tracked for sustained-download detection",
	})

	SustainedHeldClients = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "packetyeeter_sustained_held_clients",
		Help: "Clients kept selected by the enforcement hold rather than a current threshold crossing",
	})

	// SustainedClientEvictions growing means the window is shared by more
	// clients than it was sized for, so detection is only being applied to an
	// arbitrary subset of them. It is a capacity signal, not a detection one.
	SustainedClientEvictions = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_sustained_client_evictions_total",
		Help: "Clients dropped from sustained-download tracking because the client ceiling was reached",
	})

	// SustainedReputationDeferrals counts clients that cleared the base
	// thresholds but were held below the reputation-raised ones.
	SustainedReputationDeferrals = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_sustained_reputation_deferrals_total",
		Help: "Sustained-download evaluations deferred because a good-reputation client was under the raised thresholds",
	})

	// Analyzer-wide runtime enforcement kill switch. Worth alerting on: it is
	// one-way, so it stays set until the analyzer is restarted.
	EnforcementStopped = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "packetyeeter_enforcement_stopped",
		Help: "1 when the analyzer's runtime enforcement kill switch has been pulled",
	})

	RulesDesired = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "packetyeeter_rules_desired",
		Help: "Runtime rules pushed for scrub collectors, by scope",
	}, []string{"scope"})

	AutoTuneDestinations = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "packetyeeter_auto_tune_destinations",
		Help: "Destinations over an -auto-tune threshold, by reason; in log mode or without enforcement no rules are pushed for them",
	}, []string{"reason"})

	AutoTunePushes = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_auto_tune_pushes_total",
		Help: "Changes to the rules of -auto-tune, by result",
	}, []string{"result"})

	RuleStateErrors = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_rule_state_errors_total",
		Help: "Failures saving or restoring persisted scrub rules (-rule-state-dir), by operation",
	}, []string{"op"})

	RuleDeltasSent = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_rule_deltas_sent_total",
		Help: "Complete rule sets sent to scrub collectors",
	})

	ScrubCommandFanout = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_scrub_command_fanout_total",
		Help: "Fan-out commands (blocks; unblocks would take the same path) successfully sent to scrub collectors other than the originating one (accepted by the transport, not confirmed enforced)",
	})

	ScrubCommandFanoutDropped = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_scrub_command_fanout_dropped_total",
		Help: "Fan-out commands (blocks; unblocks would take the same path) not sent to a scrub collector, by reason: queue_full (its outbound queue was full), role_changed (it stopped being a trusted scrub collector after the command was queued) or peer_gone (its stream ended with the command still queued)",
	}, []string{"reason"})

	ScrubSharedOnlyBlocksSkipped = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_scrub_shared_only_blocks_skipped_total",
		Help: "Rate-limit or reputation blocks not sent to a trusted scrub collector because only the shared per-source state (fed by every collector) crossed the threshold, not the trusted scrub evidence, by kind: rate_limit or reputation",
	}, []string{"kind"})

	ScrubUnprovenSignals = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_scrub_unproven_signals_total",
		Help: "Signals from scrub collectors about a source that did not answer their SYN cookie, by signal type; they count in metrics and campaigns but never lead to a block",
	}, []string{"type"})

	ScrubUnprovenBlocksWithheld = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_scrub_unproven_blocks_withheld_total",
		Help: "Scrub collector signals that would have tripped the analyzer's rate limit and blocked their source, had the source answered a SYN cookie. Also counted in dry-run",
	})

	ScrubEvidenceEntries = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "packetyeeter_scrub_evidence_entries",
		Help: "Sources that answered a trusted scrub collector's SYN cookie and that it reported in the last 10 minutes, which admits Broadcast blocks of them to trusted scrub collectors (capped at 200000)",
	})

	ScrubEvidenceEvictions = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_scrub_evidence_evictions_total",
		Help: "Trusted scrub evidence entries evicted before expiry because the set was full",
	})

	CollectorSendStalls = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_collector_send_stalls_total",
		Help: "Collector streams closed by the analyzer because a command send blocked past the send timeout",
	})

	EnforcementSuppressedCommands = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_enforcement_suppressed_commands_total",
		Help: "Block commands not issued because the runtime enforcement kill switch is pulled",
	})

	// WatchDecisions stream (controller subscribers).
	WatchSubscribers = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "packetyeeter_watch_subscribers",
		Help: "Connected WatchDecisions subscribers",
	})
	WatchDroppedTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_watch_dropped_total",
		Help: "Decisions dropped (oldest first) because a WatchDecisions subscriber's buffer was full",
	})
	WatchPublishedTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_watch_published_total",
		Help: "Decisions published to the WatchDecisions stream, by kind (command, campaign, fingerprint)",
	}, []string{"kind"})
	WatchInvalidFingerprintsTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_watch_invalid_fingerprints_total",
		Help: "SIGNAL_SCRUB_FINGERPRINT signals dropped by the analyzer as malformed",
	})

	HTTPFloodBlocks = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_http_flood_blocks_total",
		Help: "Total HTTP flood blocks",
	})

	BurstDetections = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_burst_detections_total",
		Help: "Total burst/latency anomaly detections",
	})

	HTTPRequestRateByIP = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "packetyeeter_http_requests_per_second_by_ip",
		Help: "HTTP request rate per IP (EWMA)",
	}, []string{"ip"})

	HTTPRequestRateByASN = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "packetyeeter_http_requests_per_second_by_asn",
		Help: "HTTP request rate per ASN (EWMA)",
	}, []string{"asn", "org"})

	FlagBlocks = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_tcp_bad_flags_blocks_total",
		Help: "Total blocks due to bad TCP flags",
	})

	SynFloods = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_tcp_syn_flood_blocks_total",
		Help: "Total blocks due to SYN floods",
	})

	// High Watermarks

	HighestUDPRate = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "packetyeeter_udp_max_rate_pps",
		Help: "Highest detected UDP packet rate (pps) from a single offender",
	})

	UDPTotalRate = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "packetyeeter_udp_total_rate_pps",
		Help: "Total UDP packet rate (pps) across offenders",
	})

	HighestICMPRate = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "packetyeeter_icmp_max_rate_pps",
		Help: "Highest detected ICMP packet rate (pps) from a single offender",
	})

	ICMPTotalRate = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "packetyeeter_icmp_total_rate_pps",
		Help: "Total ICMP packet rate (pps) across offenders",
	})

	// JA4T Fingerprinting

	JA4TSuspiciousEvents = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_ja4t_suspicious_total",
		Help: "Total number of suspicious activity events detected via JA4T fingerprinting",
	})

	// JA4L / Latency

	HighLatencyEvents = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_high_latency_handshakes_total",
		Help: "Total number of events where handshake latency exceeded the high threshold",
	})

	HighestLatencyMs = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "packetyeeter_high_latency_max_ms",
		Help: "Highest detected RTT latency (ms) from a handshake",
	})

	LatencyMismatchEvents = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_latency_mismatch_total",
		Help: "Total number of events with suspicious TTL vs RTT mismatch (L3/L4 inconsistency)",
	})

	// SPOE Metrics

	SPOELatencyReports = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_spoe_reports_total",
		Help: "Total number of latency reports received via HAProxy SPOE",
	})

	SPOEClientReqTimeHistogram = promauto.NewHistogram(prometheus.HistogramOpts{
		Name:    "packetyeeter_client_req_time_ms",
		Help:    "Histogram of client request time (SYN/ACK to Headers) reported by HAProxy",
		Buckets: []float64{1, 5, 10, 50, 100, 200, 500, 1000, 2000, 5000},
	})

	SPOEAnomalyEvents = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_spoe_anomaly_total",
		Help: "Total number of detected L4 vs L7 latency anomalies",
	})

	HighestProxyLagMs = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "packetyeeter_proxy_lag_max_ms",
		Help: "Highest detected proxy lag (Protocol Latency - Network RTT)",
	})

	ProxyLagEWMAByASN = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "packetyeeter_proxy_lag_ewma_by_asn_ms",
		Help: "EWMA of proxy lag (ms) per ASN",
	}, []string{"asn", "org"})

	SPOEHandlerLatency = promauto.NewHistogram(prometheus.HistogramOpts{
		Name:    "packetyeeter_spoe_handler_seconds",
		Help:    "Time spent in SPOE handler (HAProxy request thread)",
		Buckets: []float64{0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05},
	})

	SPOEQueueDepth = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "packetyeeter_spoe_queue_depth",
		Help: "Current depth of SPOE processing queue",
	})

	SPOEQueueDrops = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_spoe_queue_drops_total",
		Help: "Number of SPOE messages dropped due to full queue",
	})

	CollectorSignalQueueDepth = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "packetyeeter_collector_signal_queue_depth",
		Help: "Current depth of collector signal queue",
	})

	CollectorSignalQueueDrops = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_collector_signal_queue_drops_total",
		Help: "Number of collector signals dropped due to full queue",
	})

	// DEPRECATED: Use AIDetectionsByBotCategory instead
	// Kept for backwards compatibility during migration
	AIScraperSignalsTotal     = AISignalsTotal
	AIScraperSignalsByType    = AISignalsByType
	AIScraperSignalsByASN     = AISignalsByASN
	AIScraperDetectionsTotal  = AIDetectionsTotal
	AIScraperDetectionsByASN  = AIDetectionsByASN
	AIScraperDetectionsByJA4H = AIDetectionsByJA4H
	AIScraperDetectionsByIP   = AIDetectionsByIP
	AIScraperSignalEWMAByASN  = AISignalEWMAByASN
	AIScraperSignalEWMAByJA4H = AISignalEWMAByJA4H

	// Worker processing latency (formerly handler)
	SPOEProcessingLatency = promauto.NewHistogram(prometheus.HistogramOpts{
		Name:    "packetyeeter_spoe_processing_seconds",
		Help:    "Time spent processing a SPOE message (worker)",
		Buckets: []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1},
	})

	// GeoIP / ASN Metrics

	LatencyByASN = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "packetyeeter_latency_by_asn_seconds",
		Help:    "Client request latency (T1-T0) by ASN and Organization",
		Buckets: []float64{0.05, 0.1, 0.2, 0.5, 1.0, 2.0},
	}, []string{"asn", "org"})

	LatencyEWMAByASN = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "packetyeeter_latency_ewma_by_asn_ms",
		Help: "EWMA of handshake latency per ASN (ms)",
	}, []string{"asn", "org"})

	AbuseByASN = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_abuse_by_asn_total",
		Help: "Total anomalies/abuse events by ASN",
	}, []string{"asn", "org", "type"})

	// KernelIncidents counts structured incident records emitted by the
	// collector's own kernel-space enforcement (as opposed to blocks
	// commanded by the analyzer). The "reason" label is a small, fixed
	// enum (see ebpf.IncidentReasonName), so cardinality stays bounded.
	KernelIncidents = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_kernel_incidents_total",
		Help: "Structured kernel-space enforcement incidents by reason",
	}, []string{"reason"})

	// Read from the kernel at scrape time. Monitor mode counts matches it
	// lets through, like the policy_block incident reason.
	PolicyBlockedPacketsDesc = prometheus.NewDesc("packetyeeter_policy_blocked_packets_total",
		"Packets matching a -policy block rule, by family (passed instead of dropped in monitor mode)",
		[]string{"family"}, nil)
	PolicyBlockedBytesDesc = prometheus.NewDesc("packetyeeter_policy_blocked_bytes_total",
		"Bytes of packets matching a -policy block rule, by family (passed instead of dropped in monitor mode)",
		[]string{"family"}, nil)

	// Scrub-mode collector counters, read from the kernel at scrape time.
	ScrubPacketsDesc = prometheus.NewDesc("packetyeeter_scrub_packets_total",
		"Packets seen by xdp_scrub by verdict (forward, drop, slow_path, local) and family",
		[]string{"verdict", "family"}, nil)
	ScrubBytesDesc = prometheus.NewDesc("packetyeeter_scrub_bytes_total",
		"Bytes seen by xdp_scrub by verdict and family",
		[]string{"verdict", "family"}, nil)
	ScrubSlowPathDesc = prometheus.NewDesc("packetyeeter_scrub_slow_path_total",
		"Packets xdp_scrub handed to the kernel instead of forwarding, by reason",
		[]string{"reason"}, nil)
	ScrubTTLExpiredDesc = prometheus.NewDesc("packetyeeter_scrub_ttl_expired_total",
		"Packets arriving with TTL/hop limit <= 1; a rising rate indicates a routing loop",
		nil, nil)
	ScrubSlowPathLimitedDesc = prometheus.NewDesc("packetyeeter_scrub_slow_path_limited_total",
		"Slow-path packets over -scrub-slow-path-pps, dropped (or passed in monitor mode)",
		nil, nil)
	ScrubRuleMatchesDesc = prometheus.NewDesc("packetyeeter_scrub_rule_matches_total",
		"Packets that matched a runtime rule, by the rule's action (drop, rate_limit, pass, drop_unestablished, count_unestablished)",
		[]string{"action"}, nil)
	ScrubRulesActiveDesc = prometheus.NewDesc("packetyeeter_scrub_rules_active",
		"Runtime rules currently installed, by family",
		[]string{"family"}, nil)
	ScrubSettingsOverriddenDesc = prometheus.NewDesc("packetyeeter_scrub_settings_overridden",
		"Built-in filter settings that currently differ from the collector's startup flags",
		nil, nil)
	ScrubSettingsFailedDesc = prometheus.NewDesc("packetyeeter_scrub_settings_failed",
		"Built-in filter settings from the last analyzer update that could not be applied",
		nil, nil)
	ScrubReadyDesc = prometheus.NewDesc("packetyeeter_scrub_ready",
		"1 when /readyz reports the scrub node ready, else 0",
		nil, nil)
	ScrubAnalyzerStreamUpDesc = prometheus.NewDesc("packetyeeter_scrub_analyzer_stream_up",
		"1 while the analyzer stream is connected and has delivered its rule set, else 0 (node degraded: no new rules or blocks, filtering continues)",
		nil, nil)
	ScrubAnalyzerStreamDownDesc = prometheus.NewDesc("packetyeeter_scrub_analyzer_stream_down_seconds",
		"Seconds the analyzer stream has been down (since start-up if no stream ever delivered rules), 0 while up",
		nil, nil)
	ScrubSynCookieDesc = prometheus.NewDesc("packetyeeter_scrub_syncookie_total",
		"SYN cookie events by family: challenge (SYN-ACK sent), dry_run (would challenge), valid (source verified), "+
			"invalid (answer without a valid cookie, forwarded), passed (SYN from a verified source), "+
			"unsupported (unanswerable SYN dropped), error (no cookie, SYN forwarded), activated (auto mode started challenging a destination), activated_all (auto mode started challenging all destinations), "+
			"suppressed (SYN over -scrub-syn-cookie-max-pps, dropped unanswered)",
		[]string{"family", "event"}, nil)
	ScrubSynCookieVerifiedDesc = prometheus.NewDesc("packetyeeter_scrub_syncookie_verified_sources",
		"Sources whose SYN cookie verification has not expired, by family",
		[]string{"family"}, nil)
	ScrubConnectionPacketsDesc = prometheus.NewDesc("packetyeeter_scrub_connection_packets_total",
		"TCP packets checked for a connection by an UNESTABLISHED rule: known (of a remembered connection), "+
			"admitted (second packet, the connection is remembered now), unestablished (of no known connection; dropped or only counted, as the rule says)",
		[]string{"family", "event"}, nil)
	ScrubHWUpDesc = prometheus.NewDesc("packetyeeter_scrub_hw_up",
		"1 while -scrub-hw-predrop can use the network card, else 0 (XDP drops everything)",
		nil, nil)
	ScrubHWPacketsDesc = prometheus.NewDesc("packetyeeter_scrub_hw_packets_total",
		"Packets dropped in the network card, by family; also part of packetyeeter_scrub_packets_total{verdict=\"drop\"} and packetyeeter_scrub_rule_matches_total{action=\"drop\"}",
		[]string{"family"}, nil)
	ScrubHWBytesDesc = prometheus.NewDesc("packetyeeter_scrub_hw_bytes_total",
		"Bytes of the packets dropped in the network card, by family; also part of packetyeeter_scrub_bytes_total{verdict=\"drop\"}",
		[]string{"family"}, nil)
	ScrubHWRulesDesc = prometheus.NewDesc("packetyeeter_scrub_hw_rules",
		"DROP rules that the network card drops for",
		nil, nil)
	ScrubHWFiltersDesc = prometheus.NewDesc("packetyeeter_scrub_hw_filters",
		"Filters in the network card; one rule can need several",
		nil, nil)
	ScrubHWStuckDesc = prometheus.NewDesc("packetyeeter_scrub_hw_stuck_filters",
		"Filters that should be gone from the network card but could not be removed; they still drop",
		nil, nil)
	ScrubHWSkippedDesc = prometheus.NewDesc("packetyeeter_scrub_hw_skipped_rules",
		"DROP rules that stay in XDP although they drop at least -scrub-hw-predrop-min-pps, by reason: condition (not exactly expressible, or only with too many filters), overlap (shares packets with a rule evaluated before it), local (covers the node's own addresses), capacity (no room), refused (by the card, or lost by it) or waiting (its turn has not come yet)",
		[]string{"reason"}, nil)
	ScrubHWErrorsDesc = prometheus.NewDesc("packetyeeter_scrub_hw_errors_total",
		"Failed operations on the network card, by operation (open, install, remove, read)",
		[]string{"op"}, nil)
	ScrubFingerprintOverflowDesc = prometheus.NewDesc("packetyeeter_scrub_fingerprint_overflow_total",
		"Packets not fingerprinted because the fingerprint maps were full",
		nil, nil)
	// Registered only by scrub collectors, so not promauto.
	ScrubFingerprintBuckets = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "packetyeeter_scrub_fingerprint_buckets",
		Help: "Fingerprint buckets read in the last interval, before the -fingerprint-top and destination caps",
	})
	ScrubFingerprintCapped = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_scrub_fingerprint_capped_total",
		Help: "Fingerprint buckets (kind=bucket) and destinations (kind=destination) not sent because of the per-interval caps",
	}, []string{"kind"})
	ScrubFingerprintDrainErrors = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_scrub_fingerprint_drain_errors_total",
		Help: "Fingerprint intervals that failed to switch or fully drain a fingerprint map; leftovers are retried at the next interval",
	})

	PerfLostSamples = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_perf_lost_samples_total",
		Help: "Kernel perf-ring samples lost before userspace could read them",
	}, []string{"reader"})

	PerfShortRecords = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_perf_short_records_total",
		Help: "Kernel perf-ring records rejected because they are shorter than their struct",
	}, []string{"reader"})

	// AI Detection Engine Metrics (centralized)

	AISignalsTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_ai_signals_total",
		Help: "Total number of AI detection signals received",
	})

	AISignalsByType = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_ai_signals_by_type_total",
		Help: "AI detection signals by type",
	}, []string{"type"})

	AISignalsBySource = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_ai_signals_by_source_total",
		Help: "AI detection signals by source",
	}, []string{"source"})

	AISignalsByASN = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_ai_signals_by_asn_total",
		Help: "AI detection signals by ASN",
	}, []string{"asn", "org", "type"})

	AIDetectionsTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_ai_detections_total",
		Help: "Total number of AI detections triggered",
	})

	AIDetectionsByIP = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_ai_detections_by_ip_total",
		Help: "AI detections by IP address",
	}, []string{"ip"})

	AIDetectionsByASN = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_ai_detections_by_asn_total",
		Help: "AI detections by ASN",
	}, []string{"asn", "org"})

	AIDetectionsByJA4H = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_ai_detections_by_ja4h_total",
		Help: "AI detections by JA4H fingerprint",
	}, []string{"ja4h"})

	AIDetectionConfidence = promauto.NewHistogram(prometheus.HistogramOpts{
		Name:    "packetyeeter_ai_detection_confidence",
		Help:    "Distribution of AI detection confidence scores",
		Buckets: []float64{0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0},
	})

	AIRecentDetections = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "packetyeeter_ai_recent_detections",
		Help: "Recent AI detections metadata",
	}, []string{"ip", "asn", "org", "category", "reason", "user_agent", "confidence", "threshold", "ja4h"})

	AIConfidenceThreshold = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "packetyeeter_ai_confidence_threshold",
		Help: "Current AI confidence threshold for blocking",
	})

	AIDetectionsByAction = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_ai_detections_action_total",
		Help: "AI detections by action taken (block, dry_run, below_threshold)",
	}, []string{"action"})

	AttackCampaignDetections = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_attack_campaign_detections_total",
		Help: "Analyzer-side attack campaign detections by vector and aggregate breadth reason",
	}, []string{"vector", "reason"})

	ActiveAttackCampaigns = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "packetyeeter_active_attack_campaigns",
		Help: "Active analyzer-side attack campaigns in the current aggregation window",
	})

	CarpetBombingDetections = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_carpet_bombing_detections_total",
		Help: "Carpet-bombing detections by vector and aggregate breadth reason",
	}, []string{"vector", "reason"})

	CampaignBaselineMultiplier = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "packetyeeter_campaign_baseline_multiplier",
		Help:    "Observed campaign signal-rate multiplier over the adaptive service baseline",
		Buckets: []float64{0.5, 1, 1.5, 2, 3, 5, 10, 20, 50},
	}, []string{"vector", "protocol", "dst_port_bucket", "enough_samples"})

	CampaignBaselineRate = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "packetyeeter_campaign_baseline_rate",
		Help: "Adaptive EWMA campaign signal baseline rate for a service key",
	}, []string{"vector", "protocol", "dst_port_bucket", "enough_samples"})

	AIBlocksBySignal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_ai_blocks_by_signal_total",
		Help: "AI blocks by top contributing signal",
	}, []string{"signal"})

	AISignalEWMAByASN = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "packetyeeter_ai_signal_ewma_by_asn",
		Help: "AI signal EWMA baseline by ASN",
	}, []string{"asn", "org"})

	AISignalEWMAByJA4H = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "packetyeeter_ai_signal_ewma_by_ja4h",
		Help: "AI signal EWMA baseline by JA4H",
	}, []string{"ja4h"})

	AIEngineQueueDepth = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "packetyeeter_ai_engine_queue_depth",
		Help: "Current depth of AI detection signal queue",
	})

	AIEngineQueueDrops = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_ai_engine_queue_drops_total",
		Help: "Total number of signals dropped due to full queue",
	})

	AIEngineQueueDepthByShard = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "packetyeeter_ai_engine_queue_depth_by_shard",
		Help: "Current AI detection signal queue depth by worker shard",
	}, []string{"shard"})

	AIEngineQueueDropsByShard = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_ai_engine_queue_drops_by_shard_total",
		Help: "AI detection signals dropped due to a full queue by worker shard",
	}, []string{"shard"})

	AIEngineSignalIngressByType = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_ai_engine_signal_ingress_by_type_total",
		Help: "AI detection signal enqueue attempts by signal type, including signals dropped due to queue pressure",
	}, []string{"type"})

	AISignalProcessingLatency = promauto.NewHistogram(prometheus.HistogramOpts{
		Name:    "packetyeeter_ai_signal_processing_latency_seconds",
		Help:    "Time to process an AI signal",
		Buckets: prometheus.DefBuckets,
	})

	AISignalProcessingLatencyByShard = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "packetyeeter_ai_signal_processing_latency_by_shard_seconds",
		Help:    "Time to process an AI signal by worker shard",
		Buckets: prometheus.DefBuckets,
	}, []string{"shard"})

	// Bot/AI Detection Metrics (unified)
	AIDetectionsByBotCategory = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_bot_detections_by_category_total",
		Help: "Bot detections by category (ai_crawler_verified, search_engine, scanner, scraper, etc.)",
	}, []string{"category"})

	AIVerificationResults = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_bot_verification_results_total",
		Help: "DNS/PTR/JA4 bot verification results (verified, failed, skipped, unknown)",
	}, []string{"status"})

	AIBehavioralPatterns = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_bot_behavioral_patterns_total",
		Help: "Bot behavioral patterns detected (persistent, high_frequency, bursty)",
	}, []string{"pattern"})

	AIEngineWarmup = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "packetyeeter_ai_engine_warmup",
		Help: "1 during AI engine warmup, 0 otherwise",
	})

	AIStateEntries = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "packetyeeter_ai_state_entries",
		Help: "Current retained analyzer AI state entries by bounded component",
	}, []string{"component"})

	ASNActiveIPs = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "packetyeeter_asn_active_ips",
		Help: "Active IPs observed per ASN",
	}, []string{"asn", "org"})

	ASNAbusiveIPs = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "packetyeeter_asn_abusive_ips",
		Help: "Abusive/detected IPs per ASN",
	}, []string{"asn", "org"})

	ASNAbuseRatio = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "packetyeeter_asn_abuse_ratio",
		Help: "Abusive IP fraction per ASN",
	}, []string{"asn", "org"})

	AIConfidenceByCategory = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "packetyeeter_bot_confidence_by_category",
		Help:    "Bot detection confidence score distribution by category",
		Buckets: []float64{0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0},
	}, []string{"category"})

	// JA4 Database Metrics
	JA4DBLookups = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_ja4db_lookups_total",
		Help: "Total JA4 database lookups performed",
	})

	JA4DBLookupsByType = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_ja4db_lookups_by_type_total",
		Help: "Total JA4 database lookups by fingerprint type (ja4, ja4h, ja4t)",
	}, []string{"type"})

	JA4DBHits = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_ja4db_hits_total",
		Help: "Total JA4 database lookup hits (fingerprint found)",
	})

	JA4DBHitsByFingerprintType = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_ja4db_hits_by_fp_type_total",
		Help: "JA4 database hits by fingerprint type (ja4, ja4h, ja4t)",
	}, []string{"type"})

	JA4DBMisses = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_ja4db_misses_total",
		Help: "Total JA4 database lookup misses",
	})

	JA4DBMissesByFingerprintType = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_ja4db_misses_by_fp_type_total",
		Help: "JA4 database misses by fingerprint type (ja4, ja4h, ja4t)",
	}, []string{"type"})

	JA4DBLookupLatency = promauto.NewHistogram(prometheus.HistogramOpts{
		Name:    "packetyeeter_ja4db_lookup_latency_seconds",
		Help:    "JA4 database lookup latency",
		Buckets: prometheus.DefBuckets,
	})

	JA4DBMismatch = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_ja4db_mismatch_total",
		Help: "JA4/JA4H/JA4T mismatch reasons",
	}, []string{"reason"})

	JA4DBHitsByType = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_ja4db_hits_by_type_total",
		Help: "JA4 database hits by match type (exact, wildcard_c, wildcard_cd)",
	}, []string{"match_type", "app_category"})

	JA4DBKnownBots = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_ja4db_known_bots_total",
		Help: "Total known bots identified via JA4 database",
	})

	JA4DBUserAgentHits = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_ja4db_user_agent_hits_total",
		Help: "JA4/JA4H/JA4T matches by user agent (high cardinality; gated)",
	}, []string{"type", "match_type", "ua"})

	// Bot Verification Metrics
	BotVerificationAttempts = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_bot_verification_attempts_total",
		Help: "Total bot verification attempts by bot type",
	}, []string{"bot_type"})

	BotVerificationSuccess = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_bot_verification_success_total",
		Help: "Successful bot verifications by bot type",
	}, []string{"bot_type"})

	BotVerificationFailures = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_bot_verification_failures_total",
		Help: "Failed bot verifications (impersonation attempts) by claimed bot type",
	}, []string{"bot_type", "failure_reason"})

	BotVerificationCacheSize = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "packetyeeter_bot_verification_cache_size",
		Help: "Current size of bot verification cache",
	})

	BotVerificationQueueDepth = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "packetyeeter_bot_verification_queue_depth",
		Help: "Bot verification DNS lookups waiting for a worker",
	})

	BotVerificationQueueDrops = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_bot_verification_queue_drops_total",
		Help: "Bot verification lookups not started, by reason (queue_full: retried on the IP's next request; pending_full: the request is treated as unverified)",
	}, []string{"reason"})

	BotVerificationCacheEvictions = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_bot_verification_cache_evictions_total",
		Help: "Bot verification verdicts evicted before expiry to make room, by pool (verified, unverified)",
	}, []string{"pool"})

	BotVerificationPending = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_bot_verification_pending_total",
		Help: "Requests claiming a known bot that were handled as unverified while their DNS verification was still pending, by claimed bot type",
	}, []string{"bot_type"})

	// ML Model Metrics
	MLBotProbability = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "packetyeeter_ml_bot_probability",
		Help: "Latest ML model bot probability prediction (0-1)",
	})

	MLPredictionTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_ml_predictions_total",
		Help: "Total number of ML model predictions made",
	})

	MLNoVerdict = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_ml_no_verdict_total",
		Help: "ONNX predictions skipped because the input cannot be built for the model feature layout; the AI engine uses the deterministic rules alone and the reputation-block gate vetoes the block",
	})

	MLBotDetections = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_ml_bot_detections_total",
		Help: "Total number of bot detections by ML model",
	})

	MLModelAccuracy = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "packetyeeter_ml_model_accuracy",
		Help: "ML model accuracy (if labeled data available)",
	})

	MLConfidenceByCategory = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "packetyeeter_ml_confidence_by_category",
		Help:    "ML confidence score distribution by predicted category",
		Buckets: []float64{0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0},
	}, []string{"category"})

	// ASN Baseline Calibration Metrics
	BaselineCalibratedASNs = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "packetyeeter_baseline_calibrated_asns",
		Help: "Number of ASNs with sufficient baseline observations (100+)",
	})

	BaselineObservationsTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_baseline_observations_total",
		Help: "Total baseline observations recorded",
	})

	BaselineAnomaliesTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_baseline_anomalies_total",
		Help: "Total baseline anomalies detected (z-score > 3)",
	})

	BaselineAnomalyScore = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "packetyeeter_baseline_anomaly_zscore",
		Help:    "Distribution of baseline anomaly z-scores by metric",
		Buckets: []float64{0, 1, 2, 3, 4, 5, 7, 10, 15, 20},
	}, []string{"asn", "metric"})

	// Threat Intelligence Metrics
	ThreatIntelEnrichments = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_threat_intel_enrichments_total",
		Help: "Total number of IP enrichments performed",
	})

	ThreatIntelCacheSize = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "packetyeeter_threat_intel_cache_size",
		Help: "Current size of threat intel enrichment cache",
	})

	ThreatIntelKnownScanners = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "packetyeeter_threat_intel_known_scanners",
		Help: "Number of known scanners in cache",
	})

	ThreatIntelCloudIPs = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "packetyeeter_threat_intel_cloud_ips",
		Help: "Number of cloud IPs in cache",
	})

	ThreatIntelTorExits = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "packetyeeter_threat_intel_tor_exits",
		Help: "Number of Tor exit nodes in cache",
	})

	ThreatIntelHighThreat = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "packetyeeter_threat_intel_high_threat_ips",
		Help: "Number of high threat score IPs in cache (score > 50)",
	})

	ThreatIntelScore = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "packetyeeter_threat_intel_score",
		Help:    "Distribution of threat intelligence scores by IP",
		Buckets: []float64{0, 10, 20, 30, 40, 50, 60, 70, 80, 90, 100},
	}, []string{"ip"})

	ThreatIntelInfo = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "packetyeeter_threat_intel_info",
		Help: "Threat intel details (metadata) by IP",
	}, []string{"ip", "sources", "tags", "open_ports", "scanner", "cloud", "tor", "vpn", "threat_score"})

	ThreatIntelShodanCacheSize = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "packetyeeter_shodan_cache_size",
		Help: "Current size of Shodan InternetDB cache",
	})

	// ThreatIntelEnrichQueueDepth/Drops track the bounded worker pool that
	// replaced unbounded per-signal goroutine spawning for enrichment
	// lookups. Under a flood of many distinct source IPs, the queue can
	// fill up; drops are expected/safe (enrichment is best-effort) and
	// exist to bound goroutines/outbound HTTP calls to the threat intel
	// source rather than let them grow unbounded.
	ThreatIntelEnrichQueueDepth = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "packetyeeter_threat_intel_enrich_queue_depth",
		Help: "Current depth of the bounded threat intel enrichment work queue",
	})

	ThreatIntelEnrichQueueDrops = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_threat_intel_enrich_queue_drops_total",
		Help: "Total enrichment requests dropped because the bounded work queue was full",
	})

	// Path entropy metrics
	PathEntropyByIP = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "packetyeeter_http_path_entropy_by_ip",
		Help: "HTTP path entropy by IP (rolling window)",
	}, []string{"ip"})

	PathEntropySignals = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_http_path_signals_total",
		Help: "Path entropy/sequential signals",
	}, []string{"type"})

	ThreatIntelShodanLookups = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_shodan_lookups_total",
		Help: "Total number of Shodan InternetDB API calls",
	})

	ThreatIntelShodanErrors = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_shodan_errors_total",
		Help: "Total number of Shodan API errors",
	})

	// Clock Skew Detection Metrics
	ClockSkewObservations = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_clock_skew_observations_total",
		Help: "Total number of clock skew observations recorded",
	})

	ClockSkewResets = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_clock_skew_resets_total",
		Help: "Total number of detected TCP timestamp resets (rebaselines)",
	})

	ClockSkewAnomalies = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_clock_skew_anomalies_total",
		Help: "Total number of clock skew anomalies detected",
	})

	ClockSkewPPM = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "packetyeeter_clock_skew_ppm",
		Help:    "Clock skew in parts per million by IP",
		Buckets: []float64{-1000, -500, -100, -50, -10, 0, 10, 50, 100, 500, 1000},
	}, []string{"ip"})

	ClockSkewProfiles = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "packetyeeter_clock_skew_profiles",
		Help: "Number of active clock skew profiles being tracked",
	})

	ClockSkewChanges = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_clock_skew_changes_total",
		Help: "Total number of detected clock skew changes (possible VM migration/replay)",
	})

	// Payload Entropy Detection Metrics
	PayloadEntropyObservations = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_payload_entropy_observations_total",
		Help: "Total number of payload entropy calculations",
	})

	PayloadEntropyValue = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "packetyeeter_payload_entropy_bits",
		Help:    "Payload entropy in bits per byte by IP",
		Buckets: []float64{0, 1, 2, 3, 4, 5, 6, 7, 7.5, 7.8, 8},
	}, []string{"ip"})

	PayloadEntropyLowCount = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_payload_entropy_low_total",
		Help: "Total number of low entropy payloads detected (< 3.0 bits)",
	})

	PayloadEntropyUniformCount = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_payload_entropy_uniform_total",
		Help: "Total number of suspiciously uniform entropy payloads (7.5-8.0 bits)",
	})

	PayloadEntropyProfiles = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "packetyeeter_payload_entropy_profiles",
		Help: "Number of active entropy profiles being tracked",
	})

	// Rate Limiting Metrics
	RateLimitExceeded = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_rate_limit_exceeded_total",
		Help: "Total number of rate limit violations",
	}, []string{"type"}) // type: ip, asn

	RateLimitActiveIPs = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "packetyeeter_rate_limit_active_ips",
		Help: "Number of IPs seen recently by rate limiter",
	})

	RateLimitActiveASNs = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "packetyeeter_rate_limit_active_asns",
		Help: "Number of ASNs seen recently by rate limiter",
	})

	RateLimitCurrentlyBlockedIPs = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "packetyeeter_rate_limit_currently_blocked_ips",
		Help: "Number of IPs rate-limited in the last 60s (saturates at 100000)",
	})

	RateLimitCurrentlyBlockedASNs = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "packetyeeter_rate_limit_currently_blocked_asns",
		Help: "Number of ASNs rate-limited in the last 60s (saturates at 100000)",
	})

	// Pattern Tracking Metrics
	PatternTrackerProfiles = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "packetyeeter_pattern_tracker_profiles",
		Help: "Number of active connection pattern profiles being tracked",
	})

	PatternDetections = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_pattern_detections_total",
		Help: "Total pattern-based detections by type",
	}, []string{"type"}) // type: ttl_anomaly, window_anomaly, port_scanning, etc.

	MLPredictionsByCategory = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "packetyeeter_ml_predictions_by_category_total",
		Help: "ML predictions by bot category",
	}, []string{"category", "is_bot"})

	MLBlocksOverridden = promauto.NewCounter(prometheus.CounterOpts{
		Name: "packetyeeter_ml_blocks_overridden_total",
		Help: "Total blocks prevented by ML model (false positive reduction)",
	})
)

var highCardinalityEnabled atomic.Bool

func init() {
	// Export both fixed reasons at 0 so alerts see the series before a drop.
	for _, reason := range []string{"queue_full", "role_changed", "peer_gone"} {
		ScrubCommandFanoutDropped.WithLabelValues(reason)
	}
	for _, kind := range []string{"rate_limit", "reputation"} {
		ScrubSharedOnlyBlocksSkipped.WithLabelValues(kind)
	}
	// Default off; allow env override for debugging
	if v := os.Getenv("PACKETYEETER_HIGH_CARDINALITY_METRICS"); v != "" {
		if v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "yes") {
			highCardinalityEnabled.Store(true)
		}
	}
}

func SetHighCardinalityEnabled(enabled bool) {
	highCardinalityEnabled.Store(enabled)
}

func IsHighCardinalityEnabled() bool {
	return highCardinalityEnabled.Load()
}

// The helpers below keep every exact-ASN/org metric behind the same
// high-cardinality switch as per-IP and per-fingerprint metrics. ASN values are
// externally supplied and org is free text; emitting them unconditionally
// creates thousands of persistent series on normal public traffic.
func SetHTTPRequestRateForASN(asn, org string, rate float64) {
	if highCardinalityEnabled.Load() {
		HTTPRequestRateByASN.WithLabelValues(asn, org).Set(rate)
	}
}

func SetProxyLagForASN(asn, org string, lag float64) {
	if highCardinalityEnabled.Load() {
		ProxyLagEWMAByASN.WithLabelValues(asn, org).Set(lag)
	}
}

func SetASNActivity(asn, org string, active, abusive int, ratio float64) {
	if !highCardinalityEnabled.Load() {
		return
	}
	ASNActiveIPs.WithLabelValues(asn, org).Set(float64(active))
	ASNAbusiveIPs.WithLabelValues(asn, org).Set(float64(abusive))
	ASNAbuseRatio.WithLabelValues(asn, org).Set(ratio)
}

func IncAISignalForASN(asn, org, signalType string) {
	if highCardinalityEnabled.Load() {
		AISignalsByASN.WithLabelValues(asn, org, signalType).Inc()
	}
}

func ObserveAIDetectionForASN(asn, org string, ewma float64) {
	if !highCardinalityEnabled.Load() {
		return
	}
	AIDetectionsByASN.WithLabelValues(asn, org).Inc()
	AISignalEWMAByASN.WithLabelValues(asn, org).Set(ewma)
}

func StartMetricsServer(addr string) *http.Server {
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.Handler())

	server := &http.Server{
		Addr:    addr,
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

	return server
}
