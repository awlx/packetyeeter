package analyzer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/pprof"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sirupsen/logrus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	apiv1 "PacketYeeter/api/proto/v1"
	"PacketYeeter/pkg/analyzer/aidetection"
	"PacketYeeter/pkg/analyzer/baseline"
	"PacketYeeter/pkg/analyzer/botverify"
	"PacketYeeter/pkg/analyzer/clockskew"
	"PacketYeeter/pkg/analyzer/entropy"
	"PacketYeeter/pkg/analyzer/ja4db"
	"PacketYeeter/pkg/analyzer/logthrottle"
	"PacketYeeter/pkg/analyzer/reputation"
	"PacketYeeter/pkg/analyzer/sustained"
	"PacketYeeter/pkg/analyzer/threatintel"
	"PacketYeeter/pkg/geoip"
	"PacketYeeter/pkg/grpctls"
	"PacketYeeter/pkg/iputil"
	"PacketYeeter/pkg/metrics"
	"PacketYeeter/pkg/ml"
	"PacketYeeter/pkg/patterns"
	"PacketYeeter/pkg/ratelimit"
	"PacketYeeter/pkg/utils/ewma"
)

const (
	defaultReputationMaxEntries  = 500000
	defaultReputationMaxAge      = 24 * time.Hour
	defaultReputationASNMaxHosts = 5000
	defaultPprofAddr             = ":6060"
	defaultAIConfidenceThreshold = 0.7
	// defaultMaxCollectors bounds how many collector streams may be registered
	// at once. The signal plane is an unauthenticated gRPC listener, so without
	// a cap a peer opening many concurrent streams grows the collectors map,
	// the per-stream goroutines, and the Broadcast fan-out without limit.
	defaultMaxCollectors = 1024
)

type Config struct {
	ListenAddr            string
	MetricsAddr           string
	InspectorAddr         string
	GeoIPASNPath          string
	GeoIPCountryPath      string
	ReputationThreshold   float64
	ReputationMaxEntries  int
	ReputationMaxAge      time.Duration
	ReputationASNMaxHosts int
	// Reputation score caps clamp accumulated penalty scores. 0 means
	// uncapped (+Inf). Analyzer defaults apply a finite operator policy via
	// CLI flags; the reputation package itself still defaults to uncapped.
	ReputationIPScoreCap         float64
	ReputationJA4ScoreCap        float64
	ReputationASNScoreCap        float64
	AIConfidenceThreshold        float64
	AISuspiciousScoreThreshold   float64
	AIBlockScoreThreshold        float64
	EnableHighCardinalityMetrics bool
	EnablePprof                  bool
	PprofAddr                    string
	AIWorkers                    int
	AIQueueSize                  int
	DDoSIncompleteThreshold      int
	DDoSPatternThreshold         int
	MLModelPath                  string
	DDoSTotalThreshold           int
	DDoSRequireHighFreq          bool
	DisableDDoSCategory          bool
	JA4DBCachePath               string
	JA4DBLogExact                bool
	StateDir                     string
	MaxCollectors                int      // Max concurrent collector streams (default 1024)
	InspectorTrustedHosts        []string // Extra Host/Origin hostnames the inspector trusts for mutating requests (in addition to loopback), e.g. a reverse-proxy hostname
	DryRun                       bool     // Monitor mode - log detections but don't block
	EnableWatchAPI               bool     // Serve WatchDecisions (off by default)
	WatchMaxSubscribers          int      // Max concurrent WatchDecisions subscribers (default 16)
	WatchBufferSize              int      // Per-subscriber decision buffer, drop-oldest (default 10000)
	EnableRuleAPI                bool     // Serve the RPCs of checkRuleAccess; also needs ControlClientNames or InsecureRuleAPI
	// InsecureRuleAPI serves the RPCs of checkRuleAccess without
	// ControlClientNames, to every client that can connect. For labs.
	InsecureRuleAPI bool
	// AutoTune pushes TUNE rules for attacked destinations by itself.
	AutoTune     AutoTuneConfig
	RuleStateDir string // Persist pushed rules here across restarts; empty disables
	Sustained    sustained.Config

	// TLS on the gRPC listener; zero value is plaintext.
	TLS grpctls.ServerConfig
	// GRPCMaxConnectionAge closes gRPC connections after this long (0 = never)
	// so every client re-handshakes against the current certificates and CA
	// bundle; GRPCMaxConnectionAgeGrace is how long open streams get after
	// that before the connection is cut.
	GRPCMaxConnectionAge      time.Duration
	GRPCMaxConnectionAgeGrace time.Duration
	// ControlClientNames, when set, restricts ControlMethods to clients whose
	// verified certificate has one of these DNS SANs or CommonNames.
	// Requires TLS.ClientCAFile.
	ControlClientNames []string
	// ScrubClientNames lists the client certificate DNS SANs or CommonNames
	// of trusted scrub collectors. A block fans out from one trusted scrub
	// stream to the others only when evidence from trusted scrub streams
	// alone (ScrubRateLimiter, ScrubReputation) crossed the threshold; empty
	// disables cross-node fan-out. Trusted scrub streams get rate-limit and
	// reputation blocks on that trusted-only state alone and run normal
	// analysis whatever the shared state says. It does not gate signals: any
	// connected stream still feeds the shared per-source state and is judged
	// on it. Requires TLS.ClientCAFile.
	ScrubClientNames []string
	// ScrubBroadcastRequiresTrustedEvidence makes Broadcast skip trusted
	// scrub collectors for a BLOCK_IP unless a trusted scrub stream reported
	// the source in the last 10 minutes. Off by default: scrub collectors
	// report few L7/AI or sustained-download sources, so the gate would keep
	// most AI and sustained-download blocks off the scrub layer. Requires
	// ScrubClientNames.
	ScrubBroadcastRequiresTrustedEvidence bool
}

const (
	DefaultGRPCMaxConnectionAge      = time.Hour
	DefaultGRPCMaxConnectionAgeGrace = 30 * time.Second
	// How soon a changed -tls-client-ca cuts open connections it no longer
	// trusts.
	clientCACheckInterval = 10 * time.Second
)

// runClientCAEnforcer closes connections whose client certificate a
// reloaded -tls-client-ca no longer trusts; authorization only looks at the
// handshake, so they would otherwise keep their streams.
func (a *Analyzer) runClientCAEnforcer(e grpctls.ClientCAEnforcer) {
	defer a.wg.Done()
	ticker := time.NewTicker(clientCACheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-a.ctx.Done():
			return
		case <-ticker.C:
			if n := e.CloseUntrusted(); n > 0 {
				logrus.WithField("connections", n).Warn("Closed gRPC connections no longer trusted by the reloaded client CA bundle")
			}
		}
	}
}

// ControlMethods are the control-plane RPCs gated by ControlClientNames.
var ControlMethods = []string{
	apiv1.AnalyzerService_PushRules_FullMethodName,
	apiv1.AnalyzerService_ListRules_FullMethodName,
	apiv1.AnalyzerService_UpdateRules_FullMethodName,
	apiv1.AnalyzerService_GetScrubSettings_FullMethodName,
	apiv1.AnalyzerService_UpdateScrubSettings_FullMethodName,
	apiv1.AnalyzerService_WatchDecisions_FullMethodName,
}

// Analyzer is the AI/ML analysis daemon that receives signals from collectors

type pathEvent struct {
	Path string
	Ts   time.Time
}

type pathWindow struct {
	Events         []pathEvent
	Counts         map[string]int
	Total          int
	LastNumeric    int64
	HasLastNumeric bool
	SeqStreak      int
	LastAlpha      int64
	HasLastAlpha   bool
	AlphaSeqStreak int
	JA4Set         map[string]bool
	JA4HSet        map[string]bool
	LastSeen       time.Time
}

// HTTP error tracking for scanner/crawler detection
type httpErrorEvent struct {
	StatusCode uint32
	Path       string
	Ts         time.Time
}

type httpErrorWindow struct {
	Events           []httpErrorEvent
	Total            int
	NotFound404      int
	Forbidden403     int
	ConsecutiveError int // Consecutive 4xx errors
	LastStatus       uint32
}

func topSignals(breakdown map[aidetection.SignalType]int, n int) []aidetection.SignalType {
	type sigCount struct {
		sig aidetection.SignalType
		c   int
	}
	s := make([]sigCount, 0, len(breakdown))
	for k, v := range breakdown {
		s = append(s, sigCount{sig: k, c: v})
	}
	sort.Slice(s, func(i, j int) bool { return s[i].c > s[j].c })
	if len(s) > n {
		s = s[:n]
	}
	res := make([]aidetection.SignalType, 0, len(s))
	for _, sc := range s {
		res = append(res, sc.sig)
	}
	return res
}

func extractUserAgent(signals []aidetection.Signal) string {
	for _, s := range signals {
		if uaVal, ok := s.Metadata["user_agent"]; ok {
			if uaStr, ok := uaVal.(string); ok {
				return uaStr
			}
		}
	}
	return ""
}

// Analyzer is the AI/ML analysis daemon that receives signals from collectors
type Analyzer struct {
	apiv1.UnimplementedAnalyzerServiceServer

	Config Config

	// Analysis components
	AIEngine       *aidetection.Engine
	Reputation     *reputation.Engine
	JA4DB          *ja4db.Downloader
	Baseline       *baseline.BaselineCalibrator
	BotVerifier    *botverify.Verifier
	AICrawlers     *botverify.AICrawlerRegistry
	BotHandler     *botverify.Handler
	ThreatIntel    *threatintel.ThreatIntelligence
	ClockSkew      *clockskew.Analyzer
	Entropy        *entropy.EntropyAnalyzer
	GeoIP          *geoip.Provider
	PatternTracker *patterns.PatternTracker
	MLModel        aidetection.MLModel
	ModelWatcher   *ml.ModelWatcher // Watches for model file changes

	// Sustained-download detection. Nil when the feature is disabled, so every
	// observation hook must stay nil-safe.
	Sustained         *sustained.Tracker
	sustainedVerified *verifiedBotSet
	// Last-seen tracker totals, so the running counts it reports can be
	// converted into Prometheus counter increments. Touched only by the
	// evaluation goroutine.
	sustainedLastEvictions uint64
	sustainedLastDeferrals uint64

	// Signal builder
	SignalBuilder *aidetection.SignalBuilder

	// Rate limiting
	ipRateLimiters  map[string]*ratelimit.TokenBucket
	asnRateLimiters map[string]*ratelimit.TokenBucket
	rateLimitersMu  sync.RWMutex
	RateLimiter     *ratelimit.Limiter
	// ScrubRateLimiter has RateLimiter's configuration but is fed only by
	// trusted scrub streams (see isTrustedScrub); only its verdict blocks a
	// source on a trusted scrub stream, and such a block fans out.
	ScrubRateLimiter *ratelimit.Limiter
	// unprovenRateLimiter has RateLimiter's configuration but is fed only by
	// scrub evidence without proof of the source address. It blocks nothing:
	// its trips count the blocks withheld.
	unprovenRateLimiter *ratelimit.Limiter
	// ScrubReputation is fed only by penalties from ScrubRateLimiter trips;
	// only its score decides a reputation block on a trusted scrub stream,
	// and such a block fans out. nil: trusted scrub streams get no
	// reputation blocks.
	ScrubReputation *reputation.Engine
	// scrubEvidence remembers which sources trusted scrub streams reported
	// recently; with ScrubBroadcastRequiresTrustedEvidence, Broadcast sends
	// to trusted scrub collectors only for those. nil when the flag is off.
	scrubEvidence *evidenceSet

	// HTTP rate tracking (EWMA)
	httpRateByIP  map[string]*ewma.State
	httpRateByASN map[string]*ewma.State
	httpRateMu    sync.Mutex

	// Proxy lag EWMA by ASN
	proxyLagByASN map[string]*ewma.State

	// Reputation helper
	ReputationHelper *ReputationHelper

	// Latency anomaly throttle
	latencyAnomalyThrottle map[string]time.Time
	latencyMu              sync.Mutex

	browserMatchLog *logthrottle.Throttle
	knownBotLog     *logthrottle.Throttle

	// Runtime enforcement kill switch, checked wherever commands are issued.
	enforcement enforcementState

	// Recent block dedup
	recentBlocks      map[string]*blockReservation
	recentBlocksSwept time.Time
	recentBlocksMu    sync.Mutex

	// Path entropy tracking
	pathWindows map[string]*pathWindow
	pathMu      sync.Mutex

	// HTTP error tracking (404/403 scanners)
	httpErrorWindows map[string]*httpErrorWindow
	httpErrorMu      sync.Mutex

	// WatchDecisions subscribers; nil when the API is disabled.
	watch    *watchHub
	autoTune *autoTuner // nil with -auto-tune off
	// Desired scrub-mode runtime rules, by scope
	rules         ruleStore
	rulePersister *ruleStatePersister // nil unless -rule-state-dir is set
	// Overrides of the scrub collectors' built-in filters
	settings          settingsStore
	settingsPersister *settingsPersister // nil unless -rule-state-dir is set
	// Per instance rather than a package variable: syncs started by
	// StopEnforcement outlive the call that started them. 0 = default.
	ruleSyncTimeout time.Duration
	// How long one command Send may block before the stream is ended.
	// 0 = default.
	commandSendTimeout time.Duration

	// Connected collectors
	collectors   map[string]*collectorStream
	collectorsMu sync.RWMutex
	collectorSeq atomic.Uint64

	// gRPC server
	grpcServer   *grpc.Server
	listener     net.Listener
	grpcCreds    credentials.TransportCredentials // nil = plaintext
	controlAuthz *grpctls.MethodAuthorizer
	statusMu     sync.Mutex // serialises storeReport
	statusLog    logBudget

	// Metrics server
	metricsServer *http.Server

	// Shutdown
	ctx       context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once
	wg        sync.WaitGroup
	// Orders goTracked's wg.Add before close's wg.Wait.
	trackMu   sync.Mutex
	startTime time.Time
}

type collectorStream struct {
	stream apiv1.AnalyzerService_StreamSignalsServer
	sendMu sync.Mutex
	// abort ends the stream; StreamSignals sets it. A Send that stalls past
	// the send timeout calls it so the collector reconnects instead of
	// holding sendMu, and every sender queued behind it, forever.
	abort context.CancelCauseFunc

	role atomic.Value // string, from the collector's role signal
	// tunes: it announced that it understands TUNE rules. One that does not
	// would reject the whole rule set for them.
	tunes atomic.Bool
	// connections: the role signal said the collector tracks connections.
	connections atomic.Bool
	// status is the last SIGNAL_SCRUB_STATUS, nil before the first.
	status atomic.Pointer[scrubStatusReport]
	// ruleCounters is the last SIGNAL_SCRUB_RULE_COUNTERS about the rules the
	// collector holds, nil before the first.
	ruleCounters atomic.Pointer[scrubStatusReport]
	// statusProblems are the errors last reported, so that only changes are
	// logged. Only the stream's receive goroutine uses it.
	statusProblems string
	// node is the host name from the role signal. Only the receive goroutine
	// uses it.
	node string

	// certTrusted is set once at registration: the verified client
	// certificate matched -scrub-client-names.
	certTrusted bool
	// fanout queues block commands decided from other scrub nodes, drained
	// in order by one worker; nil for streams that can never receive them.
	fanout chan scrubFanoutItem
	// fanoutMu orders enqueues against the worker closing the queue, so a
	// command enqueued after the final drain is counted, not lost.
	fanoutMu     sync.RWMutex
	fanoutClosed bool
	// warnedUntrusted limits the "scrub but not trusted" warning to once per
	// stream.
	warnedUntrusted atomic.Bool
	// key identifies the stream in block reservations; see dedupKey.
	key atomic.Uint64

	// At most one rule sync runs per collector; requests made meanwhile wait
	// for one more send that covers them all.
	syncMu      sync.Mutex
	syncing     bool
	syncWaiters []chan<- ruleSyncResult
}

// errCommandSendStalled ends a collector stream whose Send did not return in
// time: the collector stopped reading commands.
var errCommandSendStalled = errors.New("collector stopped reading commands")

// setRole stores role and returns the previous one.
func (cs *collectorStream) setRole(role string) string {
	prev, _ := cs.role.Swap(role).(string)
	return prev
}

// streamKeySeq numbers collector streams for the block dedup.
var streamKeySeq atomic.Uint64

// dedupKey identifies cs in block reservations. registerCollector assigns
// it under collectorsMu, so every stream registered after another has a
// larger key; streams that are never registered get one on first use.
func (cs *collectorStream) dedupKey() uint64 {
	if k := cs.key.Load(); k != 0 {
		return k
	}
	cs.key.CompareAndSwap(0, streamKeySeq.Add(1))
	return cs.key.Load()
}

func (cs *collectorStream) isScrub() bool {
	role, _ := cs.role.Load().(string)
	return role == "scrub"
}

// isTrustedScrub reports whether cs announced scrub mode and its certificate
// is on -scrub-client-names: only such streams send or receive fan-out.
func (cs *collectorStream) isTrustedScrub() bool {
	return cs.certTrusted && cs.isScrub()
}

func mapProtoSignalType(t apiv1.SignalType) aidetection.SignalType {
	if _, known := apiv1.SignalType_name[int32(t)]; !known {
		return aidetection.SignalType("unknown")
	}
	switch t {
	case apiv1.SignalType_SIGNAL_ICMP_FLOOD:
		return aidetection.SignalICMPFlood
	case apiv1.SignalType_SIGNAL_UDP_FLOOD:
		return aidetection.SignalUDPFlood
	case apiv1.SignalType_SIGNAL_SYN_FLOOD:
		return aidetection.SignalSYNFlood
	case apiv1.SignalType_SIGNAL_BAD_FLAGS:
		return aidetection.SignalBadFlags
	case apiv1.SignalType_SIGNAL_INCOMPLETE_HANDSHAKE:
		return aidetection.SignalIncompleteHandshake
	case apiv1.SignalType_SIGNAL_TCP_METADATA:
		return aidetection.SignalTCPMetadata
	default:
		return aidetection.SignalType(t.String())
	}
}

func isAggregateSnapshot(sig *apiv1.Signal) bool {
	return sig != nil && sig.Metadata["aggregate_snapshot"] == "true"
}

func New(cfg Config) (*Analyzer, error) {
	// TLS first: a bad flag combination or unreadable file should fail
	// before the slower subsystems load.
	if len(cfg.ControlClientNames) > 0 && !cfg.TLS.MutualTLS() {
		return nil, errors.New("-control-client-names requires -tls-client-ca (names come from verified client certificates)")
	}
	if len(cfg.ScrubClientNames) > 0 && !cfg.TLS.MutualTLS() {
		return nil, errors.New("-scrub-client-names requires -tls-client-ca (names come from verified client certificates)")
	}
	if cfg.InsecureRuleAPI && !cfg.EnableRuleAPI {
		return nil, errors.New("-insecure-rule-api requires -enable-rule-api")
	}
	// Fail instead of refusing the calls later: a running analyzer replaces
	// the collectors' rules with its own, which nobody could push again.
	if cfg.EnableRuleAPI && len(cfg.ControlClientNames) == 0 && !cfg.InsecureRuleAPI {
		return nil, errors.New("-enable-rule-api requires -control-client-names and -tls-client-ca, so that only named clients can push rules (or, in a lab, -insecure-rule-api)")
	}
	if cfg.ScrubBroadcastRequiresTrustedEvidence && len(cfg.ScrubClientNames) == 0 {
		return nil, errors.New("-scrub-broadcast-requires-trusted-evidence requires -scrub-client-names (it gates Broadcast to trusted scrub collectors)")
	}
	if err := cfg.AutoTune.validate(len(cfg.ScrubClientNames) > 0); err != nil {
		return nil, err
	}
	grpcCreds, err := grpctls.NewServerCredentials(cfg.TLS, logrus.StandardLogger())
	if err != nil {
		return nil, fmt.Errorf("gRPC TLS: %w", err)
	}
	if cfg.AIConfidenceThreshold == 0 {
		cfg.AIConfidenceThreshold = defaultAIConfidenceThreshold
	}
	if math.IsNaN(cfg.AIConfidenceThreshold) || math.IsInf(cfg.AIConfidenceThreshold, 0) ||
		cfg.AIConfidenceThreshold < 0 || cfg.AIConfidenceThreshold > 1 {
		return nil, fmt.Errorf("AI confidence threshold must be finite and between 0 and 1, got %v", cfg.AIConfidenceThreshold)
	}
	if cfg.ReputationMaxEntries == 0 {
		cfg.ReputationMaxEntries = defaultReputationMaxEntries
	}
	if cfg.ReputationMaxAge == 0 {
		cfg.ReputationMaxAge = defaultReputationMaxAge
	}
	if cfg.ReputationASNMaxHosts == 0 {
		cfg.ReputationASNMaxHosts = defaultReputationASNMaxHosts
	}
	if cfg.PprofAddr == "" {
		cfg.PprofAddr = defaultPprofAddr
	}
	if cfg.MaxCollectors <= 0 {
		cfg.MaxCollectors = defaultMaxCollectors
	}

	ctx, cancel := context.WithCancel(context.Background())
	a := &Analyzer{
		Config:                 cfg,
		grpcCreds:              grpcCreds,
		collectors:             make(map[string]*collectorStream),
		rules:                  ruleStore{scopes: map[string]map[string]*apiv1.Rule{}},
		ipRateLimiters:         make(map[string]*ratelimit.TokenBucket),
		asnRateLimiters:        make(map[string]*ratelimit.TokenBucket),
		RateLimiter:            ratelimit.NewLimiter(ratelimit.DefaultConfig()),
		unprovenRateLimiter:    ratelimit.NewLimiter(ratelimit.DefaultConfig()),
		httpRateByIP:           make(map[string]*ewma.State),
		httpRateByASN:          make(map[string]*ewma.State),
		proxyLagByASN:          make(map[string]*ewma.State),
		latencyAnomalyThrottle: make(map[string]time.Time),
		browserMatchLog:        logthrottle.NewDefault(),
		knownBotLog:            logthrottle.NewDefault(),
		pathWindows:            make(map[string]*pathWindow),
		httpErrorWindows:       make(map[string]*httpErrorWindow),
		recentBlocks:           make(map[string]*blockReservation),
		ctx:                    ctx,
		cancel:                 cancel,
		startTime:              time.Now(),
	}
	if cfg.AutoTune.enabled() {
		a.autoTune = newAutoTuner(cfg.AutoTune)
	}
	if cfg.EnableWatchAPI {
		a.watch = newWatchHub(cfg.WatchMaxSubscribers, cfg.WatchBufferSize)
		a.Config.WatchMaxSubscribers = a.watch.maxSubscribers
		a.Config.WatchBufferSize = a.watch.bufferSize
	}
	a.ReputationHelper = NewReputationHelper(nil) // Will be set during Start()
	if len(cfg.ScrubClientNames) > 0 {
		a.ScrubRateLimiter = ratelimit.NewLimiter(ratelimit.DefaultConfig())
	}
	if cfg.ScrubBroadcastRequiresTrustedEvidence {
		a.scrubEvidence = newEvidenceSet(scrubEvidenceTTL, scrubEvidenceMaxEntries)
	}
	if len(cfg.ControlClientNames) > 0 {
		a.controlAuthz = grpctls.NewMethodAuthorizer(ControlMethods, cfg.ControlClientNames, logrus.StandardLogger())
	}
	return a, nil
}

func (a *Analyzer) Start() error {
	var err error

	metrics.SetHighCardinalityEnabled(a.Config.EnableHighCardinalityMetrics)
	if a.Config.EnableHighCardinalityMetrics {
		logrus.Warn("High-cardinality metrics enabled; may cause large scrape payloads and series explosion")
	} else {
		logrus.Debug("High-cardinality metrics disabled")
	}

	if a.Config.EnablePprof {
		go startPprof(a.Config.PprofAddr)
	}

	// Initialize GeoIP
	if a.Config.GeoIPASNPath != "" || a.Config.GeoIPCountryPath != "" {
		a.GeoIP, err = geoip.New(a.Config.GeoIPASNPath, a.Config.GeoIPCountryPath)
		if err != nil {
			logrus.WithError(err).Warn("Failed to load GeoIP DB")
		} else {
			logrus.Info("GeoIP Database initialized")
		}
	}

	// Initialize Reputation Engine
	rep := reputation.New(30*time.Minute, 0.95, a.Config.ReputationThreshold)
	rep.SetMaxEntries(a.Config.ReputationMaxEntries)
	rep.SetMaxEntryAge(a.Config.ReputationMaxAge)
	rep.SetMaxASNHosts(a.Config.ReputationASNMaxHosts)
	// Apply operator score caps. 0 keeps the engine's uncapped default.
	if a.Config.ReputationIPScoreCap > 0 {
		rep.SetIPScoreCap(a.Config.ReputationIPScoreCap)
	}
	if a.Config.ReputationJA4ScoreCap > 0 {
		rep.SetJA4ScoreCap(a.Config.ReputationJA4ScoreCap)
	}
	if a.Config.ReputationASNScoreCap > 0 {
		rep.SetASNScoreCap(a.Config.ReputationASNScoreCap)
	}
	a.Reputation = rep
	a.ReputationHelper = NewReputationHelper(a.Reputation)
	if len(a.Config.ScrubClientNames) > 0 {
		srep := reputation.New(30*time.Minute, 0.95, a.Config.ReputationThreshold)
		srep.SetMaxEntries(a.Config.ReputationMaxEntries)
		srep.SetMaxEntryAge(a.Config.ReputationMaxAge)
		if a.Config.ReputationIPScoreCap > 0 {
			srep.SetIPScoreCap(a.Config.ReputationIPScoreCap)
		}
		a.ScrubReputation = srep
	}
	logrus.WithFields(logrus.Fields{
		"threshold":     a.Config.ReputationThreshold,
		"max_entries":   a.Config.ReputationMaxEntries,
		"max_age":       a.Config.ReputationMaxAge,
		"max_asn_hosts": a.Config.ReputationASNMaxHosts,
		"ip_score_cap":  a.Config.ReputationIPScoreCap,
		"ja4_score_cap": a.Config.ReputationJA4ScoreCap,
		"asn_score_cap": a.Config.ReputationASNScoreCap,
	}).Info("Reputation Engine initialized")

	// Initialize Threat Intelligence (Shodan InternetDB - free API)
	a.ThreatIntel = threatintel.NewThreatIntelligence()
	logrus.Info("Threat Intelligence Engine initialized (Shodan InternetDB)")

	// Initialize JA4 Database
	cachePath := a.Config.JA4DBCachePath
	if cachePath == "" {
		cachePath = "/var/cache/ja4db"
	}
	a.JA4DB = ja4db.NewDownloader(cachePath, logrus.StandardLogger())
	if err := a.JA4DB.Start(); err != nil {
		logrus.WithError(err).Warn("Failed to start JA4DB downloader")
	} else {
		logrus.Info("JA4 Database initialized and downloading")
	}

	// Initialize baseline calibrator (before the AI engine, so it can be
	// wired into aiCfg.ASNBaseline for ASN-level reputation dampening)
	a.Baseline = baseline.NewBaselineCalibrator(baseline.DefaultConfig())
	logrus.Info("Baseline Calibrator initialized")

	// Initialize AI Detection Engine with all components
	aiCfg := aidetection.DefaultConfig()
	if a.Config.AIWorkers > 0 {
		aiCfg.Workers = a.Config.AIWorkers
	}
	if a.Config.AIQueueSize > 0 {
		aiCfg.BufferSize = a.Config.AIQueueSize
	}
	aiCfg.GeoIP = a.GeoIP
	aiCfg.Reputation = a.Reputation
	aiCfg.ASNBaseline = a.Baseline
	aiCfg.JA4Verifier = a.JA4DB
	aiCfg.ThreatIntel = a.ThreatIntel
	aiCfg.ConfidenceThreshold = a.Config.AIConfidenceThreshold
	aiCfg.SuspiciousScoreThreshold = a.Config.AISuspiciousScoreThreshold
	aiCfg.BlockScoreThreshold = a.Config.AIBlockScoreThreshold
	aiCfg.DDoSIncompleteThreshold = a.Config.DDoSIncompleteThreshold
	aiCfg.DDoSPatternThreshold = a.Config.DDoSPatternThreshold
	aiCfg.DDoSTotalThreshold = a.Config.DDoSTotalThreshold
	aiCfg.DDoSRequireHighFreq = a.Config.DDoSRequireHighFreq
	aiCfg.EnableDDoSCategory = !a.Config.DisableDDoSCategory
	if a.watch != nil {
		aiCfg.OnCampaign = a.publishCampaign
	}
	stateDir := a.Config.StateDir
	if stateDir == "" {
		stateDir = "/var/cache/packetyeeter"
	}
	aiCfg.StatePath = filepath.Join(stateDir, "ai_asn_state.json")
	aiCfg.SessionRecordingsPath = filepath.Join(stateDir, "sessions")

	// Enable feedback loop for adaptive threshold adjustment
	aiCfg.EnableFeedback = true
	aiCfg.FeedbackConfig = aidetection.DefaultFeedbackConfig()

	// Initialize default ML model
	// Initialize ML Model - Use Hybrid Model for pattern + ONNX + fallback
	var mlModel aidetection.MLModel
	var configuredHybrid *ml.HybridModel
	if a.Config.MLModelPath != "" {
		// A configured model is safety-critical: fail startup rather than
		// silently replacing it with an untrained statistical fallback.
		configuredHybrid, err = ml.NewHybridModel(a.Config.MLModelPath, a.Config.AIConfidenceThreshold)
		if err != nil {
			a.Close()
			return fmt.Errorf("initialize configured ML model: %w", err)
		}
		mlModel = configuredHybrid
		a.MLModel = configuredHybrid
		logrus.WithFields(logrus.Fields{
			"model_path": a.Config.MLModelPath,
			"threshold":  a.Config.AIConfidenceThreshold,
		}).Info("Initialized Hybrid ML Model (Pattern + ONNX + Statistical)")
	} else {
		// No ONNX path - use statistical model only
		mlModel = ml.NewSimpleThresholdModel()
		logrus.Info("Initialized Statistical ML Model (no ONNX)")
	}
	aiCfg.MLModel = mlModel

	a.AIEngine = aidetection.New(aiCfg)
	logrus.WithField("threshold", aiCfg.ConfidenceThreshold).Info("AI Detection Engine initialized")

	// Inject pattern checker into hybrid model if it's a hybrid
	if hybridModel, ok := mlModel.(*ml.HybridModel); ok && a.AIEngine != nil {
		// Wait for feedback loop to initialize, then inject pattern checker
		go func() {
			time.Sleep(100 * time.Millisecond) // Give feedback loop time to initialize
			if feedback := a.AIEngine.GetFeedbackLoop(); feedback != nil {
				hybridModel.SetPatternChecker(feedback)
				logrus.Info("Hybrid ML Model: Pattern checker connected to feedback loop")
			}
		}()
	}

	// Register detection handler to send BLOCK commands to collectors
	a.AIEngine.RegisterDetectionHandler(a)

	// Start AIEngine workers
	a.AIEngine.Start()

	// Initialize clock skew and entropy analyzers
	a.ClockSkew = clockskew.NewAnalyzer(a.AIEngine)
	a.ClockSkew.Start()
	a.Entropy = entropy.NewEntropyAnalyzer(a.AIEngine)
	a.Entropy.Start()
	logrus.Info("Clock Skew and Entropy Analyzers initialized")

	// Initialize Bot Verification
	a.BotVerifier = botverify.NewVerifierWithGeoIP(1*time.Hour, 5*time.Second, a.GeoIP)
	a.AICrawlers = botverify.NewAICrawlerRegistry(1 * time.Hour)
	logrus.Info("Bot Verification and AI Crawler Registry initialized")

	// Initialize SignalBuilder
	a.SignalBuilder = aidetection.NewSignalBuilder(a.AIEngine)
	logrus.Info("Signal Builder initialized")

	// Initialize BotHandler (unified bot verification with reputation and signal emission)
	a.BotHandler = botverify.NewHandler(a.BotVerifier, a.AICrawlers, a.SignalBuilder, a.Reputation)
	logrus.Info("Bot Verification Handler initialized")

	// Initialize Pattern Tracker
	a.PatternTracker = patterns.NewPatternTracker(a.AIEngine)
	a.PatternTracker.StartCleanup()
	logrus.Info("Pattern Tracker initialized")

	if configuredHybrid == nil {
		logrus.Info("ML model not configured (-ml-model unset): reputation blocks are not ML-gated")
	}

	// Start model file watcher for dynamic reloading
	if configuredHybrid != nil {
		reloadFunc := func(modelPath string) error {
			return configuredHybrid.Reload(modelPath)
		}

		a.ModelWatcher = ml.NewModelWatcher(a.Config.MLModelPath, 10*time.Second, reloadFunc)
		if err := a.ModelWatcher.Start(); err != nil {
			logrus.WithError(err).Warn("Failed to start model file watcher")
		} else {
			logrus.Info("Model file watcher started - will auto-reload on changes")
		}
	}

	// Initialize sustained-download detection. Constructed after the AI engine
	// because it consults the engine's allowlist.
	a.initSustained()

	logrus.Info("✅ All analyzer components initialized successfully")
	// Start gRPC Server
	lis, err := net.Listen("tcp", a.Config.ListenAddr)
	if err != nil {
		return err
	}
	a.listener = lis

	var opts []grpc.ServerOption
	kp := keepalive.ServerParameters{
		Time:    10 * time.Second,
		Timeout: 3 * time.Second,
	}
	if a.Config.GRPCMaxConnectionAge > 0 {
		kp.MaxConnectionAge = a.Config.GRPCMaxConnectionAge
		kp.MaxConnectionAgeGrace = a.Config.GRPCMaxConnectionAgeGrace
		if kp.MaxConnectionAgeGrace <= 0 {
			kp.MaxConnectionAgeGrace = DefaultGRPCMaxConnectionAgeGrace
		}
	}
	opts = append(opts, grpc.KeepaliveParams(kp))
	opts = append(opts, grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{
		MinTime:             5 * time.Second,
		PermitWithoutStream: true,
	}))

	switch {
	case a.grpcCreds == nil:
		logrus.WithField("addr", a.Config.ListenAddr).Warn("gRPC listener is plaintext and unauthenticated; set -tls-cert/-tls-key and -tls-client-ca for mTLS")
	case a.Config.TLS.MutualTLS():
		logrus.WithFields(logrus.Fields{
			"addr":                 a.Config.ListenAddr,
			"control_client_names": a.Config.ControlClientNames,
			"scrub_client_names":   a.Config.ScrubClientNames,
		}).Info("gRPC listener requires mTLS")
	default:
		logrus.WithField("addr", a.Config.ListenAddr).Warn("gRPC listener uses TLS without client certificates; any client can connect")
	}
	if len(a.Config.ScrubClientNames) == 0 {
		logrus.Info("Scrub block fan-out disabled: -scrub-client-names is empty, so a block decided from a scrub collector goes only to that collector")
	}
	if a.Config.ScrubBroadcastRequiresTrustedEvidence {
		logrus.Info("Broadcast blocks (AI, sustained-download) reach trusted scrub collectors only for sources a trusted scrub collector reported in the last 10 minutes (-scrub-broadcast-requires-trusted-evidence)")
	}
	if a.grpcCreds != nil {
		opts = append(opts, grpc.Creds(a.grpcCreds))
	}
	if enforcer, ok := a.grpcCreds.(grpctls.ClientCAEnforcer); ok {
		a.wg.Add(1)
		go a.runClientCAEnforcer(enforcer)
	}
	if a.controlAuthz != nil {
		opts = append(opts,
			grpc.ChainUnaryInterceptor(a.controlAuthz.UnaryInterceptor()),
			grpc.ChainStreamInterceptor(a.controlAuthz.StreamInterceptor()))
	}

	a.grpcServer = grpc.NewServer(opts...)
	apiv1.RegisterAnalyzerServiceServer(a.grpcServer, a)
	if a.watch != nil {
		log := logrus.WithFields(logrus.Fields{
			"addr":            a.Config.ListenAddr,
			"max_subscribers": a.watch.maxSubscribers,
			"buffer":          a.watch.bufferSize,
		})
		if len(a.Config.ControlClientNames) > 0 {
			log.Info("WatchDecisions enabled for -control-client-names")
		} else {
			log.Warn("WatchDecisions enabled for any client that can connect; restrict it with mTLS (-tls-client-ca) and -control-client-names")
		}
	}

	// Start background tasks
	a.wg.Add(1)
	go a.runBaselineCalibrator()

	a.restoreRules()
	a.restoreSettings()
	if a.Config.EnableRuleAPI {
		a.logRuleAPIAccess()
	}
	if a.Config.EnableRuleAPI || a.autoTune != nil {
		a.wg.Add(1)
		go a.runRuleResync()
	}
	if a.autoTune != nil {
		a.wg.Add(1)
		go a.runAutoTune()
	}

	if a.Sustained != nil {
		a.wg.Add(1)
		go a.runSustainedEvaluator()
	}

	// Start metrics server
	a.metricsServer = metrics.StartMetricsServer(a.Config.MetricsAddr)
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		logrus.WithField("addr", a.Config.MetricsAddr).Info("Starting metrics server")
		if err := a.metricsServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logrus.WithError(err).Error("Metrics server error")
		}
	}()

	// Start inspector server (localhost-only by default)
	if a.Config.InspectorAddr != "" {
		inspectorServer := metrics.StartMetricsServer(a.Config.InspectorAddr)
		if mux, ok := inspectorServer.Handler.(*http.ServeMux); ok {
			registerInspectorHandlers(a, mux)
		}
		a.wg.Add(1)
		go func() {
			defer a.wg.Done()
			logrus.WithField("addr", a.Config.InspectorAddr).Info("Starting inspector server")
			if err := inspectorServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				logrus.WithError(err).Error("Inspector server error")
			}
		}()
	}

	// Threat intel metrics updater
	if a.ThreatIntel != nil {
		a.wg.Add(1)
		go func() {
			defer a.wg.Done()
			ticker := time.NewTicker(30 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-a.ctx.Done():
					return
				case <-ticker.C:
					stats := a.ThreatIntel.GetStats()
					if v, ok := stats["enrichment_cache_size"].(int); ok {
						metrics.ThreatIntelCacheSize.Set(float64(v))
					}
					if v, ok := stats["known_scanners"].(int); ok {
						metrics.ThreatIntelKnownScanners.Set(float64(v))
					}
					if v, ok := stats["cloud_ips"].(int); ok {
						metrics.ThreatIntelCloudIPs.Set(float64(v))
					}
					if v, ok := stats["tor_exits"].(int); ok {
						metrics.ThreatIntelTorExits.Set(float64(v))
					}
					if v, ok := stats["high_threat_ips"].(int); ok {
						metrics.ThreatIntelHighThreat.Set(float64(v))
					}
					if v, ok := stats["shodan_cache_size"].(int); ok {
						metrics.ThreatIntelShodanCacheSize.Set(float64(v))
					}
				}
			}
		}()
	}

	// Periodic cleanup of tracking maps to prevent memory leaks, plus
	// periodic publication of the rate-limiter activity gauges. The gauges
	// used to be set inside checkRateLimit, which paid a GetStats map-lock
	// round-trip and two gauge writes on every signal from every collector.
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		cleanupTicker := time.NewTicker(5 * time.Minute)
		defer cleanupTicker.Stop()
		gaugeTicker := time.NewTicker(10 * time.Second)
		defer gaugeTicker.Stop()
		for {
			select {
			case <-a.ctx.Done():
				return
			case <-cleanupTicker.C:
				a.cleanupTrackingMaps()
			case <-gaugeTicker.C:
				if a.scrubEvidence != nil {
					metrics.ScrubEvidenceEntries.Set(float64(a.scrubEvidence.len()))
				}
				if a.RateLimiter != nil {
					ipCnt, asnCnt := a.RateLimiter.GetStats()
					metrics.RateLimitActiveIPs.Set(float64(ipCnt))
					metrics.RateLimitActiveASNs.Set(float64(asnCnt))
				}
			}
		}
	}()

	// Start gRPC server
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		logrus.WithField("addr", a.Config.ListenAddr).Info("Starting gRPC server")
		if err := a.grpcServer.Serve(lis); err != nil {
			logrus.WithError(err).Error("gRPC server error")
		}
	}()

	return nil
}

// registerCollector keys the stream by peer address plus a monotonic sequence
// number. A shared constant key (the old ctx.Value("collector-id") fallback,
// which nothing ever set) let a second collector's connect overwrite the
// first's stream and a disconnect evict a still-live sibling, silently
// stopping Broadcast enforcement for the whole fleet.
//
// It refuses to register beyond Config.MaxCollectors and returns "" in that
// case: the signal plane is unauthenticated, so an unbounded number of
// concurrent streams would otherwise grow the collectors map, its per-stream
// goroutines, and the Broadcast fan-out without limit. The caller closes the
// stream when it gets an empty id.
//
// When the verified client certificate is on -scrub-client-names it marks cs
// as trusted and starts its fan-out worker, which stops when ctx (the
// stream) or the analyzer ends.
func (a *Analyzer) registerCollector(ctx context.Context, cs *collectorStream) string {
	addr := "unknown"
	if p, ok := peer.FromContext(ctx); ok && p.Addr != nil {
		addr = p.Addr.String()
	}
	id := fmt.Sprintf("%s#%d", addr, a.collectorSeq.Add(1))

	if len(a.Config.ScrubClientNames) > 0 && grpctls.PeerNameAllowed(ctx, a.Config.ScrubClientNames) {
		cs.certTrusted = true
		cs.fanout = make(chan scrubFanoutItem, scrubFanoutQueueSize)
	}

	a.collectorsMu.Lock()
	if a.Config.MaxCollectors > 0 && len(a.collectors) >= a.Config.MaxCollectors {
		a.collectorsMu.Unlock()
		return ""
	}
	// Assigned here, under the lock, so a Broadcast's snapshot of
	// a.collectors holds every registered stream with a key up to its
	// largest; see broadcastMark.
	cs.key.Store(streamKeySeq.Add(1))
	a.collectors[id] = cs
	a.collectorsMu.Unlock()

	if cs.fanout != nil {
		// Fails only during shutdown; enqueues then just fill and drop.
		a.goTracked(func() { a.runScrubFanout(ctx, id, cs) })
	}
	return id
}

func (a *Analyzer) unregisterCollector(id string) {
	a.collectorsMu.Lock()
	delete(a.collectors, id)
	a.collectorsMu.Unlock()
	if a.autoTune != nil {
		a.autoTune.forget(id)
	}
}

// StreamSignals implements the bidirectional streaming RPC
func (a *Analyzer) StreamSignals(stream apiv1.AnalyzerService_StreamSignalsServer) error {
	ctx, abort := context.WithCancelCause(stream.Context())
	defer abort(nil)
	cs := &collectorStream{stream: stream, abort: abort}
	collectorID := a.registerCollector(ctx, cs)
	if collectorID == "" {
		logrus.WithField("max_collectors", a.Config.MaxCollectors).
			Warn("Refusing collector stream: max concurrent collectors reached")
		return status.Error(codes.ResourceExhausted, "analyzer at collector capacity")
	}
	defer a.unregisterCollector(collectorID)

	logrus.WithField("collector", collectorID).Info("Collector connected")

	// Recv runs apart so a stalled Send can end the stream: returning from
	// here finishes the RPC, which unblocks both Recv and Send.
	recvErr := make(chan error, 1)
	go func() { recvErr <- a.recvSignals(ctx, collectorID, cs) }()
	select {
	case err := <-recvErr:
		return err
	case <-a.ctx.Done():
		return nil
	case <-ctx.Done():
		if cause := context.Cause(ctx); errors.Is(cause, errCommandSendStalled) {
			logrus.WithField("collector", collectorID).Warn("Closed stream of collector that stopped reading commands")
			return status.Error(codes.Unavailable, cause.Error())
		}
		return ctx.Err()
	}
}

func (a *Analyzer) recvSignals(ctx context.Context, collectorID string, cs *collectorStream) error {
	stream := cs.stream
	signalCounts := make(map[string]int)
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-a.ctx.Done():
			return nil
		case <-ticker.C:
			if len(signalCounts) > 0 {
				fields := logrus.Fields{}
				for k, v := range signalCounts {
					fields[k] = v
				}
				logrus.WithFields(fields).Info("Signal counts (last 30s)")
				signalCounts = make(map[string]int)
			}
		default:
		}

		sig, err := stream.Recv()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}

		signalCounts[sig.Type.String()]++

		if sig.GetType() == apiv1.SignalType_SIGNAL_SCRUB_FINGERPRINT {
			a.handleFingerprintSignal(collectorID, sig)
			continue
		}

		if sig.GetType() == apiv1.SignalType_SIGNAL_SCRUB_DESTINATION {
			a.handleDestinationSignal(collectorID, cs, sig)
			continue
		}

		if sig.GetType() == apiv1.SignalType_SIGNAL_SCRUB_STATUS {
			a.handleScrubStatus(collectorID, cs, sig)
			continue
		}

		if sig.GetType() == apiv1.SignalType_SIGNAL_SCRUB_RULE_COUNTERS {
			a.handleRuleCounters(collectorID, cs, sig)
			continue
		}

		// Guarded: building the fields allocates on every signal even when
		// Debug is off.
		if logrus.IsLevelEnabled(logrus.DebugLevel) {
			logrus.WithFields(logrus.Fields{
				"collector":   collectorID,
				"signal_type": sig.Type.String(),
				"ip":          net.IP(sig.Ip).String(),
			}).Debug("Signal received by analyzer")
		}

		if isRoleSignal(sig) {
			a.handleRoleSignal(collectorID, cs, sig)
			continue
		}
		a.processSignal(sig, cs)
	}
}

func (a *Analyzer) processSignal(sig *apiv1.Signal, cs *collectorStream) {
	// NOTE: penalty_key/penalty_type/penalty_reason wire metadata is
	// deliberately NOT honored. The signal plane is an unauthenticated gRPC
	// listener and the signal's own source IP (sig.Ip) is itself attacker-
	// controlled, so honoring a metadata-driven penalty - even bound to the
	// signal's source - lets any peer poison an arbitrary victim's reputation
	// (set sig.Ip to the victim) and get it blocked fleet-wide, with an
	// unvalidated (possibly non-finite/out-of-range) weight. No legitimate
	// collector emits these fields; reputation is driven only by signals the
	// analyzer actually processes and scores below. Until collectors are
	// authenticated, the remote-triggered penalty shortcut stays disabled.

	if sig.Ip == nil {
		return
	}

	// Canonicalize at ingress: IPv4-mapped IPv6 signal bytes (::ffff:a.b.c.d)
	// are unwrapped so entity keys and block commands use one representation.
	// Replacing sig.Ip also canonicalizes the bytes forwarded in block commands.
	ip := iputil.CanonicalIP(net.IP(sig.Ip))
	if !bytes.Equal(ip, sig.Ip) {
		sig.Ip = append([]byte(nil), ip...)
	}
	unproven := unprovenScrubEvidence(cs, sig)
	if a.scrubEvidence != nil && cs.isTrustedScrub() && !unproven {
		a.scrubEvidence.add(ip)
	}
	asn := "Unknown"
	if a.GeoIP != nil {
		asn, _ = a.GeoIP.LookupWithDefaults(ip)
	}

	// Trigger async threat intelligence enrichment. Not for unproven sources:
	// a spoofed flood would spend the lookup quota on made-up addresses.
	if a.ThreatIntel != nil && !unproven {
		a.ThreatIntel.EnrichIP(ip)
	}

	// Handle HTTP Request signals from SPOE collector
	if sig.Type == apiv1.SignalType_SIGNAL_HTTP_REQUEST && sig.HttpContext != nil && !unproven {
		a.processHTTPRequest(sig, ip, asn, cs)
		return
	}

	// Egress volume signals carry byte counts read from the collector's eBPF
	// TC egress counters. They feed sustained-download detection and nothing
	// else: on their own bytes cannot select a client, so there is no scoring
	// or rate-limiting path to fall through to here.
	if sig.Type == apiv1.SignalType_SIGNAL_EGRESS_VOLUME && !unproven {
		a.observeSustainedBytes(sig, ip)
		return
	}

	// Track signal types (for dashboard visibility)
	switch sig.Type {
	case apiv1.SignalType_SIGNAL_SYN_FLOOD:
		metrics.SynFloods.Inc()
		metrics.TCPDetections.Inc()
		if logrus.IsLevelEnabled(logrus.DebugLevel) {
			logrus.WithField("ip", ip.String()).Debug("Tracked SYN flood signal")
		}
	case apiv1.SignalType_SIGNAL_ICMP_FLOOD:
		metrics.ICMPDetections.Inc()
		// Track highest ICMP rate (just set the weight value)
		if sig.Weight > 0 {
			metrics.HighestICMPRate.Set(sig.Weight)
			if logrus.IsLevelEnabled(logrus.DebugLevel) {
				logrus.WithFields(logrus.Fields{"ip": ip.String(), "rate": sig.Weight}).Debug("Tracked ICMP flood signal")
			}
		}
	case apiv1.SignalType_SIGNAL_UDP_FLOOD:
		metrics.UDPDetections.Inc()
		// Track highest UDP rate (just set the weight value)
		if sig.Weight > 0 {
			metrics.HighestUDPRate.Set(sig.Weight)
			if logrus.IsLevelEnabled(logrus.DebugLevel) {
				logrus.WithFields(logrus.Fields{"ip": ip.String(), "rate": sig.Weight}).Debug("Tracked UDP flood signal")
			}
		}
	case apiv1.SignalType_SIGNAL_BAD_FLAGS:
		metrics.FlagBlocks.Inc()
		metrics.TCPDetections.Inc()
		if logrus.IsLevelEnabled(logrus.DebugLevel) {
			logrus.WithField("ip", ip.String()).Debug("Tracked bad flags signal")
		}
	case apiv1.SignalType_SIGNAL_INCOMPLETE_HANDSHAKE:
		metrics.TCPDetections.Inc()
	}

	if unproven {
		a.observeUnproven(sig, ip, asn)
		return
	}

	// Rate limiting check
	if limited, fanout := a.checkRateLimitFor(cs, ip, asn); limited {
		if logrus.IsLevelEnabled(logrus.DebugLevel) {
			logrus.WithFields(logrus.Fields{
				"ip":  ip.String(),
				"asn": asn,
			}).Debug("Rate limit exceeded")
		}

		if !a.Config.DryRun {
			a.penalizeRateLimited(ip, fanout)
			// Increment appropriate block metric based on signal type
			switch sig.Type {
			case apiv1.SignalType_SIGNAL_UDP_FLOOD:
				metrics.UDPBlocks.Inc()
			case apiv1.SignalType_SIGNAL_SYN_FLOOD, apiv1.SignalType_SIGNAL_BAD_FLAGS, apiv1.SignalType_SIGNAL_INCOMPLETE_HANDSHAKE:
				metrics.TCPBlocks.Inc()
			case apiv1.SignalType_SIGNAL_ICMP_FLOOD:
				metrics.ICMPBlocks.Inc()
			default:
				// For HTTP/SPOE signals, count as HAProxy blocks
				if sig.Type >= apiv1.SignalType_SIGNAL_BOT_UA {
					metrics.HAProxyBlocks.Inc()
				}
			}

			a.sendCommand(cs, &apiv1.Command{
				Type:   apiv1.CommandType_COMMAND_BLOCK_IP,
				Ip:     sig.Ip,
				Reason: "Rate limit exceeded",
			}, fanout)
		}
		return
	}

	// Record baseline observation
	aggregateSnapshot := isAggregateSnapshot(sig)
	if !aggregateSnapshot && a.Baseline != nil && asn != "" && asn != "Unknown" && sig.TcpContext != nil {
		obs := baseline.ObservationData{
			TTL:        uint8(sig.TcpContext.Ttl),
			WindowSize: uint16(sig.TcpContext.WindowSize),
			Timestamp:  time.Now(),
		}
		a.Baseline.RecordObservation(asn, obs)
	}

	// Record connection pattern
	if !aggregateSnapshot && a.PatternTracker != nil && sig.TcpContext != nil {
		// SIMPLIFIED: the proto TCPContext carries no packet size, dest
		// port, connection id, or handshake-success field, so the pattern
		// tracker's packet-size-uniformity, port-scan, and connection-reuse
		// detectors receive no input through this path and cannot fire; only
		// the TTL/window/MSS/ASN and incomplete-handshake patterns are live.
		// Enabling the rest requires new TCPContext proto fields plus
		// collector support.
		meta := patterns.ConnectionMetadata{
			TTL:                   uint8(sig.TcpContext.Ttl),
			WindowSize:            uint16(sig.TcpContext.WindowSize),
			MSS:                   uint16(sig.TcpContext.Mss),
			ASN:                   asn,
			IsIncompleteHandshake: sig.Type == apiv1.SignalType_SIGNAL_INCOMPLETE_HANDSHAKE,
		}
		a.PatternTracker.RecordConnection(ip, meta)
	}

	// Process TCP timestamp for clock skew analysis
	if !aggregateSnapshot && sig.TcpContext != nil && sig.TcpContext.TcpTimestamp > 0 && a.ClockSkew != nil {
		a.ClockSkew.ProcessTimestamp(ip, sig.TcpContext.TcpTimestamp)
	}

	// Process payload entropy
	if !aggregateSnapshot && sig.TcpContext != nil && sig.TcpContext.EntropyScore > 0 && a.Entropy != nil {
		a.Entropy.ProcessEntropy(ip, uint8(sig.TcpContext.EntropyScore))
	}

	// Emit signal to AI Engine for processing
	if a.AIEngine != nil {
		a.AIEngine.EmitSignal(newAISignal(sig, ip, asn))
	}

	if score, exceeded, fanout := a.reputationVerdict(cs, ip); exceeded {
		shouldBlock := a.mlConfirmsReputationBlock(ip, asn, score, "signal")

		if shouldBlock && !a.Config.DryRun {
			// Increment appropriate block metric based on signal type
			switch sig.Type {
			case apiv1.SignalType_SIGNAL_UDP_FLOOD:
				metrics.UDPBlocks.Inc()
			case apiv1.SignalType_SIGNAL_SYN_FLOOD:
				metrics.TCPBlocks.Inc()
				metrics.SynFloods.Inc()
			case apiv1.SignalType_SIGNAL_BAD_FLAGS:
				metrics.TCPBlocks.Inc()
				metrics.FlagBlocks.Inc()
			case apiv1.SignalType_SIGNAL_INCOMPLETE_HANDSHAKE:
				metrics.TCPBlocks.Inc()
			case apiv1.SignalType_SIGNAL_ICMP_FLOOD:
				metrics.ICMPBlocks.Inc()
			default:
				// For HTTP/SPOE signals, count as HAProxy blocks
				if sig.Type >= apiv1.SignalType_SIGNAL_BOT_UA {
					metrics.HAProxyBlocks.Inc()
				}
			}

			a.sendCommand(cs, &apiv1.Command{
				Type:   apiv1.CommandType_COMMAND_BLOCK_IP,
				Ip:     sig.Ip,
				Reason: fmt.Sprintf("Reputation threshold exceeded: %.0f", score),
			}, fanout)
		}
	}
}

// newAISignal converts sig into the AI engine's form.
func newAISignal(sig *apiv1.Signal, ip net.IP, asn string) aidetection.Signal {
	// Convert metadata from proto type
	metadata := make(map[string]interface{})
	for k, v := range sig.Metadata {
		metadata[k] = v
	}
	if sig.Ja4S != "" {
		metadata["ja4"] = sig.Ja4S
	}
	if sig.Ja4H != "" {
		metadata["ja4h"] = sig.Ja4H
	}
	if sig.Ja4T != "" {
		metadata["ja4t"] = sig.Ja4T
	}

	// Preserve HTTP context for ML training (session recordings)
	if sig.HttpContext != nil {
		metadata["path"] = sig.HttpContext.Path
		metadata["method"] = sig.HttpContext.Method
		metadata["user_agent"] = sig.HttpContext.UserAgent
		metadata["host"] = sig.HttpContext.Host
		metadata["referer"] = sig.HttpContext.Referer
		metadata["accept_language"] = sig.HttpContext.AcceptLanguage
		metadata["accept_encoding"] = sig.HttpContext.AcceptEncoding
		metadata["has_cookies"] = sig.HttpContext.HasCookies
		metadata["client_req_ms"] = sig.HttpContext.ClientReqMs
		metadata["packet_rtt_ms"] = sig.HttpContext.PacketRttMs
		metadata["dst_port"] = sig.HttpContext.DstPort
		metadata["dest_ip"] = sig.HttpContext.DstIp
		metadata["status_code"] = sig.HttpContext.StatusCode
	}

	// Preserve TCP context for ML training
	if sig.TcpContext != nil {
		metadata["ttl"] = sig.TcpContext.Ttl
		metadata["window_size"] = sig.TcpContext.WindowSize
		metadata["tcp_timestamp"] = sig.TcpContext.TcpTimestamp
		metadata["entropy_score"] = sig.TcpContext.EntropyScore
	}

	// Map type first
	sigType := mapProtoSignalType(sig.Type)

	// Map source
	source := aidetection.SourceTCP
	switch sig.Source {
	case apiv1.SignalSource_SOURCE_EBPF:
		source = aidetection.SourceTCP
	case apiv1.SignalSource_SOURCE_SPOE:
		source = aidetection.SourceSPOE
	case apiv1.SignalSource_SOURCE_FINGERPRINTER:
		source = aidetection.SourceFingerprint
	case apiv1.SignalSource_SOURCE_HAPROXY:
		source = aidetection.SourceSPOE
	case apiv1.SignalSource_SOURCE_ANALYZER:
		source = aidetection.SourceTCP
	}
	// Derive source for flood signals
	if source == aidetection.SourceTCP {
		switch sigType {
		case aidetection.SignalICMPFlood:
			source = aidetection.SourceICMP
		case aidetection.SignalUDPFlood:
			source = aidetection.SourceUDP
		}
	}

	return aidetection.Signal{
		IP:        ip,
		Type:      sigType,
		Source:    source,
		Weight:    sig.Weight,
		Timestamp: time.Now(),
		ASN:       asn,
		JA4:       sig.Ja4S,
		JA4H:      sig.Ja4H,
		JA4T:      sig.Ja4T,
		Metadata:  metadata,
	}
}

// sendCommand issues cmd, decided from cs's signals, to cs. fanoutEligible
// says the decision rests on trusted scrub evidence alone (ScrubRateLimiter
// or ScrubReputation); only then, and only when cs itself is a trusted scrub
// stream, is a block or unblock also queued for every other trusted scrub
// stream. Any other decision stays on cs.
func (a *Analyzer) sendCommand(cs *collectorStream, cmd *apiv1.Command, fanoutEligible bool) {
	if a.Config.DryRun {
		// cmd.String() renders the whole proto even when Debug is off.
		if logrus.IsLevelEnabled(logrus.DebugLevel) {
			logrus.WithFields(logrus.Fields{"cmd": cmd.String()}).Debug("Dry run: not sending command")
		}
		return
	}

	// Checked before the dedup reservation below: a suppressed command must not
	// mark the IP as recently blocked, or the block would stay suppressed for
	// the dedup TTL after enforcement is restored.
	if a.suppressedByKillSwitch(cmd) {
		return
	}

	scope := scopeLocal
	targets := []*collectorStream{cs}
	if fanoutEligible && cs.isTrustedScrub() && fansOutToScrub(cmd) {
		scope = scopeFanout
		targets = append(targets, a.trustedScrubPeers(cs)...)
	}
	targets, publish, reservedAt := a.reserveCommand(cmd, scope, targets, nil)
	if len(targets) == 0 {
		return
	}

	if publish {
		a.publishCommand(cmd)
	}
	toOrigin := false
	for _, t := range targets {
		if t == cs {
			toOrigin = true
			continue
		}
		a.enqueueScrubFanout(t, cmd, reservedAt)
	}
	if toOrigin {
		a.sendToStream(cs, cmd)
	}
}

// fansOutToScrub reports whether cmd must reach every scrub collector rather
// than only the one whose signals caused it.
func fansOutToScrub(cmd *apiv1.Command) bool {
	switch cmd.GetType() {
	case apiv1.CommandType_COMMAND_BLOCK_IP, apiv1.CommandType_COMMAND_BLOCK_CIDR,
		apiv1.CommandType_COMMAND_UNBLOCK_IP, apiv1.CommandType_COMMAND_UNBLOCK_CIDR:
		return true
	}
	return false
}

// scrubFanoutQueueSize bounds the commands queued per scrub peer. A peer
// this far behind is stalled; the send watchdog closes its stream.
const scrubFanoutQueueSize = 256

// trustedScrubPeers returns every trusted scrub stream except origin. ECMP
// splits a source's traffic across scrub nodes, so a block on one node alone
// leaves the rest forwarding it.
func (a *Analyzer) trustedScrubPeers(origin *collectorStream) []*collectorStream {
	a.collectorsMu.RLock()
	defer a.collectorsMu.RUnlock()
	var peers []*collectorStream
	for _, cs := range a.collectors {
		if cs != origin && cs.fanout != nil && cs.isTrustedScrub() && !cs.fanoutIsClosed() {
			peers = append(peers, cs)
		}
	}
	return peers
}

// scrubFanoutItem is a queued fan-out command. reservedAt is when its block
// was reserved for the peer (zero for commands the dedup does not reserve),
// so a command the peer never gets can release that reservation.
type scrubFanoutItem struct {
	cmd        *apiv1.Command
	reservedAt time.Time
}

// enqueueScrubFanout queues cmd for a scrub peer without blocking: a stalled
// peer cannot hold up the origin's signal stream. One FIFO per peer keeps
// fan-out commands in decision order; other commands to the peer (its own
// blocks, rule sets, Broadcast) are not ordered against them. Today only
// blocks are fanned out; unblocks would take the same queue. A block
// dropped because the queue is full releases the peer's dedup reservation.
func (a *Analyzer) enqueueScrubFanout(cs *collectorStream, cmd *apiv1.Command, reservedAt time.Time) {
	if cs.fanout == nil {
		return
	}
	cs.fanoutMu.RLock()
	defer cs.fanoutMu.RUnlock()
	if cs.fanoutClosed {
		// The stream is gone and its dedup key is never reused, so its
		// reservation needs no release.
		metrics.ScrubCommandFanoutDropped.WithLabelValues("peer_gone").Inc()
		return
	}
	select {
	case cs.fanout <- scrubFanoutItem{cmd: cmd, reservedAt: reservedAt}:
	default:
		metrics.ScrubCommandFanoutDropped.WithLabelValues("queue_full").Inc()
		a.releaseBlock(cs, cmd, reservedAt)
	}
}

func (cs *collectorStream) fanoutIsClosed() bool {
	cs.fanoutMu.RLock()
	defer cs.fanoutMu.RUnlock()
	return cs.fanoutClosed
}

// drainScrubFanout closes cs's queue to new commands once its worker stops
// and empties it, counting each command it held as reason="peer_gone".
func drainScrubFanout(cs *collectorStream) {
	cs.fanoutMu.Lock()
	cs.fanoutClosed = true
	cs.fanoutMu.Unlock()
	for {
		select {
		case <-cs.fanout:
			metrics.ScrubCommandFanoutDropped.WithLabelValues("peer_gone").Inc()
		default:
			return
		}
	}
}

// runScrubFanout sends cs's queued fan-out commands in order until its
// stream or the analyzer ends. Ending the stream also unblocks a Send in
// progress, so shutdown does not wait out the send watchdog.
// Commands still queued when it stops are counted as reason="peer_gone".
// A block dropped on a role change or a failed send releases the peer's
// dedup reservation, so the next decision within the TTL delivers it again.
func (a *Analyzer) runScrubFanout(ctx context.Context, id string, cs *collectorStream) {
	defer drainScrubFanout(cs)
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.lifetime().Done():
			return
		case item := <-cs.fanout:
			if ctx.Err() != nil || a.lifetime().Err() != nil {
				metrics.ScrubCommandFanoutDropped.WithLabelValues("peer_gone").Inc()
				return
			}
			// The role can change after the command was queued.
			if !cs.isTrustedScrub() {
				metrics.ScrubCommandFanoutDropped.WithLabelValues("role_changed").Inc()
				a.releaseBlock(cs, item.cmd, item.reservedAt)
				continue
			}
			if err := a.sendLocked(cs, item.cmd); err != nil {
				logrus.WithError(err).WithField("collector", id).Debug("Failed to send fan-out command to scrub collector")
				a.releaseBlock(cs, item.cmd, item.reservedAt)
				continue
			}
			metrics.ScrubCommandFanout.Inc()
		}
	}
}

func (a *Analyzer) sendToStream(cs *collectorStream, cmd *apiv1.Command) {
	if err := a.sendLocked(cs, cmd); err != nil {
		logrus.WithError(err).Debug("Failed to send command to collector")
	}
}

// defaultCommandSendTimeout is generous: Send only blocks once the HTTP/2
// flow-control window is full, and a full rule set is up to 3 MiB.
const defaultCommandSendTimeout = 30 * time.Second

// sendLocked sends one command under sendMu. A Send still blocked after the
// send timeout ends the stream, which also unblocks it.
func (a *Analyzer) sendLocked(cs *collectorStream, cmd *apiv1.Command) error {
	cs.sendMu.Lock()
	defer cs.sendMu.Unlock()
	limit := a.commandSendTimeout
	if limit <= 0 {
		limit = defaultCommandSendTimeout
	}
	watchdog := time.AfterFunc(limit, func() {
		metrics.CollectorSendStalls.Inc()
		logrus.WithField("timeout", limit).Warn("Collector stopped reading commands; closing its stream")
		if cs.abort != nil {
			cs.abort(errCommandSendStalled)
		}
	})
	defer watchdog.Stop()
	return cs.stream.Send(cmd)
}

// lifetime is the analyzer's context; Background for one built without New.
func (a *Analyzer) lifetime() context.Context {
	if a.ctx == nil {
		return context.Background()
	}
	return a.ctx
}

// goTracked runs f in a goroutine close waits for, unless the analyzer is
// shutting down.
func (a *Analyzer) goTracked(f func()) bool {
	a.trackMu.Lock()
	defer a.trackMu.Unlock()
	if a.ctx != nil && a.ctx.Err() != nil {
		return false
	}
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		f()
	}()
	return true
}

// recentBlockTTL is how long a BLOCK_IP sent to a collector suppresses
// repeats to that collector.
const (
	recentBlockTTL = 60 * time.Second
	// Sweeping on every mark made each block O(len(recentBlocks)) under
	// recentBlocksMu; reserveBlock checks the TTL itself, so a lagging sweep
	// never extends dedup.
	recentBlocksSweepInterval = time.Second
)

// blockScope is how far a block decision reaches.
type blockScope uint8

const (
	scopeLocal     blockScope = 1 << iota // the originating collector only
	scopeFanout                           // origin plus every trusted scrub collector
	scopeBroadcast                        // every eligible collector (Broadcast)
)

// blockScopes lists the scopes in index order for blockReservation.published.
var blockScopes = [...]blockScope{scopeLocal, scopeFanout, scopeBroadcast}

func (s blockScope) index() int {
	for i, b := range blockScopes {
		if b == s {
			return i
		}
	}
	panic(fmt.Sprintf("unknown block scope %d", s))
}

// maxBlockSentEntries bounds the per-collector entries Broadcasts may hold
// in one source's reservation; a Broadcast that would hold more is kept as a
// broadcastMark instead. Local and fan-out blocks add one entry per
// collector they reach and do not count toward it.
const maxBlockSentEntries = 64

// blockReservation is the dedup entry for one source address: when each
// collector last got the block and when each scope was last published. sent
// is keyed by dedupKey, not the stream, so an entry does not keep a
// disconnected collector's stream alive; bcast covers the collectors a wide
// Broadcast reached without an entry each. at is the newest of those times.
type blockReservation struct {
	at        time.Time
	published [len(blockScopes)]time.Time
	sent      map[uint64]sentEntry
	// bcastEntries counts the sent entries added by a Broadcast.
	bcastEntries int
	bcast        broadcastMark
}

// sentEntry is when a collector got the block and whether a Broadcast sent it.
type sentEntry struct {
	at        time.Time
	broadcast bool
}

// setSent records a send of the block to the collector with dedupKey k.
func (r *blockReservation) setSent(k uint64, now time.Time, broadcast bool) {
	if r.sent == nil {
		r.sent = make(map[uint64]sentEntry)
	}
	if old, ok := r.sent[k]; ok && old.broadcast {
		r.bcastEntries--
	}
	r.sent[k] = sentEntry{at: now, broadcast: broadcast}
	if broadcast {
		r.bcastEntries++
	}
}

// deleteSent drops the entry for k, if any.
func (r *blockReservation) deleteSent(k uint64) {
	if old, ok := r.sent[k]; ok {
		if old.broadcast {
			r.bcastEntries--
		}
		delete(r.sent, k)
	}
}

// broadcastMark records a Broadcast sent at at to every collector whose
// dedupKey is at most upTo, except those in skip (sorted). Keys grow with
// registration order and a Broadcast snapshots every registered stream, so
// the collectors with keys up to upTo were either sent the block or are in
// skip: excluded by the scrub evidence gate, or already covered by a sent
// entry that expires on its own. A collector that connects later has a
// larger key and is not covered.
type broadcastMark struct {
	at   time.Time
	upTo uint64
	skip []uint64
}

func (m *broadcastMark) covers(k uint64, now time.Time) bool {
	if m.at.IsZero() || now.Sub(m.at) >= recentBlockTTL || k > m.upTo {
		return false
	}
	_, skipped := slices.BinarySearch(m.skip, k)
	return !skipped
}

// has reports whether the collector with dedupKey k got the block within
// recentBlockTTL before now.
func (r *blockReservation) has(k uint64, now time.Time) bool {
	if e, ok := r.sent[k]; ok && now.Sub(e.at) < recentBlockTTL {
		return true
	}
	return r.bcast.covers(k, now)
}

// pending returns the targets that have not had the block within
// recentBlockTTL; targets itself when that is all of them.
func (r *blockReservation) pending(targets []*collectorStream, now time.Time) []*collectorStream {
	var out []*collectorStream
	for i, t := range targets {
		if r.has(t.dedupKey(), now) {
			if out == nil {
				out = make([]*collectorStream, i, len(targets))
				copy(out, targets[:i])
			}
			continue
		}
		if out != nil {
			out = append(out, t)
		}
	}
	if out == nil {
		return targets
	}
	return out
}

// publishedWithin reports whether scope was published within recentBlockTTL
// before now.
func (r *blockReservation) publishedWithin(scope blockScope, now time.Time) bool {
	p := r.published[scope.index()]
	return !p.IsZero() && now.Sub(p) < recentBlockTTL
}

// reserveCommand dedups BLOCK_IP commands per source and collector and
// returns the targets that still need cmd, whether the decision should be
// published on WatchDecisions and when the targets were reserved (zero when
// cmd is not reserved); other commands pass through. excluded lists the
// connected collectors a Broadcast skipped; see reserveBlockExcept. It must
// run once per decision - never once per collector.
func (a *Analyzer) reserveCommand(cmd *apiv1.Command, scope blockScope, targets, excluded []*collectorStream) ([]*collectorStream, bool, time.Time) {
	if cmd.GetType() != apiv1.CommandType_COMMAND_BLOCK_IP || len(cmd.GetIp()) == 0 {
		return targets, true, time.Time{}
	}
	ip := net.IP(cmd.GetIp())
	now := time.Now()
	out, publish := a.reserveBlockExcept(ip, scope, targets, excluded, now)
	if len(out) == 0 && logrus.IsLevelEnabled(logrus.DebugLevel) {
		logrus.WithFields(logrus.Fields{"ip": ip.String()}).Debug("Block command skipped (recently blocked)")
	}
	return out, publish, now
}

// reserveBlock is reserveBlockExcept with no excluded collectors.
func (a *Analyzer) reserveBlock(ip net.IP, scope blockScope, targets []*collectorStream, now time.Time) (fresh []*collectorStream, publish bool) {
	return a.reserveBlockExcept(ip, scope, targets, nil, now)
}

// reserveBlockExcept records a block of ip at scope and returns which of
// targets have not had it within recentBlockTTL; only those get it. Dedup is
// per collector: a block one collector got never stops another collector's
// own decision, a trusted fan-out or a Broadcast from reaching collectors
// that have not had it. publish is true when something is sent and this
// scope was not published within recentBlockTTL, so WatchDecisions shows a
// source at most once per scope per TTL - and again every TTL while the
// attack goes on, however the sends to individual collectors interleave.
//
// A Broadcast is recorded as per-collector entries while Broadcasts hold at
// most maxBlockSentEntries of them for the source; local and fan-out entries
// do not count. Past that it is kept as one broadcastMark, and its targets
// must then be every registered collector but excluded. A live mark is kept
// as it is: a repeat Broadcast sends only to the collectors it does not
// cover and records those as entries. Only when those would take the
// Broadcast entries past the bound is the mark replaced; the new one is sent
// to every collector not covered by a local or fan-out entry, so no
// collector's dedup outlasts recentBlockTTL from its last send.
func (a *Analyzer) reserveBlockExcept(ip net.IP, scope blockScope, targets, excluded []*collectorStream, now time.Time) (fresh []*collectorStream, publish bool) {
	key := ip.String()
	a.recentBlocksMu.Lock()
	defer a.recentBlocksMu.Unlock()

	r, ok := a.recentBlocks[key]
	if !ok || now.Sub(r.at) >= recentBlockTTL {
		r = &blockReservation{}
		ok = false
	}
	for k, e := range r.sent {
		if now.Sub(e.at) >= recentBlockTTL {
			r.deleteSent(k)
		}
	}
	if !r.bcast.at.IsZero() && now.Sub(r.bcast.at) >= recentBlockTTL {
		r.bcast = broadcastMark{}
	}
	fresh = r.pending(targets, now)
	if len(fresh) == 0 {
		return nil, false
	}
	broadcast := scope == scopeBroadcast
	if broadcast && r.bcastEntries+len(fresh) > maxBlockSentEntries {
		if !r.bcast.at.IsZero() || r.bcastEntries > 0 {
			// Start over: everyone the old mark or Broadcast entries
			// covered gets the block again under the new mark.
			r.bcast = broadcastMark{}
			for k, e := range r.sent {
				if e.broadcast {
					r.deleteSent(k)
				}
			}
			fresh = r.pending(targets, now)
		}
		r.bcast = newBroadcastMark(r, targets, excluded, now)
	} else {
		if r.sent == nil {
			r.sent = make(map[uint64]sentEntry, len(fresh))
		}
		for _, t := range fresh {
			r.setSent(t.dedupKey(), now, broadcast)
		}
	}
	r.at = now
	if !ok {
		a.recentBlocks[key] = r
		a.sweepRecentBlocksLocked(now)
	}
	if !r.publishedWithin(scope, now) {
		r.published[scope.index()] = now
		publish = true
	}
	return fresh, publish
}

// newBroadcastMark covers every target r has no live entry for. Targets
// with one, and the excluded collectors, are skipped.
func newBroadcastMark(r *blockReservation, targets, excluded []*collectorStream, now time.Time) broadcastMark {
	m := broadcastMark{at: now}
	for _, t := range targets {
		k := t.dedupKey()
		m.upTo = max(m.upTo, k)
		if r.has(k, now) {
			m.skip = append(m.skip, k)
		}
	}
	for _, t := range excluded {
		if k := t.dedupKey(); k <= m.upTo {
			m.skip = append(m.skip, k)
		}
	}
	slices.Sort(m.skip)
	return m
}

// releaseBlock undoes cs's reservation of cmd's block made at reservedAt,
// for a fan-out the peer never got, so the next decision within the TTL
// delivers it. It is a compare-and-delete: a reservation made since is kept.
func (a *Analyzer) releaseBlock(cs *collectorStream, cmd *apiv1.Command, reservedAt time.Time) {
	if reservedAt.IsZero() || cmd.GetType() != apiv1.CommandType_COMMAND_BLOCK_IP || len(cmd.GetIp()) == 0 {
		return
	}
	key := net.IP(cmd.GetIp()).String()
	k := cs.dedupKey()
	a.recentBlocksMu.Lock()
	defer a.recentBlocksMu.Unlock()
	if r, ok := a.recentBlocks[key]; ok {
		if e, got := r.sent[k]; got && e.at.Equal(reservedAt) {
			r.deleteSent(k)
		}
	}
}

func (a *Analyzer) sweepRecentBlocksLocked(now time.Time) {
	if now.Sub(a.recentBlocksSwept) < recentBlocksSweepInterval {
		return
	}
	a.recentBlocksSwept = now
	for k, old := range a.recentBlocks {
		if now.Sub(old.at) > recentBlockTTL*2 {
			delete(a.recentBlocks, k)
		}
	}
}

// Broadcast sends a command to all connected collectors. It serves AI
// detections and sustained-download holds, which are judged on evidence
// from every collector. With ScrubBroadcastRequiresTrustedEvidence set, a
// BLOCK_IP skips trusted scrub collectors unless a trusted scrub stream
// reported the source recently. That evidence is global: one trusted scrub
// report admits every trusted scrub collector. A later Broadcast of the
// same source reaches collectors that became eligible since, not the ones
// that already have it.
func (a *Analyzer) Broadcast(cmd *apiv1.Command) {
	if a.Config.DryRun {
		logrus.WithFields(logrus.Fields{"cmd": cmd.String()}).Debug("Dry run: not broadcasting command")
		return
	}

	if a.suppressedByKillSwitch(cmd) {
		return
	}

	// Snapshot recipients first. If there are none, do NOT reserve the dedup
	// slot: reserving would mark the IP "recently blocked" for the TTL even
	// though nothing enforced it, so a collector that (re)connects within the
	// window would have the re-issued block suppressed and never receive it.
	gateScrub := a.Config.ScrubBroadcastRequiresTrustedEvidence &&
		cmd.GetType() == apiv1.CommandType_COMMAND_BLOCK_IP && !a.scrubEvidence.has(net.IP(cmd.GetIp()))
	a.collectorsMu.RLock()
	recipients := make([]*collectorStream, 0, len(a.collectors))
	var gated []*collectorStream
	for _, cs := range a.collectors {
		if gateScrub && cs.isTrustedScrub() {
			gated = append(gated, cs)
			continue
		}
		recipients = append(recipients, cs)
	}
	a.collectorsMu.RUnlock()

	if len(recipients) == 0 {
		logrus.WithFields(logrus.Fields{"cmd": cmd.String()}).
			Debug("No connected collectors; not broadcasting or reserving dedup slot")
		return
	}

	recipients, publish, _ := a.reserveCommand(cmd, scopeBroadcast, recipients, gated)
	if len(recipients) == 0 {
		return
	}

	if publish {
		a.publishCommand(cmd)
	}
	// Fan-out is bounded by Config.MaxCollectors (see registerCollector).
	for _, cs := range recipients {
		go a.sendToStream(cs, cmd)
	}
}

// LookupJA4H handles JA4H fingerprint lookups
func (a *Analyzer) LookupJA4H(ctx context.Context, req *apiv1.JA4HLookupRequest) (*apiv1.JA4HLookupResponse, error) {
	if a.JA4DB == nil {
		return &apiv1.JA4HLookupResponse{Found: false}, nil
	}

	fp := req.Fingerprint

	// Prefer the typed lookup so exact vs wildcard is reported honestly.
	if res, found := a.JA4DB.LookupWithTypeResult(fp, "ja4h"); found {
		info := ja4db.FormatEntryInfo(res.Entry)
		if res.MatchType == "exact" {
			return &apiv1.JA4HLookupResponse{
				Found:           true,
				Application:     info,
				IsWildcardMatch: false,
			}, nil
		}
		return &apiv1.JA4HLookupResponse{
			Found:           true,
			Application:     info + " (probabilistic match)",
			IsWildcardMatch: true,
		}, nil
	}

	// Compatibility path for callers that still only implement the older
	// prefix search API.
	if strings.Count(fp, "_") == 3 {
		parts := strings.Split(fp, "_")
		headersPrefix := parts[0] + "_" + parts[1]
		if info, found := a.JA4DB.FindByHeadersPrefix(headersPrefix); found {
			return &apiv1.JA4HLookupResponse{
				Found:           true,
				Application:     info + " (probabilistic match - same headers)",
				IsWildcardMatch: true,
			}, nil
		}
	}

	return &apiv1.JA4HLookupResponse{Found: false}, nil
}

// VerifyBot handles bot verification requests
func (a *Analyzer) VerifyBot(ctx context.Context, req *apiv1.BotVerifyRequest) (*apiv1.BotVerifyResponse, error) {
	if a.BotVerifier == nil {
		return &apiv1.BotVerifyResponse{IsVerified: false}, nil
	}

	ip := net.IP(req.Ip)
	result := a.BotVerifier.Verify(ip, req.UserAgent)

	// Increment metric if verification succeeded
	if result.IsVerified {
		metrics.BotVerificationSuccess.WithLabelValues(string(result.BotType)).Inc()
	}

	// Only flag impersonation if the User-Agent matches a KNOWN bot pattern but
	// verification definitively fails. A transient DNS failure within the
	// forgiveness cap is NOT impersonation - a real crawler with a briefly-flaky
	// PTR must not be reported as a spoofer - matching the HTTP handler's
	// semantics. Unknown/generic clients are never flagged.
	isImpersonation := !result.IsVerified &&
		result.BotType != "" && result.BotType != "unknown" &&
		!result.IsForgivenTransientFailure()

	return &apiv1.BotVerifyResponse{
		IsVerified:      result.IsVerified,
		BotType:         string(result.BotType),
		IsImpersonation: isImpersonation,
	}, nil
}

// VerifyAICrawler handles AI crawler verification requests
func (a *Analyzer) VerifyAICrawler(ctx context.Context, req *apiv1.AICrawlerVerifyRequest) (*apiv1.AICrawlerVerifyResponse, error) {
	if a.AICrawlers == nil {
		return &apiv1.AICrawlerVerifyResponse{IsVerified: false}, nil
	}

	ip := net.IP(req.Ip)
	isVerified, crawlerType := a.AICrawlers.VerifyAICrawler(ip, req.UserAgent)

	// Increment metric if verification succeeded
	if isVerified {
		metrics.BotVerificationSuccess.WithLabelValues(string(crawlerType)).Inc()
	}

	// Check if it's an impersonation (matches UA but fails IP verification)
	_, matchesUA := a.AICrawlers.MatchUserAgent(req.UserAgent)
	isImpersonation := matchesUA && !isVerified

	return &apiv1.AICrawlerVerifyResponse{
		IsVerified:      isVerified,
		CrawlerType:     string(crawlerType),
		IsImpersonation: isImpersonation,
	}, nil
}

// GetThreatIntel handles threat intelligence requests
func (a *Analyzer) GetThreatIntel(ctx context.Context, req *apiv1.ThreatIntelRequest) (*apiv1.ThreatIntelResponse, error) {
	if a.ThreatIntel == nil {
		return &apiv1.ThreatIntelResponse{}, nil
	}

	ip := net.IP(req.Ip)

	// Optionally trigger enrichment
	if req.Enrich {
		a.ThreatIntel.EnrichIP(ip)
	}

	info := a.ThreatIntel.GetEnrichedInfo(ip)
	if info == nil {
		return &apiv1.ThreatIntelResponse{
			IsKnownScanner: a.ThreatIntel.IsKnownScanner(ip),
			ThreatScore:    a.ThreatIntel.GetThreatScore(ip),
		}, nil
	}

	return &apiv1.ThreatIntelResponse{
		IsKnownScanner: info.IsKnownScanner,
		ThreatScore:    info.ThreatScore,
		OpenPorts:      int32(info.OpenPorts),
		Tags:           info.Tags,
	}, nil
}

// GetReputation handles reputation lookup requests
func (a *Analyzer) GetReputation(ctx context.Context, req *apiv1.ReputationRequest) (*apiv1.ReputationResponse, error) {
	if a.Reputation == nil {
		return &apiv1.ReputationResponse{Score: 0}, nil
	}

	// Use EntityType from request (defaults to "ip")
	entityType := reputation.TypeIP
	if req.Type != "" {
		entityType = reputation.EntityType(req.Type)
	}

	score := a.Reputation.GetScore(req.Key, entityType)
	return &apiv1.ReputationResponse{Score: score}, nil
}

// Note: Metrics are exposed via Prometheus HTTP endpoint in the collector

// HandleDetection implements aidetection.DetectionHandler - sends BLOCK commands to collectors
func (a *Analyzer) HandleDetection(event aidetection.DetectionEvent) {
	threshold := a.Config.AIConfidenceThreshold
	if threshold == 0 {
		threshold = 0.7 // default if unset
	}
	scoreBlock := a.Config.AIBlockScoreThreshold
	if scoreBlock == 0 {
		scoreBlock = 15
	}
	metrics.AIConfidenceThreshold.Set(threshold)

	// Only block based on confidence (ML-driven) OR for DDoS with high score
	isDDoS := event.BotCategory == aidetection.BotCategoryDDoS

	// For non-DDoS: only confidence matters
	if !isDDoS && event.Confidence < threshold {
		metrics.AIDetectionsByAction.WithLabelValues("below_threshold").Inc()
		if logrus.IsLevelEnabled(logrus.DebugLevel) {
			logrus.WithFields(logrus.Fields{
				"ip":         event.IP,
				"ja4h":       event.JA4H,
				"confidence": event.Confidence,
				"threshold":  threshold,
				"score":      event.Score,
			}).Debug("Detection below confidence threshold (non-DDoS), not blocking")
		}
		return
	}

	// For DDoS: check confidence OR score
	if isDDoS && event.Score < scoreBlock && event.Confidence < threshold {
		metrics.AIDetectionsByAction.WithLabelValues("below_threshold").Inc()
		if logrus.IsLevelEnabled(logrus.DebugLevel) {
			logrus.WithFields(logrus.Fields{
				"ip":         event.IP,
				"ja4h":       event.JA4H,
				"confidence": event.Confidence,
				"threshold":  threshold,
				"score":      event.Score,
			}).Debug("DDoS detection below both thresholds, not blocking")
		}
		return
	}

	// Block by IP if available
	if event.IP != nil {
		ua := extractUserAgent(event.Signals)
		logFields := logrus.Fields{
			"component":     "analyzer",
			"event":         "block_command",
			"ip":            event.IP.String(),
			"asn":           event.ASN,
			"ja4":           event.JA4,
			"ja4h":          event.JA4H,
			"confidence":    event.Confidence,
			"threshold":     threshold,
			"ml_confidence": event.MLConfidence,
			"ml_category":   event.MLCategory,
			"bot_category":  event.BotCategory,
			"reason":        event.BlockReason,
			"user_agent":    ua,
			"duration_secs": 300,
		}

		// Allow legitimate/verified bots (observe only)
		isJA4Verified := false
		for _, sig := range event.Signals {
			if sig.Type == aidetection.SignalJA4HBotMatch {
				if sig.Metadata != nil {
					if v, ok := sig.Metadata["verified"].(bool); ok && v {
						isJA4Verified = true
						break
					}
				}
			}
		}
		if event.BotCategory == aidetection.BotCategoryLegitimate || isJA4Verified {
			metrics.AIDetectionsByAction.WithLabelValues("legit_allow").Inc()
			if metrics.IsHighCardinalityEnabled() {
				metrics.AIRecentDetections.WithLabelValues(
					event.IP.String(), event.ASN, event.Org, string(event.BotCategory), event.BlockReason, ua,
					fmt.Sprintf("%.3f", event.Confidence), fmt.Sprintf("%.2f", threshold), event.JA4H,
				).Set(float64(time.Now().Unix()))
			}
			logrus.WithFields(logFields).Info("Legitimate/verified bot detected, not blocking")
			return
		}

		// Dry run mode - log but don't block
		if a.Config.DryRun {
			logFields["dry_run"] = true
			metrics.AIDetectionsByAction.WithLabelValues("dry_run").Inc()
			if metrics.IsHighCardinalityEnabled() {
				metrics.AIRecentDetections.WithLabelValues(
					event.IP.String(), event.ASN, event.Org, string(event.BotCategory), event.BlockReason, ua,
					fmt.Sprintf("%.3f", event.Confidence), fmt.Sprintf("%.2f", threshold), event.JA4H,
				).Set(float64(time.Now().Unix()))
			}
			logrus.WithFields(logFields).Info("AI Detection triggered (DRY RUN - not blocking)")
			return
		}

		top := topSignals(event.SignalBreakdown, 3)
		for _, sig := range top {
			metrics.AIBlocksBySignal.WithLabelValues(string(sig)).Inc()
		}
		metrics.AIDetectionsByAction.WithLabelValues("block").Inc()
		if metrics.IsHighCardinalityEnabled() {
			metrics.AIRecentDetections.WithLabelValues(
				event.IP.String(), event.ASN, event.Org, string(event.BotCategory), event.BlockReason, ua,
				fmt.Sprintf("%.3f", event.Confidence), fmt.Sprintf("%.2f", threshold), event.JA4H,
			).Set(float64(time.Now().Unix()))
		}

		cmd := &apiv1.Command{
			Type:            apiv1.CommandType_COMMAND_BLOCK_IP,
			Ip:              event.IP,
			Reason:          event.BlockReason,
			Source:          "ai_detection",
			DurationSeconds: 300, // 5 minutes default
		}

		logrus.WithFields(logFields).Info("AI Detection triggered BLOCK command")
		a.Broadcast(cmd)
	}
}

func (a *Analyzer) runBaselineCalibrator() {
	defer a.wg.Done()
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-a.ctx.Done():
			return
		case <-ticker.C:
			if a.Baseline != nil {
				// GetStats() is also used to update the
				// packetyeeter_baseline_calibrated_asns gauge here, every
				// minute. Previously this gauge was only refreshed inside
				// BaselineCalibrator's hourly cleanup(), so it stayed at
				// its zero-value default for up to an hour after every
				// analyzer restart even while observations were actively
				// accumulating, making it look like calibration was never
				// happening when it just hadn't reported yet.
				calibratedASNs, totalObs := a.Baseline.GetStats()
				metrics.BaselineCalibratedASNs.Set(float64(calibratedASNs))
				logrus.WithFields(logrus.Fields{
					"calibrated_asns":    calibratedASNs,
					"total_observations": totalObs,
				}).Debug("Baseline calibrator stats")
			}
		}
	}
}

func (a *Analyzer) updateHTTPRate(ip net.IP, asn string) (float64, float64) {
	const tau = time.Second
	const maxEntities = 20000
	now := time.Now()

	update := func(m map[string]*ewma.State, key string) float64 {
		if m[key] == nil {
			if len(m) >= maxEntities {
				return 0
			}
			m[key] = &ewma.State{Value: 1.0, LastTime: now}
			return 1.0
		}

		dt := now.Sub(m[key].LastTime)
		if dt <= 0 {
			return m[key].Value
		}

		value := 1.0 / dt.Seconds()
		newState := ewma.Update(*m[key], value, now, tau)
		m[key] = &newState
		return newState.Value
	}

	a.httpRateMu.Lock()
	defer a.httpRateMu.Unlock()

	ipRate := 0.0
	if ip != nil {
		ipRate = update(a.httpRateByIP, ip.String())
	}
	asnRate := 0.0
	if asn != "" && asn != "Unknown" {
		asnRate = update(a.httpRateByASN, asn)
	}
	return ipRate, asnRate
}

func (a *Analyzer) updateProxyLag(asn string, lag float64) float64 {
	const tau = 30 * time.Second
	const maxEntities = 5000
	if asn == "" || asn == "Unknown" {
		return 0
	}

	a.httpRateMu.Lock()
	defer a.httpRateMu.Unlock()

	now := time.Now()
	if a.proxyLagByASN[asn] == nil {
		if len(a.proxyLagByASN) >= maxEntities {
			return 0
		}
		a.proxyLagByASN[asn] = &ewma.State{Value: lag, LastTime: now}
		return lag
	}

	newState := ewma.Update(*a.proxyLagByASN[asn], lag, now, tau)
	a.proxyLagByASN[asn] = &newState
	return newState.Value
}

func (a *Analyzer) shouldEmitLatencyAnomaly(ip net.IP) bool {
	const ttl = 30 * time.Second
	if ip == nil {
		return true
	}
	key := ip.String()
	a.latencyMu.Lock()
	defer a.latencyMu.Unlock()
	now := time.Now()
	if prev, ok := a.latencyAnomalyThrottle[key]; ok {
		if now.Sub(prev) < ttl {
			return false
		}
	}
	if len(a.latencyAnomalyThrottle) >= 20000 {
		return false
	}
	a.latencyAnomalyThrottle[key] = now
	return true
}

func (a *Analyzer) updatePathEntropy(ip net.IP, path string) (float64, bool, bool, int, int, bool) {
	const window = 5 * time.Minute
	const maxEvents = 200
	if ip == nil || path == "" {
		return 0, false, false, 0, 0, false
	}
	key := ip.String()
	a.pathMu.Lock()
	pw := a.pathWindows[key]
	now := time.Now()
	if pw == nil {
		if len(a.pathWindows) >= 20000 {
			a.pathMu.Unlock()
			return 0, false, false, 0, 0, false
		}
		pw = &pathWindow{Counts: make(map[string]int)}
		a.pathWindows[key] = pw
	}
	pw.LastSeen = now
	pw.Events = append(pw.Events, pathEvent{Path: path, Ts: now})
	pw.Counts[path]++
	pw.Total++
	// prune
	i := 0
	for i < len(pw.Events) {
		if now.Sub(pw.Events[i].Ts) <= window && len(pw.Events)-i <= maxEvents {
			break
		}
		old := pw.Events[i]
		pw.Counts[old.Path]--
		if pw.Counts[old.Path] <= 0 {
			delete(pw.Counts, old.Path)
		}
		pw.Total--
		i++
	}
	if i > 0 {
		pw.Events = pw.Events[i:]
	}
	// entropy
	entropy := 0.0
	if pw.Total > 0 {
		for _, c := range pw.Counts {
			p := float64(c) / float64(pw.Total)
			entropy -= p * math.Log2(p)
		}
	}
	unique := len(pw.Counts)

	// sequential numeric id detection
	seqNum := false
	ln := len(path)
	j := ln - 1
	for j >= 0 && path[j] >= '0' && path[j] <= '9' {
		j--
	}
	if j < ln-1 {
		nStr := path[j+1:]
		if n, err := strconv.ParseInt(nStr, 10, 64); err == nil {
			if pw.HasLastNumeric && pw.LastNumeric+1 == n {
				pw.SeqStreak++
			} else {
				pw.SeqStreak = 1
			}
			pw.LastNumeric = n
			pw.HasLastNumeric = true
			if pw.SeqStreak >= 5 {
				seqNum = true
			}
		}
	} else {
		pw.SeqStreak = 0
		pw.HasLastNumeric = false
	}

	// sequential alpha id detection (aa, ab, ac...)
	seqAlpha := false
	k := ln - 1
	for k >= 0 && ((path[k] >= 'a' && path[k] <= 'z') || (path[k] >= 'A' && path[k] <= 'Z')) {
		k--
	}
	if k < ln-1 {
		aStr := strings.ToLower(path[k+1:])
		if aVal := alphaToInt(aStr); aVal >= 0 {
			if pw.HasLastAlpha && pw.LastAlpha+1 == aVal {
				pw.AlphaSeqStreak++
			} else {
				pw.AlphaSeqStreak = 1
			}
			pw.LastAlpha = aVal
			pw.HasLastAlpha = true
			if pw.AlphaSeqStreak >= 5 {
				seqAlpha = true
			}
		}
	} else {
		pw.AlphaSeqStreak = 0
		pw.HasLastAlpha = false
	}

	// Request timing regularity: real users click/browse with irregular,
	// human-paced gaps between requests. A script polling or crawling on a
	// fixed interval produces inter-request gaps with very low variance
	// relative to the mean (coefficient of variation). We require a slower
	// mean gap (>50ms) so this doesn't overlap with flood/high-frequency
	// detection, which already covers very fast, tight bursts.
	timingRegular := false
	if len(pw.Events) >= 8 {
		gaps := make([]float64, 0, len(pw.Events)-1)
		for i := 1; i < len(pw.Events); i++ {
			gaps = append(gaps, pw.Events[i].Ts.Sub(pw.Events[i-1].Ts).Seconds())
		}
		var sum float64
		for _, g := range gaps {
			sum += g
		}
		avgGap := sum / float64(len(gaps))
		if avgGap > 0.05 {
			var sumSq float64
			for _, g := range gaps {
				d := g - avgGap
				sumSq += d * d
			}
			stdDev := math.Sqrt(sumSq / float64(len(gaps)))
			if stdDev/avgGap < 0.15 {
				timingRegular = true
			}
		}
	}

	a.pathMu.Unlock()
	return entropy, seqNum, seqAlpha, unique, pw.Total, timingRegular
}

// checkJA4Consistency tracks distinct JA4 (TLS) and JA4H (HTTP) fingerprints
// observed from a single IP within the same rolling window used for path
// tracking. A genuine browser instance's TLS/HTTP client stack is
// deterministic, so it always presents the same JA4/JA4H for the lifetime of
// a session; seeing several distinct fingerprints from one IP while it
// keeps claiming the same browser identity is a strong indicator of
// automated tooling (e.g. a proxy/rotator pool or fingerprint-spoofing
// scraper cycling through TLS client profiles to evade fingerprint-based
// blocking). Returns the number of distinct JA4 and JA4H values observed so
// far in the window.
func (a *Analyzer) checkJA4Consistency(ip net.IP, ja4, ja4h string) (int, int) {
	if ip == nil {
		return 0, 0
	}
	key := ip.String()
	a.pathMu.Lock()
	defer a.pathMu.Unlock()
	pw := a.pathWindows[key]
	if pw == nil {
		if len(a.pathWindows) >= 20000 {
			return 0, 0
		}
		pw = &pathWindow{Counts: make(map[string]int)}
		a.pathWindows[key] = pw
	}
	pw.LastSeen = time.Now()
	if pw.JA4Set == nil {
		pw.JA4Set = make(map[string]bool)
	}
	if pw.JA4HSet == nil {
		pw.JA4HSet = make(map[string]bool)
	}
	if ja4 != "" {
		pw.JA4Set[ja4] = true
	}
	if ja4h != "" {
		pw.JA4HSet[ja4h] = true
	}
	return len(pw.JA4Set), len(pw.JA4HSet)
}

// trackHTTPErrors tracks 404 and 403 errors to detect scanners and vulnerability probers
// Returns (total404, total403, consecutive4xx) for the IP in the window
func (a *Analyzer) trackHTTPErrors(ip net.IP, statusCode uint32, path string) (int, int, int) {
	const window = 3 * time.Minute
	const maxEvents = 100

	if ip == nil || statusCode == 0 {
		return 0, 0, 0
	}

	key := ip.String()
	a.httpErrorMu.Lock()
	defer a.httpErrorMu.Unlock()

	w := a.httpErrorWindows[key]
	now := time.Now()

	if w == nil {
		if len(a.httpErrorWindows) >= 20000 {
			return 0, 0, 0
		}
		w = &httpErrorWindow{}
		a.httpErrorWindows[key] = w
	}

	// Add new event
	w.Events = append(w.Events, httpErrorEvent{
		StatusCode: statusCode,
		Path:       path,
		Ts:         now,
	})
	w.Total++

	// Track specific error types
	if statusCode == 404 {
		w.NotFound404++
	} else if statusCode == 403 {
		w.Forbidden403++
	}

	// Track consecutive 4xx errors
	if statusCode >= 400 && statusCode < 500 {
		if w.LastStatus >= 400 && w.LastStatus < 500 {
			w.ConsecutiveError++
		} else {
			w.ConsecutiveError = 1
		}
	} else {
		w.ConsecutiveError = 0
	}
	w.LastStatus = statusCode

	// Prune old events
	i := 0
	for i < len(w.Events) {
		if now.Sub(w.Events[i].Ts) <= window && len(w.Events)-i <= maxEvents {
			break
		}
		old := w.Events[i]
		w.Total--
		if old.StatusCode == 404 {
			w.NotFound404--
		} else if old.StatusCode == 403 {
			w.Forbidden403--
		}
		i++
	}
	if i > 0 {
		w.Events = w.Events[i:]
	}

	return w.NotFound404, w.Forbidden403, w.ConsecutiveError
}

func alphaToInt(s string) int64 {
	var v int64
	if s == "" {
		return -1
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 'a' || c > 'z' {
			return -1
		}
		v = v*26 + int64(c-'a')
	}
	return v
}

// cleanupTrackingMaps removes stale entries from path and HTTP error tracking maps
func (a *Analyzer) cleanupTrackingMaps() {
	now := time.Now()
	cutoff := now.Add(-15 * time.Minute) // Clean up entries older than 15 minutes

	// Clean path windows
	a.pathMu.Lock()
	for ip, pw := range a.pathWindows {
		// Remove if no recent activity
		if pw.LastSeen.Before(cutoff) {
			delete(a.pathWindows, ip)
		}
	}
	pathCount := len(a.pathWindows)
	a.pathMu.Unlock()

	// Clean HTTP error windows
	a.httpErrorMu.Lock()
	for ip, w := range a.httpErrorWindows {
		// Remove if no recent activity
		if len(w.Events) == 0 || (len(w.Events) > 0 && w.Events[len(w.Events)-1].Ts.Before(cutoff)) {
			delete(a.httpErrorWindows, ip)
		}
	}
	errorCount := len(a.httpErrorWindows)
	a.httpErrorMu.Unlock()

	// Clean HTTP rate tracking
	a.httpRateMu.Lock()
	for ip, state := range a.httpRateByIP {
		if state != nil && time.Since(state.LastTime) > 15*time.Minute {
			delete(a.httpRateByIP, ip)
		}
	}
	for asn, state := range a.httpRateByASN {
		if state != nil && time.Since(state.LastTime) > 15*time.Minute {
			delete(a.httpRateByASN, asn)
		}
	}
	for asn, state := range a.proxyLagByASN {
		if state != nil && now.Sub(state.LastTime) > 15*time.Minute {
			delete(a.proxyLagByASN, asn)
		}
	}
	httpRateIPCount := len(a.httpRateByIP)
	httpRateASNCount := len(a.httpRateByASN)
	a.httpRateMu.Unlock()

	// Clean rate limiters
	a.rateLimitersMu.Lock()
	for ip := range a.ipRateLimiters {
		// Keep limiters that are active; this is just a bounds check
		if len(a.ipRateLimiters) > 10000 {
			delete(a.ipRateLimiters, ip)
			break
		}
	}
	for asn := range a.asnRateLimiters {
		if len(a.asnRateLimiters) > 1000 {
			delete(a.asnRateLimiters, asn)
			break
		}
	}
	rateLimiterIPCount := len(a.ipRateLimiters)
	rateLimiterASNCount := len(a.asnRateLimiters)
	a.rateLimitersMu.Unlock()

	// Clean latency anomaly throttle
	a.latencyMu.Lock()
	for ip, t := range a.latencyAnomalyThrottle {
		if now.Sub(t) > 15*time.Minute {
			delete(a.latencyAnomalyThrottle, ip)
		}
	}
	latencyThrottleCount := len(a.latencyAnomalyThrottle)
	a.latencyMu.Unlock()

	scrubEvidenceCount := a.scrubEvidence.purge(now)

	// Clean recent blocks
	a.recentBlocksMu.Lock()
	for ip, r := range a.recentBlocks {
		if now.Sub(r.at) > 15*time.Minute {
			delete(a.recentBlocks, ip)
		}
	}
	recentBlocksCount := len(a.recentBlocks)
	a.recentBlocksMu.Unlock()

	logrus.WithFields(logrus.Fields{
		"path_windows":      pathCount,
		"error_windows":     errorCount,
		"http_rate_ips":     httpRateIPCount,
		"http_rate_asns":    httpRateASNCount,
		"rate_limiter_ips":  rateLimiterIPCount,
		"rate_limiter_asns": rateLimiterASNCount,
		"latency_throttles": latencyThrottleCount,
		"recent_blocks":     recentBlocksCount,
		"scrub_evidence":    scrubEvidenceCount,
	}).Info("Cleaned up tracking maps")
}

// Close is idempotent: Start's error path and deferred shutdown can both call
// it, and a second run would double-close owned resources.
func (a *Analyzer) Close() {
	a.closeOnce.Do(a.close)
}

func (a *Analyzer) close() {
	a.cancel()
	// Barrier: a goTracked past its ctx check has called wg.Add by now.
	a.trackMu.Lock()
	a.trackMu.Unlock() //nolint:staticcheck // empty critical section is the point

	if a.BotVerifier != nil {
		a.BotVerifier.Close()
	}
	if a.AIEngine != nil {
		a.AIEngine.Stop()
	}
	if a.Reputation != nil {
		a.Reputation.Stop()
	}
	if a.ScrubReputation != nil {
		a.ScrubReputation.Stop()
	}
	if a.RateLimiter != nil {
		a.RateLimiter.Stop()
	}
	if a.ScrubRateLimiter != nil {
		a.ScrubRateLimiter.Stop()
	}
	if a.unprovenRateLimiter != nil {
		a.unprovenRateLimiter.Stop()
	}

	// Stop model watcher
	if a.ModelWatcher != nil {
		logrus.Info("Stopping model watcher...")
		a.ModelWatcher.Stop()
	}
	// Shutdown gRPC server with timeout
	if a.grpcServer != nil {
		stopped := make(chan struct{})
		go func() {
			a.grpcServer.GracefulStop()
			close(stopped)
		}()

		select {
		case <-stopped:
			logrus.Info("gRPC server stopped gracefully")
		case <-time.After(5 * time.Second):
			logrus.Warn("gRPC server graceful stop timeout, forcing stop")
			a.grpcServer.Stop()
		}
	}
	if model, ok := a.MLModel.(interface{ Close() error }); ok {
		if err := model.Close(); err != nil {
			logrus.WithError(err).Warn("Failed to close ML model")
		}
	}

	// Shutdown metrics server
	if a.metricsServer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := a.metricsServer.Shutdown(ctx); err != nil {
			logrus.WithError(err).Warn("Metrics server shutdown error")
		}
	}

	if a.listener != nil {
		a.listener.Close()
	}
	if a.GeoIP != nil {
		a.GeoIP.Close()
	}
	if a.JA4DB != nil {
		a.JA4DB.Stop()
	}

	// Wait for goroutines with timeout
	done := make(chan struct{})
	go func() {
		a.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		logrus.Info("Analyzer stopped gracefully")
	case <-time.After(10 * time.Second):
		logrus.Warn("Shutdown timeout waiting for goroutines")
	}
}

// newPprofServer builds the diagnostic pprof server with slowloris-resistant
// read/idle timeouts and a bounded header size, matching the hardening applied
// to the metrics and inspector servers. WriteTimeout is deliberately left at 0:
// /debug/pprof/profile and /debug/pprof/trace stream for a client-specified
// duration (30s by default, longer on request), and a WriteTimeout would abort
// those responses mid-capture. The read-side timeouts are what close the
// slowloris exposure of a bare http.ListenAndServe.
func newPprofServer(addr string) *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)

	return &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}
}

func startPprof(addr string) {
	server := newPprofServer(addr)
	logrus.WithField("addr", addr).Info("pprof server listening")
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		logrus.WithError(err).Warn("pprof server exited")
	}
}
