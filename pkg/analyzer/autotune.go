package analyzer

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/netip"
	"slices"
	"sync"
	"time"

	apiv1 "PacketYeeter/api/proto/v1"
	"PacketYeeter/pkg/metrics"

	"github.com/sirupsen/logrus"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Values of -auto-tune.
const (
	AutoTuneOff    = "off"
	AutoTuneLog    = "log"
	AutoTuneRecord = "record"
	AutoTuneFull   = "full"
)

const DefaultAutoTunePPS = 100000

// autoTuneScope holds the analyzer's own rules; clients cannot push to it.
const autoTuneScope = "analyzer-auto"

const (
	autoTuneInterval = 10 * time.Second
	// Rules run out by themselves, so that nothing has to notice the end of an
	// attack. They are renewed once half of this is left.
	autoTuneTTL = 5 * time.Minute
	// Bounds what a flood over a whole prefix can take of the rule limits.
	autoTuneMaxDestinations = 64
	// Collectors report at most 256 destinations each per interval.
	autoTuneMaxReports = 16384
	// The values operations.md suggests for floods.
	autoTuneMinSYNs    = 24
	autoTuneDropSample = 16
)

// AutoTuneConfig says when the analyzer pushes TUNE rules by itself.
type AutoTuneConfig struct {
	Mode    string // AutoTuneOff (or empty), ...Log, ...Record or ...Full
	SYNPPS  uint64 // SYNs per second to one destination; 0 ignores them
	DropPPS uint64 // the same for dropped packets
}

func (c AutoTuneConfig) enabled() bool { return c.Mode != "" && c.Mode != AutoTuneOff }

func (c AutoTuneConfig) validate(namedCollectors bool) error {
	switch c.Mode {
	case "", AutoTuneOff:
		return nil
	case AutoTuneLog, AutoTuneRecord, AutoTuneFull:
	default:
		return fmt.Errorf("-auto-tune %q is not one of off, log, record, full", c.Mode)
	}
	if c.SYNPPS == 0 && c.DropPPS == 0 {
		return errors.New("-auto-tune needs -auto-tune-syn-pps or -auto-tune-drop-pps above 0")
	}
	// Anyone who can report a flood could otherwise turn detection down for a
	// destination of their choice.
	if c.Mode != AutoTuneLog && !namedCollectors {
		return fmt.Errorf("-auto-tune %s requires -scrub-client-names and -tls-client-ca, so that only named collectors can trigger it", c.Mode)
	}
	return nil
}

type destinationReport struct {
	syn, dropped float64 // per second
	until        time.Time
}

type reportKey struct {
	dst       netip.Addr
	collector string
}

// floodKinds are the reasons to tune a destination.
type floodKinds struct{ syn, drop bool }

func (k floodKinds) any() bool { return k.syn || k.drop }

func (k floodKinds) or(o floodKinds) floodKinds {
	return floodKinds{syn: k.syn || o.syn, drop: k.drop || o.drop}
}

type tunedDestination struct {
	kinds   floodKinds
	expires time.Time
}

// autoTuner decides from the collectors' per-destination totals which
// destinations need a TUNE rule.
type autoTuner struct {
	cfg AutoTuneConfig

	mu      sync.Mutex
	reports map[reportKey]destinationReport

	// Only the evaluator touches these.
	tuned   map[netip.Addr]tunedDestination
	full    bool // the last evaluation had to leave a flood out
	pushed  bool // tuned is, or may be, in the rule store
	lastErr string
}

func newAutoTuner(cfg AutoTuneConfig) *autoTuner {
	return &autoTuner{cfg: cfg, reports: map[reportKey]destinationReport{}, tuned: map[netip.Addr]tunedDestination{}}
}

// record keeps the latest report of each collector for each destination.
func (t *autoTuner) record(collector string, dst netip.Addr, d *apiv1.ScrubDestination, now time.Time) {
	secs := float64(d.GetIntervalSeconds())
	key := reportKey{dst: dst, collector: collector}
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.reports[key]; !ok && len(t.reports) >= autoTuneMaxReports {
		return
	}
	t.reports[key] = destinationReport{
		syn:     float64(d.GetSynPackets()) / secs,
		dropped: float64(d.GetDroppedPackets()) / secs,
		// Until the next report is overdue.
		until: now.Add(time.Duration(d.GetIntervalSeconds())*time.Second*3/2 + time.Second),
	}
}

// forget drops the reports of a stream that ended: its collector reports under
// a new ID when it reconnects, and must not count twice.
func (t *autoTuner) forget(collector string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	maps.DeleteFunc(t.reports, func(k reportKey, _ destinationReport) bool { return k.collector == collector })
}

// rates sums the current reports per destination over all collectors.
func (t *autoTuner) rates(now time.Time) map[netip.Addr]destinationReport {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := map[netip.Addr]destinationReport{}
	for key, r := range t.reports {
		if !now.Before(r.until) {
			delete(t.reports, key)
			continue
		}
		sum := out[key.dst]
		sum.syn += r.syn
		sum.dropped += r.dropped
		out[key.dst] = sum
	}
	return out
}

func (t *autoTuner) flooded(r destinationReport, factor float64) floodKinds {
	over := func(rate float64, limit uint64) bool { return limit > 0 && rate >= float64(limit)*factor }
	return floodKinds{syn: over(r.syn, t.cfg.SYNPPS), drop: over(r.dropped, t.cfg.DropPPS)}
}

// evaluate updates the tuned destinations and returns those that are new or
// tuned for another reason, and whether the rules have to be sent again.
func (t *autoTuner) evaluate(now time.Time) (started []netip.Addr, changed bool) {
	for dst, d := range t.tuned {
		if !now.Before(d.expires) {
			delete(t.tuned, dst)
			changed = true
		}
	}
	rates := t.rates(now)
	// The largest floods first, for when there are more than fit.
	dsts := slices.SortedFunc(maps.Keys(rates), func(a, b netip.Addr) int {
		ra, rb := rates[a], rates[b]
		return cmp.Or(cmp.Compare(rb.syn+rb.dropped, ra.syn+ra.dropped), a.Compare(b))
	})
	size := func(dst netip.Addr) float64 { return rates[dst].syn + rates[dst].dropped }
	leftOut := false
	for _, dst := range dsts {
		cur, ok := t.tuned[dst]
		kinds := t.flooded(rates[dst], 1)
		if !ok && !kinds.any() {
			continue
		}
		if !ok && len(t.tuned) >= autoTuneMaxDestinations {
			smallest := slices.MinFunc(slices.Collect(maps.Keys(t.tuned)), func(a, b netip.Addr) int {
				return cmp.Or(cmp.Compare(size(a), size(b)), a.Compare(b))
			})
			// Twice as large, so that similar floods do not take turns.
			if size(dst) < 2*size(smallest) {
				leftOut = true
				continue
			}
			delete(t.tuned, smallest)
		}
		more := cur.kinds.or(kinds) != cur.kinds
		// Down to half the threshold a flood goes on, so that one close to it
		// does not come and go.
		ongoing := t.flooded(rates[dst], 0.5)
		renew := cur.expires.Sub(now) < autoTuneTTL/2 && (floodKinds{syn: ongoing.syn && cur.kinds.syn, drop: ongoing.drop && cur.kinds.drop}).any()
		switch {
		case more:
			kinds = cur.kinds.or(kinds)
			started = append(started, dst)
		case renew:
			kinds = kinds.or(floodKinds{syn: ongoing.syn && cur.kinds.syn, drop: ongoing.drop && cur.kinds.drop})
		default:
			continue
		}
		t.tuned[dst] = tunedDestination{kinds: kinds, expires: now.Add(autoTuneTTL)}
		changed = true
	}
	if leftOut && !t.full {
		logrus.WithField("limit", autoTuneMaxDestinations).Warn("More flooded destinations than -auto-tune handles; the largest ones have rules")
	}
	t.full = leftOut
	return started, changed
}

// rule is the TUNE rule for a tuned destination.
func (t *autoTuner) rule(dst netip.Addr) *apiv1.Rule {
	d := t.tuned[dst]
	tuning := &apiv1.RuleTuning{OnlyReduce: true}
	if d.kinds.syn {
		tuning.HandshakeMinSyns = proto.Uint32(autoTuneMinSYNs)
		if t.cfg.Mode == AutoTuneFull {
			tuning.SynCookieMode = apiv1.SynCookieMode_SYN_COOKIE_MODE_ON.Enum()
		}
	}
	if d.kinds.drop {
		tuning.FingerprintDropSample = proto.Uint32(autoTuneDropSample)
	}
	return &apiv1.Rule{
		Id:        dst.String(),
		DstPrefix: netip.PrefixFrom(dst, dst.BitLen()).String(),
		Action:    apiv1.RuleAction_RULE_ACTION_TUNE,
		Tuning:    tuning,
		ExpiresAt: timestamppb.New(d.expires),
		// Every option that a client's rule sets wins; wireRules keeps this
		// priority free.
		Priority: math.MaxUint32,
	}
}

// handleDestinationSignal feeds -auto-tune. Like fingerprints, the totals
// describe a destination and never reach scoring.
func (a *Analyzer) handleDestinationSignal(collectorID string, cs *collectorStream, sig *apiv1.Signal) {
	d := sig.GetScrubDestination()
	if a.autoTune == nil || !a.receivesRules(cs) {
		return
	}
	dst, ok := netip.AddrFromSlice(d.GetDstIp())
	if !ok || dst.Is4In6() || d.GetIntervalSeconds() == 0 || d.GetIntervalSeconds() > maxFingerprintIntervalSeconds {
		logrus.WithField("collector", collectorID).Debug("Dropping invalid scrub destination totals")
		return
	}
	a.autoTune.record(collectorID, dst, d, time.Now())
}

func (a *Analyzer) runAutoTune() {
	defer a.wg.Done()
	ticker := time.NewTicker(autoTuneInterval)
	defer ticker.Stop()
	for {
		select {
		case <-a.ctx.Done():
			return
		case now := <-ticker.C:
			a.autoTuneOnce(now)
		}
	}
}

func (a *Analyzer) autoTuneOnce(now time.Time) {
	t := a.autoTune
	started, changed := t.evaluate(now)
	var syn, drop int
	for _, d := range t.tuned {
		if d.kinds.syn {
			syn++
		}
		if d.kinds.drop {
			drop++
		}
	}
	metrics.AutoTuneDestinations.WithLabelValues("syn_flood").Set(float64(syn))
	metrics.AutoTuneDestinations.WithLabelValues("dropped_flood").Set(float64(drop))

	push := t.cfg.Mode != AutoTuneLog && a.Enforcing()
	for _, dst := range started {
		rule, err := protojson.Marshal(t.rule(dst))
		if err != nil {
			logrus.WithError(err).Error("Failed to encode a -auto-tune rule")
			continue
		}
		msg := "Destination is flooded; this rule would make it cheaper (not pushed)"
		if push {
			msg = "Destination is flooded; pushing a rule for it"
		}
		logrus.WithFields(logrus.Fields{"destination": dst.String(), "rule": string(rule)}).Warn(msg)
	}

	if !push {
		if t.pushed {
			a.setAutoTuneRules(nil, now)
		}
		return
	}
	// A client's push may have taken the room of these rules.
	if !changed && t.pushed == (len(t.tuned) > 0) && a.rules.count(autoTuneScope) == len(t.tuned) {
		return
	}
	rules := make(map[string]*apiv1.Rule, len(t.tuned))
	for dst := range t.tuned {
		r := t.rule(dst)
		r.Id = autoTuneScope + ruleScopeSep + r.Id
		rules[r.Id] = r
	}
	a.setAutoTuneRules(rules, now)
}

func (a *Analyzer) setAutoTuneRules(rules map[string]*apiv1.Rule, now time.Time) {
	t := a.autoTune
	if err := a.rules.replace(autoTuneScope, rules, now); err != nil {
		metrics.AutoTunePushes.WithLabelValues("rejected").Inc()
		if err.Error() != t.lastErr {
			logrus.WithError(err).Warn("Could not add the rules of -auto-tune; trying again")
		}
		t.lastErr = err.Error()
		return
	}
	t.lastErr = ""
	t.pushed = len(rules) > 0
	metrics.AutoTunePushes.WithLabelValues("sent").Inc()
	a.distribute(a.ctx, logrus.Fields{"scope": autoTuneScope, "rules": len(rules)}, "Rules of -auto-tune changed")
}
