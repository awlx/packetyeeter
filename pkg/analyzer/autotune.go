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

type floodRates struct{ syn, dropped float64 } // per second

// size ranks floods. Dropped SYNs are in both rates.
func (r floodRates) size() float64 { return max(r.syn, r.dropped) }

type destinationReport struct {
	floodRates
	stream string
	until  time.Time
}

type reportKey struct {
	dst  netip.Addr
	node string
}

type tunedDestination struct {
	// When the tuning against each kind of flood ends; zero if there is none.
	syn, drop time.Time
	size      float64 // now, not when it started
}

// autoTuner decides from the collectors' per-destination totals which
// destinations need a TUNE rule.
type autoTuner struct {
	cfg AutoTuneConfig

	mu      sync.Mutex
	reports map[reportKey]destinationReport

	// Only the evaluator touches these.
	tuned map[netip.Addr]tunedDestination
	full  bool // the last evaluation had to leave a flood out
	// noRoom: some rules did not fit, which is logged once.
	noRoom bool
}

func newAutoTuner(cfg AutoTuneConfig) *autoTuner {
	return &autoTuner{cfg: cfg, reports: map[reportKey]destinationReport{}, tuned: map[netip.Addr]tunedDestination{}}
}

// record keeps the latest report of each node for each destination. Keyed by
// node, a collector that reconnects before its old stream is found dead does not
// count twice.
func (t *autoTuner) record(stream, node string, dst netip.Addr, d *apiv1.ScrubDestination, now time.Time) {
	interval := time.Duration(d.GetIntervalMs()) * time.Millisecond
	key := reportKey{dst: dst, node: cmp.Or(node, stream)}
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.reports[key]; !ok && len(t.reports) >= autoTuneMaxReports {
		return
	}
	t.reports[key] = destinationReport{
		floodRates: floodRates{
			syn: float64(d.GetSynPackets()) / interval.Seconds(),
			// What the network card drops costs the node nothing to record.
			dropped: float64(d.GetDroppedPackets()-min(d.GetHardwarePackets(), d.GetDroppedPackets())) / interval.Seconds(),
		},
		stream: stream,
		// Until the next report is overdue.
		until: now.Add(interval*3/2 + time.Second),
	}
}

// forget drops the reports of a stream that ended.
func (t *autoTuner) forget(stream string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	maps.DeleteFunc(t.reports, func(_ reportKey, r destinationReport) bool { return r.stream == stream })
}

// rates sums the current reports per destination over all nodes.
func (t *autoTuner) rates(now time.Time) map[netip.Addr]floodRates {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := map[netip.Addr]floodRates{}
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

// extend returns until when to tune against one kind of flood, given its rate
// and the current end, and whether that starts now.
func extend(end time.Time, rate float64, threshold uint64, now time.Time) (time.Time, bool) {
	limit := float64(threshold)
	switch active := !end.IsZero(); {
	case threshold == 0:
	case !active && rate >= limit:
		return now.Add(autoTuneTTL), true
	// Down to half the threshold a flood goes on, so that one close to it does
	// not come and go.
	case active && rate >= limit/2 && end.Sub(now) < autoTuneTTL/2:
		return now.Add(autoTuneTTL), false
	}
	return end, false
}

// evaluate updates the tuned destinations and returns those that are new or
// tuned for another reason.
func (t *autoTuner) evaluate(now time.Time) (started []netip.Addr) {
	rates := t.rates(now)
	for dst, d := range t.tuned {
		if !now.Before(d.syn) {
			d.syn = time.Time{}
		}
		if !now.Before(d.drop) {
			d.drop = time.Time{}
		}
		d.size = rates[dst].size()
		if d.syn.IsZero() && d.drop.IsZero() {
			delete(t.tuned, dst)
		} else {
			t.tuned[dst] = d
		}
	}
	// The largest floods first, for when there are more than fit.
	dsts := slices.SortedFunc(maps.Keys(rates), func(a, b netip.Addr) int {
		return cmp.Or(cmp.Compare(rates[b].size(), rates[a].size()), a.Compare(b))
	})
	leftOut := false
	for _, dst := range dsts {
		rate := rates[dst]
		d, ok := t.tuned[dst]
		var newSYN, newDrop bool
		d.syn, newSYN = extend(d.syn, rate.syn, t.cfg.SYNPPS, now)
		d.drop, newDrop = extend(d.drop, rate.dropped, t.cfg.DropPPS, now)
		d.size = rate.size()
		if !ok && !newSYN && !newDrop {
			continue
		}
		if !ok && len(t.tuned) >= autoTuneMaxDestinations {
			order := t.bySize()
			smallest := order[len(order)-1]
			// Twice as large, so that similar floods do not take turns.
			if d.size < 2*t.tuned[smallest].size {
				leftOut = true
				continue
			}
			delete(t.tuned, smallest)
		}
		t.tuned[dst] = d
		if newSYN || newDrop {
			started = append(started, dst)
		}
	}
	if leftOut && !t.full {
		logrus.WithField("limit", autoTuneMaxDestinations).Warn("More flooded destinations than -auto-tune handles; some get no rule")
	}
	t.full = leftOut
	return started
}

// bySize returns the tuned destinations, the largest flood first.
func (t *autoTuner) bySize() []netip.Addr {
	return slices.SortedFunc(maps.Keys(t.tuned), func(a, b netip.Addr) int {
		return cmp.Or(cmp.Compare(t.tuned[b].size, t.tuned[a].size), a.Compare(b))
	})
}

// rule is the TUNE rule for a tuned destination.
func (t *autoTuner) rule(dst netip.Addr) *apiv1.Rule {
	d := t.tuned[dst]
	tuning := &apiv1.RuleTuning{OnlyReduce: true}
	if !d.syn.IsZero() {
		tuning.HandshakeMinSyns = proto.Uint32(autoTuneMinSYNs)
		if t.cfg.Mode == AutoTuneFull {
			tuning.SynCookieMode = apiv1.SynCookieMode_SYN_COOKIE_MODE_ON.Enum()
		}
	}
	if !d.drop.IsZero() {
		tuning.FingerprintDropSample = proto.Uint32(autoTuneDropSample)
	}
	expires := d.syn
	if d.drop.After(expires) {
		expires = d.drop
	}
	return &apiv1.Rule{
		Id:        dst.String(),
		DstPrefix: netip.PrefixFrom(dst, dst.BitLen()).String(),
		Action:    apiv1.RuleAction_RULE_ACTION_TUNE,
		Tuning:    tuning,
		ExpiresAt: timestamppb.New(expires),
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
	if !ok || dst.Is4In6() || d.GetIntervalMs() == 0 || d.GetIntervalMs() > maxFingerprintIntervalSeconds*1000 {
		logrus.WithField("collector", collectorID).Debug("Dropping invalid scrub destination totals")
		return
	}
	a.autoTune.record(collectorID, cs.node, dst, d, time.Now())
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
	started := t.evaluate(now)
	var syn, drop int
	for _, d := range t.tuned {
		if !d.syn.IsZero() {
			syn++
		}
		if !d.drop.IsZero() {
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

	// Compared with the store on every tick: a client's push may have taken the
	// room of these rules, or made room for one that did not fit.
	var rules []*apiv1.Rule
	if push {
		for _, dst := range t.bySize() {
			r := t.rule(dst)
			r.Id = autoTuneScope + ruleScopeSep + r.Id
			rules = append(rules, r)
		}
	}
	changed, leftOut, err := a.rules.replaceAutoTune(rules, now)
	if err != nil {
		metrics.AutoTunePushes.WithLabelValues("rejected").Inc()
		if !t.noRoom {
			logrus.WithError(err).WithField("destinations", leftOut).Warn("Not all rules of -auto-tune fit; trying again")
		}
	}
	t.noRoom = err != nil
	if changed {
		metrics.AutoTunePushes.WithLabelValues("sent").Inc()
		a.distribute(a.ctx, logrus.Fields{"scope": autoTuneScope, "rules": len(rules) - leftOut}, "Rules of -auto-tune changed")
	}
}
