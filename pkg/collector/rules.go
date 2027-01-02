package collector

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	apiv1 "PacketYeeter/api/proto/v1"
	"PacketYeeter/pkg/collector/ebpf"
	"PacketYeeter/pkg/collector/hwdrop"
	"PacketYeeter/pkg/scrubrules"

	"github.com/sirupsen/logrus"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// ruleMaps is the kernel side of the rule engine, faked in tests.
type ruleMaps interface {
	PutRuleBody(slot uint16, rule *ebpf.ScrubRule) error
	ResetRuleBucket(slot uint16) error
	ResetRuleCounter(slot uint16, action uint8) error
	ReadRuleCounter(slot uint16) (ebpf.RuleCounter, error)
	SwapRules(v6 bool, entries map[netip.Prefix]ebpf.RuleEntry) error
}

// slotGrace is how long a replaced rule body stays reserved. XDP readers of
// the previous trie finish within microseconds; this only has to outlast them.
const slotGrace = time.Second

type installedRule struct {
	slot  uint16
	dst   netip.Prefix // not in body, which the trie entry of dst refers to
	body  ebpf.ScrubRule
	since time.Time // when the slot, and so its counter, was taken
}

type retiredSlot struct {
	slot  uint16
	at    time.Time
	id    string // the rule that had it; empty if it was never committed
	since time.Time
	hw    hwdrop.Counts // what the network card dropped for the rule
	live  bool          // XDP may use it until the next swap of the IPv4 rules
}

// ruleCount is what one rule matched and dropped since it was installed.
type ruleCount struct {
	id    string
	since time.Time
	ebpf.RuleCounter
	hardware uint64 // packets dropped by the network card, included above
}

func newRuleCount(id string, since time.Time, n ebpf.RuleCounter, hw hwdrop.Counts) ruleCount {
	n.Packets += hw.Packets
	n.Bytes += hw.IPBytes()
	n.DroppedPackets += hw.Packets
	n.DroppedBytes += hw.IPBytes()
	return ruleCount{id: id, since: since, RuleCounter: n, hardware: hw.Packets}
}

// maxRemovedCounts bounds the last counts kept for a report that cannot be
// sent; the oldest go first.
const maxRemovedCounts = 2 * ebpf.RulesMax

// ruleEngine owns the scrub-mode runtime rules: it applies deltas
// all-or-nothing, expires rules, and keeps the kernel tries in sync.
type ruleEngine struct {
	mu        sync.Mutex
	maps      ruleMaps
	conns     bool // the node tracks connections
	rules     map[string]*scrubrules.Rule
	installed map[string]installedRule
	free      []uint16
	retired   []retiredSlot
	removed   []ruleCount // last counts of rules that are gone
	countErr  error       // why some are missing there
	unsure    bool        // XDP has IPv4 rules that are not in rules

	hw *hardwareDrops // nil: no rules in the network card

	// Read by metrics scrapes, which must not wait for a rebuild.
	activeV4, activeV6 atomic.Int64
}

func newRuleEngine(m ruleMaps) *ruleEngine {
	e := &ruleEngine{
		maps:      m,
		rules:     map[string]*scrubrules.Rule{},
		installed: map[string]installedRule{},
		free:      make([]uint16, 0, ebpf.RuleSlots),
	}
	for s := ebpf.RuleSlots - 1; s >= 0; s-- {
		e.free = append(e.free, uint16(s))
	}
	return e
}

type ruleApplyResult struct {
	Upserted, Removed  int
	ActiveV4, ActiveV6 int
}

// Apply validates the whole delta before changing anything; one bad rule
// rejects all of it.
func (e *ruleEngine) Apply(delta *apiv1.RuleSetDelta, now time.Time) (ruleApplyResult, error) {
	return e.apply(delta, now, func(*scrubrules.Rule) {})
}

// apply is Apply with a last say for adjust on every valid rule in the delta.
func (e *ruleEngine) apply(delta *apiv1.RuleSetDelta, now time.Time, adjust func(*scrubrules.Rule)) (ruleApplyResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	next := maps.Clone(e.rules)
	removed := 0
	if delta.GetReplace() {
		next = map[string]*scrubrules.Rule{}
	}
	for _, id := range delta.GetRemove() {
		if _, ok := next[id]; ok {
			delete(next, id)
			removed++
		}
	}
	seen := map[string]bool{}
	for _, pr := range delta.GetUpsert() {
		// The analyzer never sends these; without the maps every packet
		// would pass as established.
		if !e.conns && scrubrules.NeedsConnections(pr) {
			return ruleApplyResult{}, fmt.Errorf("rule %q: %v needs -scrub-connections", pr.GetId(), pr.GetAction())
		}
		r, err := scrubrules.Parse(pr, now)
		if err != nil {
			return ruleApplyResult{}, err
		}
		if seen[r.ID] {
			return ruleApplyResult{}, fmt.Errorf("rule %q appears twice in one delta", r.ID)
		}
		seen[r.ID] = true
		adjust(r)
		next[r.ID] = r
	}
	if delta.GetReplace() {
		for id := range e.rules {
			if _, ok := next[id]; !ok {
				removed++
			}
		}
	}
	if err := e.install(next, now, false); err != nil {
		return ruleApplyResult{}, err
	}
	res := ruleApplyResult{Upserted: len(seen), Removed: removed}
	res.ActiveV4, res.ActiveV6 = e.Counts()
	return res, nil
}

// Expire removes rules whose expiry has passed and returns their ids.
func (e *ruleEngine) Expire(now time.Time) ([]string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	var expired []string
	for id, r := range e.rules {
		if !now.Before(r.Expires) {
			expired = append(expired, id)
		}
	}
	if len(expired) == 0 {
		e.releaseRetired(now)
		return nil, nil
	}
	next := maps.Clone(e.rules)
	for _, id := range expired {
		delete(next, id)
	}
	if err := e.install(next, now, true); err != nil {
		return nil, err
	}
	slices.Sort(expired)
	return expired, nil
}

func (e *ruleEngine) Counts() (v4, v6 int) {
	return int(e.activeV4.Load()), int(e.activeV6.Load())
}

// install makes next the active rule set. On error the kernel keeps the
// previous tries and e.rules is unchanged. Rules also expire if the network card
// does not let go of their filters: keeping them would only drop more.
func (e *ruleEngine) install(next map[string]*scrubrules.Rule, now time.Time, expiry bool) error {
	// Before new rules take slots: a large set may need those that are in use
	// since a failed restore. If it fails again, the swap below may still work.
	var ferr error
	if e.unsure {
		ferr = e.restoreV4(now)
	}
	e.releaseRetired(now)

	v4, v6 := scrubrules.SplitFamilies(next)
	if len(v4) > ebpf.RulesMax || len(v6) > ebpf.RulesMax {
		return fmt.Errorf("too many rules: %d IPv4, %d IPv6 (at most %d per family)", len(v4), len(v6), ebpf.RulesMax)
	}
	entries4, err := scrubrules.Flatten(v4)
	if err != nil {
		return err
	}
	entries6, err := scrubrules.Flatten(v6)
	if err != nil {
		return err
	}

	// Unchanged rules keep their slot, and with it their rate-limit window and
	// their counter.
	slots := make(map[string]uint16, len(next))
	var fresh []uint16
	rollback := func() { e.free = append(e.free, fresh...) }
	for id, r := range next {
		if r.IsTune() {
			continue
		}
		if cur, ok := e.installed[id]; ok && cur.dst == r.Dst && cur.body == r.Body {
			slots[id] = cur.slot
			continue
		}
		if len(e.free) == 0 {
			rollback()
			err := errors.New("no free rule slots; retry once replaced rules are released")
			if ferr != nil {
				return fmt.Errorf("%w (restoring the previous IPv4 rules failed: %v)", err, ferr)
			}
			return err
		}
		slot := e.free[len(e.free)-1]
		e.free = e.free[:len(e.free)-1]
		fresh = append(fresh, slot)
		if err := e.maps.PutRuleBody(slot, &r.Body); err != nil {
			rollback()
			return fmt.Errorf("write rule %q: %w", id, err)
		}
		if err := e.maps.ResetRuleBucket(slot); err != nil {
			rollback()
			return fmt.Errorf("reset rate limit of rule %q: %w", id, err)
		}
		if err := e.maps.ResetRuleCounter(slot, r.Body.Action); err != nil {
			rollback()
			return fmt.Errorf("reset counter of rule %q: %w", id, err)
		}
		slots[id] = slot
	}

	// First, because a new rule may let packets pass that the card drops. This
	// only takes rules out, so until the next tick the card has none that do not
	// fit both sets, and it does not matter which of them XDP ends up with. If a
	// swap fails, XDP drops for the rules that left the card, and the next tick
	// goes by e.rules, or adds nothing while it is unsure.
	if e.hw != nil {
		if err := e.hw.retain(e.rules, next, expiry); err != nil {
			rollback()
			return err
		}
	}

	// Each family's trie is swapped in one map update; a packet is only ever
	// matched against one family.
	if err := e.maps.SwapRules(false, slotEntries(entries4, slots)); err != nil {
		rollback()
		return err
	}
	e.swappedV4(now)
	if err := e.maps.SwapRules(true, slotEntries(entries6, slots)); err != nil {
		// Put the previous IPv4 rules back. If that fails too, the next
		// install tries it again.
		if ferr := e.restoreV4(now); ferr != nil {
			e.unsure = true
			// The live IPv4 trie still points at the fresh slots, so they must
			// not be handed out again before it is replaced.
			for _, slot := range fresh {
				e.retired = append(e.retired, retiredSlot{slot: slot, at: now, live: true})
			}
			return fmt.Errorf("%w (restoring the previous IPv4 rules also failed: %v)", err, ferr)
		}
		rollback()
		return err
	}
	e.commit(next, slots, now)
	return nil
}

// restoreV4 makes XDP use the IPv4 rules of e.rules again.
func (e *ruleEngine) restoreV4(now time.Time) error {
	old4, _ := scrubrules.SplitFamilies(e.rules)
	prev, err := scrubrules.Flatten(old4)
	if err != nil {
		return err
	}
	if err := e.maps.SwapRules(false, slotEntries(prev, e.installedSlots())); err != nil {
		return err
	}
	e.unsure = false
	e.swappedV4(now)
	return nil
}

// swappedV4 starts the grace period of slots that only the previous IPv4 trie had.
func (e *ruleEngine) swappedV4(now time.Time) {
	for i := range e.retired {
		if r := &e.retired[i]; r.live {
			r.live, r.at = false, now
		}
	}
}

func (e *ruleEngine) installedSlots() map[string]uint16 {
	out := make(map[string]uint16, len(e.installed))
	for id, ir := range e.installed {
		out[id] = ir.slot
	}
	return out
}

func (e *ruleEngine) commit(next map[string]*scrubrules.Rule, slots map[string]uint16, now time.Time) {
	installed := make(map[string]installedRule, len(next))
	for id, r := range next {
		if r.IsTune() {
			continue
		}
		ir := installedRule{slot: slots[id], dst: r.Dst, body: r.Body, since: now}
		if cur, ok := e.installed[id]; ok && cur.slot == ir.slot {
			ir.since = cur.since
		}
		installed[id] = ir
	}
	for id, cur := range e.installed {
		if n, ok := installed[id]; !ok || n.slot != cur.slot {
			r := retiredSlot{slot: cur.slot, at: now, id: id, since: cur.since}
			if e.hw != nil {
				r.hw = e.hw.manager.Final(id)
				e.hw.manager.Forget(id)
			}
			e.retired = append(e.retired, r)
		}
	}
	e.unsure = false
	e.installed = installed
	e.rules = next
	v4, v6 := scrubrules.SplitFamilies(next)
	e.activeV4.Store(int64(len(v4)))
	e.activeV6.Store(int64(len(v6)))
}

func (e *ruleEngine) releaseRetired(now time.Time) {
	kept := e.retired[:0]
	for _, r := range e.retired {
		if r.live || now.Sub(r.at) < slotGrace {
			kept = append(kept, r)
			continue
		}
		// No packet uses the slot any more, so this is its last count.
		if r.id != "" {
			if n, err := e.maps.ReadRuleCounter(r.slot); err != nil {
				e.countErr = fmt.Errorf("last count of rule %q: %w", r.id, err)
			} else {
				e.addRemoved(newRuleCount(r.id, r.since, n, r.hw))
			}
		}
		e.free = append(e.free, r.slot)
	}
	e.retired = kept
}

func (e *ruleEngine) addRemoved(counts ...ruleCount) {
	e.removed = append(e.removed, counts...)
	if over := len(e.removed) - maxRemovedCounts; over > 0 {
		e.removed = slices.Delete(e.removed, 0, over)
	}
}

// Counters returns the counts of the installed rules, sorted by id, and the last
// counts of the rules removed since the previous call. With an error active is
// nil, or a last count is missing in removed.
func (e *ruleEngine) Counters() (active, removed []ruleCount, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	err, e.countErr = e.countErr, nil
	active = make([]ruleCount, 0, len(e.installed))
	hw := e.hw.counts()
	for _, id := range slices.Sorted(maps.Keys(e.installed)) {
		ir := e.installed[id]
		n, readErr := e.maps.ReadRuleCounter(ir.slot)
		if readErr != nil {
			active, err = nil, errors.Join(err, fmt.Errorf("count of rule %q: %w", id, readErr))
			break
		}
		active = append(active, newRuleCount(id, ir.since, n, hw[id]))
	}
	removed, e.removed = e.removed, nil
	return active, removed, err
}

// keepRemoved takes back last counts that could not be sent.
func (e *ruleEngine) keepRemoved(counts []ruleCount) {
	e.mu.Lock()
	defer e.mu.Unlock()
	newer := e.removed
	e.removed = nil
	e.addRemoved(append(counts, newer...)...)
}

func slotEntries(entries map[netip.Prefix][]*scrubrules.Rule, slots map[string]uint16) map[netip.Prefix]ebpf.RuleEntry {
	out := make(map[netip.Prefix]ebpf.RuleEntry, len(entries))
	for p, rules := range entries {
		var entry ebpf.RuleEntry
		for _, r := range rules {
			if r.IsTune() {
				entry.Tune = entry.Tune.Merge(r.Tune)
			} else {
				entry.Slots = append(entry.Slots, slots[r.ID])
			}
		}
		out[p] = entry
	}
	return out
}

// applyRuleCommand handles COMMAND_SET_RULES, which carries the built-in
// filter settings along with the rules, and reports the outcome.
func (c *Collector) applyRuleCommand(cmd *apiv1.Command) {
	if c.rules == nil {
		c.Logger.Warn("Ignoring COMMAND_SET_RULES: runtime rules need -mode scrub")
		return
	}
	c.applySettings(cmd.GetSettings())
	c.applyRules(cmd.GetRules(), cmd.GetSettings().GetRelaxOnly())
	c.sendScrubStatus()
	c.reportRuleCounters()
}

// applyRules installs the rules after the settings, which decide whether a TUNE
// rule may change the SYN cookie mode.
func (c *Collector) applyRules(delta *apiv1.RuleSetDelta, relaxOnly bool) {
	var problems []string
	res, err := c.rules.apply(delta, time.Now(), func(r *scrubrules.Rule) {
		mode, err := c.settings.tunedSynCookies(r.Tune.SynCookies, relaxOnly)
		if err != nil {
			problems = append(problems, fmt.Sprintf("rule %s: syn_cookie_mode has no effect: %v", r.ID, err))
		}
		r.Tune.SynCookies = mode
		r.Tune = r.Tune.Reduce(c.Config.ScrubHandshakeMinSYNs, c.Config.FingerprintSample, c.Config.FingerprintDropSample)
	})
	c.lastRuleError = ""
	if err != nil {
		c.lastRuleError = err.Error()
		c.Logger.WithError(err).WithFields(logrus.Fields{
			"upsert": len(delta.GetUpsert()),
			"remove": len(delta.GetRemove()),
		}).Warn("Rejected rule delta; previous rules stay active")
		return
	}
	c.tuneProblems = problems
	if c.analyzerReady != nil {
		c.analyzerReady.markSynced()
	}
	c.Logger.WithFields(logrus.Fields{
		"upserted":  res.Upserted,
		"removed":   res.Removed,
		"active_v4": res.ActiveV4,
		"active_v6": res.ActiveV6,
	}).Info("Applied rule delta")
}

func (c *Collector) runRuleExpiry() {
	defer c.wg.Done()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	report := time.NewTicker(cmp.Or(c.Config.FingerprintInterval, DefaultFingerprintInterval))
	defer report.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-report.C:
			c.reportRuleCounters()
		case now := <-ticker.C:
			expired, err := c.rules.Expire(now)
			if err != nil {
				c.Logger.WithError(err).Warn("Failed to remove expired rules")
			}
			if len(expired) > 0 {
				c.Logger.WithField("rules", expired).Info("Removed expired rules")
			}
			c.rules.tickHardware()
		}
	}
}

// ruleReportQueue is how many counter reports wait for the sender. They have a
// queue of their own because detection signals push the oldest ones out of a full
// signalQueue, and last counts are read only once.
const ruleReportQueue = 8

// maxRemovedSignalBytes keeps signals with removed rules, whose ids can be
// long, far below the analyzer's 4 MiB receive limit. The installed rules fit in
// one signal: their ids came in one message, under a limit of 3 MiB.
const maxRemovedSignalBytes = 1 << 20

// reportRuleCounters sends the analyzer the exact counts of every rule, and the
// last ones of rules that are gone.
func (c *Collector) reportRuleCounters() {
	// The sender discards signals while disconnected.
	if !c.connected.Load() {
		return
	}
	// One report at a time, so that the counts arrive in the order they were read.
	c.ruleReportMu.Lock()
	defer c.ruleReportMu.Unlock()
	active, removed, err := c.rules.Counters()
	if err != nil {
		c.Logger.WithError(err).Warn("Failed to read rule counters")
	}
	for len(removed) > 0 {
		n, size := 1, len(removed[0].id)+128
		for ; n < len(removed); n++ {
			if size += len(removed[n].id) + 128; size > maxRemovedSignalBytes {
				break
			}
		}
		if !c.offerRuleReport(c.ruleCounterSignal(removed[:n], true)) {
			c.rules.keepRemoved(removed)
			break
		}
		removed = removed[n:]
	}
	if active == nil {
		return // an empty list would say that there are no rules
	}
	// An empty list once, to say that the last rules are gone.
	if (len(active) > 0 || c.ruleCountersSent) && c.offerRuleReport(c.ruleCounterSignal(active, false)) {
		c.ruleCountersSent = len(active) > 0
	}
}

func (c *Collector) offerRuleReport(sig *apiv1.Signal) bool {
	select {
	case c.ruleReports <- sig:
		return true
	default:
		return false
	}
}

func (c *Collector) ruleCounterSignal(counts []ruleCount, removed bool) *apiv1.Signal {
	now := time.Now()
	msg := &apiv1.ScrubRuleCounters{
		CountedAt: timestamppb.New(now),
		DryRun:    c.Config.DryRun,
		Removed:   removed,
		Rules:     make([]*apiv1.RuleCounters, 0, len(counts)),
	}
	for _, n := range counts {
		// The analyzer puts the scope, which has no slash, in front of the id.
		scope, id, ok := strings.Cut(n.id, "/")
		if !ok {
			scope, id = "", n.id
		}
		msg.Rules = append(msg.Rules, &apiv1.RuleCounters{
			Scope:          scope,
			RuleId:         id,
			Since:          timestamppb.New(n.since),
			MatchedPackets: n.Packets,
			MatchedBytes:   n.Bytes,
			DroppedPackets: n.DroppedPackets,
			DroppedBytes:   n.DroppedBytes,

			HardwarePackets: n.hardware,
		})
	}
	return &apiv1.Signal{
		Id:        fmt.Sprintf("rule-counters-%d", now.UnixNano()),
		Timestamp: msg.CountedAt,
		Type:      apiv1.SignalType_SIGNAL_SCRUB_RULE_COUNTERS,
		Source:    apiv1.SignalSource_SOURCE_EBPF,
		// Ip stays empty: older analyzers drop such signals instead of
		// scoring them.
		RuleCounters: msg,
	}
}
