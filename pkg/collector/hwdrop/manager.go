package hwdrop

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"

	"PacketYeeter/pkg/collector/ebpf"
	"PacketYeeter/pkg/scrubrules"

	"github.com/sirupsen/logrus"
)

const (
	// MaxFilters bounds what all rules together put into the card.
	MaxFilters = 1024
	// maxPerTick bounds the filters that go in at once, since rule changes wait
	// meanwhile.
	maxPerTick = MaxFiltersPerRule
	// maxComparedPerTick bounds the rules that are compared with all others.
	maxComparedPerTick = 512
	// maxStuckPerTick bounds the attempts to remove filters that would not go.
	maxStuckPerTick = 32
	// releaseAfter is how long a rule must drop less than half of MinPPS before
	// XDP takes it back, so that a pulsing flood does not move it to and fro.
	releaseAfter = time.Minute
	// retryAfter spaces attempts after the card or a rule was refused, checks of
	// an idle card, and log lines about the same kind of failure.
	retryAfter = 30 * time.Second
	// MaxHold is how long filters that cannot be removed hold up rule changes. A
	// controller sends all its rules at once, so a faulty card must not keep them
	// out for good: others would expire, and no new ones come in.
	MaxHold = 30 * time.Second
	// maxBadReads is how often in a row the counters may be unreadable.
	maxBadReads = 3
	// ethHeader is what a card counts per packet on top of the IP length.
	ethHeader = 14
	// CountDelay is how old the counts are that a Manager returns: a second until
	// the driver asks the card, one until we ask the driver, and some margin.
	CountDelay = 2500 * time.Millisecond
	// maxDriverPeriod is more than the time between two queries of the driver.
	maxDriverPeriod = 1500 * time.Millisecond
	// anchorHandle is not used for rules, see tcCard.prepare.
	anchorHandle = 1 << 31

	// tcPref is the only priority that older mlx5 cards take, which cannot
	// chain flow tables. A priority holds filters of one protocol, so both
	// families go into one for all protocols, each with its EtherType as a key.
	tcPref = 1
)

// ErrForeignFilter means that someone else uses the priority we need.
var ErrForeignFilter = fmt.Errorf("ingress priority %d is used by other tc filters", tcPref)

// errLost means that the card no longer has what Open put into it.
var errLost = errors.New("the card has lost its filters or does not count what they match")

// errPutBack means that what Open put into the card is gone and could not be
// put back. The counts are good.
var errPutBack = errors.New("cannot put back the filter that stays in the card")

// Counts are packets and their bytes. Cards count whole frames.
type Counts struct {
	Packets, FrameBytes uint64
}

// IPBytes is the length from the IP header on, which rules and fingerprints
// count. Frames of the Ethernet minimum size include their padding.
func (c Counts) IPBytes() uint64 { return c.FrameBytes - min(c.FrameBytes, c.Packets*ethHeader) }

func (c *Counts) add(o Counts) {
	c.Packets += o.Packets
	c.FrameBytes += o.FrameBytes
}

// Card installs drop filters. Filters are named by handles the caller picks.
// Read may run while other methods are called.
type Card interface {
	Install(handle uint32, m Match) error
	// Remove succeeds if there is no such filter.
	Remove(handle uint32) error
	// Read returns the totals of the filters that the card drops with. One that
	// is missing is gone or not counted, for example after a reset of the device.
	// With errPutBack the totals are valid.
	Read() (map[uint32]Sample, error)
	// Check returns errLost if the card no longer has what Open put into it. It
	// runs for as long as the card is idle, so it must not change anything there.
	Check() error
	// Close also takes out what Open put in.
	Close() error
}

// LeftoverError is returned by Config.Open if filters of an earlier run could
// not be removed. They still drop.
type LeftoverError struct {
	Filters int
	Err     error
}

func (e *LeftoverError) Error() string {
	return fmt.Sprintf("%d filters that no rule needs are still in the network card: %v", e.Filters, e.Err)
}

func (e *LeftoverError) Unwrap() error { return e.Err }

// CleanError is returned by Config.Open if the card cannot be used, but no
// filters of an earlier run are left in it.
type CleanError struct{ Err error }

func (e *CleanError) Error() string { return e.Err.Error() }
func (e *CleanError) Unwrap() error { return e.Err }

// Config of a Manager.
type Config struct {
	// MinPPS is the rate of drops from which on a rule moves into the card; 0
	// moves every rule that can.
	MinPPS uint64
	// Open checks and prepares the card and removes filters an earlier run left
	// behind.
	Open func() (Card, error)
	// Destinations keeps drops by destination for TakeDestinations, which then
	// has to be called regularly.
	Destinations bool
	// Delay is CountDelay, or 0 to return counts as they come in.
	Delay time.Duration
	// Now is time.Now if unset.
	Now    func() time.Time
	Logger *logrus.Logger
}

type filter struct {
	match Match
	last  Sample // totals at the last read, or when it went in
}

type entry struct {
	rule    scrubrules.Rule
	filters map[uint32]*filter
	pending uint64    // packets read since the last tick
	quiet   time.Time // since when it drops too little; zero: it does not
}

// Manager decides which rules are in the card and keeps their counts. The rule
// engine calls it under its own lock, so that the card never lags behind a rule
// change. Only Counts, Totals, TakeDestinations, Status and the function that
// Reader returns may run concurrently with other methods.
type Manager struct {
	cfg      Config
	card     Card // nil while it cannot be used
	now      time.Time
	nextOpen time.Time
	refused  time.Time     // since when Overruled refuses changes; zero: it does not
	openWait time.Duration // before the next try while there are leftovers
	checked  time.Time
	entries  map[string]*entry
	matches  map[Match]bool     // in the card, stuck ones included
	stuck    map[uint32]*filter // could not be removed yet and still drop
	leftover int                // the same, while the card cannot be used
	left     []Match            // of leftover, those that this run put in
	handle   uint32             // the last one used
	changes  uint64             // of filters and counts; outdates a Reading
	badReads int                // in a row

	retry map[string]time.Time // rules the card refused or lost
	unfit map[string]string    // why rules stay out, until the rules change
	local []netip.Addr
	// Hold keeps further rules out of the card, for when it is not certain which
	// packets XDP lets through.
	Hold bool

	seen     map[string]uint64 // drops by XDP at the last tick
	lastTick time.Time
	logged   map[string]time.Time

	mu     sync.Mutex
	counts map[string]*ledger // of the active rules
	totals [2]ledger          // IPv4 and IPv6, never reset
	dests  map[netip.Addr]*destination
	status Status
}

type destination struct {
	ledger
	taken uint64 // packets
}

// Status is what the metrics show.
type Status struct {
	Up             bool
	Rules, Filters int
	Stuck          int
	// Rules that drop enough to be moved but stay in XDP, by reason.
	Skipped map[string]int
	// Failed operations on the card, by kind.
	Errors map[string]uint64
}

// Reasons in Status.Skipped.
const (
	SkipCondition = "condition"
	SkipOverlap   = "overlap"
	SkipLocal     = "local"
	SkipCapacity  = "capacity"
	SkipRefused   = "refused"
	SkipWaiting   = "waiting"
)

// SkipReasons and ErrorOps list the possible keys, so that metrics can export
// zeros.
var (
	SkipReasons = []string{SkipCondition, SkipOverlap, SkipLocal, SkipCapacity, SkipRefused, SkipWaiting}
	ErrorOps    = []string{"open", "install", "remove", "read"}
)

// NewManager opens the card at once. If that fails it tries again later:
// without the card, XDP drops as usual.
func NewManager(cfg Config, now time.Time) *Manager {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	m := &Manager{
		cfg:     cfg,
		now:     now,
		entries: map[string]*entry{},
		matches: map[Match]bool{},
		stuck:   map[uint32]*filter{},
		retry:   map[string]time.Time{},
		unfit:   map[string]string{},
		seen:    map[string]uint64{},
		logged:  map[string]time.Time{},
		counts:  map[string]*ledger{},
		dests:   map[netip.Addr]*destination{},
		status:  Status{Errors: map[string]uint64{}},
	}
	m.open()
	m.publish(nil)
	return m
}

func (m *Manager) open() {
	if m.card != nil || m.now.Before(m.nextOpen) {
		return
	}
	card, err := m.cfg.Open()
	if err != nil {
		now := m.cfg.Now() // it may have taken long
		var left *LeftoverError
		var clean *CleanError
		if errors.As(err, &left) {
			m.leftover = left.Filters
		} else if errors.As(err, &clean) {
			m.leftover, m.left = 0, nil
		}
		m.nextOpen = now.Add(retryAfter)
		if m.leftover > 0 {
			// They drop for rules that may have ended, so the first tries come soon.
			m.openWait = min(max(2*m.openWait, time.Second), retryAfter)
			m.nextOpen = now.Add(m.openWait)
		}
		m.fail("open", err, "Cannot drop in the network card; XDP drops for all rules")
		return
	}
	m.card, m.leftover, m.left, m.badReads, m.checked = card, 0, nil, 0, m.now
	m.cfg.Logger.WithField("min_pps", m.cfg.MinPPS).Info("The network card takes DROP rules")
}

// closeCard gives up on a card that no longer works. open starts over later.
func (m *Manager) closeCard() {
	m.remove(slices.Collect(maps.Keys(m.entries)), "the card cannot be used")
	m.leftover, m.left = len(m.stuck), nil
	for _, f := range m.stuck {
		if f.match.Dst.IsValid() {
			m.left = append(m.left, f.match)
		}
	}
	clear(m.stuck)
	clear(m.matches)
	if err := m.card.Close(); err != nil {
		m.cfg.Logger.WithError(err).Warn("Failed to close the network card. A filter that drops nothing may be left in it until the next start")
	} else if m.leftover == 0 {
		m.cfg.Logger.Info("Closed the network card, no filter of ours is left in it")
	}
	m.card, m.openWait = nil, 0
	m.nextOpen = m.now.Add(retryAfter)
	if m.leftover > 0 {
		m.nextOpen = m.now
	}
}

// fail counts every failure, and logs one of each kind per retryAfter.
func (m *Manager) fail(op string, err error, msg string) {
	m.mu.Lock()
	m.status.Errors[op]++
	n := m.status.Errors[op]
	m.mu.Unlock()
	if last, ok := m.logged[op]; ok && m.now.Sub(last) < retryAfter {
		return
	}
	m.logged[op] = m.now
	m.cfg.Logger.WithError(err).WithField("failures_so_far", n).Warn(msg)
}

// Retain removes from the card what must not be there once active are the
// rules. It has to run before XDP gets them: a new rule may let packets pass
// that the card still drops.
func (m *Manager) Retain(active []*scrubrules.Rule, local []netip.Addr) {
	m.local = local
	clear(m.unfit)
	byID := make(map[string]*scrubrules.Rule, len(active))
	for _, r := range active {
		byID[r.ID] = r
	}
	var gone []string
	for id, e := range m.entries {
		if r := byID[id]; r == nil || !sameRule(r, &e.rule) || Eligible(r, active, local) != nil {
			gone = append(gone, id)
		}
	}
	m.release(gone, "the rules or the node's addresses changed")
}

// Overruled returns an error if the card still drops for a rule of old, and would
// go on with that under next, although Retain tried to take the filter out. MaxHold
// after the first such change it only logs that, until a change finds no filter stuck.
// This relies on controllers sending all their rules each time, as the analyzer does.
// Filters that fit no rule of old do not count, as
// it does not help to keep old: those of rules that have expired, of an earlier run,
// or for what has become an address of the node.
func (m *Manager) Overruled(old, next []*scrubrules.Rule) error {
	n := 0
	count := func(f Match) {
		if f.Dst.IsValid() && dropsFor(old, f, m.local) && !dropsFor(next, f, m.local) {
			n++
		}
	}
	for _, f := range m.left {
		count(f)
	}
	for _, f := range m.stuck {
		count(f.match)
	}
	now := m.cfg.Now()
	switch {
	case n == 0:
		if len(m.stuck)+len(m.left) == 0 {
			m.refused = time.Time{}
		}
		return nil
	case m.refused.IsZero():
		m.refused = now
	case now.Sub(m.refused) >= MaxHold:
		m.cfg.Logger.WithField("filters", n).Warn("The network card does not let go of filters and overrules the new rules")
		return nil
	}
	return fmt.Errorf("the network card does not let go of %d filters, which would overrule the new rules; retry once it has, or %v after the first refusal", n, MaxHold)
}

// dropsFor reports whether f belongs into the card with these rules.
func dropsFor(rules []*scrubrules.Rule, f Match, local []netip.Addr) bool {
	return slices.ContainsFunc(rules, func(r *scrubrules.Rule) bool {
		if r.Dst != f.Dst {
			return false
		}
		matches, err := Translate(r)
		return err == nil && slices.Contains(matches, f) && Eligible(r, rules, local) == nil
	})
}

// Forget drops the counts of a rule that ended or was replaced.
func (m *Manager) Forget(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.counts, id)
	delete(m.seen, id)
	delete(m.retry, id)
}

// sameRule reports whether a rule still matches the same packets. Its priority
// may differ, which Eligible looks at.
func sameRule(a, b *scrubrules.Rule) bool { return a.Dst == b.Dst && a.Body == b.Body }

// Reading is what the card has counted.
type Reading struct {
	stats   map[uint32]Sample
	err     error
	changes uint64
	taken   bool
	checked bool // the card was idle, and err is what Check said
}

// Reader returns a function that reads the card's counters for the next Tick.
// It can take long if the card or the kernel is busy, so it is made to run
// without the caller's lock.
func (m *Manager) Reader() func() Reading {
	card, changes := m.card, m.changes
	switch idle := len(m.entries)+len(m.stuck) == 0; {
	case card == nil || idle && m.now.Sub(m.checked) < retryAfter:
		return func() Reading { return Reading{} }
	case idle:
		return func() Reading { return Reading{err: card.Check(), checked: true} }
	}
	return func() Reading {
		stats, err := card.Read()
		return Reading{stats: stats, err: err, changes: changes, taken: true}
	}
}

// Tick takes in what the card counted and moves rules. xdp has the packets that
// XDP dropped by rule so far, as of now.
func (m *Manager) Tick(now time.Time, r Reading, active []*scrubrules.Rule, local []netip.Addr, xdp map[string]uint64) {
	m.now = now
	elapsed := now.Sub(m.lastTick).Seconds()
	first := m.lastTick.IsZero()
	m.lastTick = now

	if r.checked && m.card != nil {
		m.takeCheck(r.err)
		if errors.Is(r.err, errLost) {
			m.nextOpen = m.now // someone may just have deleted our filter
		}
	}
	m.open()
	// Outdated if a rule change has read the counters since.
	if r.taken && r.changes == m.changes && m.card != nil {
		m.apply(r.stats, r.err)
	}
	tries := 0
	for handle, f := range m.stuck {
		// The order is random, so one that stays does not hold up the others.
		if tries++; tries > maxStuckPerTick || !m.removeFilter(handle, f) {
			break
		}
	}
	if !slices.Equal(local, m.local) {
		m.Retain(active, local)
	}

	rates := map[string]float64{}
	if !first && elapsed > 0 {
		for id, n := range xdp {
			if last, ok := m.seen[id]; ok && n >= last {
				rates[id] = float64(n-last) / elapsed
			}
		}
		for id, e := range m.entries {
			rates[id] += float64(e.pending) / elapsed
		}
	}
	for _, e := range m.entries {
		e.pending = 0
	}
	m.seen = maps.Clone(xdp)

	m.releaseQuiet(rates)
	var skipped map[string]int
	if m.card != nil && !m.Hold && len(m.stuck) == 0 {
		skipped = m.moveIn(active, rates)
	}
	m.publish(skipped)
}

// takeCheck closes the card if Check found it empty. That it could not look may
// pass, as in apply.
func (m *Manager) takeCheck(err error) {
	m.checked = m.now
	switch {
	case err == nil:
		m.badReads = 0
	case errors.Is(err, errLost):
		m.fail("open", err, "The network card does not work as before; XDP drops for all rules")
		m.closeCard()
	default:
		m.fail("read", err, "Cannot look at the filters in the network card")
		if m.badReads++; m.badReads >= maxBadReads {
			m.closeCard()
		}
	}
}

// apply adds up what the card dropped since the last read. Rules whose filters
// are not all in the card are released.
func (m *Manager) apply(now map[uint32]Sample, err error) {
	m.changes++
	if errors.Is(err, errPutBack) {
		m.fail("install", err, "The network card switches its root table when rules come and go. Trying again every second")
		err = nil
	}
	if err != nil {
		m.fail("read", err, "Cannot read the network card's drop counters")
		// Drops that nobody can see look like the end of an attack. A single
		// failure loses nothing, as the totals are read again.
		if m.badReads++; m.badReads >= maxBadReads {
			m.closeCard()
		}
		return
	}
	m.badReads = 0

	known, read := map[uint32]bool{}, m.cfg.Now()
	var lost []string
	m.mu.Lock()
	for id, e := range m.entries {
		missing := false
		counts := m.counts[id]
		if counts == nil {
			counts = &ledger{}
			m.counts[id] = counts
		}
		var dest *destination
		if m.cfg.Destinations && e.rule.Dst.IsSingleIP() {
			if dest = m.dests[e.rule.Dst.Addr()]; dest == nil {
				dest = &destination{}
				m.dests[e.rule.Dst.Addr()] = dest
			}
		}
		for handle, f := range e.filters {
			known[handle] = true
			total, ok := now[handle]
			missing = missing || !ok
			if !ok {
				continue
			}
			from, to, n := f.since(total, read)
			e.pending += n.Packets
			counts.add(from, to, n)
			m.totals[family(e.rule.Dst)].add(from, to, n)
			if dest != nil {
				dest.add(from, to, n)
			}
		}
		if missing {
			lost = append(lost, id)
		}
	}
	for handle, f := range m.stuck {
		known[handle] = true
		if total, ok := now[handle]; ok {
			from, to, n := f.since(total, read)
			m.totals[family(f.match.Dst)].add(from, to, n)
		}
	}
	// Otherwise they grow for as long as nobody reads the counts.
	old := read.Add(-m.cfg.Delay)
	for _, l := range m.counts {
		l.at(old)
	}
	for i := range m.totals {
		m.totals[i].at(old)
	}
	m.mu.Unlock()

	// Ours, but forgotten: an install that failed only half.
	for handle := range now {
		if !known[handle] {
			m.stuck[handle] = &filter{}
		}
	}
	for _, id := range lost {
		m.retry[id] = m.now.Add(retryAfter)
	}
	if len(lost) > 0 {
		m.fail("read", fmt.Errorf("%d rules, one is %q", len(lost), lost[0]), "The network card lost filters or does not count them; XDP drops for these rules")
	}
	m.remove(lost, "the card lost their filters")
	if len(lost) > 0 {
		m.takeCheck(m.card.Check()) // if all is gone, start over
	}
}

// since returns what came on top of the last total, and when.
func (f *filter) since(total Sample, now time.Time) (from, to time.Time, n Counts) {
	last := f.last.Counts
	if total.Packets < last.Packets || total.FrameBytes < last.FrameBytes {
		last = Counts{} // the card started over
	}
	from = f.last.At
	n = Counts{total.Packets - last.Packets, total.FrameBytes - last.FrameBytes}
	if n == (Counts{}) {
		f.last.Counts = total.Counts // may have started over
		// The driver asked not long ago and found nothing. What comes next is
		// not older than that.
		if t := now.Add(-maxDriverPeriod); t.After(from) {
			f.last.At = t
		}
		return from, from, n
	}
	if total.At.Before(from) {
		total.At = from
	}
	f.last = total
	return from, total.At, n
}

func family(dst netip.Prefix) int {
	if dst.Addr().Is6() {
		return 1
	}
	return 0
}

func (m *Manager) releaseQuiet(rates map[string]float64) {
	if m.cfg.MinPPS == 0 {
		return
	}
	var quiet []string
	for id, e := range m.entries {
		switch {
		case rates[id] >= float64(m.cfg.MinPPS)/2:
			e.quiet = time.Time{}
		case e.quiet.IsZero():
			e.quiet = m.now
		case m.now.Sub(e.quiet) >= releaseAfter:
			quiet = append(quiet, id)
		}
	}
	m.release(quiet, "they drop little")
}

// whyUnfit returns why a rule cannot be in the card, or "".
func (m *Manager) whyUnfit(r *scrubrules.Rule, active []*scrubrules.Rule) string {
	reason, ok := m.unfit[r.ID]
	if ok {
		return reason
	}
	_, err := Translate(r)
	if err == nil {
		err = Eligible(r, active, m.local)
	}
	switch {
	case errors.Is(err, ErrOverlap):
		reason = SkipOverlap
	case errors.Is(err, ErrLocal):
		reason = SkipLocal
	case err != nil:
		reason = SkipCondition
	}
	m.unfit[r.ID] = reason
	return reason
}

// moveIn installs the rules that drop enough, busiest first, and returns why
// others stay out, or nil if it has not compared all of them yet.
func (m *Manager) moveIn(active []*scrubrules.Rule, rates map[string]float64) map[string]int {
	var busy []*scrubrules.Rule
	for _, r := range active {
		if r.Body.Action == ebpf.RuleActionDrop && m.entries[r.ID] == nil && rates[r.ID] >= float64(m.cfg.MinPPS) {
			busy = append(busy, r)
		}
	}
	slices.SortFunc(busy, func(a, b *scrubrules.Rule) int {
		// Refused rules last, or enough of them would take every turn.
		return cmp.Or(m.retry[a.ID].Compare(m.retry[b.ID]), cmp.Compare(rates[b.ID], rates[a.ID]), cmp.Compare(a.Priority, b.Priority), cmp.Compare(a.ID, b.ID))
	})
	skipped := map[string]int{}
	tried, compared, stop := 0, 0, false
	for _, r := range busy {
		if _, known := m.unfit[r.ID]; !known {
			if compared++; compared > maxComparedPerTick {
				return nil
			}
		}
		if reason := m.whyUnfit(r, active); reason != "" {
			skipped[reason]++
			continue
		}
		matches, err := Translate(r)
		if err != nil {
			continue // whyUnfit has checked it
		}
		// A filter can only be there already if it could not be removed: rules
		// with a common filter overlap.
		retry, refused := m.retry[r.ID]
		if refused && (stop || m.now.Before(retry)) || slices.ContainsFunc(matches, func(f Match) bool { return m.matches[f] }) {
			skipped[SkipRefused]++
			continue
		}
		if len(m.matches)+len(matches) > MaxFilters {
			skipped[SkipCapacity]++
			continue
		}
		if stop || tried+len(matches) > maxPerTick {
			stop = true
			skipped[SkipWaiting]++
			continue
		}
		tried += len(matches)
		// Before the first rule: without the filter of Open, mlx5 switches its root
		// table for it, and again for each replacement.
		if len(m.entries) == 0 && errors.Is(m.card.Check(), errLost) {
			m.takeCheck(errLost)
			m.nextOpen = m.now
			if m.open(); m.card == nil {
				return skipped
			}
		}
		if err := m.install(r, matches); err != nil {
			m.fail("install", fmt.Errorf("rule %q: %w", r.ID, err), "The network card did not take a rule; XDP keeps dropping for it")
			m.retry[r.ID] = m.now.Add(retryAfter)
			skipped[SkipRefused]++
			// With rules in the card, their counters tell whether it works.
			if len(m.entries) == 0 {
				m.takeCheck(m.card.Check())
			}
			stop = true
			continue
		}
		delete(m.retry, r.ID)
		m.cfg.Logger.WithFields(logrus.Fields{"rule": r.ID, "filters": len(matches), "pps": uint64(rates[r.ID])}).
			Info("Dropping a rule's packets in the network card")
	}
	return skipped
}

func (m *Manager) install(r *scrubrules.Rule, matches []Match) error {
	m.changes++
	e := &entry{rule: *r, filters: map[uint32]*filter{}}
	for _, match := range matches {
		handle, f := m.nextHandle(), &filter{match: match, last: Sample{At: m.cfg.Now()}}
		m.matches[match] = true
		// Also if it fails: the kernel may have it and only the answer got lost.
		e.filters[handle] = f
		if err := m.card.Install(handle, match); err != nil {
			m.removeFilters(e)
			return err
		}
	}
	m.entries[r.ID] = e
	return nil
}

// nextHandle returns a handle from 1 to anchorHandle-1 that was not used lately.
func (m *Manager) nextHandle() uint32 {
	if m.handle++; m.handle >= anchorHandle {
		m.handle = 1
	}
	return m.handle
}

// release takes rules out of the card, after a last look at their counters.
func (m *Manager) release(ids []string, why string) {
	if len(ids) == 0 || m.card == nil {
		return
	}
	m.apply(m.card.Read())
	m.remove(ids, why)
}

func (m *Manager) remove(ids []string, why string) {
	n := 0
	for _, id := range ids {
		if e := m.entries[id]; e != nil {
			delete(m.entries, id)
			m.removeFilters(e)
			n++
		}
	}
	if n > 0 {
		m.cfg.Logger.WithFields(logrus.Fields{"rules": n, "example": ids[0], "reason": why}).
			Info("Took rules out of the network card")
	}
}

func (m *Manager) removeFilters(e *entry) {
	for handle, f := range e.filters {
		m.removeFilter(handle, f)
	}
}

// removeFilter reports whether the filter is gone.
func (m *Manager) removeFilter(handle uint32, f *filter) bool {
	m.changes++
	if err := m.card.Remove(handle); err != nil {
		m.stuck[handle] = f
		m.fail("remove", err, "Cannot remove a filter from the network card: it still drops. Trying again every second")
		return false
	}
	delete(m.stuck, handle)
	delete(m.matches, f.match)
	return true
}

func (m *Manager) publish(skipped map[string]int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.status.Up = m.card != nil
	m.status.Rules = len(m.entries)
	m.status.Filters = len(m.stuck)
	for _, e := range m.entries {
		m.status.Filters += len(e.filters)
	}
	m.status.Stuck = len(m.stuck) + m.leftover
	if skipped != nil {
		m.status.Skipped = skipped
	}
}

// Counts returns what the card dropped by rule since Forget, as of Delay ago.
func (m *Manager) Counts() map[string]Counts {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.cfg.Now().Add(-m.cfg.Delay)
	out := make(map[string]Counts, len(m.counts))
	for id, l := range m.counts {
		out[id] = l.at(t)
	}
	return out
}

// Final returns all that the card reported for a rule, for its last count.
func (m *Manager) Final(id string) Counts {
	m.mu.Lock()
	defer m.mu.Unlock()
	if l := m.counts[id]; l != nil {
		return l.all()
	}
	return Counts{}
}

// Totals returns all the card dropped, by family (IPv4, IPv6), as of Delay ago.
func (m *Manager) Totals() [2]Counts {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.cfg.Now().Add(-m.cfg.Delay)
	return [2]Counts{m.totals[0].at(t), m.totals[1].at(t)}
}

// TakeDestinations returns the packets dropped since its last call by rules for
// a single address. The card does not say which address of a prefix a packet
// went to.
func (m *Manager) TakeDestinations() map[netip.Addr]uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.cfg.Now().Add(-m.cfg.Delay)
	out := map[netip.Addr]uint64{}
	for addr, d := range m.dests {
		if n := d.at(t).Packets; n > d.taken {
			out[addr] = n - d.taken
			d.taken = n
		}
		if len(d.lumps) == 0 {
			delete(m.dests, addr) // all taken
		}
	}
	return out
}

func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := m.status
	out.Skipped, out.Errors = maps.Clone(out.Skipped), maps.Clone(out.Errors)
	return out
}

// Close takes everything out of the card.
func (m *Manager) Close() error {
	if m.card == nil && m.leftover > 0 {
		m.nextOpen = time.Time{} // a last try to remove them
		m.open()
	}
	if m.card == nil {
		if m.leftover > 0 {
			return fmt.Errorf("%d filters are still in the network card", m.leftover)
		}
		return nil
	}
	m.release(slices.Collect(maps.Keys(m.entries)), "the collector stops")
	if m.card != nil {
		for handle, f := range m.stuck {
			m.removeFilter(handle, f)
		}
		m.closeCard()
	}
	m.publish(nil)
	if m.leftover > 0 {
		return fmt.Errorf("%d filters are still in the network card", m.leftover)
	}
	return nil
}
