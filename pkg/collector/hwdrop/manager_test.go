package hwdrop

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	apiv1 "PacketYeeter/api/proto/v1"
	"PacketYeeter/pkg/scrubrules"

	"github.com/sirupsen/logrus"
)

type fakeCard struct {
	filters                map[uint32]Match
	stats                  map[uint32]Counts
	failInstall, failRead  error
	failRemove, failCheck  error
	installs, installLimit int
	refuse                 func(Match) bool
	onRemove               func(uint32) error
	// lostAnswer makes Install fail after the filter went in.
	lostAnswer    bool
	now           func() time.Time
	sample        func() Sample // instead of stats
	opened, reads int
	checks        int
	onOpen        func()
}

func (c *fakeCard) Install(h uint32, m Match) error {
	c.installs++
	if c.failInstall != nil || c.installLimit > 0 && len(c.filters) >= c.installLimit {
		return errors.Join(errors.New("no room"), c.failInstall)
	}
	if c.refuse != nil && c.refuse(m) {
		return errors.New("not supported")
	}
	c.filters[h], c.stats[h] = m, Counts{}
	if c.lostAnswer {
		return errors.New("no answer")
	}
	return nil
}

func (c *fakeCard) Check() error {
	c.checks++
	return c.failCheck
}

func (c *fakeCard) Remove(h uint32) error {
	if c.failRemove != nil {
		return c.failRemove
	}
	if c.onRemove != nil {
		if err := c.onRemove(h); err != nil {
			return err
		}
	}
	delete(c.filters, h)
	delete(c.stats, h)
	return nil
}

func (c *fakeCard) Read() (map[uint32]Sample, error) {
	c.reads++
	out := map[uint32]Sample{}
	for h, n := range c.stats {
		out[h] = Sample{n, c.now()}
		if c.sample != nil {
			out[h] = c.sample()
		}
	}
	return out, c.failRead
}

func (c *fakeCard) Close() error { return nil }

// open is what OpenTC does: it removes what an earlier run left.
func (c *fakeCard) open() (Card, error) {
	c.opened++
	if c.onOpen != nil {
		c.onOpen()
	}
	if len(c.filters) > 0 && c.failRemove != nil {
		return nil, &LeftoverError{Handles: slices.Collect(maps.Keys(c.filters)), Err: c.failRemove}
	}
	clear(c.filters)
	clear(c.stats)
	if c.failCheck != nil {
		return nil, &CleanError{c.failCheck}
	}
	return c, nil
}

// drop lets every filter for dst drop n packets of 64 bytes.
func (c *fakeCard) drop(dst string, n uint64) {
	for h, m := range c.filters {
		if m.Dst.String() == dst {
			s := c.stats[h]
			s.add(Counts{n, 64 * n})
			c.stats[h] = s
		}
	}
}

type bench struct {
	*Manager
	card  *fakeCard
	now   time.Time
	clock atomic.Pointer[time.Time] // now, for other goroutines
	rules []*scrubrules.Rule
	xdp   map[string]uint64
	local []netip.Addr
}

func newBench(t *testing.T, minPPS uint64, rules ...*apiv1.Rule) *bench {
	b := &bench{card: &fakeCard{filters: map[uint32]Match{}, stats: map[uint32]Counts{}}, now: time.Now(), xdp: map[string]uint64{}}
	for _, pr := range rules {
		b.rules = append(b.rules, parseRule(t, pr))
		b.xdp[pr.GetId()] = 0
	}
	start := b.now
	b.clock.Store(&start)
	clock := func() time.Time { return *b.clock.Load() }
	b.card.now = clock
	log := logrus.New()
	log.SetOutput(io.Discard)
	b.Manager = NewManager(Config{MinPPS: minPPS, Logger: log, Destinations: true, Open: b.card.open, Now: clock}, b.now)
	b.tick()
	return b
}

func (b *bench) advance(d time.Duration) {
	now := b.now.Add(d)
	b.now = now
	b.clock.Store(&now)
}

func (b *bench) tick() {
	b.advance(time.Second)
	b.Tick(b.now, b.Reader()(), b.rules, b.local, b.xdp)
}

func drop(id, dst string) *apiv1.Rule {
	return &apiv1.Rule{Id: id, DstPrefix: dst, Action: apiv1.RuleAction_RULE_ACTION_DROP}
}

func (b *bench) want(t *testing.T, filters int, what string) {
	t.Helper()
	if n := len(b.card.filters); n != filters {
		t.Fatalf("%s: %d filters in the card, want %d", what, n, filters)
	}
}

func TestBusyRuleMovesAndReturns(t *testing.T) {
	b := newBench(t, 1000, drop("a", "192.0.2.1/32"), drop("b", "192.0.2.2/32"))
	b.xdp["a"], b.xdp["b"] = 999, 999
	b.tick()
	b.want(t, 0, "below the limit")
	b.xdp["a"] += 1000
	b.tick()
	b.want(t, 1, "a at the limit")
	// In the card, XDP sees nothing of it; it stays by what the card drops.
	for range 100 {
		b.card.drop("192.0.2.1/32", 500)
		b.tick()
	}
	b.want(t, 1, "half the limit")
	if got := b.Counts()["a"]; got.Packets != 50000 || got.IPBytes() != 50000*50 {
		t.Fatalf("counts %+v", got)
	}
	for range 30 {
		b.tick()
	}
	b.card.drop("192.0.2.1/32", 600)
	for range 50 {
		b.tick()
	}
	b.want(t, 1, "a pulse")
	for range 12 {
		b.tick()
	}
	b.want(t, 0, "a minute of quiet")
	if got := b.Counts()["a"].Packets; got != 50600 {
		t.Fatalf("lost counts when it left the card: %d", got)
	}
}

func TestZeroMovesEveryRule(t *testing.T) {
	b := newBench(t, 0, drop("a", "192.0.2.1/32"), drop("b", "2001:db8::1/128"))
	b.want(t, 2, "all")
	for range 100 {
		b.tick()
	}
	b.want(t, 2, "quiet rules stay")
	b.card.drop("2001:db8::1/128", 3)
	b.tick()
	if tot := b.Totals(); tot[0].Packets != 0 || tot[1].Packets != 3 {
		t.Fatalf("totals %+v", tot)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	b.want(t, 0, "closed")
}

func TestRetainRunsAheadOfRuleChanges(t *testing.T) {
	b := newBench(t, 0, drop("a", "192.0.2.0/24"), drop("b", "192.0.3.0/24"), drop("c", "192.0.4.0/24"))
	b.want(t, 3, "all")
	b.card.drop("192.0.2.0/24", 7)

	pass := parseRule(t, &apiv1.Rule{Id: "0", DstPrefix: "192.0.2.5/32", Action: apiv1.RuleAction_RULE_ACTION_PASS})
	b.Retain(append(b.rules, pass), nil)
	b.want(t, 2, "a PASS rule before a")
	if got := b.Counts()["a"].Packets; got != 7 {
		t.Fatalf("lost the last count: %d", got)
	}
	b.Retain([]*scrubrules.Rule{b.rules[1], b.rules[2]}, []netip.Addr{netip.MustParseAddr("192.0.3.1")})
	b.want(t, 1, "a new address of the node in b")
	changed := parseRule(t, &apiv1.Rule{Id: "c", DstPrefix: "192.0.4.0/25", Action: apiv1.RuleAction_RULE_ACTION_DROP})
	b.Retain([]*scrubrules.Rule{changed}, nil)
	b.want(t, 0, "c changed")
}

func TestForgetKeepsTheTotals(t *testing.T) {
	b := newBench(t, 0, drop("a", "192.0.2.1/32"), drop("b", "192.0.2.2/32"))
	b.card.drop("192.0.2.1/32", 1)
	b.card.drop("192.0.2.2/32", 1)
	b.rules = b.rules[:1]
	b.Retain(b.rules, nil)
	b.Forget("b")
	if got := b.Counts(); len(got) != 1 || got["a"].Packets != 1 {
		t.Fatalf("counts %v", got)
	}
	if b.Totals()[0].Packets != 2 {
		t.Fatal("totals must not go back")
	}
}

func TestStuckFilters(t *testing.T) {
	b := newBench(t, 0, drop("a", "192.0.2.1/32"))
	b.card.failRemove = errors.New("busy")
	b.Retain(nil, nil)
	b.want(t, 1, "cannot be removed")
	b.card.drop("192.0.2.1/32", 5)
	b.tick() // the same filter cannot go in again meanwhile
	if s := b.Status(); s.Stuck != 1 || s.Rules != 0 || s.Filters != 1 || s.Errors["remove"] == 0 {
		t.Fatalf("status %+v", s)
	}
	if n := b.Totals()[0].Packets; n != 5 {
		t.Errorf("a stuck filter dropped 5, counted %d", n)
	}
	// The card is given up with the filter in it.
	b.card.failRead = errors.New("no")
	for range maxBadReads {
		b.tick()
	}
	if s := b.Status(); s.Up || s.Stuck != 1 {
		t.Fatalf("given up: %+v", s)
	}
	opened := b.card.opened
	b.tick()
	if b.card.opened == opened {
		t.Error("filters that drop without a rule must not wait")
	}
	if err := b.Close(); err == nil {
		t.Error("Close hides that a filter is left")
	}
	b.card.failRemove, b.card.failRead, b.rules = nil, nil, nil
	b.advance(retryAfter)
	b.tick()
	b.want(t, 0, "removed at the next try")
	if s := b.Status(); !s.Up || s.Stuck != 0 {
		t.Fatalf("back: %+v", s)
	}
}

func TestLeftoversAreRetriedEverMoreRarely(t *testing.T) {
	b := newBench(t, 0, drop("a", "192.0.2.1/32"))
	b.card.failRemove, b.card.failRead = errors.New("busy"), errors.New("no")
	for range maxBadReads {
		b.tick()
	}
	b.card.opened = 0
	for range 10 {
		b.tick()
	}
	if b.card.opened != 4 { // after 1, 2, 4 and 8 s
		t.Errorf("opened %d times in 10 s", b.card.opened)
	}
	for range 300 {
		b.tick()
	}
	if b.card.opened < 12 || b.card.opened > 16 {
		t.Errorf("opened %d times in 310 s", b.card.opened)
	}
}

func TestSlowCardIsNotOpenedAtOnceAgain(t *testing.T) {
	b := newBench(t, 0, drop("a", "192.0.2.1/32"))
	b.card.failRemove, b.card.failRead = errors.New("busy"), errors.New("no")
	open := b.cfg.Open
	b.cfg.Open = func() (Card, error) {
		b.advance(time.Minute)
		return open()
	}
	for range maxBadReads + 5 { // one of these opens it, a later one again
		b.tick()
	}
	b.card.opened = 0
	for range 8 {
		b.tick()
	}
	if b.card.opened > 2 {
		t.Errorf("opened %d times in 8 ticks", b.card.opened)
	}
}

func TestCloseTriesLeftoversOnceMore(t *testing.T) {
	b := newBench(t, 0, drop("a", "192.0.2.1/32"))
	b.card.failRemove, b.card.failRead = errors.New("busy"), errors.New("no")
	for range 40 {
		b.tick()
	}
	b.card.failRemove, b.card.failRead = nil, nil
	if err := b.Close(); err != nil || len(b.card.filters) != 0 {
		t.Errorf("error %v, filters %v", err, b.card.filters)
	}
}

func TestInstallFailures(t *testing.T) {
	b := newBench(t, 0)
	b.card.installLimit = 1
	two := drop("a", "192.0.2.1/32")
	two.Protocols = []uint32{6, 17}
	b.rules = []*scrubrules.Rule{parseRule(t, two)}
	b.tick()
	b.want(t, 0, "a rule that fits only in part")
	tries := b.card.installs
	b.tick()
	if s := b.Status(); b.card.installs != tries || s.Skipped[SkipRefused] != 1 || !s.Up {
		t.Fatalf("tried again at once: %+v", s)
	}
	b.card.installLimit = 0
	b.now = b.now.Add(retryAfter)
	b.tick()
	b.want(t, 2, "room again")

	b = newBench(t, 0)
	b.card.lostAnswer = true
	b.rules = []*scrubrules.Rule{parseRule(t, drop("a", "192.0.2.1/32"))}
	b.tick()
	b.want(t, 0, "the kernel had taken it")
	b.card.failRemove = errors.New("busy")
	b.now = b.now.Add(retryAfter)
	b.tick()
	if s := b.Status(); s.Stuck != 1 {
		t.Fatalf("nobody knows of the filter: %+v", s)
	}
}

func TestCardThatTakesNothingIsGivenUp(t *testing.T) {
	b := newBench(t, 0)
	b.card.installLimit, b.card.failInstall, b.card.failCheck = 0, errors.New("off"), errLost
	for i := range 40 {
		b.rules = append(b.rules, parseRule(t, drop(string(rune('A'+i)), netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}), 32).String())))
	}
	b.tick()
	if s := b.Status(); s.Up || b.card.installs != 0 {
		t.Fatalf("%d installs, %+v", b.card.installs, s)
	}
	b.card.failInstall, b.card.failCheck = nil, nil
	b.tick()
	b.want(t, 0, "too early")
	b.now = b.now.Add(retryAfter)
	b.tick()
	b.want(t, 40, "the card is back")

	// Also noticed while no rule is busy.
	b = newBench(t, 1000)
	b.card.failCheck = errLost
	b.now = b.now.Add(retryAfter)
	b.tick()
	b.tick()
	if b.Status().Up {
		t.Error("an idle card that takes nothing is up")
	}
}

// Filters that come and go make mlx5 rebuild its receive steering under load.
func TestIdleCardIsLeftAlone(t *testing.T) {
	b := newBench(t, 0)
	b.rules = []*scrubrules.Rule{parseRule(t, drop("a", "192.0.2.1/32"))}
	b.tick()
	b.want(t, 1, "in")
	b.rules = nil
	b.Retain(nil, nil)
	b.want(t, 0, "out")
	for range 300 {
		b.tick()
	}
	if b.card.installs != 1 || b.card.opened != 1 || b.card.checks < 5 || !b.Status().Up {
		t.Errorf("%d installs, opened %d times, %d checks, %+v", b.card.installs, b.card.opened, b.card.checks, b.Status())
	}
}

// A rule that goes in without the filter of Open would be alone there.
func TestFirstRuleNeedsWhatOpenPutIn(t *testing.T) {
	b := newBench(t, 0)
	b.tick()
	b.card.onOpen = func() { b.card.failCheck = nil }
	b.card.failCheck = errLost
	b.rules = []*scrubrules.Rule{parseRule(t, drop("a", "192.0.2.1/32"))}
	b.tick()
	if b.want(t, 1, "opened again first"); b.card.opened != 2 {
		t.Errorf("opened %d times", b.card.opened)
	}
}

// Not being able to look says nothing about the filters.
func TestFailedCheckIsTriedAgain(t *testing.T) {
	b := newBench(t, 0)
	b.card.failCheck = errors.New("interrupted")
	for b.card.checks < maxBadReads-1 {
		b.tick()
	}
	b.tick()
	if !b.Status().Up {
		t.Fatalf("given up after %d checks", b.card.checks)
	}
	for range 40 {
		b.tick()
	}
	if b.card.checks != maxBadReads || b.Status().Up {
		t.Errorf("%d checks, %+v", b.card.checks, b.Status())
	}
}

func TestCountsAreGoodWithoutTheFilterOfOpen(t *testing.T) {
	b := newBench(t, 0)
	b.rules = []*scrubrules.Rule{parseRule(t, drop("a", "192.0.2.1/32"))}
	b.tick()
	b.card.failRead = fmt.Errorf("%w: full", errPutBack)
	for range 2 * maxBadReads {
		b.card.drop("192.0.2.1/32", 10)
		b.tick()
	}
	b.want(t, 1, "still in")
	if s := b.Status(); s.Errors["install"] == 0 || s.Errors["read"] != 0 || b.Counts()["a"].Packets != 20*maxBadReads {
		t.Errorf("%+v, %v", s, b.Counts())
	}
}

// What Open put in is gone too then, and has to come back before the rules do.
func TestResetCardIsOpenedAgain(t *testing.T) {
	b := newBench(t, 0)
	b.rules = []*scrubrules.Rule{parseRule(t, drop("a", "192.0.2.1/32"))}
	b.tick()
	clear(b.card.stats)
	b.card.failCheck = errLost
	b.tick()
	if b.want(t, 0, "reset"); b.Status().Up {
		t.Error("still up")
	}
	b.card.failCheck = nil
	b.now = b.now.Add(retryAfter)
	b.tick()
	b.want(t, 1, "again")
	if b.card.opened != 2 {
		t.Errorf("opened %d times", b.card.opened)
	}
}

func TestFullCardKeepsItsRules(t *testing.T) {
	b := newBench(t, 0)
	b.card.installLimit = 100
	for i := range 150 {
		a := netip.AddrFrom4([4]byte{198, 18, 0, byte(i)})
		b.rules = append(b.rules, parseRule(t, drop(a.String(), netip.PrefixFrom(a, 32).String())))
	}
	b.tick()
	for range 100 {
		b.tick()
		b.want(t, min(100, len(b.card.filters)), "full")
		if len(b.card.filters) < maxPerTick || !b.Status().Up {
			t.Fatalf("%d filters, %+v", len(b.card.filters), b.Status())
		}
	}
	b.want(t, 100, "full")
	if s := b.Status().Skipped; s[SkipRefused] != 50 {
		t.Errorf("skipped %v, want 50 refused", s)
	}
}

func TestRefusedRulesLeaveTurnsToOthers(t *testing.T) {
	b := newBench(t, 0)
	for i := range 41 { // the last one sorts behind the others
		a := netip.AddrFrom4([4]byte{198, 18, 0, byte(i)})
		b.rules = append(b.rules, parseRule(t, drop(string(rune('A'+i)), netip.PrefixFrom(a, 32).String())))
	}
	good := netip.MustParsePrefix("198.18.0.40/32")
	b.card.refuse = func(m Match) bool { return m.Dst.IsValid() && m.Dst != good }
	for range 60 {
		b.tick()
	}
	b.want(t, 1, "the rule that the card takes")
	if s := b.Status().Skipped; s[SkipRefused] != 40 {
		t.Errorf("skipped %v, want 40 refused", s)
	}
}

// The third failed read may come from taking a quiet rule out.
func TestCardGivenUpWhileReleasing(t *testing.T) {
	b := newBench(t, 1000, drop("a", "192.0.2.1/32"), drop("b", "192.0.2.2/32"))
	b.xdp["a"] = 5000
	b.tick()
	b.want(t, 1, "a")
	for b.now.Sub(b.entries["a"].quiet) < releaseAfter-2*time.Second || b.entries["a"].quiet.IsZero() {
		b.tick()
	}
	b.card.failRead = errors.New("no")
	b.tick()
	b.xdp["b"] = 5000
	b.tick()
	b.tick()
	if b.Status().Up {
		t.Error("still up")
	}
	b.want(t, 0, "given up")
}

func TestLeftoversGoneButCardUnusable(t *testing.T) {
	b := newBench(t, 0, drop("a", "192.0.2.1/32"))
	b.card.failRemove, b.card.failRead = errors.New("busy"), errors.New("no")
	for range maxBadReads {
		b.tick()
	}
	if s := b.Status(); s.Stuck != 1 {
		t.Fatalf("status %+v", s)
	}
	b.card.failRemove, b.card.failCheck = nil, errLost
	b.tick()
	opened := b.card.opened
	b.tick()
	if s := b.Status(); s.Stuck != 0 || b.card.opened != opened {
		t.Errorf("opened %d times more, %+v", b.card.opened-opened, s)
	}
}

func TestLostFilters(t *testing.T) {
	b := newBench(t, 0, drop("a", "192.0.2.1/32"), drop("b", "192.0.2.2/32"))
	b.card.drop("192.0.2.1/32", 9)
	b.tick()
	// After a reset, the kernel still has the filters, but no counts of them.
	clear(b.card.stats)
	b.tick()
	b.want(t, 0, "after a reset")
	if n := b.Counts()["a"].Packets; n != 9 {
		t.Errorf("counts went to %d", n)
	}
	b.now = b.now.Add(retryAfter)
	b.tick()
	b.want(t, 2, "again")
	b.card.drop("192.0.2.1/32", 1)
	b.tick()
	if n := b.Counts()["a"].Packets; n != 10 {
		t.Errorf("counted %d, want 10", n)
	}
}

func TestCardLostWhileARuleGoesIn(t *testing.T) {
	b := newBench(t, 0, drop("a", "192.0.2.1/32"))
	b.rules = []*scrubrules.Rule{parseRule(t, drop("b", "192.0.2.2/32"))}
	b.Retain(nil, nil)
	b.card.refuse = func(Match) bool { b.card.failCheck = errLost; return true }
	b.tick()
	if b.Status().Up {
		t.Error("a card that is lost is still up")
	}
}

func TestIdleCardThatLostItsFilterIsOpenedAtOnce(t *testing.T) {
	b := newBench(t, 0)
	b.card.failCheck = errLost
	b.card.onOpen = func() { b.card.failCheck = nil }
	b.card.opened = 0
	for range 40 {
		if b.tick(); b.card.opened > 0 {
			break
		}
	}
	b.rules = []*scrubrules.Rule{parseRule(t, drop("a", "192.0.2.1/32"))}
	b.tick()
	b.want(t, 1, "the next rule")
}

func TestBadChecksAreCountedInARow(t *testing.T) {
	b := newBench(t, 0)
	check := func(err error) {
		b.card.failCheck = err
		checks := b.card.checks
		for range 40 {
			if b.tick(); b.card.checks > checks {
				return
			}
		}
		t.Fatal("no check")
	}
	no := errors.New("no")
	for _, err := range []error{no, no, nil, no, no} {
		check(err)
	}
	if !b.Status().Up {
		t.Error("given up after two failures in a row")
	}
	if check(no); b.Status().Up {
		t.Error("still up after three")
	}
}

func TestBadReads(t *testing.T) {
	b := newBench(t, 0, drop("a", "192.0.2.1/32"))
	b.card.failRead = errors.New("no")
	b.tick()
	b.tick()
	b.want(t, 1, "two failures")
	b.tick()
	b.want(t, 0, "drops nobody can see")
	b.card.failRead = nil
	b.tick()
	b.want(t, 0, "too early")
	b.now = b.now.Add(retryAfter)
	b.tick()
	b.want(t, 1, "readable again")

	// Rules still leave the card if their last count is lost.
	b.card.failRead = errors.New("no")
	b.Retain(nil, nil)
	b.want(t, 0, "removed without a count")
	b.card.failRead = nil
	b.now = b.now.Add(retryAfter)
	b.tick()
	b.card.failRead = errors.New("no")
	if err := b.Close(); err != nil {
		t.Error(err)
	}
	b.want(t, 0, "closed without a count")
}

// Rule changes read the counters too, which must not make a busy rule look quiet.
func TestRuleChangesKeepRates(t *testing.T) {
	b := newBench(t, 1000, drop("a", "192.0.2.1/32"), drop("b", "192.0.2.2/32"))
	b.xdp["a"] = 5000
	b.tick()
	for i := range 100 {
		b.card.drop("192.0.2.1/32", 5000)
		stale := b.Reader()()
		b.xdp["b"] += 1000
		b.release([]string{"b"}, "test")
		b.now = b.now.Add(time.Second)
		b.Tick(b.now, stale, b.rules, nil, b.xdp)
		if b.entries["a"] == nil {
			t.Fatalf("a left the card after %d s", i)
		}
	}
	if n := b.Counts()["a"].Packets; n != 500000 {
		t.Errorf("counted %d, want 500000", n)
	}
}

func TestHold(t *testing.T) {
	b := newBench(t, 0)
	b.rules = append(b.rules, parseRule(t, drop("a", "192.0.2.1/32")))
	b.Hold = true
	b.tick()
	b.want(t, 0, "held")
	b.Hold = false
	b.tick()
	b.want(t, 1, "released")
}

func TestManyRulesGoInBitByBit(t *testing.T) {
	b := newBench(t, 0)
	for i := range MaxFilters + 10 {
		a := netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)})
		b.rules = append(b.rules, parseRule(t, drop(a.String(), netip.PrefixFrom(a, 32).String())))
	}
	b.tick()
	b.want(t, maxPerTick, "one second")
	for range MaxFilters / maxPerTick {
		b.tick()
	}
	b.want(t, MaxFilters, "full")
	if s := b.Status(); s.Skipped[SkipCapacity] != 10 {
		t.Errorf("status %+v", s)
	}
}

func TestStatusWhileTicking(t *testing.T) {
	b := newBench(t, 0, drop("a", "192.0.2.1/32"), drop("b", "2001:db8::1/128"))
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 200 {
			b.Status()
			b.Totals()
			b.Counts()
			b.TakeDestinations()
		}
	}()
	for i := range 200 {
		b.card.drop("192.0.2.1/32", 1)
		if i%10 == 0 {
			b.Retain(b.rules[:1], nil)
			b.Forget("b")
		}
		b.tick()
	}
	<-done
}

func TestOpenIsRetried(t *testing.T) {
	log := logrus.New()
	log.SetOutput(io.Discard)
	now, tries := time.Now(), 0
	m := NewManager(Config{Logger: log, Open: func() (Card, error) {
		if tries++; tries < 3 {
			return nil, errors.New("no")
		}
		return &fakeCard{filters: map[uint32]Match{}, stats: map[uint32]Counts{}}, nil
	}}, now)
	for i := range 61 {
		m.Tick(now.Add(time.Duration(i)*time.Second), Reading{}, nil, nil, nil)
	}
	if s := m.Status(); tries != 3 || !s.Up || s.Errors["open"] != 2 {
		t.Fatalf("%d tries, %+v", tries, s)
	}
}
