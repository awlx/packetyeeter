package hwdrop

import (
	"errors"
	"fmt"
	"math/rand"
	"net/netip"
	"slices"
	"testing"
	"time"

	apiv1 "PacketYeeter/api/proto/v1"
	"PacketYeeter/pkg/collector/ebpf"
	"PacketYeeter/pkg/scrubrules"
)

// xdpDrops restates scrub_match_rules. over is whether the packet is over the rate
// of each rule, known whether it is of a known connection.
func xdpDrops(rules []*scrubrules.Rule, p packet, over, known bool) bool {
	var first *scrubrules.Rule
	for _, r := range rules {
		switch r.Body.Action {
		case ebpf.RuleActionCountUnestablished:
			continue
		case ebpf.RuleActionDropUnestablished:
			if known || p.later {
				continue
			}
		}
		if xdpMatches(r, p) && (first == nil || before(r, first)) {
			first = r
		}
	}
	if first == nil || first.Body.Action == ebpf.RuleActionPass {
		return false
	}
	return first.Body.Action != ebpf.RuleActionRateLimit || over
}

func randAnyRule(t *testing.T, r *rand.Rand, id string, v6 bool) *scrubrules.Rule {
	pr := randRule(r, id, v6)
	tcp := slices.Equal(pr.Protocols, []uint32{protoTCP})
	rule := parseRule(t, pr)
	if tcp && r.Intn(2) == 0 {
		rule.Body.Action = pick[uint8](r, ebpf.RuleActionDropUnestablished, ebpf.RuleActionCountUnestablished)
	}
	return rule
}

// Every change that lets packets through that a filter goes on dropping has to be
// found, whatever rule the filter is from, and few others.
func TestPassesFindsWhatAFilterOverrules(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	overruled, clear, needless := 0, 0, 0
	for i := range 40000 {
		v6 := i%2 == 1
		var old, next []*scrubrules.Rule
		for n := range r.Intn(4) {
			old = append(old, randAnyRule(t, r, fmt.Sprint(n), v6))
		}
		for _, o := range old { // most rules stay, some with another ID or place
			c := *o
			switch r.Intn(6) {
			case 0:
				continue
			case 1:
				c.ID = "x" + c.ID
			case 2:
				c.Priority = uint32(r.Intn(3))
			}
			next = append(next, &c)
		}
		for n := range r.Intn(3) {
			next = append(next, randAnyRule(t, r, fmt.Sprint("n", n), v6))
		}
		var f Match // unknown, now and then
		if r.Intn(5) > 0 {
			source := parseRule(t, randRule(r, "f", v6))
			if len(old) > 0 && r.Intn(2) == 0 {
				source = old[r.Intn(len(old))]
			}
			matches, err := Translate(source)
			if err != nil {
				continue
			}
			f = matches[r.Intn(len(matches))]
		}
		passes := newChange(old, next).passes(f, nil)
		found := false
		for range 100 {
			p := randPacket(r, v6)
			over, known := r.Intn(2) == 0, r.Intn(2) == 0
			if (!f.Dst.IsValid() || f.matches(p)) && xdpDrops(old, p, over, known) && !xdpDrops(next, p, over, known) {
				if found = true; !passes {
					t.Fatalf("missed that %+v passes now\nfilter %+v\nold %+v\nnext %+v", p, f, old, next)
				}
			}
		}
		switch {
		case found:
			overruled++
		case passes:
			needless++
		default:
			clear++
		}
	}
	t.Logf("%d overruled, %d not, %d refused although no packet was found", overruled, clear, needless)
	if overruled < 1000 || clear < 1000 || needless > clear/4 {
		t.Error("the test hardly tests, or too much is refused")
	}
}

func TestPassesLeavesOtherChangesAlone(t *testing.T) {
	pass := func(id, dst string) *apiv1.Rule {
		return &apiv1.Rule{Id: id, DstPrefix: dst, Action: apiv1.RuleAction_RULE_ACTION_PASS}
	}
	set := func(rules ...*apiv1.Rule) (out []*scrubrules.Rule) {
		for _, r := range rules {
			out = append(out, parseRule(t, r))
		}
		return out
	}
	host := Match{Dst: netip.MustParsePrefix("192.0.2.1/32"), AnyProto: true}
	a, wide := drop("a", "192.0.2.1/32"), drop("w", "192.0.2.0/24")
	count := parseRule(t, pass("0", "192.0.2.0/24"))
	count.Body.Action = ebpf.RuleActionCountUnestablished
	for name, c := range map[string]struct {
		filter    Match
		old, next []*scrubrules.Rule
	}{
		"the first rules":                 {Match{}, nil, set(a, pass("p", "192.0.2.0/24"))},
		"nothing changes":                 {Match{}, set(a, pass("0", "192.0.2.0/24")), set(a, pass("0", "192.0.2.0/24"))},
		"more drops":                      {Match{}, set(a), set(a, wide)},
		"a PASS rule behind":              {Match{}, set(a), set(a, pass("b", "192.0.2.1/32"))},
		"a PASS rule elsewhere":           {host, set(a), set(a, pass("0", "192.0.2.2/32"))},
		"another rule goes":               {host, set(a, drop("b", "192.0.2.2/32")), set(a)},
		"a wider rule takes over":         {host, set(a), set(wide)},
		"the same rule with another name": {Match{}, set(a), set(drop("b", "192.0.2.1/32"))},
		"an address of the node":          {Match{Dst: netip.MustParsePrefix("192.0.2.9/32"), AnyProto: true}, set(wide), nil},
		"a PASS rule for other packets in front": {Match{Dst: netip.MustParsePrefix("192.0.2.0/24"), Proto: protoUDP}, set(a),
			set(drop("b", "192.0.2.1/32"), &apiv1.Rule{Id: "0", DstPrefix: "192.0.2.1/32", Protocols: []uint32{6}, Action: apiv1.RuleAction_RULE_ACTION_PASS})},
		"a TUNE rule":             {Match{}, set(a), append(set(a), &scrubrules.Rule{ID: "0", Dst: netip.MustParsePrefix("192.0.2.0/24")})},
		"a rule that only counts": {Match{}, set(a), append(set(a), count)},
	} {
		if newChange(c.old, c.next).passes(c.filter, []netip.Addr{netip.MustParseAddr("::ffff:192.0.2.9")}) {
			t.Errorf("%s: refused", name)
		}
	}
}

func TestContains(t *testing.T) {
	udp := Match{Dst: netip.MustParsePrefix("192.0.2.0/24"), Proto: protoUDP}
	with := func(f func(*Match)) Match { m := udp; f(&m); return m }
	tcp := func(mask, flags uint8) Match {
		return with(func(m *Match) { m.Proto, m.FlagsMask, m.Flags = protoTCP, mask, flags })
	}
	for name, c := range map[string]struct {
		wide, narrow Match
	}{
		"protocol":    {with(func(m *Match) { m.Proto, m.AnyProto = 0, true }), udp},
		"destination": {udp, with(func(m *Match) { m.Dst = netip.MustParsePrefix("192.0.2.1/32") })},
		"source":      {udp, with(func(m *Match) { m.Src = netip.MustParsePrefix("10.0.0.0/8") })},
		"ports": {with(func(m *Match) { m.DstPort = Masked{1024, 0xfc00} }),
			with(func(m *Match) { m.DstPort = Masked{1025, 0xffff} })},
		"any port":  {udp, with(func(m *Match) { m.SrcPort = Masked{0, 0xffff} })},
		"flags":     {tcp(0x02, 0x02), tcp(0x3f, 0x02)},
		"any flags": {tcp(0, 0), tcp(0x3f, 0)},
		"fragments": {udp, with(func(m *Match) { m.Frag = FragNone })},
	} {
		if !c.wide.contains(c.narrow) || !c.wide.contains(c.wide) || c.narrow.contains(c.wide) {
			t.Errorf("%s: %v %v %v", name, c.wide.contains(c.narrow), c.wide.contains(c.wide), c.narrow.contains(c.wide))
		}
	}
}

func (b *bench) change(next ...*scrubrules.Rule) error {
	b.Retain(next, b.local)
	if err := b.Overruled(b.rules, next); err != nil {
		return err
	}
	b.rules = next
	return nil
}

// Filters that were removed when the card was opened again must not hold up rules,
// even if others are still in.
func TestPartlyRemovedLeftovers(t *testing.T) {
	a, c := drop("a", "192.0.2.1/32"), drop("c", "192.0.2.2/32")
	b := newBench(t, 0, a, c)
	b.want(t, 2, "both")
	b.card.failRemove, b.card.failRead = errors.New("busy"), errors.New("no")
	for range maxBadReads {
		b.tick()
	}
	if len(b.left) != 2 {
		t.Fatalf("left %v", b.left)
	}
	for h, m := range b.card.filters {
		if m.Dst.String() == "192.0.2.1/32" {
			delete(b.card.filters, h)
			delete(b.card.stats, h)
		}
	}
	for range 3 {
		b.tick()
	}
	if s := b.Status(); s.Stuck != 1 {
		t.Fatalf("status %+v", s)
	}
	if err := b.change(b.rules[1]); err != nil {
		t.Errorf("a's filter is gone, still: %v", err)
	}
	if err := b.change(); err == nil {
		t.Error("c's filter is not gone")
	}
}

// A filter of ours that Read finds, but that no rule put in, may match anything.
func TestUnknownFilterHoldsUpPasses(t *testing.T) {
	b := newBench(t, 0, drop("a", "192.0.2.1/32"))
	b.card.failRemove = errors.New("busy")
	b.card.filters[99], b.card.stats[99] = Match{}, Counts{}
	b.tick()
	a, more := b.rules[0], parseRule(t, drop("b", "192.0.2.2/32"))
	if err := b.change(a, more); err != nil {
		t.Errorf("another DROP rule: %v", err)
	}
	if err := b.change(a); err == nil {
		t.Error("b ended, and nobody knows whether the card drops for it")
	}
	b.card.failRemove = nil
	b.tick()
	if err := b.change(a); err != nil {
		t.Errorf("with the filter gone: %v", err)
	}
}

// As long as no Open could list the filters, some of an earlier run may be there.
func TestUnlistedCardHoldsUpPasses(t *testing.T) {
	b := newBench(t, 0)
	open := b.cfg.Open
	for name, c := range map[string]struct {
		err     error
		refused bool
	}{
		"cannot list them":     {errors.New("no answer"), true},
		"none left, no card":   {&CleanError{errors.New("no such driver")}, false},
		"none left, card back": {nil, false},
	} {
		b.cfg.Open = func() (Card, error) {
			if c.err != nil {
				return nil, c.err
			}
			return open()
		}
		b.Manager, b.rules = NewManager(b.cfg, b.now), nil
		if err := b.Close(); (err != nil) != c.refused {
			t.Errorf("%s: closed: %v", name, err)
		}
		b.Manager = NewManager(b.cfg, b.now)
		if err := b.change(parseRule(t, drop("a", "192.0.2.1/32"))); err != nil {
			t.Errorf("%s: the first rule: %v", name, err)
		}
		if err := b.change(); (err != nil) != c.refused {
			t.Errorf("%s: %v", name, err)
		}
		b.advance(MaxHold)
		if err := b.change(); err != nil {
			t.Errorf("%s, %v later: %v", name, MaxHold, err)
		}
		// If it was for a moment only, that is soon known.
		b.Manager = NewManager(b.cfg, b.now)
		b.cfg.Open, b.Manager.cfg.Open = open, open
		b.tick()
		b.tick()
		if up := b.Status().Up; up != (c.err == nil || c.refused) {
			t.Errorf("%s: after 2 s, up is %v", name, up)
		}
	}
}

// One filter that stays must not keep the others in, and a card that hangs must
// not hold up everything for each of them.
func TestStuckFiltersAreTriedTogether(t *testing.T) {
	var rules []*apiv1.Rule
	for i := range 20 {
		rules = append(rules, drop(fmt.Sprint("r", i), fmt.Sprintf("192.0.2.%d/32", i)))
	}
	b := newBench(t, 0, rules...)
	b.card.failRemove = errors.New("busy")
	b.rules = nil
	b.Retain(nil, nil)
	stays := slices.Sorted(func(yield func(uint32) bool) {
		for h := range b.stuck {
			if !yield(h) {
				return
			}
		}
	})[0]
	b.card.onRemove = func(h uint32) error {
		if h == stays {
			return errors.New("busy")
		}
		return nil
	}
	b.card.failRemove = nil
	b.tick()
	b.want(t, 1, "after one tick")

	b = newBench(t, 0, rules...)
	b.card.failRemove = errors.New("busy")
	b.rules = nil
	b.Retain(nil, nil)
	tries := 0
	b.card.onRemove = func(uint32) error {
		tries++
		b.advance(10 * time.Second)
		return errors.New("timeout")
	}
	b.card.failRemove = nil
	b.tick()
	if tries != 1 {
		t.Errorf("waited %d times for a card that hangs", tries)
	}
}

// A card that hangs must not hold up a rule change for each filter either.
func TestHangingCardIsLeftAlone(t *testing.T) {
	b := newBench(t, 0, drop("a", "192.0.2.1/32"), drop("b", "192.0.2.2/32"), drop("c", "192.0.2.3/32"))
	tries := 0
	b.card.onRemove = func(uint32) error {
		tries++
		b.advance(10 * time.Second)
		return errors.New("timeout")
	}
	if err := b.change(); err == nil || tries != 1 || len(b.stuck) != 3 {
		t.Errorf("error %v, waited %d times, %d filters stuck", err, tries, len(b.stuck))
	}
	b.card.onRemove = nil
	b.advance(10 * time.Second)
	b.tick()
	if len(b.stuck) > 0 {
		t.Errorf("%d filters stuck although the card works again", len(b.stuck))
	}
}

// Nobody takes out later what Close leaves.
func TestCloseAfterAHang(t *testing.T) {
	for _, before := range []bool{true, false} {
		b := newBench(t, 0, drop("a", "192.0.2.1/32"), drop("b", "192.0.2.2/32"), drop("c", "192.0.2.3/32"))
		hung := false
		b.card.onRemove = func(uint32) error {
			if hung {
				return nil
			}
			hung = true
			b.advance(2 * time.Second)
			return errors.New("timeout")
		}
		if before {
			b.Retain(nil, nil)
			b.want(t, 3, "hung")
		}
		if err := b.Close(); err != nil {
			t.Errorf("hung before the stop %v: %v", before, err)
		}
		b.want(t, 0, "closed")
	}
}

// The last look at the counters can be the one with which the card is given up.
func TestCloseGivesUpTheCard(t *testing.T) {
	b := newBench(t, 0, drop("a", "192.0.2.1/32"), drop("b", "192.0.2.2/32"))
	b.card.failRead = errors.New("no")
	for range maxBadReads - 1 {
		b.tick()
	}
	hung := false
	b.card.onRemove = func(uint32) error {
		if hung {
			return nil
		}
		hung = true
		b.advance(2 * time.Second)
		return errors.New("timeout")
	}
	b.want(t, 2, "before the stop")
	if err := b.Close(); err != nil || !hung {
		t.Errorf("hung %v, error %v", hung, err)
	}
	b.want(t, 0, "closed")
}

func TestReopenedCardDoesNotHang(t *testing.T) {
	b := newBench(t, 0, drop("a", "192.0.2.1/32"))
	b.card.onRemove = func(uint32) error { b.advance(20 * time.Second); return errors.New("timeout") }
	b.Retain(nil, nil)
	b.card.onRemove, b.card.failRead = nil, errors.New("no")
	for range maxBadReads {
		b.tick()
	}
	b.card.failRead = nil
	b.tick()
	b.tick()
	b.want(t, 1, "the rule is in again")
	if err := b.change(); err != nil {
		t.Error(err)
	}
	b.want(t, 0, "removed")
}

func TestManyFiltersCountAsUnknown(t *testing.T) {
	b := newBench(t, 0)
	b.rules = []*scrubrules.Rule{parseRule(t, drop("a", "192.0.2.1/32"))}
	for i := range maxCompared + 1 {
		if err := b.Overruled(b.rules, nil); err != nil {
			t.Fatalf("%d filters for other addresses: %v", i, err)
		}
		b.left[uint32(i)] = Match{Dst: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, 0, byte(i)}), 32), AnyProto: true}
	}
	if err := b.Overruled(b.rules, nil); err == nil {
		t.Error("more filters than are compared, and not refused")
	}
}

// Each time that the card is fine in between, changes are refused anew.
func TestRefusalsStartOver(t *testing.T) {
	a := drop("a", "192.0.2.1/32")
	b := newBench(t, 0, a)
	rule := b.rules[0]
	for range 2 {
		b.want(t, 1, "the rule")
		b.card.failRemove = errors.New("busy")
		if err := b.change(); err == nil {
			t.Fatal("not refused")
		}
		b.advance(MaxHold)
		if err := b.change(); err != nil {
			t.Fatal(err)
		}
		b.card.failRemove = nil
		b.tick()
		if err := b.change(rule); err != nil {
			t.Fatal(err)
		}
		b.tick()
	}
}

// The filter of Check drops nothing that exists.
func TestFilterOfCheckRefusesNothing(t *testing.T) {
	b := newBench(t, 0)
	b.card.failCheck = &LeftoverError{Handles: []uint32{checkHandle}, Err: errors.New("busy")}
	b.cfg.Open = func() (Card, error) { return nil, errors.New("no answer") }
	b.advance(retryAfter)
	b.tick()
	b.tick()
	again := func(when string) {
		t.Helper()
		if s := b.Status(); s.Stuck != 1 {
			t.Fatalf("%s: %+v", when, s)
		}
		b.rules = []*scrubrules.Rule{parseRule(t, drop("a", "::/0"))}
		if err := b.change(); err != nil {
			t.Errorf("%s: %v", when, err)
		}
	}
	again("left by Check")
	b.cfg.Open = func() (Card, error) { return nil, b.card.failCheck }
	b.Manager = NewManager(b.cfg, b.now)
	again("left by Open")
}

// Rule changes wait for this.
func TestOverruledIsFastEnough(t *testing.T) {
	var old, renamed, passing []*scrubrules.Rule
	for i := range ebpf.RulesMax {
		r := *parseRule(t, drop(fmt.Sprint("a", i), fmt.Sprintf("10.0.%d.%d/32", i/256, i%256)))
		old = append(old, &r)
		c := r
		c.ID, c.Priority = fmt.Sprint("b", i), 7
		renamed = append(renamed, &c)
		if i%2 == 1 {
			p := c
			p.Body.Action, p.Priority = ebpf.RuleActionPass, 1
			passing = append(passing, &p)
		} else {
			passing = append(passing, &c)
		}
	}
	one := []*scrubrules.Rule{parseRule(t, drop("z", "10.0.0.0/8"))}
	for i := range ebpf.RulesMax - 1 {
		p := *parseRule(t, &apiv1.Rule{Id: fmt.Sprint("p", i), DstPrefix: fmt.Sprintf("10.1.%d.%d/32", i/256, i%256), Action: apiv1.RuleAction_RULE_ACTION_PASS})
		one = append(one, &p)
	}
	for i := range 32 { // that cover all filters
		w := parseRule(t, drop(fmt.Sprint("w", i), "10.0.0.0/8"))
		passing[2*i] = w
	}
	for name, next := range map[string][]*scrubrules.Rule{"the same": old, "renamed": renamed, "half PASS": passing, "one for all": one} {
		for _, filters := range []int{maxCompared, MaxFilters} {
			b := newBench(t, 0)
			for i := range filters {
				m := Match{Dst: netip.MustParsePrefix("10.0.0.0/8"), Proto: protoUDP, DstPort: Masked{uint16(i), 0xffff}}
				if i%2 == 1 {
					m = Match{Dst: old[i].Dst, AnyProto: true}
				}
				b.left[uint32(i)] = m
			}
			start := time.Now()
			err := b.Overruled(old, next)
			if took := time.Since(start); took > 20*time.Second { // for slow machines and -race
				t.Errorf("%s, %d filters: %v", name, filters, took)
			} else {
				t.Logf("%s, %d filters: %v, %v", name, filters, took, err)
			}
			if err != nil && name != "half PASS" && name != "one for all" {
				t.Errorf("%s: %v", name, err)
			}
		}
	}
}
