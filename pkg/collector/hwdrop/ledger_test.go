package hwdrop

import (
	"math/rand"
	"testing"
	"time"
)

func TestLedger(t *testing.T) {
	t0 := time.Unix(1000, 0)
	at := func(s float64) time.Time { return t0.Add(time.Duration(s * float64(time.Second))) }
	var l ledger
	l.add(at(0), at(1), Counts{100, 6400})
	l.add(at(0), at(1), Counts{100, 6400}) // another filter of the rule
	l.add(at(1), at(3), Counts{11, 1111})
	l.add(at(3), at(3), Counts{1, 64})
	if len(l.lumps) != 3 {
		t.Errorf("%d lumps", len(l.lumps))
	}
	for _, tc := range []struct {
		at   float64
		want Counts
	}{{-1, Counts{}}, {0, Counts{}}, {0.25, Counts{50, 3200}}, {1, Counts{200, 12800}}, {2, Counts{205, 12800 + 505}}, {3, Counts{212, 12800 + 1175}}, {9, Counts{212, 12800 + 1175}}} {
		if got := l.at(at(tc.at)); got != tc.want {
			t.Errorf("at %v: %+v, want %+v", tc.at, got, tc.want)
		}
		if got := l.all(); got != (Counts{212, 12800 + 1175}) {
			t.Errorf("all at %v: %+v", tc.at, got)
		}
	}
	if len(l.lumps) != 0 {
		t.Errorf("%d lumps left", len(l.lumps))
	}
}

// A steady flood, with a driver that asks the card every 1.02 s and a tick every
// second: over 10 s the counts must be right, wherever the 10 s begin.
func TestCountsOverShortTimes(t *testing.T) {
	const pps, step = 1_000_000, 10 * time.Millisecond
	for _, delay := range []time.Duration{0, CountDelay} {
		b := newBench(t, 0, drop("a", "192.0.2.1/32"))
		b.cfg.Delay = delay
		b.tick()
		start := b.now
		total := func(at time.Time) uint64 { return uint64(at.Sub(start).Seconds() * pps) }
		cached := Sample{At: start}
		b.card.sample = func() Sample { return cached }
		nextDriver, nextTick := start.Add(300*time.Millisecond), start.Add(time.Second)
		var seen []Counts
		for b.now.Before(start.Add(60 * time.Second)) {
			b.advance(step)
			if !b.now.Before(nextDriver) {
				n := total(b.now)
				cached, nextDriver = Sample{Counts{n, 64 * n}, b.now}, nextDriver.Add(1020*time.Millisecond)
			}
			if !b.now.Before(nextTick) {
				b.Tick(b.now, b.Reader()(), b.rules, b.local, b.xdp)
				nextTick = nextTick.Add(time.Second)
			}
			n := b.Totals()[0]
			if len(seen) > 0 && (n.Packets < seen[len(seen)-1].Packets || n.IPBytes() < seen[len(seen)-1].IPBytes()) {
				t.Fatalf("counts go back from %+v to %+v", seen[len(seen)-1], n)
			}
			if n.Packets > total(b.now) {
				t.Fatalf("%d counted of %d", n.Packets, total(b.now))
			}
			seen = append(seen, n)
		}
		worst := 0.0
		for range 500 {
			i := 400 + rand.Intn(len(seen)-1400)
			off := float64(seen[i+1000].Packets-seen[i].Packets)/(10*pps) - 1
			worst = max(worst, off, -off)
		}
		t.Logf("delay %v: up to %.2f%% off over 10 s", delay, 100*worst)
		if delay > 0 && worst > 0.002 || delay == 0 && worst < 0.05 {
			t.Errorf("delay %v: %.2f%% off", delay, 100*worst)
		}
	}
}

// After a pause, the first counts belong to the time since the driver last asked.
func TestCountsAfterAPause(t *testing.T) {
	b := newBench(t, 0, drop("a", "192.0.2.1/32"))
	b.cfg.Delay = CountDelay
	for range 100 {
		b.tick()
	}
	b.card.drop("192.0.2.1/32", 1000)
	b.tick()
	if n := b.Counts()["a"].Packets; n != 0 {
		t.Errorf("%d packets of the last second are there at once", n)
	}
	if n := b.Final("a").Packets; n != 1000 {
		t.Errorf("final count %d", n)
	}
	for range 3 {
		b.tick()
	}
	if n := b.Counts()["a"].Packets; n != 1000 {
		t.Errorf("%d packets, want 1000", n)
	}
	sum := uint64(0)
	for _, n := range b.TakeDestinations() {
		sum += n
	}
	if sum != 1000 || len(b.dests) != 0 || len(b.TakeDestinations()) != 0 {
		t.Errorf("destinations: %d packets, %d kept", sum, len(b.dests))
	}
}

func TestCountsThatNobodyReads(t *testing.T) {
	b := newBench(t, 0, drop("a", "192.0.2.1/32"))
	b.cfg.Delay = CountDelay
	b.tick()
	for range 1000 {
		b.card.drop("192.0.2.1/32", 10)
		b.tick()
	}
	if n, m := len(b.counts["a"].lumps), len(b.totals[0].lumps); n > 5 || m > 5 {
		t.Errorf("%d and %d lumps are kept", n, m)
	}
	if n := b.Final("a").Packets; n != 10000 {
		t.Errorf("%d packets, want 10000", n)
	}
}

func TestCardCountsFromZeroAgain(t *testing.T) {
	b := newBench(t, 0, drop("a", "192.0.2.1/32"))
	b.tick()
	n := uint64(0)
	b.card.sample = func() Sample { return Sample{Counts{n, 64 * n}, b.now} }
	for _, n = range []uint64{100, 0, 150, 150, 20} {
		b.tick()
	}
	if got := b.Totals()[0].Packets; got != 270 {
		t.Errorf("%d packets, want 270", got)
	}
}
