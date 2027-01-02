package hwdrop

import "time"

// Sample is the totals of a filter and when the driver took them.
type Sample struct {
	Counts
	At time.Time
}

// ledger adds up counts that arrive in lumps. The driver asks the card about once
// a second, and we ask the driver once a second, so a plain sum is between 0 and
// 2 s old, and a rate over 10 s was up to 8% off on a real card. A ledger spreads each lump evenly
// over the time it was counted in and is read some time back, where no more lumps
// arrive. That way its counts are always equally old. They never go back, and
// never include a packet that the card has not reported.
type ledger struct {
	done  Counts // from lumps that lie wholly in the past
	lumps []lump
}

type lump struct {
	from, to time.Time
	Counts
}

// add takes in what was counted after from, up to and including to.
func (l *ledger) add(from, to time.Time, c Counts) {
	if c == (Counts{}) {
		return
	}
	// The driver asks for many filters at once.
	for i := len(l.lumps) - 1; i >= 0 && i >= len(l.lumps)-4; i-- {
		if o := &l.lumps[i]; o.from.Equal(from) && o.to.Equal(to) {
			o.add(c)
			return
		}
	}
	l.lumps = append(l.lumps, lump{from, to, c})
}

// at returns what was counted up to t, which must not go back between calls.
func (l *ledger) at(t time.Time) Counts {
	keep := l.lumps[:0]
	sum := Counts{}
	for _, u := range l.lumps {
		if !t.Before(u.to) {
			l.done.add(u.Counts)
			continue
		}
		keep = append(keep, u)
		if !t.After(u.from) {
			continue
		}
		part := float64(t.Sub(u.from)) / float64(u.to.Sub(u.from))
		// Bytes follow from whole packets, so that the length without the Ethernet
		// header does not go back either.
		if p := uint64(part * float64(u.Packets)); p > 0 {
			sum.add(Counts{p, uint64(float64(p) * (float64(u.FrameBytes) / float64(u.Packets)))})
		}
	}
	l.lumps = keep
	sum.add(l.done)
	return sum
}

// all returns everything that was reported.
func (l *ledger) all() Counts {
	sum := l.done
	for _, u := range l.lumps {
		sum.add(u.Counts)
	}
	return sum
}
