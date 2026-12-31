package analyzer

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	apiv1 "PacketYeeter/api/proto/v1"
	"PacketYeeter/pkg/collector/ebpf"

	"github.com/sirupsen/logrus"
	"google.golang.org/protobuf/proto"
)

// maxRuleCounters is how many rules a collector can hold.
const maxRuleCounters = 2 * ebpf.RulesMax

// handleRuleCounters passes a scrub collector's rule counters to WatchDecisions
// and keeps them for ListRules. Like fingerprints, they never reach scoring.
func (a *Analyzer) handleRuleCounters(collectorID string, cs *collectorStream, sig *apiv1.Signal) {
	c := sig.GetRuleCounters()
	if c == nil || !a.receivesRules(cs) {
		return
	}
	err := checkRuleCounters(c)
	if err == nil {
		discardUnknown(c)
		// Set by the client, so not to be trusted.
		c.CollectorId, c.Node = collectorID, cs.node
		if a.watch != nil {
			a.watch.publish(watchKindRuleCounters, &apiv1.Decision{Kind: &apiv1.Decision_RuleCounters{RuleCounters: c}})
		}
		if !c.GetRemoved() && a.Config.EnableRuleAPI {
			err = a.storeRuleCounters(cs, c)
		}
	}
	if err != nil && a.statusLog.allow(time.Now()) {
		logrus.WithError(err).WithField("collector", collectorID).Warn("Rule counters of a collector not accepted or not kept")
	}
}

func checkRuleCounters(c *apiv1.ScrubRuleCounters) error {
	if n := len(c.GetRules()); n > maxRuleCounters {
		return fmt.Errorf("counters of %d rules, at most %d", n, maxRuleCounters)
	}
	if err := c.GetCountedAt().CheckValid(); err != nil {
		return fmt.Errorf("counted_at: %w", err)
	}
	seen := make(map[[2]string]bool, len(c.GetRules()))
	for _, r := range c.GetRules() {
		if r.GetScope() == "" || strings.Contains(r.GetScope(), ruleScopeSep) || r.GetRuleId() == "" {
			return errors.New("counters without a rule's scope and id")
		}
		if r.GetDroppedPackets() > r.GetMatchedPackets() || r.GetDroppedBytes() > r.GetMatchedBytes() {
			return errors.New("counters with more dropped than matched")
		}
		if err := r.GetSince().CheckValid(); err != nil {
			return fmt.Errorf("since: %w", err)
		}
		// A rule can be gone twice, with different since.
		key := [2]string{r.GetScope(), r.GetRuleId()}
		if seen[key] && !c.GetRemoved() {
			return errors.New("counters with a rule listed twice")
		}
		seen[key] = true
	}
	return nil
}

// discardUnknown removes fields this version does not know. They could make a
// report of any size, and would be passed on.
func discardUnknown(c *apiv1.ScrubRuleCounters) {
	c.ProtoReflect().SetUnknown(nil)
	c.GetCountedAt().ProtoReflect().SetUnknown(nil)
	for _, r := range c.GetRules() {
		r.ProtoReflect().SetUnknown(nil)
		r.GetSince().ProtoReflect().SetUnknown(nil)
	}
}

// storeRuleCounters keeps the counters of rules the analyzer holds, so that a
// collector cannot fill the memory all of them share with made-up rules.
func (a *Analyzer) storeRuleCounters(cs *collectorStream, c *apiv1.ScrubRuleCounters) error {
	ids := make([]string, len(c.GetRules()))
	for i, r := range c.GetRules() {
		ids[i] = r.GetScope() + ruleScopeSep + r.GetRuleId()
	}
	// c is published already, so it must not change any more.
	kept := &apiv1.ScrubRuleCounters{CollectorId: c.CollectorId, Node: c.Node, CountedAt: c.CountedAt, DryRun: c.DryRun}
	for i, held := range a.rules.has(ids) {
		if held {
			kept.Rules = append(kept.Rules, c.Rules[i])
		}
	}
	b, err := proto.Marshal(kept)
	if err != nil {
		return err
	}
	err = a.storeReport(cs, &scrubStatusReport{encoded: b, at: time.Now()},
		func(cs *collectorStream) *atomic.Pointer[scrubStatusReport] { return &cs.ruleCounters })
	if err != nil {
		cs.ruleCounters.Store(nil) // rather none than old ones
		return fmt.Errorf("ListRules will not have them: %w", err)
	}
	return nil
}

// listRuleCounters returns the last counters of each connected scrub collector
// for the rules in sets.
func (a *Analyzer) listRuleCounters(sets []*apiv1.RuleSet) ([]*apiv1.ScrubRuleCounters, error) {
	listed := map[[2]string]bool{}
	for _, rs := range sets {
		for _, r := range rs.GetRules() {
			listed[[2]string{rs.GetScope(), r.GetId()}] = true
		}
	}
	var reports [][]byte
	a.collectorsMu.RLock()
	for _, cs := range a.collectors {
		if r := cs.ruleCounters.Load(); r != nil && a.receivesRules(cs) {
			reports = append(reports, r.encoded)
		}
	}
	a.collectorsMu.RUnlock()
	out := make([]*apiv1.ScrubRuleCounters, 0, len(reports))
	for _, b := range reports {
		c := &apiv1.ScrubRuleCounters{}
		if err := proto.Unmarshal(b, c); err != nil {
			return nil, fmt.Errorf("decode rule counters: %w", err)
		}
		c.Rules = slices.DeleteFunc(c.Rules, func(r *apiv1.RuleCounters) bool {
			return !listed[[2]string{r.GetScope(), r.GetRuleId()}]
		})
		out = append(out, c)
	}
	slices.SortFunc(out, func(x, y *apiv1.ScrubRuleCounters) int {
		return strings.Compare(x.GetCollectorId(), y.GetCollectorId())
	})
	return out, nil
}
