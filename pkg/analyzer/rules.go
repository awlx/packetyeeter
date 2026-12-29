package analyzer

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	apiv1 "PacketYeeter/api/proto/v1"
	"PacketYeeter/pkg/metrics"
	"PacketYeeter/pkg/scrubrules"

	"github.com/sirupsen/logrus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Rule ids on the wire are "<scope>/<id>", so two controllers can use the
// same id without overwriting each other on a collector.
const ruleScopeSep = "/"

const (
	// A collector rejects a whole delta holding a rule that has expired by
	// its clock, and the analyzer cannot tell, so rules this close to expiry
	// are withdrawn instead of sent.
	ruleExpiryMargin = 5 * time.Second

	// Stays under the collectors' default 4 MiB gRPC receive limit, which a
	// replace delta carrying every scope's rules must fit.
	maxRuleSetBytes = 3 << 20
)

// defaultRuleSyncTimeout bounds how long PushRules waits for collector sends; a
// collector that stops reading must not hang the controller.
const defaultRuleSyncTimeout = 10 * time.Second

// ruleStore holds the desired runtime rules per scope.
type ruleStore struct {
	mu     sync.Mutex
	scopes map[string]map[string]*apiv1.Rule // scope -> wire id -> rule
}

// replace sets one scope's rules after checking that the union of all scopes
// still fits the scrub collectors' limits; an empty set removes the scope.
func (s *ruleStore) replace(scope string, rules map[string]*apiv1.Rule, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.replaceLocked(scope, rules, now)
}

// update adds, replaces and removes single rules of one scope, with the same
// checks as replace. ids are wire ids.
func (s *ruleStore) update(scope string, upsert map[string]*apiv1.Rule, remove []string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := unexpired(s.scopes[scope], now)
	for _, id := range remove {
		if _, ok := next[id]; !ok {
			return fmt.Errorf("%w: %q", errUnknownRule, id)
		}
		delete(next, id)
	}
	maps.Copy(next, upsert)
	return s.replaceLocked(scope, next, now)
}

var errUnknownRule = errors.New("no such rule")

// unexpired returns a copy of set without its expired rules.
func unexpired(set map[string]*apiv1.Rule, now time.Time) map[string]*apiv1.Rule {
	out := make(map[string]*apiv1.Rule, len(set))
	for id, r := range set {
		if now.Before(r.GetExpiresAt().AsTime()) {
			out[id] = r
		}
	}
	return out
}

// list returns copies of the unexpired rules by scope (only one if scope is
// set), with the scope prefix cut from their ids.
func (s *ruleStore) list(scope string, now time.Time) []*apiv1.RuleSet {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*apiv1.RuleSet
	for _, name := range slices.Sorted(maps.Keys(s.scopes)) {
		if scope != "" && name != scope {
			continue
		}
		set := unexpired(s.scopes[name], now)
		if len(set) == 0 {
			continue
		}
		rs := &apiv1.RuleSet{Scope: name}
		for _, id := range slices.Sorted(maps.Keys(set)) {
			r := proto.Clone(set[id]).(*apiv1.Rule)
			r.Id = strings.TrimPrefix(id, name+ruleScopeSep)
			rs.Rules = append(rs.Rules, r)
		}
		out = append(out, rs)
	}
	return out
}

func (s *ruleStore) replaceLocked(scope string, rules map[string]*apiv1.Rule, now time.Time) error {
	parsed := map[string]*scrubrules.Rule{}
	size := 0
	for sc, set := range s.scopes {
		if sc == scope {
			continue
		}
		for id, r := range set {
			if p, err := scrubrules.Parse(r, now); err == nil {
				parsed[id] = p
				size += proto.Size(r)
			}
		}
	}
	for id, r := range rules {
		p, err := scrubrules.Parse(r, now)
		if err != nil {
			return err
		}
		parsed[id] = p
		size += proto.Size(r)
	}
	if err := scrubrules.CheckCapacity(parsed); err != nil {
		return fmt.Errorf("rule set does not fit alongside the other scopes: %w", err)
	}
	if size > maxRuleSetBytes {
		return fmt.Errorf("rule set does not fit alongside the other scopes: %d bytes encoded, at most %d", size, maxRuleSetBytes)
	}

	if len(rules) == 0 {
		delete(s.scopes, scope)
		metrics.RulesDesired.DeleteLabelValues(scope)
		return nil
	}
	s.scopes[scope] = rules
	metrics.RulesDesired.WithLabelValues(scope).Set(float64(len(rules)))
	return nil
}

// desired returns the rules every scrub collector should hold now. Expired
// rules are dropped from the store, since a collector rejects a delta that
// contains one. When the analyzer is not enforcing (-dry-run or the kill
// switch), only PASS and COUNT rules are sent: they never restrict traffic.
func (s *ruleStore) desired(now time.Time, enforcing bool) map[string]*apiv1.Rule {
	s.mu.Lock()
	defer s.mu.Unlock()

	out := map[string]*apiv1.Rule{}
	for scope, set := range s.scopes {
		for id, r := range set {
			expires := r.GetExpiresAt().AsTime()
			if !now.Before(expires) {
				delete(set, id)
				continue
			}
			if !now.Add(ruleExpiryMargin).Before(expires) {
				continue
			}
			switch r.GetAction() {
			case apiv1.RuleAction_RULE_ACTION_PASS, apiv1.RuleAction_RULE_ACTION_COUNT_UNESTABLISHED:
				out[id] = r
			default:
				if enforcing {
					out[id] = r
				}
			}
		}
		if len(set) == 0 {
			delete(s.scopes, scope)
			metrics.RulesDesired.DeleteLabelValues(scope)
		} else {
			metrics.RulesDesired.WithLabelValues(scope).Set(float64(len(set)))
		}
	}
	return out
}

// PushRules replaces one scope's rules and sends the resulting changes to
// every scrub collector.
func (a *Analyzer) PushRules(ctx context.Context, rs *apiv1.RuleSet) (*apiv1.PushRulesAck, error) {
	if err := a.checkRuleAccess(); err != nil {
		return nil, err
	}
	scope, now := rs.GetScope(), time.Now()
	wire, err := wireRules(scope, rs.GetRules(), now)
	if err != nil {
		return nil, err
	}
	if err := a.rules.replace(scope, wire, now); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	n, conns, _ := a.rulesChanged(ctx, rs.GetRules(), logrus.Fields{"scope": scope, "rules": len(wire)}, "Rule set pushed")
	return &apiv1.PushRulesAck{Collectors: n, ConnectionCollectors: conns}, nil
}

// ListRules returns the rules held for scrub collectors.
func (a *Analyzer) ListRules(_ context.Context, req *apiv1.ListRulesRequest) (*apiv1.ListRulesResponse, error) {
	if err := a.checkRuleAccess(); err != nil {
		return nil, err
	}
	return &apiv1.ListRulesResponse{
		RuleSets:  a.rules.list(req.GetScope(), time.Now()),
		Enforcing: a.Enforcing(),
	}, nil
}

// UpdateRules changes single rules of one scope.
func (a *Analyzer) UpdateRules(ctx context.Context, req *apiv1.UpdateRulesRequest) (*apiv1.UpdateRulesResponse, error) {
	if err := a.checkRuleAccess(); err != nil {
		return nil, err
	}
	scope, now := req.GetScope(), time.Now()
	upsert, err := wireRules(scope, req.GetUpsert(), now)
	if err != nil {
		return nil, err
	}
	if len(upsert) == 0 && len(req.GetRemove()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "nothing to change: upsert and remove are both empty")
	}
	remove := make([]string, 0, len(req.GetRemove()))
	seen := make(map[string]bool, len(req.GetRemove()))
	for _, id := range req.GetRemove() {
		w := scope + ruleScopeSep + id
		if _, both := upsert[w]; both || seen[w] {
			return nil, status.Errorf(codes.InvalidArgument, "rule %q appears twice", id)
		}
		seen[w] = true
		remove = append(remove, w)
	}
	if err := a.rules.update(scope, upsert, remove, now); err != nil {
		if errors.Is(err, errUnknownRule) {
			return nil, status.Error(codes.NotFound, err.Error())
		}
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	n, conns, saveError := a.rulesChanged(ctx, req.GetUpsert(), logrus.Fields{"scope": scope, "upserted": len(upsert), "removed": len(remove)}, "Rules updated")
	return &apiv1.UpdateRulesResponse{Collectors: n, SaveError: saveError, ConnectionCollectors: conns}, nil
}

// checkRuleAccess guards every RPC that reads or changes rules or filter
// settings. They are off unless enabled, and then need named clients, because
// the gRPC listener is unauthenticated without mTLS and rules can drop traffic.
// New rejects a config without them; the interceptor for ControlMethods checks
// the caller's name.
func (a *Analyzer) checkRuleAccess() error {
	if !a.Config.EnableRuleAPI {
		return status.Error(codes.PermissionDenied, "rule API disabled; start the analyzer with -enable-rule-api")
	}
	if len(a.Config.ControlClientNames) == 0 && !a.Config.InsecureRuleAPI {
		return status.Error(codes.PermissionDenied, "this call needs an analyzer with mTLS (-tls-client-ca) and -control-client-names (or, in a lab, -insecure-rule-api)")
	}
	return nil
}

func (a *Analyzer) logRuleAPIAccess() {
	if len(a.Config.ControlClientNames) == 0 {
		logrus.Warn("-insecure-rule-api: any client that can connect may read and change all rules and scrub filter settings")
	} else if a.Config.InsecureRuleAPI {
		logrus.Warn("-insecure-rule-api has no effect with -control-client-names; remove it, or the calls are open to everyone once the names are gone")
	}
	if len(a.Config.ScrubClientNames) == 0 {
		logrus.Warn("Rules and filter settings are sent to any client that announces itself as a scrub collector; restrict them with -scrub-client-names")
	}
}

// receivesRules reports whether cs is sent the rules and settings and may report
// a status: a scrub collector, on -scrub-client-names if that is set.
func (a *Analyzer) receivesRules(cs *collectorStream) bool {
	return cs.isScrub() && (cs.certTrusted || len(a.Config.ScrubClientNames) == 0)
}

// checkRule validates one rule, pushed or restored.
func checkRule(r *apiv1.Rule, now time.Time) error {
	parsed, err := scrubrules.Parse(r, now)
	if err != nil {
		return err
	}
	if parsed.Dst.Addr().Is4In6() {
		return fmt.Errorf("rule %q: dst_prefix %s is an IPv4-mapped IPv6 prefix, which matches no traffic; use the IPv4 form", r.GetId(), r.GetDstPrefix())
	}
	return nil
}

// wireRules validates rules pushed for scope and returns copies keyed by
// their wire id. Errors are gRPC status errors.
func wireRules(scope string, rules []*apiv1.Rule, now time.Time) (map[string]*apiv1.Rule, error) {
	if scope == "" || strings.Contains(scope, ruleScopeSep) {
		return nil, status.Errorf(codes.InvalidArgument, "scope must be non-empty and must not contain %q", ruleScopeSep)
	}
	wire := make(map[string]*apiv1.Rule, len(rules))
	for _, r := range rules {
		if err := checkRule(r, now); err != nil {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
		w := proto.Clone(r).(*apiv1.Rule)
		w.Id = scope + ruleScopeSep + r.GetId()
		if _, dup := wire[w.Id]; dup {
			return nil, status.Errorf(codes.InvalidArgument, "rule %q appears twice", r.GetId())
		}
		wire[w.Id] = w
	}
	return wire, nil
}

// rulesChanged saves, publishes and distributes the rules after an accepted
// change that added or replaced the given ones. It returns how many scrub
// collectors were sent them, how many of those track connections, and why
// saving failed, if it did.
func (a *Analyzer) rulesChanged(ctx context.Context, added []*apiv1.Rule, fields logrus.Fields, msg string) (sent, connections uint32, saveError string) {
	saveError = a.persistRules()
	sent, connections = a.distribute(ctx, fields, msg)
	if connections < sent && slices.ContainsFunc(added, scrubrules.NeedsConnections) {
		logrus.WithFields(fields).WithFields(logrus.Fields{"collectors": sent, "tracking": connections}).
			Warn("UNESTABLISHED rules were left out for scrub collectors that run without -scrub-connections")
	}
	return sent, connections, saveError
}

// distribute publishes the rules and settings to WatchDecisions, once per
// change rather than per collector or resync since the stream reports
// decisions, and sends them to every scrub collector.
func (a *Analyzer) distribute(ctx context.Context, fields logrus.Fields, msg string) (sent, connections uint32) {
	scrub := a.scrubCollectors()
	// Published before the sends, like blocks: a collector whose send fails or
	// takes too long still gets the set later, without another decision. What
	// has no recipient at all is left out: everything without a scrub
	// collector, the UNESTABLISHED rules if none of them tracks connections.
	if len(scrub) > 0 {
		tracking := slices.ContainsFunc(scrub, func(cs *collectorStream) bool { return cs.connections.Load() })
		a.publishCommand(a.ruleSetCommand(tracking))
	}
	n, conns := a.syncRules(ctx, scrub)
	logrus.WithFields(fields).WithFields(logrus.Fields{
		"collectors": n,
		"enforcing":  a.Enforcing(),
	}).Info(msg)
	return uint32(n), uint32(conns)
}

// scrubCollectors returns the connected collectors that announced scrub mode.
func (a *Analyzer) scrubCollectors() []*collectorStream {
	a.collectorsMu.RLock()
	defer a.collectorsMu.RUnlock()
	var scrub []*collectorStream
	for _, cs := range a.collectors {
		if a.receivesRules(cs) {
			scrub = append(scrub, cs)
		}
	}
	return scrub
}

// syncScrubCollectors is syncRules for every connected scrub collector.
func (a *Analyzer) syncScrubCollectors(ctx context.Context) (synced, connections int) {
	return a.syncRules(ctx, a.scrubCollectors())
}

// syncRules brings the given scrub collectors up to date and returns how many
// were, and how many of those track connections, waiting at most the rule sync
// timeout or until ctx ends.
func (a *Analyzer) syncRules(ctx context.Context, scrub []*collectorStream) (synced, connections int) {
	results := make(chan ruleSyncResult, len(scrub))
	for _, cs := range scrub {
		a.requestRuleSync(cs, results)
	}
	limit := a.ruleSyncTimeout
	if limit <= 0 {
		limit = defaultRuleSyncTimeout
	}
	timeout := time.NewTimer(limit)
	defer timeout.Stop()
	for range scrub {
		select {
		case res := <-results:
			if res.err != nil {
				logrus.WithError(res.err).Warn("Failed to send rules to scrub collector")
				continue
			}
			synced++
			if res.connections {
				connections++
			}
		case <-timeout.C:
			logrus.Warn("Timed out sending rules to scrub collectors; the rest are still being sent")
			return synced, connections
		case <-ctx.Done():
			return synced, connections
		}
	}
	return synced, connections
}

// ruleSyncResult is the outcome of sending one collector its rule set.
type ruleSyncResult struct {
	err         error
	connections bool // the set included the UNESTABLISHED rules
}

// requestRuleSync makes sure the collector is sent its complete rule set,
// built after this call, and sends the result to res once; res must have room.
// Collectors do not acknowledge rule changes, so a change that was rejected
// or lost can only be repaired by sending everything again; every push and
// the periodic resync do that. Requests made while a send is running are
// coalesced into one more send, so a collector that stopped reading costs one
// blocked goroutine, not one per request.
func (a *Analyzer) requestRuleSync(cs *collectorStream, res chan<- ruleSyncResult) {
	cs.syncMu.Lock()
	cs.syncWaiters = append(cs.syncWaiters, res)
	start := !cs.syncing
	cs.syncing = true
	cs.syncMu.Unlock()
	if start && !a.goTracked(func() { a.runRuleSyncs(cs) }) {
		cs.syncMu.Lock()
		waiters := cs.syncWaiters
		cs.syncWaiters, cs.syncing = nil, false
		cs.syncMu.Unlock()
		for _, w := range waiters {
			w <- ruleSyncResult{err: errors.New("analyzer shutting down")}
		}
	}
}

func (a *Analyzer) runRuleSyncs(cs *collectorStream) {
	for {
		cs.syncMu.Lock()
		waiters := cs.syncWaiters
		cs.syncWaiters = nil
		if len(waiters) == 0 {
			cs.syncing = false
			cs.syncMu.Unlock()
			return
		}
		cs.syncMu.Unlock()

		connections := cs.connections.Load()
		cmd := a.ruleSetCommand(connections)
		if !a.receivesRules(cs) {
			// An empty set tells it nothing, but puts it on its startup flags
			// and lets its -readyz-analyzer-grace check pass.
			cmd.Rules.Upsert, cmd.Settings = nil, nil
			connections = false
		}
		err := a.sendLocked(cs, cmd)
		if err == nil {
			metrics.RuleDeltasSent.Inc()
		}
		for _, w := range waiters {
			w <- ruleSyncResult{err: err, connections: connections}
		}
	}
}

// ruleSetCommand builds the full replacement rule set, and the filter setting
// overrides, every scrub collector should hold now. Collectors that do not
// track connections would reject the whole set over one UNESTABLISHED rule, so
// theirs leaves those out.
func (a *Analyzer) ruleSetCommand(connections bool) *apiv1.Command {
	enforcing := a.Enforcing()
	want := a.rules.desired(time.Now(), enforcing)
	delta := &apiv1.RuleSetDelta{Replace: true, Upsert: make([]*apiv1.Rule, 0, len(want))}
	for _, r := range want {
		if !connections && scrubrules.NeedsConnections(r) {
			continue
		}
		delta.Upsert = append(delta.Upsert, r)
	}
	slices.SortFunc(delta.Upsert, func(x, y *apiv1.Rule) int { return strings.Compare(x.GetId(), y.GetId()) })
	return &apiv1.Command{
		Id:        fmt.Sprintf("rules-%d", time.Now().UnixNano()),
		Timestamp: timestamppb.Now(),
		Type:      apiv1.CommandType_COMMAND_SET_RULES,
		Rules:     delta,
		Settings:  &apiv1.ScrubSettingsUpdate{Overrides: a.settings.get(), RelaxOnly: !enforcing},
		Source:    "analyzer",
	}
}

// ruleResyncInterval bounds how long a scrub collector can stay out of sync
// after a rule change it rejected or never received.
const ruleResyncInterval = time.Minute

func (a *Analyzer) runRuleResync() {
	defer a.wg.Done()
	ticker := time.NewTicker(ruleResyncInterval)
	defer ticker.Stop()
	for {
		select {
		case <-a.ctx.Done():
			return
		case <-ticker.C:
			a.syncScrubCollectors(a.ctx)
		}
	}
}

// handleRoleSignal records a collector's announced role. It is never scored:
// it says what the collector is, not what it saw.
func (a *Analyzer) handleRoleSignal(collectorID string, cs *collectorStream, sig *apiv1.Signal) {
	role := sig.GetMetadata()["role"]
	cs.connections.Store(sig.GetMetadata()["connections"] == "true")
	prev := cs.setRole(role)
	logrus.WithFields(logrus.Fields{
		"collector": collectorID,
		"role":      role,
		"node":      sig.GetMetadata()["node"],
	}).Info("Collector announced its role")
	if role == "scrub" && !cs.certTrusted && len(a.Config.ScrubClientNames) > 0 && cs.warnedUntrusted.CompareAndSwap(false, true) {
		logrus.WithField("collector", collectorID).Warn("Collector announced scrub mode but its certificate is not on -scrub-client-names; its blocks are not fanned out to other scrub collectors, and it receives none and no rules or filter settings")
	}
	// Only on becoming scrub: repeated announcements must not pile up
	// goroutines behind a send that blocks.
	if role == "scrub" && prev != "scrub" {
		res := make(chan ruleSyncResult, 1)
		a.requestRuleSync(cs, res)
		a.goTracked(func() {
			if r := <-res; r.err != nil {
				logrus.WithError(r.err).WithField("collector", collectorID).Warn("Failed to send rules to scrub collector")
			}
		})
	}
}

func isRoleSignal(sig *apiv1.Signal) bool {
	_, ok := sig.GetMetadata()["role"]
	return ok && sig.GetType() == apiv1.SignalType_SIGNAL_UNKNOWN
}
