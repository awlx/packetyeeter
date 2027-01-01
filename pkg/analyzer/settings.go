package analyzer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	apiv1 "PacketYeeter/api/proto/v1"
	"PacketYeeter/pkg/metrics"
	"PacketYeeter/pkg/scrubrules"

	"github.com/sirupsen/logrus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	settingsStateFile     = "scrub-settings.json"
	maxSettingsStateBytes = 4 << 20

	// A status holds two sets of settings with up to 4096 prefixes each.
	// Streams may be unauthenticated, so the analyzer drops larger ones and
	// those that would take all of them over maxScrubStatusTotal.
	maxScrubStatusBytes = 512 << 10
	maxScrubStatusTotal = 64 << 20
	// One error per setting; leaves room for new ones.
	maxScrubStatusErrors = 32
	maxScrubStatusText   = 512 // bytes of an error or node name, cut if longer
)

// settingsStore holds the overrides of the scrub collectors' built-in
// filters. The stored message is never modified, only replaced.
type settingsStore struct {
	mu      sync.Mutex
	cur     *apiv1.ScrubSettings
	expires map[string]time.Time // by field name; missing: no expiry
}

// expireLocked drops the overrides that ended by now.
func (s *settingsStore) expireLocked(now time.Time) {
	if s.cur == nil {
		s.cur = &apiv1.ScrubSettings{}
	}
	var over []string
	for name, t := range s.expires {
		if !now.Before(t) {
			over = append(over, name)
		}
	}
	if len(over) == 0 {
		return
	}
	next, err := scrubrules.UpdateSettings(s.cur, nil, over)
	if err != nil { // names are checked on the way in
		logrus.WithError(err).Error("Failed to expire scrub settings")
		return
	}
	s.cur = next
	for _, name := range over {
		delete(s.expires, name)
	}
	slices.Sort(over)
	logrus.WithField("settings", over).Info("Scrub setting overrides expired")
}

func (s *settingsStore) get() *apiv1.ScrubSettings {
	cur, _ := s.snapshot(time.Now())
	return cur
}

func (s *settingsStore) snapshot(now time.Time) (*apiv1.ScrubSettings, map[string]time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked(now)
	return s.cur, maps.Clone(s.expires)
}

// update applies set and unset. The fields in set end at expires, or never if
// it is zero.
func (s *settingsStore) update(set *apiv1.ScrubSettings, unset []string, expires, now time.Time) (*apiv1.ScrubSettings, map[string]time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked(now)
	next, err := scrubrules.UpdateSettings(s.cur, set, unset)
	if err != nil {
		return nil, nil, err
	}
	s.cur = next
	for _, name := range unset {
		delete(s.expires, name)
	}
	set.ProtoReflect().Range(func(fd protoreflect.FieldDescriptor, _ protoreflect.Value) bool {
		if expires.IsZero() {
			delete(s.expires, string(fd.Name()))
			return true
		}
		if s.expires == nil {
			s.expires = map[string]time.Time{}
		}
		s.expires[string(fd.Name())] = expires
		return true
	})
	return next, maps.Clone(s.expires), nil
}

// restore replaces the store's content with a saved one, without what expired
// since. As in UpdateScrubSettings, a setting with broad prefixes needs an
// expiry and must be named in allowBroad.
func (s *settingsStore) restore(cur *apiv1.ScrubSettings, expires map[string]time.Time, allowBroad []string, now time.Time) error {
	cur, err := scrubrules.NormalizeSettings(cur)
	if err != nil {
		return err
	}
	fields := cur.ProtoReflect().Descriptor().Fields()
	for name := range expires {
		if fields.ByName(protoreflect.Name(name)) == nil {
			return fmt.Errorf("expiry of unknown setting %q", name)
		}
	}
	saved := settingsStore{cur: cur, expires: expires}
	saved.expireLocked(now) // not shared yet
	for _, name := range scrubrules.BroadSettings(saved.cur) {
		if _, ok := saved.expires[name]; !ok || !slices.Contains(allowBroad, name) {
			return fmt.Errorf("%s has very short prefixes, which need an expiry and an entry in allow_broad_prefixes", name)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cur, s.expires = saved.cur, saved.expires
	return nil
}

func wireExpiry(m map[string]time.Time) map[string]*timestamppb.Timestamp {
	out := make(map[string]*timestamppb.Timestamp, len(m))
	for name, t := range m {
		out[name] = timestamppb.New(t)
	}
	return out
}

// scrubStatusReport keeps a status, or rule counters, encoded, which takes about
// half the memory.
type scrubStatusReport struct {
	encoded []byte
	at      time.Time
}

// handleScrubStatus records what a scrub collector says it is running with.
// It is only shown to API clients, never used for a decision.
func (a *Analyzer) handleScrubStatus(collectorID string, cs *collectorStream, sig *apiv1.Signal) {
	st := sig.GetScrubStatus()
	if st == nil || !a.receivesRules(cs) || (!a.Config.EnableRuleAPI && a.autoTune == nil) {
		return
	}
	log := logrus.WithField("collector", collectorID)
	report, err := newScrubStatusReport(st)
	if err == nil {
		err = a.storeScrubStatus(cs, report)
	}
	if err != nil {
		if a.statusLog.allow(time.Now()) {
			log.WithError(err).Warn("Dropping scrub status")
		}
		return
	}
	problems := strings.Join(append(slices.Clone(st.GetSettingErrors()), st.GetRuleError()), "\n")
	// Once per change: collectors report at least every minute.
	if problems == cs.statusProblems {
		return
	}
	cs.statusProblems = problems
	if strings.TrimSpace(problems) != "" && a.statusLog.allow(time.Now()) {
		log.WithFields(logrus.Fields{
			"node":           st.GetNode(),
			"setting_errors": st.GetSettingErrors(),
			"rule_error":     st.GetRuleError(),
		}).Warn("Scrub collector could not apply all rules or filter settings")
	}
}

// newScrubStatusReport checks st and cuts long texts.
func newScrubStatusReport(st *apiv1.ScrubStatus) (*scrubStatusReport, error) {
	if size := proto.Size(st); size > maxScrubStatusBytes {
		return nil, fmt.Errorf("%d bytes is too large", size)
	}
	if err := checkScrubStatus(st); err != nil {
		return nil, err
	}
	st.Node = cutText(st.GetNode())
	st.RuleError = cutText(st.GetRuleError())
	for i, e := range st.GetSettingErrors() {
		st.SettingErrors[i] = cutText(e)
	}
	b, err := proto.Marshal(st)
	if err != nil {
		return nil, err
	}
	return &scrubStatusReport{encoded: b, at: time.Now()}, nil
}

func cutText(s string) string {
	if len(s) <= maxScrubStatusText {
		return s
	}
	return strings.ToValidUTF8(s[:maxScrubStatusText], "") + "..."
}

func (a *Analyzer) storeScrubStatus(cs *collectorStream, report *scrubStatusReport) error {
	return a.storeReport(cs, report, func(cs *collectorStream) *atomic.Pointer[scrubStatusReport] { return &cs.status })
}

// storeReport keeps report as the last one of its kind of cs, unless those of
// all streams would then take too much memory.
func (a *Analyzer) storeReport(cs *collectorStream, report *scrubStatusReport, kind func(*collectorStream) *atomic.Pointer[scrubStatusReport]) error {
	a.statusMu.Lock()
	defer a.statusMu.Unlock()
	total := len(report.encoded)
	a.collectorsMu.RLock()
	for _, other := range a.collectors {
		if r := kind(other).Load(); r != nil && other != cs {
			total += len(r.encoded)
		}
	}
	a.collectorsMu.RUnlock()
	if total > maxScrubStatusTotal {
		return errors.New("the reports of all collectors take too much memory")
	}
	kind(cs).Store(report)
	return nil
}

// logBudget limits how often something clients can trigger is logged: 32
// lines at once, then one per second.
type logBudget struct {
	mu   sync.Mutex
	full time.Time // when the whole burst is available again
}

func (b *logBudget) allow(now time.Time) bool {
	const burst = 32 * time.Second
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.full.Before(now) {
		b.full = now
	}
	if b.full.Add(time.Second).Sub(now) > burst {
		return false
	}
	b.full = b.full.Add(time.Second)
	return true
}

// checkScrubStatus bounds the number of entries, since many tiny ones take far
// more memory than their encoding, and requires every prefix to be one.
func checkScrubStatus(st *apiv1.ScrubStatus) error {
	if n := len(st.GetSettingErrors()); n > maxScrubStatusErrors {
		return fmt.Errorf("%d setting errors", n)
	}
	for _, s := range []*apiv1.ScrubSettings{st.GetStartup(), st.GetEffective()} {
		allow, policy := s.GetAllowlist().GetCidrs(), s.GetPolicy().GetEntries()
		if max(len(allow), len(policy)) > 2*scrubrules.MaxPrefixes {
			return fmt.Errorf("%d allowlist and %d policy entries", len(allow), len(policy))
		}
		for _, c := range allow {
			if _, err := netip.ParsePrefix(c); err != nil {
				return errors.New("an allowlist entry is not a prefix") // err quotes it
			}
		}
		for _, e := range policy {
			if _, err := netip.ParsePrefix(e.GetCidr()); err != nil {
				return errors.New("a policy entry is not a prefix")
			}
		}
	}
	return nil
}

// GetScrubSettings returns the overrides and what each scrub collector runs.
func (a *Analyzer) GetScrubSettings(context.Context, *apiv1.GetScrubSettingsRequest) (*apiv1.GetScrubSettingsResponse, error) {
	if err := a.checkRuleAccess(); err != nil {
		return nil, err
	}
	overrides, expires := a.settings.snapshot(time.Now())
	resp := &apiv1.GetScrubSettingsResponse{Overrides: overrides, ExpiresAt: wireExpiry(expires), Enforcing: a.Enforcing()}
	reports := map[*apiv1.ScrubCollector][]byte{}
	a.collectorsMu.RLock()
	for id, cs := range a.collectors {
		if !cs.isScrub() {
			continue
		}
		c := &apiv1.ScrubCollector{Id: id, Trusted: cs.certTrusted, SupportsTuning: cs.tunes.Load()}
		if r := cs.status.Load(); r != nil {
			c.ReportedAt = timestamppb.New(r.at)
			reports[c] = r.encoded
		}
		resp.Collectors = append(resp.Collectors, c)
	}
	a.collectorsMu.RUnlock()
	for c, encoded := range reports {
		c.Status = &apiv1.ScrubStatus{}
		if err := proto.Unmarshal(encoded, c.Status); err != nil {
			return nil, status.Errorf(codes.Internal, "decode status of %s: %v", c.GetId(), err)
		}
	}
	slices.SortFunc(resp.Collectors, func(x, y *apiv1.ScrubCollector) int { return strings.Compare(x.GetId(), y.GetId()) })
	return resp, nil
}

// UpdateScrubSettings changes the overrides and sends them to every scrub
// collector.
func (a *Analyzer) UpdateScrubSettings(ctx context.Context, req *apiv1.UpdateScrubSettingsRequest) (*apiv1.UpdateScrubSettingsResponse, error) {
	if err := a.checkRuleAccess(); err != nil {
		return nil, err
	}
	now := time.Now()
	if err := scrubrules.CheckSettingsUpdate(req, now); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	var until time.Time
	if req.GetExpiresAt() != nil {
		until = req.GetExpiresAt().AsTime()
	}
	next, expires, err := a.settings.update(req.GetSet(), req.GetClear(), until, now)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	saveError := a.persistSettings()
	n, _ := a.distribute(ctx, logrus.Fields{"overrides": next.String(), "expires": expires}, "Scrub settings updated")
	return &apiv1.UpdateScrubSettingsResponse{Overrides: next, ExpiresAt: wireExpiry(expires), Collectors: n, SaveError: saveError}, nil
}

type persistedSettings struct {
	Version  int                  `json:"version"`
	Saved    time.Time            `json:"saved"`
	Settings json.RawMessage      `json:"settings"` // protojson ScrubSettings
	Expires  map[string]time.Time `json:"expires,omitempty"`
	// Settings whose request had allow_broad_prefixes and needed it.
	AllowBroadPrefixes []string `json:"allow_broad_prefixes,omitempty"`
}

// settingsPersister keeps the overrides across analyzer restarts, next to the
// rules but in a file of its own, which older analyzers ignore.
type settingsPersister struct {
	path string
	mu   sync.Mutex // serialises writers so the newest settings land last
}

func (p *settingsPersister) save(store *settingsStore) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	cur, expires := store.snapshot(now)
	raw, err := protojson.Marshal(cur)
	if err != nil {
		return fmt.Errorf("encode settings: %w", err)
	}
	data, err := json.Marshal(persistedSettings{
		Version: 1, Saved: now.UTC(), Settings: raw, Expires: expires,
		// Nothing gets into the store without the flag if it needs it.
		AllowBroadPrefixes: scrubrules.BroadSettings(cur),
	})
	if err != nil {
		return fmt.Errorf("encode settings: %w", err)
	}
	return writeStateFile(p.path, data)
}

func (p *settingsPersister) load(store *settingsStore, now time.Time) error {
	_, err := readStateFile(p.path, maxSettingsStateBytes, now, func(data []byte) error {
		var doc persistedSettings
		if err := json.Unmarshal(data, &doc); err != nil {
			return fmt.Errorf("decode settings: %w", err)
		}
		if doc.Version != 1 {
			return fmt.Errorf("unsupported settings version %d", doc.Version)
		}
		var s apiv1.ScrubSettings
		if err := protojson.Unmarshal(doc.Settings, &s); err != nil {
			return fmt.Errorf("decode settings: %w", err)
		}
		return store.restore(&s, doc.Expires, doc.AllowBroadPrefixes, now)
	})
	return err
}

// persistSettings saves the overrides like persistRules saves the rules.
func (a *Analyzer) persistSettings() (saveError string) {
	if a.settingsPersister == nil {
		return ""
	}
	if err := a.settingsPersister.save(&a.settings); err != nil {
		metrics.RuleStateErrors.WithLabelValues("save").Inc()
		logrus.WithError(err).Error("Failed to persist scrub settings; an analyzer restart brings back the last saved ones")
		return err.Error()
	}
	return ""
}

// restoreSettings runs after restoreRules, which warns if -rule-state-dir is
// set without -enable-rule-api.
func (a *Analyzer) restoreSettings() {
	if a.Config.RuleStateDir == "" || !a.Config.EnableRuleAPI {
		return
	}
	a.settingsPersister = &settingsPersister{path: filepath.Join(a.Config.RuleStateDir, settingsStateFile)}
	if err := a.settingsPersister.load(&a.settings, time.Now()); err != nil {
		metrics.RuleStateErrors.WithLabelValues("load").Inc()
		logrus.WithError(err).Error("Failed to restore persisted scrub settings; collectors use their startup flags")
		return
	}
	logrus.WithField("overrides", a.settings.get().String()).Info("Restored persisted scrub settings")
}
