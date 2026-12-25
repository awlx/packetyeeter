package analyzer

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"path/filepath"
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
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	settingsStateFile     = "scrub-settings.json"
	maxSettingsStateBytes = 4 << 20

	// A status holds two sets of settings with up to 4096 prefixes each.
	// The analyzer keeps one per collector stream, which may be
	// unauthenticated, so larger ones are dropped.
	maxScrubStatusBytes = 512 << 10
	// One error per setting; leaves room for new ones.
	maxScrubStatusErrors = 32
)

// settingsStore holds the overrides of the scrub collectors' built-in
// filters. The stored message is never modified, only replaced.
type settingsStore struct {
	mu  sync.Mutex
	cur *apiv1.ScrubSettings
}

func (s *settingsStore) get() *apiv1.ScrubSettings {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur == nil {
		s.cur = &apiv1.ScrubSettings{}
	}
	return s.cur
}

func (s *settingsStore) update(set *apiv1.ScrubSettings, unset []string) (*apiv1.ScrubSettings, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next, err := scrubrules.UpdateSettings(s.cur, set, unset)
	if err != nil {
		return nil, err
	}
	s.cur = next
	return next, nil
}

type scrubStatusReport struct {
	status *apiv1.ScrubStatus
	at     time.Time
}

// handleScrubStatus records what a scrub collector says it is running with.
// It is only shown to API clients, never used for a decision.
func (a *Analyzer) handleScrubStatus(collectorID string, cs *collectorStream, sig *apiv1.Signal) {
	st := sig.GetScrubStatus()
	if st == nil || !cs.isScrub() || !a.Config.EnableRuleAPI {
		return
	}
	if size := proto.Size(st); size > maxScrubStatusBytes {
		logrus.WithFields(logrus.Fields{"collector": collectorID, "bytes": size}).Warn("Dropping oversized scrub status")
		return
	}
	if err := checkScrubStatus(st); err != nil {
		logrus.WithFields(logrus.Fields{"collector": collectorID, "error": err}).Warn("Dropping invalid scrub status")
		return
	}
	prev := cs.status.Swap(&scrubStatusReport{status: st, at: time.Now()})
	log := logrus.WithFields(logrus.Fields{"collector": collectorID, "node": st.GetNode()})
	// Once per change: collectors report at least every minute.
	if errs := st.GetSettingErrors(); len(errs) > 0 && (prev == nil || !slices.Equal(prev.status.GetSettingErrors(), errs)) {
		log.WithField("errors", errs).Warn("Scrub collector could not apply all filter settings")
	}
	if e := st.GetRuleError(); e != "" && (prev == nil || prev.status.GetRuleError() != e) {
		log.WithField("error", e).Warn("Scrub collector rejected the rule set")
	}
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
				return err
			}
		}
		for _, e := range policy {
			if _, err := netip.ParsePrefix(e.GetCidr()); err != nil {
				return err
			}
		}
	}
	return nil
}

// GetScrubSettings returns the overrides and what each scrub collector runs.
func (a *Analyzer) GetScrubSettings(context.Context, *apiv1.GetScrubSettingsRequest) (*apiv1.GetScrubSettingsResponse, error) {
	if err := a.checkRuleAPI(); err != nil {
		return nil, err
	}
	resp := &apiv1.GetScrubSettingsResponse{Overrides: a.settings.get(), Enforcing: a.Enforcing()}
	a.collectorsMu.RLock()
	for id, cs := range a.collectors {
		if !cs.isScrub() {
			continue
		}
		c := &apiv1.ScrubCollector{Id: id}
		if r := cs.status.Load(); r != nil {
			c.Status, c.ReportedAt = r.status, timestamppb.New(r.at)
		}
		resp.Collectors = append(resp.Collectors, c)
	}
	a.collectorsMu.RUnlock()
	slices.SortFunc(resp.Collectors, func(x, y *apiv1.ScrubCollector) int { return strings.Compare(x.GetId(), y.GetId()) })
	return resp, nil
}

// UpdateScrubSettings changes the overrides and sends them to every scrub
// collector.
func (a *Analyzer) UpdateScrubSettings(ctx context.Context, req *apiv1.UpdateScrubSettingsRequest) (*apiv1.UpdateScrubSettingsResponse, error) {
	if err := a.checkRuleAPI(); err != nil {
		return nil, err
	}
	if (req.GetSet() == nil || proto.Size(req.GetSet()) == 0) && len(req.GetClear()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "nothing to change: set and clear are both empty")
	}
	next, err := a.settings.update(req.GetSet(), req.GetClear())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	saveError := a.persistSettings()
	n := a.distribute(ctx, logrus.Fields{"overrides": next.String()}, "Scrub settings updated")
	return &apiv1.UpdateScrubSettingsResponse{Overrides: next, Collectors: n, SaveError: saveError}, nil
}

type persistedSettings struct {
	Version  int             `json:"version"`
	Saved    time.Time       `json:"saved"`
	Settings json.RawMessage `json:"settings"` // protojson ScrubSettings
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
	raw, err := protojson.Marshal(store.get())
	if err != nil {
		return fmt.Errorf("encode settings: %w", err)
	}
	data, err := json.Marshal(persistedSettings{Version: 1, Saved: time.Now().UTC(), Settings: raw})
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
		_, err := store.update(&s, nil)
		return err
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
