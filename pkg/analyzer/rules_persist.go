package analyzer

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	apiv1 "PacketYeeter/api/proto/v1"
	"PacketYeeter/pkg/metrics"

	"github.com/sirupsen/logrus"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

const (
	ruleStateFile = "scrub-rules.json"
	// JSON is larger than the encoded protos the store is capped at; this
	// bounds what a damaged or planted file can make the analyzer read.
	maxRuleStateBytes = 8 * maxRuleSetBytes
)

type persistedRules struct {
	Version int                                   `json:"version"`
	Saved   time.Time                             `json:"saved"`
	Scopes  map[string]map[string]json.RawMessage `json:"scopes"` // scope -> wire id -> protojson Rule
}

// ruleStatePersister writes the desired rules so an analyzer restart does
// not leave scrub collectors without rules until the controller pushes again.
type ruleStatePersister struct {
	path string
	mu   sync.Mutex // serialises writers so the newest snapshot lands last
}

func (s *ruleStore) snapshot() map[string]map[string]*apiv1.Rule {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]map[string]*apiv1.Rule, len(s.scopes))
	for scope, set := range s.scopes {
		c := make(map[string]*apiv1.Rule, len(set))
		for id, r := range set {
			c[id] = proto.Clone(r).(*apiv1.Rule)
		}
		out[scope] = c
	}
	return out
}

// save writes the store's current rules atomically: a crash mid-write leaves
// the previous file intact rather than a truncated one.
func (p *ruleStatePersister) save(store *ruleStore) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	doc := persistedRules{Version: 1, Saved: time.Now().UTC(), Scopes: map[string]map[string]json.RawMessage{}}
	for scope, set := range store.snapshot() {
		if scope == autoTuneScope {
			continue // decided again after a restart
		}
		enc := make(map[string]json.RawMessage, len(set))
		for id, r := range set {
			b, err := protojson.Marshal(r)
			if err != nil {
				return fmt.Errorf("encode rule %s: %w", id, err)
			}
			enc[id] = b
		}
		doc.Scopes[scope] = enc
	}
	data, err := json.Marshal(doc)
	if err != nil {
		return fmt.Errorf("encode rule state: %w", err)
	}

	return writeStateFile(p.path, data)
}

// writeStateFile replaces path atomically with data, readable by the owner
// only.
func writeStateFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create state temp file: %w", err)
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("restrict state file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("write state: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("sync state: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close state: %w", err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("replace state: %w", err)
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync() // best effort: makes the rename itself durable
		d.Close()
	}
	return nil
}

// readStateFile passes the content of path to decode; found is false if there
// is no such file. A file that cannot be read, is too large or that decode
// refuses is moved aside so the next save does not overwrite it.
func readStateFile(path string, maxBytes int64, now time.Time, decode func([]byte) error) (found bool, err error) {
	data, err := readLimited(path, maxBytes)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err == nil {
		err = decode(data)
	}
	if err == nil {
		return true, nil
	}
	aside := fmt.Sprintf("%s.corrupt-%d", path, now.Unix())
	if rerr := os.Rename(path, aside); rerr != nil {
		return false, fmt.Errorf("%w (moving it aside failed: %v)", err, rerr)
	}
	return false, fmt.Errorf("%w; moved to %s", err, aside)
}

func readLimited(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open state file: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read state file: %w", err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxBytes)
	}
	return data, nil
}

// load restores rules into store. Expired or invalid rules are skipped and
// logged; a scope that no longer fits the limits is skipped as a whole.
func (p *ruleStatePersister) load(store *ruleStore, now time.Time) (restored int, err error) {
	var doc persistedRules
	found, err := readStateFile(p.path, maxRuleStateBytes, now, func(data []byte) error {
		if err := json.Unmarshal(data, &doc); err != nil {
			return fmt.Errorf("decode rule state: %w", err)
		}
		if doc.Version != 1 {
			return fmt.Errorf("unsupported rule state version %d", doc.Version)
		}
		return nil
	})
	if err != nil || !found {
		return 0, err
	}

	scopes := make([]string, 0, len(doc.Scopes))
	for scope := range doc.Scopes {
		scopes = append(scopes, scope)
	}
	sort.Strings(scopes)
	for _, scope := range scopes {
		log := logrus.WithField("scope", scope)
		if scope == "" || scope == autoTuneScope || strings.Contains(scope, ruleScopeSep) {
			log.Error("Skipping persisted rules with an invalid scope")
			continue
		}
		set := map[string]*apiv1.Rule{}
		for id, raw := range doc.Scopes[scope] {
			var r apiv1.Rule
			if err := protojson.Unmarshal(raw, &r); err != nil {
				log.WithError(err).WithField("rule", id).Error("Skipping unreadable persisted rule")
				continue
			}
			if r.GetId() != id || !strings.HasPrefix(id, scope+ruleScopeSep) {
				log.WithField("rule", id).Error("Skipping persisted rule whose id does not match its scope")
				continue
			}
			if !now.Before(r.GetExpiresAt().AsTime()) {
				continue
			}
			if err := checkRule(&r, now); err != nil {
				log.WithError(err).WithField("rule", id).Error("Skipping invalid persisted rule")
				continue
			}
			set[id] = &r
		}
		if len(set) == 0 {
			continue
		}
		if err := store.replace(scope, set, now); err != nil {
			log.WithError(err).Error("Skipping persisted scope that no longer fits")
			continue
		}
		restored += len(set)
	}
	return restored, nil
}

// persistRules saves the rule store if persistence is on. The rules are
// already live when this runs, so a failed save is reported, not treated as
// a failed change.
func (a *Analyzer) persistRules() (saveError string) {
	if a.rulePersister == nil {
		return ""
	}
	if err := a.rulePersister.save(&a.rules); err != nil {
		metrics.RuleStateErrors.WithLabelValues("save").Inc()
		logrus.WithError(err).Error("Failed to persist scrub rules; an analyzer restart brings back the last saved ones")
		return err.Error()
	}
	return ""
}

// restoreRules loads persisted rules before collectors connect, so the first
// set each scrub collector receives already contains them.
func (a *Analyzer) restoreRules() {
	if a.Config.RuleStateDir == "" {
		return
	}
	if !a.Config.EnableRuleAPI {
		logrus.Warn("-rule-state-dir has no effect without -enable-rule-api; persisted rules are not loaded")
		return
	}
	a.rulePersister = &ruleStatePersister{path: filepath.Join(a.Config.RuleStateDir, ruleStateFile)}
	n, err := a.rulePersister.load(&a.rules, time.Now())
	if err != nil {
		metrics.RuleStateErrors.WithLabelValues("load").Inc()
		logrus.WithError(err).Error("Failed to restore persisted scrub rules; starting without them")
		return
	}
	logrus.WithFields(logrus.Fields{"rules": n, "path": a.rulePersister.path}).Info("Restored persisted scrub rules")
}
