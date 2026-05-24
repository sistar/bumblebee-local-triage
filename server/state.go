package server

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"lightbee/audit"
)

// Decision is the triage status assigned to a hit.
type Decision string

const (
	DecisionOpen          Decision = "open"
	DecisionAcknowledged  Decision = "acknowledged"
	DecisionInvestigating Decision = "investigating"
	DecisionDismissed     Decision = "dismissed"
)

var validDecisions = map[Decision]bool{
	DecisionOpen:          true,
	DecisionAcknowledged:  true,
	DecisionInvestigating: true,
	DecisionDismissed:     true,
}

// HitRecord is a deduplicated, triaged view of a catalog hit. Multiple scans
// observing the same (ecosystem, package, version, entry_id) collapse to one
// record whose first_seen / last_seen window grows over time.
type HitRecord struct {
	Key                string    `json:"key"`
	audit.Hit                    // embeds Ecosystem, Name, Version, Path, Catalog, EntryID, Severity, Source, Note
	FirstSeen          time.Time `json:"first_seen"`
	LastSeen           time.Time `json:"last_seen"`
	LastSeenGeneration int64     `json:"last_seen_generation"`
	Present            bool      `json:"present"` // observed in the most recent scan
	Decision           Decision  `json:"decision"`
	DecisionNote       string    `json:"decision_note,omitempty"`
	DecisionAt         time.Time `json:"decision_at,omitempty"`
}

// ScannerStat is one row of the per-scanner summary surfaced to the UI.
type ScannerStat struct {
	Name       string `json:"name"`
	Packages   int64  `json:"packages"`
	Hits       int64  `json:"hits"`
	DurationMS int64  `json:"duration_ms"`
}

// State is the durable server state: dedup'd hits, triage decisions, scan
// metadata. Serialised to a JSON file on every mutation.
type State struct {
	path string
	mu   sync.RWMutex

	ScanGeneration     int64         `json:"scan_generation"`
	LastScanStartedAt  time.Time     `json:"last_scan_started_at,omitempty"`
	LastScanFinishedAt time.Time     `json:"last_scan_finished_at,omitempty"`
	LastScanDurationMS int64         `json:"last_scan_duration_ms,omitempty"`
	LastPackages       int64         `json:"last_packages"`
	LastHits           int64         `json:"last_hits"`
	ScannerStats       []ScannerStat `json:"scanner_stats,omitempty"`

	Hits map[string]*HitRecord `json:"hits"`

	// Per-scan in-progress accumulators (unexported = not persisted).
	scanInProgress  bool
	pendingPackages int64
	pendingHits     int64
	pendingScannerS map[string]*ScannerStat
}

// LoadState reads state.json if it exists, otherwise returns a fresh State.
func LoadState(path string) (*State, error) {
	s := &State{
		path: path,
		Hits: map[string]*HitRecord{},
	}
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, s); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if s.Hits == nil {
		s.Hits = map[string]*HitRecord{}
	}
	// Migrate keys onto records in case state.json was hand-edited.
	for k, h := range s.Hits {
		h.Key = k
	}
	s.path = path
	return s, nil
}

// Save atomically writes state.json: marshal to a sibling .tmp, then rename.
func (s *State) Save() error {
	s.mu.RLock()
	b, err := json.MarshalIndent(s, "", "  ")
	s.mu.RUnlock()
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// HitKey is the dedup key for a hit. Stable across scans.
func HitKey(h audit.Hit) string {
	// Path intentionally excluded — same package@version installed in two
	// directories is still the same exposure.
	return strings.ToLower(h.Ecosystem) + "|" +
		strings.ToLower(h.Name) + "|" +
		h.Version + "|" +
		h.EntryID
}

// --- scan lifecycle ---

// BeginScan marks all hits as not-currently-present and resets per-scan
// accumulators. Returns the new scan generation.
func (s *State) BeginScan() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ScanGeneration++
	s.LastScanStartedAt = time.Now().UTC()
	s.scanInProgress = true
	s.pendingPackages = 0
	s.pendingHits = 0
	s.pendingScannerS = map[string]*ScannerStat{}
	for _, h := range s.Hits {
		h.Present = false
	}
	return s.ScanGeneration
}

// EndScan captures finish time + totals. Caller should Save() afterwards.
func (s *State) EndScan(scannerSummaries map[string]ScannerStat) {
	s.mu.Lock()
	s.LastScanFinishedAt = time.Now().UTC()
	s.LastScanDurationMS = s.LastScanFinishedAt.Sub(s.LastScanStartedAt).Milliseconds()
	s.LastPackages = s.pendingPackages
	s.LastHits = s.pendingHits
	stats := make([]ScannerStat, 0, len(scannerSummaries))
	for _, v := range scannerSummaries {
		stats = append(stats, v)
	}
	sort.Slice(stats, func(i, j int) bool { return stats[i].Name < stats[j].Name })
	s.ScannerStats = stats
	s.scanInProgress = false
	s.mu.Unlock()
}

// --- audit.Sink implementation ---

func (s *State) WritePackage(p audit.Package) error {
	s.mu.Lock()
	s.pendingPackages++
	if s.pendingScannerS != nil {
		st := s.pendingScannerS[p.Ecosystem]
		if st == nil {
			st = &ScannerStat{Name: p.Ecosystem}
			s.pendingScannerS[p.Ecosystem] = st
		}
		st.Packages++
	}
	s.mu.Unlock()
	return nil
}

func (s *State) WriteHit(h audit.Hit) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pendingHits++
	if s.pendingScannerS != nil {
		st := s.pendingScannerS[h.Ecosystem]
		if st == nil {
			st = &ScannerStat{Name: h.Ecosystem}
			s.pendingScannerS[h.Ecosystem] = st
		}
		st.Hits++
	}
	key := HitKey(h)
	now := time.Now().UTC()
	if existing, ok := s.Hits[key]; ok {
		// Preserve triage decision; refresh visible metadata in case the
		// catalog has been updated since the hit was first recorded.
		existing.Hit = h
		existing.LastSeen = now
		existing.LastSeenGeneration = s.ScanGeneration
		existing.Present = true
		return nil
	}
	s.Hits[key] = &HitRecord{
		Key:                key,
		Hit:                h,
		FirstSeen:          now,
		LastSeen:           now,
		LastSeenGeneration: s.ScanGeneration,
		Present:            true,
		Decision:           DecisionOpen,
	}
	return nil
}

// PendingScannerStats returns a copy of the in-flight per-scanner counters,
// merged with finish-time durations populated by the caller.
func (s *State) PendingScannerStats() map[string]ScannerStat {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := map[string]ScannerStat{}
	for k, v := range s.pendingScannerS {
		out[k] = *v
	}
	return out
}

// --- triage ---

// SetTriage updates a hit's decision + note. Returns the updated record.
func (s *State) SetTriage(key string, decision Decision, note string) (*HitRecord, error) {
	if !validDecisions[decision] {
		return nil, fmt.Errorf("invalid decision: %q", decision)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.Hits[key]
	if !ok {
		return nil, fmt.Errorf("no such hit: %s", key)
	}
	rec.Decision = decision
	rec.DecisionNote = note
	rec.DecisionAt = time.Now().UTC()
	out := *rec
	return &out, nil
}

// --- queries ---

// HitFilter is the query for ListHits.
type HitFilter struct {
	Ecosystem    string   // empty = any
	Severities   []string // empty = any
	Decisions    []Decision // empty = any
	IncludeAbsent bool    // include hits not present in the latest scan
	Query        string   // case-insensitive substring against name/catalog/entry_id
}

// ListHits returns a snapshot copy of all hits matching the filter, sorted
// by severity (critical→info) then by name.
func (s *State) ListHits(f HitFilter) []HitRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]HitRecord, 0, len(s.Hits))
	q := strings.ToLower(strings.TrimSpace(f.Query))
	sev := stringSet(f.Severities)
	dec := decisionSet(f.Decisions)
	for _, h := range s.Hits {
		if f.Ecosystem != "" && !strings.EqualFold(f.Ecosystem, h.Ecosystem) {
			continue
		}
		if len(sev) > 0 && !sev[strings.ToLower(h.Severity)] {
			continue
		}
		if len(dec) > 0 && !dec[h.Decision] {
			continue
		}
		if !f.IncludeAbsent && !h.Present {
			continue
		}
		if q != "" {
			hay := strings.ToLower(h.Name + " " + h.Catalog + " " + h.EntryID + " " + h.Note)
			if !strings.Contains(hay, q) {
				continue
			}
		}
		out = append(out, *h)
	}
	sort.Slice(out, func(i, j int) bool {
		si, sj := severityRank(out[i].Severity), severityRank(out[j].Severity)
		if si != sj {
			return si > sj
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// Status is the snapshot served by GET /api/status.
type Status struct {
	Running            bool           `json:"running"`
	ScanGeneration     int64          `json:"scan_generation"`
	LastScanStartedAt  time.Time      `json:"last_scan_started_at,omitempty"`
	LastScanFinishedAt time.Time      `json:"last_scan_finished_at,omitempty"`
	LastScanDurationMS int64          `json:"last_scan_duration_ms"`
	LastPackages       int64          `json:"last_packages"`
	LastHits           int64          `json:"last_hits"`
	IntervalSeconds    int64          `json:"interval_seconds"`
	NextScanAt         time.Time      `json:"next_scan_at,omitempty"`
	ScannerStats       []ScannerStat  `json:"scanner_stats,omitempty"`
	Catalog            CatalogStatus  `json:"catalog"`
	Ecosystems         []string       `json:"ecosystems"`
	HitsByDecision     map[string]int `json:"hits_by_decision"`
}

type CatalogStatus struct {
	Sources []CatalogSource `json:"sources"`
	Entries int             `json:"entries"`
	Updater UpdaterStatus   `json:"updater"`
}

type CatalogSource struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Entries int    `json:"entries"`
}

// BuildStatus returns the public Status snapshot. interval, next, and the
// configured ecosystems come from the scheduler/server.
func (s *State) BuildStatus(intervalSecs int64, next time.Time, running bool, cat CatalogStatus, ecosystems []string) Status {
	s.mu.RLock()
	defer s.mu.RUnlock()
	byDecision := map[string]int{
		string(DecisionOpen):          0,
		string(DecisionAcknowledged):  0,
		string(DecisionInvestigating): 0,
		string(DecisionDismissed):     0,
	}
	for _, h := range s.Hits {
		if !h.Present {
			continue
		}
		byDecision[string(h.Decision)]++
	}
	return Status{
		Running:            running,
		ScanGeneration:     s.ScanGeneration,
		LastScanStartedAt:  s.LastScanStartedAt,
		LastScanFinishedAt: s.LastScanFinishedAt,
		LastScanDurationMS: s.LastScanDurationMS,
		LastPackages:       s.LastPackages,
		LastHits:           s.LastHits,
		IntervalSeconds:    intervalSecs,
		NextScanAt:         next,
		ScannerStats:       append([]ScannerStat(nil), s.ScannerStats...),
		Catalog:            cat,
		Ecosystems:         ecosystems,
		HitsByDecision:     byDecision,
	}
}

// --- helpers ---

func severityRank(s string) int {
	switch strings.ToLower(s) {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	case "info":
		return 1
	}
	return 0
}

func stringSet(in []string) map[string]bool {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]bool, len(in))
	for _, s := range in {
		out[strings.ToLower(s)] = true
	}
	return out
}

func decisionSet(in []Decision) map[Decision]bool {
	if len(in) == 0 {
		return nil
	}
	out := make(map[Decision]bool, len(in))
	for _, d := range in {
		out[d] = true
	}
	return out
}
