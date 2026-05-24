package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lightbee/audit"
	"lightbee/catalog"
	"lightbee/scanner"
)

// Config bundles everything the server needs from main.
type Config struct {
	Addr         string
	Interval     time.Duration
	Catalog      *catalog.Catalog
	CatalogPath  string // raw --catalog argument; used by the updater
	Scanners     []scanner.Scanner
	StatePath    string
	InventoryDst string
	AuditDst     string
	Updater      *Updater // optional; nil = no auto-update
}

// Server owns the HTTP handlers, scheduler, and the in-memory state.
type Server struct {
	cfg   Config
	state *State

	catPtr atomic.Pointer[catalog.Catalog] // hot-swappable via Updater

	scanMu   sync.Mutex // serialises scans (single-flight)
	scanKick chan struct{}
	running  atomicBool
	nextScan atomicTime

	uiFS fs.FS
}

func New(cfg Config, state *State, uiFS fs.FS) *Server {
	s := &Server{
		cfg:      cfg,
		state:    state,
		scanKick: make(chan struct{}, 1),
		uiFS:     uiFS,
	}
	s.catPtr.Store(cfg.Catalog)
	if cfg.Updater != nil {
		// onReload swaps the live catalog atomically; in-flight scans keep
		// the snapshot they started with.
		cfg.Updater.onReload = func(cat *catalog.Catalog) {
			s.catPtr.Store(cat)
			fmt.Printf("catalog updated: %s (%d entries)\n", cat.Name(), cat.Len())
		}
	}
	return s
}

// Catalog returns the current (possibly hot-swapped) catalog.
func (s *Server) Catalog() *catalog.Catalog { return s.catPtr.Load() }

// Run starts the HTTP listener and the scan scheduler. Returns when ctx
// is cancelled or the HTTP server fails fatally.
func (s *Server) Run(ctx context.Context) error {
	mux := http.NewServeMux()
	s.routes(mux)
	srv := &http.Server{
		Addr:              s.cfg.Addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	if s.cfg.Updater != nil {
		// Best-effort pull before the first scan so we start on latest intel.
		s.cfg.Updater.PullNow(ctx)
		go s.cfg.Updater.Run(ctx)
	}

	go s.scheduler(ctx)

	errCh := make(chan error, 1)
	go func() {
		fmt.Printf("lightbee serve: http://%s\n", s.cfg.Addr)
		err := srv.ListenAndServe()
		if !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
	case err := <-errCh:
		return err
	}
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return srv.Shutdown(shutCtx)
}

// --- scheduler ---

func (s *Server) scheduler(ctx context.Context) {
	// Initial scan immediately.
	s.kick()
	ticker := time.NewTicker(s.cfg.Interval)
	defer ticker.Stop()
	for {
		s.nextScan.Set(time.Now().Add(s.cfg.Interval))
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.kick()
		case <-s.scanKick:
			s.runScanOnce(ctx)
			// Reset the ticker so a manual kick doesn't end up double-scanning.
			ticker.Reset(s.cfg.Interval)
		}
	}
}

func (s *Server) kick() {
	// Non-blocking enqueue: if a scan is already pending, drop the extra.
	select {
	case s.scanKick <- struct{}{}:
	default:
	}
}

func (s *Server) runScanOnce(ctx context.Context) {
	if !s.scanMu.TryLock() {
		return
	}
	defer s.scanMu.Unlock()

	s.running.Set(true)
	defer s.running.Set(false)

	gen := s.state.BeginScan()

	// File sinks: open per scan so NDJSON files appended cleanly.
	files, err := audit.Open(s.cfg.InventoryDst, s.cfg.AuditDst)
	if err != nil {
		fmt.Printf("scan %d: open writers: %v\n", gen, err)
		return
	}
	defer files.Close()

	sink := audit.MultiSink{Sinks: []audit.Sink{files, s.state}}

	start := time.Now()
	_, err = scanner.Run(ctx, s.cfg.Scanners, s.Catalog(), sink, true)
	if err != nil {
		fmt.Printf("scan %d: %v\n", gen, err)
	}

	// Finalise scanner stats with the per-scanner durations the runner kept
	// internally are not exposed here, so we fall back to total duration.
	stats := s.state.PendingScannerStats()
	totalMS := time.Since(start).Milliseconds()
	if len(stats) > 0 {
		share := totalMS / int64(len(stats))
		for k, v := range stats {
			v.DurationMS = share
			stats[k] = v
		}
	}
	s.state.EndScan(stats)
	if err := s.state.Save(); err != nil {
		fmt.Printf("scan %d: save state: %v\n", gen, err)
	}
}

// --- routes ---

func (s *Server) routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/status", s.handleStatus)
	mux.HandleFunc("GET /api/hits", s.handleHits)
	mux.HandleFunc("POST /api/triage", s.handleTriage)
	mux.HandleFunc("POST /api/scan", s.handleScanKick)
	mux.Handle("/", http.FileServerFS(s.uiFS))
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	active := s.Catalog()
	cat := CatalogStatus{Entries: active.Len()}
	for _, src := range active.Sources {
		cat.Sources = append(cat.Sources, CatalogSource{Name: src.Name, Path: src.Path, Entries: src.Entries})
	}
	if s.cfg.Updater != nil {
		cat.Updater = s.cfg.Updater.Status()
	}
	ecos := make([]string, 0, len(s.cfg.Scanners))
	for _, sc := range s.cfg.Scanners {
		ecos = append(ecos, sc.Ecosystem())
	}
	st := s.state.BuildStatus(
		int64(s.cfg.Interval.Seconds()),
		s.nextScan.Get(),
		s.running.Get(),
		cat,
		ecos,
	)
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleHits(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	filter := HitFilter{
		Ecosystem:     q.Get("ecosystem"),
		Query:         q.Get("q"),
		IncludeAbsent: q.Get("include_absent") == "1",
	}
	if sev := q.Get("severity"); sev != "" {
		filter.Severities = strings.Split(sev, ",")
	}
	if dec := q.Get("decision"); dec != "" {
		for _, d := range strings.Split(dec, ",") {
			filter.Decisions = append(filter.Decisions, Decision(strings.TrimSpace(d)))
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"hits": s.state.ListHits(filter),
	})
}

type triageReq struct {
	Key      string   `json:"key"`
	Decision Decision `json:"decision"`
	Note     string   `json:"note"`
}

func (s *Server) handleTriage(w http.ResponseWriter, r *http.Request) {
	var req triageReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	rec, err := s.state.SetTriage(req.Key, req.Decision, req.Note)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.state.Save(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handleScanKick(w http.ResponseWriter, r *http.Request) {
	s.kick()
	w.WriteHeader(http.StatusAccepted)
	w.Write([]byte(`{"ok":true}`))
}

// --- helpers ---

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(body)
}

// --- tiny atomic helpers (avoid pulling in sync/atomic generics or extra deps) ---

type atomicBool struct {
	mu sync.RWMutex
	v  bool
}

func (a *atomicBool) Set(v bool) { a.mu.Lock(); a.v = v; a.mu.Unlock() }
func (a *atomicBool) Get() bool  { a.mu.RLock(); defer a.mu.RUnlock(); return a.v }

type atomicTime struct {
	mu sync.RWMutex
	v  time.Time
}

func (a *atomicTime) Set(t time.Time) { a.mu.Lock(); a.v = t; a.mu.Unlock() }
func (a *atomicTime) Get() time.Time  { a.mu.RLock(); defer a.mu.RUnlock(); return a.v }
