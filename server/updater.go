package server

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"lightbee/catalog"
)

// UpdaterStatus is what the UI sees about catalog auto-update health.
type UpdaterStatus struct {
	Enabled         bool      `json:"enabled"`
	RepoPath        string    `json:"repo_path,omitempty"`
	CurrentSHA      string    `json:"current_sha,omitempty"`
	IntervalSeconds int64     `json:"interval_seconds,omitempty"`
	LastAttemptAt   time.Time `json:"last_attempt_at,omitempty"`
	LastSuccessAt   time.Time `json:"last_success_at,omitempty"`
	LastError       string    `json:"last_error,omitempty"`
}

// Updater periodically pulls the upstream git repository containing the
// catalog files and reloads the in-memory catalog when HEAD moves.
type Updater struct {
	catalogPath string
	repoPath    string
	interval    time.Duration
	onReload    func(*catalog.Catalog)

	mu     sync.RWMutex
	status UpdaterStatus
}

// NewUpdater walks up from catalogPath to find a .git directory. If none is
// found, it returns an Updater with Enabled=false and Run() is a no-op.
// The onReload callback is invoked with the freshly-loaded catalog whenever
// HEAD changes (or on the first successful pull).
func NewUpdater(catalogPath string, interval time.Duration, onReload func(*catalog.Catalog)) (*Updater, error) {
	abs, err := filepath.Abs(catalogPath)
	if err != nil {
		return nil, err
	}
	repo, err := findGitRoot(abs)
	if err != nil {
		// Not a git repo: return a disabled updater. Not an error — many
		// users will point --catalog at a non-git location.
		return &Updater{
			catalogPath: abs,
			interval:    interval,
			onReload:    onReload,
			status:      UpdaterStatus{Enabled: false},
		}, nil
	}
	u := &Updater{
		catalogPath: abs,
		repoPath:    repo,
		interval:    interval,
		onReload:    onReload,
		status: UpdaterStatus{
			Enabled:         interval > 0,
			RepoPath:        repo,
			IntervalSeconds: int64(interval.Seconds()),
		},
	}
	if sha, err := u.headSHA(); err == nil {
		u.mu.Lock()
		u.status.CurrentSHA = sha
		u.mu.Unlock()
	}
	return u, nil
}

func (u *Updater) Status() UpdaterStatus {
	u.mu.RLock()
	defer u.mu.RUnlock()
	return u.status
}

// Run blocks until ctx is cancelled, pulling at the configured interval.
// Safe to call when the updater is disabled — it just returns immediately.
func (u *Updater) Run(ctx context.Context) {
	if u.repoPath == "" || u.interval <= 0 {
		return
	}
	t := time.NewTicker(u.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			u.pullOnce(ctx)
		}
	}
}

// PullNow runs a single pull synchronously. Useful at startup to apply
// any pending upstream commits before the first scan.
func (u *Updater) PullNow(ctx context.Context) {
	if u.repoPath == "" {
		return
	}
	u.pullOnce(ctx)
}

func (u *Updater) pullOnce(ctx context.Context) {
	now := time.Now().UTC()
	u.mu.Lock()
	u.status.LastAttemptAt = now
	beforeSHA := u.status.CurrentSHA
	u.mu.Unlock()

	if err := u.gitPull(ctx); err != nil {
		u.mu.Lock()
		u.status.LastError = err.Error()
		u.mu.Unlock()
		return
	}

	afterSHA, err := u.headSHA()
	if err != nil {
		u.mu.Lock()
		u.status.LastError = "rev-parse: " + err.Error()
		u.mu.Unlock()
		return
	}

	u.mu.Lock()
	u.status.CurrentSHA = afterSHA
	u.status.LastSuccessAt = time.Now().UTC()
	u.status.LastError = ""
	u.mu.Unlock()

	if afterSHA != beforeSHA && u.onReload != nil {
		cat, err := catalog.Load(u.catalogPath)
		if err != nil {
			u.mu.Lock()
			u.status.LastError = "reload catalog: " + err.Error()
			u.mu.Unlock()
			return
		}
		u.onReload(cat)
	}
}

func (u *Updater) gitPull(ctx context.Context) error {
	// --ff-only keeps the update purely additive: if the local working tree
	// has diverged (e.g. the operator made edits), the pull fails loudly
	// instead of attempting a merge or rewriting history.
	cmd := exec.CommandContext(ctx, "git", "-C", u.repoPath, "pull", "--ff-only", "--quiet")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("git pull: %s", msg)
	}
	return nil
}

func (u *Updater) headSHA() (string, error) {
	out, err := exec.Command("git", "-C", u.repoPath, "rev-parse", "HEAD").Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// findGitRoot walks up from start until it finds a directory containing a
// `.git` entry (file or directory). Returns the repo root path, or an error
// if it reaches the filesystem root without finding one.
func findGitRoot(start string) (string, error) {
	st, err := os.Stat(start)
	if err != nil {
		return "", err
	}
	dir := start
	if !st.IsDir() {
		dir = filepath.Dir(start)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("no .git found above %s", start)
		}
		dir = parent
	}
}
