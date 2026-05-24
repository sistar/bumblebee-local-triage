package scanner

import (
	"context"
	"encoding/json"
	"io/fs"
	"os"

	"lightbee/audit"
)

type Composer struct{ Root string }

func (Composer) Name() string      { return "composer" }
func (Composer) Ecosystem() string { return "packagist" }

// Scan walks Root for composer.lock files (PHP / Composer lockfiles) and
// emits a package record per resolved dependency. Both `packages` (runtime)
// and `packages-dev` (dev-only) are included — both can be compromised.
func (s *Composer) Scan(ctx context.Context, emit func(audit.Package)) error {
	return walkPrune(ctx, s.Root, func(path string, d fs.DirEntry) error {
		if d.IsDir() || d.Name() != "composer.lock" {
			return nil
		}
		parseComposerLock(path, emit)
		return nil
	})
}

type composerPkg struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type composerLock struct {
	Packages    []composerPkg `json:"packages"`
	PackagesDev []composerPkg `json:"packages-dev"`
}

func parseComposerLock(path string, emit func(audit.Package)) {
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var lock composerLock
	if err := json.Unmarshal(b, &lock); err != nil {
		return
	}
	for _, p := range append(append([]composerPkg{}, lock.Packages...), lock.PackagesDev...) {
		if p.Name == "" || p.Version == "" {
			continue
		}
		emit(audit.Package{
			Ecosystem: "packagist",
			Name:      p.Name,
			Version:   p.Version,
			Path:      path,
		})
	}
}
