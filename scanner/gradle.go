package scanner

import (
	"context"
	"os"
	"path/filepath"

	"lightbee/audit"
)

type Gradle struct{}

func (Gradle) Name() string      { return "gradle" }
func (Gradle) Ecosystem() string { return "gradle" }

// Scan walks the Gradle dependency cache. Layout:
//   ~/.gradle/caches/modules-2/files-2.1/<group>/<artifact>/<version>/<hash>/<file>
// We emit one record per (group:artifact, version).
func (s *Gradle) Scan(ctx context.Context, emit func(audit.Package)) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	root := filepath.Join(home, ".gradle", "caches", "modules-2", "files-2.1")
	groups, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	for _, g := range groups {
		if !g.IsDir() {
			continue
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		groupDir := filepath.Join(root, g.Name())
		arts, err := os.ReadDir(groupDir)
		if err != nil {
			continue
		}
		for _, a := range arts {
			if !a.IsDir() {
				continue
			}
			artDir := filepath.Join(groupDir, a.Name())
			versions, err := os.ReadDir(artDir)
			if err != nil {
				continue
			}
			for _, v := range versions {
				if !v.IsDir() {
					continue
				}
				emit(audit.Package{
					Ecosystem: "gradle",
					Name:      g.Name() + ":" + a.Name(),
					Version:   v.Name(),
					Path:      filepath.Join(artDir, v.Name()),
				})
			}
		}
	}
	return nil
}
