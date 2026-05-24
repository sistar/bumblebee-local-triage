package scanner

import (
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"lightbee/audit"
)

type NPM struct{ Root string }

func (NPM) Name() string      { return "npm" }
func (NPM) Ecosystem() string { return "npm" }

// Scan looks for every node_modules directory under Root and, for each
// installed package, parses the top-level package.json. Scoped packages
// (@scope/name) are handled.
func (s *NPM) Scan(ctx context.Context, emit func(audit.Package)) error {
	return walkPrune(ctx, s.Root, func(path string, d fs.DirEntry) error {
		if !d.IsDir() || filepath.Base(path) != "node_modules" {
			return nil
		}
		// Each child of node_modules is either a package dir or a scope dir.
		entries, err := os.ReadDir(path)
		if err != nil {
			return nil
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			child := filepath.Join(path, e.Name())
			if strings.HasPrefix(e.Name(), "@") {
				// Scope dir — descend one level.
				sub, err := os.ReadDir(child)
				if err != nil {
					continue
				}
				for _, se := range sub {
					if se.IsDir() {
						readNpmPkg(filepath.Join(child, se.Name()), emit)
					}
				}
				continue
			}
			if strings.HasPrefix(e.Name(), ".") {
				continue // .bin, .package-lock, etc.
			}
			readNpmPkg(child, emit)
		}
		// Don't return SkipDir — nested node_modules under transitive deps
		// are real installs and we want to record them too.
		return nil
	})
}

func readNpmPkg(dir string, emit func(audit.Package)) {
	b, err := os.ReadFile(filepath.Join(dir, "package.json"))
	if err != nil {
		return
	}
	var pj struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if err := json.Unmarshal(b, &pj); err != nil {
		return
	}
	if pj.Name == "" || pj.Version == "" {
		return
	}
	emit(audit.Package{
		Ecosystem: "npm",
		Name:      pj.Name,
		Version:   pj.Version,
		Path:      dir,
	})
}
