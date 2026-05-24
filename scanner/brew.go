package scanner

import (
	"context"
	"os"
	"path/filepath"

	"lightbee/audit"
)

type Brew struct{}

func (Brew) Name() string      { return "brew" }
func (Brew) Ecosystem() string { return "brew" }

// Scan reads $HOMEBREW_PREFIX/Cellar (or the two default locations on macOS).
// Each immediate child is a formula, each grandchild a version directory.
func (s *Brew) Scan(ctx context.Context, emit func(audit.Package)) error {
	cellars := brewCellars()
	for _, cellar := range cellars {
		formulas, err := os.ReadDir(cellar)
		if err != nil {
			continue
		}
		for _, f := range formulas {
			if !f.IsDir() {
				continue
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			default:
			}
			versions, err := os.ReadDir(filepath.Join(cellar, f.Name()))
			if err != nil {
				continue
			}
			for _, v := range versions {
				if !v.IsDir() {
					continue
				}
				emit(audit.Package{
					Ecosystem: "brew",
					Name:      f.Name(),
					Version:   v.Name(),
					Path:      filepath.Join(cellar, f.Name(), v.Name()),
				})
			}
		}
	}
	return nil
}

func brewCellars() []string {
	var out []string
	if p := os.Getenv("HOMEBREW_PREFIX"); p != "" {
		out = append(out, filepath.Join(p, "Cellar"))
	}
	for _, p := range []string{"/opt/homebrew/Cellar", "/usr/local/Cellar"} {
		if _, err := os.Stat(p); err == nil {
			out = append(out, p)
		}
	}
	return out
}
