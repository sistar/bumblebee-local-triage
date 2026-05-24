package scanner

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"lightbee/audit"
)

type GoMod struct{}

func (GoMod) Name() string      { return "gomod" }
func (GoMod) Ecosystem() string { return "go" }

// Scan reads the module download cache at $GOPATH/pkg/mod. Module dirs are
// laid out as <import-path>@<version>, with '!X' escapes for uppercase
// letters in path segments. We only emit one record per (module, version);
// the cache is per-user so root doesn't apply.
func (s *GoMod) Scan(ctx context.Context, emit func(audit.Package)) error {
	root := goModCache()
	if root == "" {
		return nil
	}
	return filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		if !d.IsDir() {
			return nil
		}
		base := filepath.Base(path)
		// Match "<something>@<version>" — the canonical form for a module
		// version dir.
		at := strings.LastIndex(base, "@")
		if at <= 0 {
			return nil
		}
		version := base[at+1:]
		if !strings.HasPrefix(version, "v") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return nil
		}
		// Strip the trailing @version from the relative path to get module.
		module := strings.TrimSuffix(rel, "@"+version)
		module = unescapeGoModPath(module)
		emit(audit.Package{
			Ecosystem: "go", // canonical (OSV/PURL); matches upstream catalogs
			Name:      module,
			Version:   version,
			Path:      path,
		})
		return filepath.SkipDir
	})
}

func goModCache() string {
	if p := os.Getenv("GOMODCACHE"); p != "" {
		return p
	}
	if p := os.Getenv("GOPATH"); p != "" {
		return filepath.Join(p, "pkg", "mod")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, "go", "pkg", "mod")
}

// Go escapes uppercase letters in cache paths as "!x" (e.g. "!burnt!sushi").
// Reverse that so the emitted module path matches the canonical import path.
func unescapeGoModPath(p string) string {
	var b strings.Builder
	b.Grow(len(p))
	for i := 0; i < len(p); i++ {
		if p[i] == '!' && i+1 < len(p) {
			c := p[i+1]
			if c >= 'a' && c <= 'z' {
				b.WriteByte(c - 'a' + 'A')
				i++
				continue
			}
		}
		b.WriteByte(p[i])
	}
	return b.String()
}
