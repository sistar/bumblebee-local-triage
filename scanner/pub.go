package scanner

import (
	"context"
	"os"
	"path/filepath"

	"lightbee/audit"
)

type Pub struct{}

func (Pub) Name() string      { return "pub" }
func (Pub) Ecosystem() string { return "pub" }

// Scan enumerates Dart/Flutter packages from the user's pub cache
// (~/.pub-cache/hosted/<server>/<name>-<version>/). Git-sourced packages
// (~/.pub-cache/git/<name>-<sha>/) are skipped because there's no clean
// version string to report.
func (s *Pub) Scan(ctx context.Context, emit func(audit.Package)) error {
	root := pubCache()
	if root == "" {
		return nil
	}
	hosted := filepath.Join(root, "hosted")
	servers, err := os.ReadDir(hosted)
	if err != nil {
		return nil
	}
	for _, srv := range servers {
		if !srv.IsDir() {
			continue
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		srvDir := filepath.Join(hosted, srv.Name())
		pkgs, err := os.ReadDir(srvDir)
		if err != nil {
			continue
		}
		for _, p := range pkgs {
			if !p.IsDir() {
				continue
			}
			// "<name>-<version>", and name may itself contain hyphens, so
			// split on the LAST hyphen that introduces a version-looking
			// token.
			name, version := splitNameDashVersion(p.Name())
			if name == "" || version == "" {
				continue
			}
			emit(audit.Package{
				Ecosystem: "pub",
				Name:      name,
				Version:   version,
				Path:      filepath.Join(srvDir, p.Name()),
			})
		}
	}
	return nil
}

func pubCache() string {
	if p := os.Getenv("PUB_CACHE"); p != "" {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".pub-cache")
}

// splitNameDashVersion takes "package-name-1.2.3" -> ("package-name", "1.2.3").
// Versions in pub.dev always start with a digit, which is enough to find the
// split point reliably.
func splitNameDashVersion(s string) (string, string) {
	for i := 0; i < len(s); i++ {
		if s[i] == '-' && i+1 < len(s) && s[i+1] >= '0' && s[i+1] <= '9' {
			return s[:i], s[i+1:]
		}
	}
	return "", ""
}
