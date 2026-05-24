package scanner

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"lightbee/audit"
)

type Cargo struct{}

func (Cargo) Name() string      { return "cargo" }
func (Cargo) Ecosystem() string { return "cargo" } // matches OSV / crates.io / Bumblebee usage

// Scan enumerates Rust crates from cargo's registry cache:
//   $CARGO_HOME/registry/cache/<index>/<name>-<version>.crate
// $CARGO_HOME defaults to ~/.cargo. The .crate files are gzipped tarballs;
// the filename alone carries name and version, so no archive parsing is
// needed.
func (s *Cargo) Scan(ctx context.Context, emit func(audit.Package)) error {
	root := cargoHome()
	if root == "" {
		return nil
	}
	cache := filepath.Join(root, "registry", "cache")
	indexes, err := os.ReadDir(cache)
	if err != nil {
		return nil
	}
	for _, idx := range indexes {
		if !idx.IsDir() {
			continue
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		idxDir := filepath.Join(cache, idx.Name())
		crates, err := os.ReadDir(idxDir)
		if err != nil {
			continue
		}
		for _, c := range crates {
			if c.IsDir() || !strings.HasSuffix(c.Name(), ".crate") {
				continue
			}
			base := strings.TrimSuffix(c.Name(), ".crate")
			name, version := splitNameDashVersion(base)
			if name == "" || version == "" {
				continue
			}
			emit(audit.Package{
				Ecosystem: "cargo",
				Name:      name,
				Version:   version,
				Path:      filepath.Join(idxDir, c.Name()),
			})
		}
	}
	return nil
}

func cargoHome() string {
	if p := os.Getenv("CARGO_HOME"); p != "" {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".cargo")
}
