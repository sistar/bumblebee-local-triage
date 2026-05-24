package scanner

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"lightbee/audit"
)

type EditorExt struct{}

func (EditorExt) Name() string      { return "editor-extension" }
func (EditorExt) Ecosystem() string { return "editor-extension" }

// editorExtRoots returns per-user directories where VS Code-family
// editors install marketplace extensions. Catalog identifiers use the
// "<publisher>.<name>" form (lowercased) so a single rule covers VS Code,
// Cursor, Windsurf, VSCodium, and VS Code Insiders.
func editorExtRoots() []string {
	home, _ := os.UserHomeDir()
	if home == "" {
		return nil
	}
	return []string{
		filepath.Join(home, ".vscode", "extensions"),
		filepath.Join(home, ".vscode-insiders", "extensions"),
		filepath.Join(home, ".vscode-server", "extensions"), // Remote-SSH host side
		filepath.Join(home, ".cursor", "extensions"),
		filepath.Join(home, ".cursor-server", "extensions"),
		filepath.Join(home, ".windsurf", "extensions"),
		filepath.Join(home, ".windsurf-next", "extensions"),
		filepath.Join(home, ".vscodium", "extensions"),
	}
}

// platformSuffixes are appended to extension dir names for platform-pinned
// VSIX packages. We strip them so the emitted version matches what the
// marketplace and catalogs publish.
var platformSuffixes = []string{
	"-darwin-arm64", "-darwin-x64",
	"-linux-x64", "-linux-arm64", "-linux-armhf",
	"-alpine-x64", "-alpine-arm64",
	"-win32-x64", "-win32-arm64", "-win32-ia32",
	"-web",
}

func (s *EditorExt) Scan(ctx context.Context, emit func(audit.Package)) error {
	for _, root := range editorExtRoots() {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			default:
			}
			extDir := filepath.Join(root, e.Name())
			name, version := readExtension(extDir, e.Name())
			if name == "" || version == "" {
				continue
			}
			emit(audit.Package{
				Ecosystem: "editor-extension",
				Name:      strings.ToLower(name),
				Version:   version,
				Path:      extDir,
			})
		}
	}
	return nil
}

// readExtension tries the authoritative package.json first; falls back to
// parsing the directory name (publisher.name-version[-platform]) for
// platform-specific extensions that omit a root manifest.
func readExtension(dir, dirName string) (name, version string) {
	if b, err := os.ReadFile(filepath.Join(dir, "package.json")); err == nil {
		var pj struct {
			Publisher string `json:"publisher"`
			Name      string `json:"name"`
			Version   string `json:"version"`
		}
		if json.Unmarshal(b, &pj) == nil && pj.Publisher != "" && pj.Name != "" && pj.Version != "" {
			return pj.Publisher + "." + pj.Name, pj.Version
		}
	}
	// Fallback: parse dir name "<publisher>.<name>-<version>[-platform]"
	name, version = splitNameDashVersion(dirName)
	if name == "" || version == "" {
		return "", ""
	}
	for _, suf := range platformSuffixes {
		if strings.HasSuffix(version, suf) {
			version = strings.TrimSuffix(version, suf)
			break
		}
	}
	return name, version
}
