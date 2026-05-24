package scanner

import (
	"context"
	"io/fs"
	"path/filepath"
	"strings"
)

// skipDirs are directory basenames the walkers always prune. We're optimising
// for "dev machine in $HOME": filesystem caches, virtual envs we'll scan
// separately, and giant macOS state dirs we never care about.
var skipDirs = map[string]bool{
	".git":                true,
	".hg":                 true,
	".svn":                true,
	".Trash":              true,
	".cache":              true,
	".npm":                true,
	".pnpm-store":         true,
	".yarn":               true,
	".gradle":             true, // handled by gradle scanner
	".pub-cache":          true, // handled by pub scanner
	".cocoapods":          true, // pods themselves live in project dirs
	"DerivedData":         true,
	".build":              true,
	".swiftpm":            true,
	".vscode":             true,
	".idea":               true,
	"Library":             true, // macOS user Library — huge, rarely useful
	"Pictures":            true,
	"Movies":              true,
	"Music":               true,
	"Applications":        true,
	"$RECYCLE.BIN":        true,
	"System Volume Info":  true,
}

// walkPrune walks root and calls visit for every entry. Returning fs.SkipDir
// from visit prunes the tree as usual. Directories in skipDirs are pruned
// automatically. Symlinks are not followed.
func walkPrune(ctx context.Context, root string, visit func(path string, d fs.DirEntry) error) error {
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			// Permission denied on $HOME subtrees is normal; keep going.
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		base := filepath.Base(path)
		if d.IsDir() && path != root {
			if skipDirs[base] {
				return fs.SkipDir
			}
			// Skip hidden directories by default, with a small allowlist of
			// dirs that legitimately need a leading dot.
			if strings.HasPrefix(base, ".") && !walkAllowedHidden[base] {
				return fs.SkipDir
			}
		}
		return visit(path, d)
	})
}

var walkAllowedHidden = map[string]bool{
	// Most hidden dirs we want are handled by targeted-path scanners, so
	// this stays small. Add entries here if a walker needs them.
}
