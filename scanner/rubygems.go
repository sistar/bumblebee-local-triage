package scanner

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"lightbee/audit"
)

type RubyGems struct{}

func (RubyGems) Name() string      { return "rubygems" }
func (RubyGems) Ecosystem() string { return "rubygems" }

// rubyGemRoots returns the prefixes under which we expect to find a
// `<gem_home>/specifications/<name>-<version>.gemspec` layout, covering
// system Ruby, Homebrew Ruby, rbenv, asdf, chruby, and the per-user
// $GEM_HOME / ~/.gem default.
func rubyGemRoots() []string {
	out := []string{}
	if p := os.Getenv("GEM_HOME"); p != "" {
		out = append(out, p)
	}
	home, _ := os.UserHomeDir()
	if home != "" {
		out = append(out,
			filepath.Join(home, ".gem"),
			filepath.Join(home, ".rbenv", "versions"),
			filepath.Join(home, ".asdf", "installs", "ruby"),
			filepath.Join(home, ".rubies"), // chruby
		)
	}
	out = append(out,
		"/Library/Ruby/Gems",
		"/usr/lib/ruby/gems",
		"/usr/local/lib/ruby/gems",
		"/opt/homebrew/lib/ruby/gems",
	)
	return out
}

// Scan walks every Ruby install root looking for `specifications/*.gemspec`
// files. The filename alone carries `<name>-<version>.gemspec`, so there's
// no need to parse the Ruby gemspec body.
func (s *RubyGems) Scan(ctx context.Context, emit func(audit.Package)) error {
	for _, root := range rubyGemRoots() {
		st, err := os.Stat(root)
		if err != nil || !st.IsDir() {
			continue
		}
		filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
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
			if !d.IsDir() && filepath.Ext(path) == ".gemspec" &&
				filepath.Base(filepath.Dir(path)) == "specifications" {
				base := strings.TrimSuffix(d.Name(), ".gemspec")
				name, version := splitNameDashVersion(base)
				if name == "" || version == "" {
					return nil
				}
				emit(audit.Package{
					Ecosystem: "rubygems",
					Name:      name,
					Version:   version,
					Path:      path,
				})
			}
			return nil
		})
	}
	return nil
}
