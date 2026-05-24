package scanner

import (
	"context"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"lightbee/audit"
	"lightbee/catalog"
)

// Scanner is the contract every ecosystem implementation satisfies.
type Scanner interface {
	// Name is the CLI selector — what the user passes to --ecosystems.
	Name() string
	// Ecosystem is the canonical string emitted on every Package and Hit
	// record (e.g. "pypi", "go"). May differ from Name when the friendly
	// CLI label and the canonical OSV/PURL identifier diverge.
	Ecosystem() string
	Scan(ctx context.Context, emit func(audit.Package)) error
}

type Stats struct {
	Packages int64
	Hits     int64
	Scanners int
}

// All returns the full set of built-in scanners for this build. root is the
// filesystem root for walkers that need one (npm, pip, swiftpm, cocoapods).
// Targeted-path scanners (brew, gomod, pub, gradle) ignore it.
func All(root string) []Scanner {
	return []Scanner{
		&NPM{Root: root},
		&Pip{Root: root},
		&Brew{},
		&GoMod{},
		&Cargo{},
		&RubyGems{},
		&Composer{Root: root},
		&Pub{},
		&CocoaPods{Root: root},
		&SwiftPM{Root: root},
		&Gradle{},
		&EditorExt{},
	}
}

// Run executes every scanner concurrently, fanning each emitted Package into
// the sink and (if it matches the catalog) emitting a Hit to the same sink.
func Run(ctx context.Context, scanners []Scanner, cat *catalog.Catalog, sink audit.Sink, quiet bool) (Stats, error) {
	var (
		pkgs, hits atomic.Int64
		wg         sync.WaitGroup
	)

	for _, s := range scanners {
		wg.Add(1)
		go func(s Scanner) {
			defer wg.Done()
			start := time.Now()
			var localPkgs, localHits int64

			emit := func(p audit.Package) {
				if p.TS.IsZero() {
					p.TS = time.Now().UTC()
				}
				if err := sink.WritePackage(p); err != nil {
					if !quiet {
						fmt.Fprintf(os.Stderr, "[%s] write inventory: %v\n", s.Name(), err)
					}
					return
				}
				pkgs.Add(1)
				localPkgs++

				if entry := cat.Match(p.Ecosystem, p.Name, p.Version); entry != nil {
					h := audit.Hit{
						Package:  p,
						Catalog:  entry.CatalogName(),
						EntryID:  entry.ID,
						Severity: entry.Severity,
						Source:   entry.Source,
						Note:     entry.Note,
					}
					if err := sink.WriteHit(h); err != nil && !quiet {
						fmt.Fprintf(os.Stderr, "[%s] write audit: %v\n", s.Name(), err)
					}
					hits.Add(1)
					localHits++
				}
			}

			if err := s.Scan(ctx, emit); err != nil && !quiet {
				fmt.Fprintf(os.Stderr, "[%s] error: %v\n", s.Name(), err)
			}
			if !quiet {
				fmt.Fprintf(os.Stderr, "[%s] %d packages, %d hits, %s\n",
					s.Name(), localPkgs, localHits, time.Since(start).Round(time.Millisecond))
			}
		}(s)
	}

	wg.Wait()

	return Stats{
		Packages: pkgs.Load(),
		Hits:     hits.Load(),
		Scanners: len(scanners),
	}, nil
}
