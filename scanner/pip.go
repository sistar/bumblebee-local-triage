package scanner

import (
	"bufio"
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"lightbee/audit"
)

type Pip struct{ Root string }

func (Pip) Name() string      { return "pip" }
func (Pip) Ecosystem() string { return "pypi" }

// Scan walks Root, finds every site-packages directory (system, user, venvs,
// pipx), and reads the PEP 376 *.dist-info/METADATA files to enumerate
// installed distributions.
func (s *Pip) Scan(ctx context.Context, emit func(audit.Package)) error {
	return walkPrune(ctx, s.Root, func(path string, d fs.DirEntry) error {
		if !d.IsDir() || filepath.Base(path) != "site-packages" {
			return nil
		}
		entries, err := os.ReadDir(path)
		if err != nil {
			return nil
		}
		for _, e := range entries {
			if !e.IsDir() || !strings.HasSuffix(e.Name(), ".dist-info") {
				continue
			}
			readPipDist(filepath.Join(path, e.Name()), emit)
		}
		return fs.SkipDir // no need to recurse into the package source trees
	})
}

func readPipDist(distInfoDir string, emit func(audit.Package)) {
	f, err := os.Open(filepath.Join(distInfoDir, "METADATA"))
	if err != nil {
		return
	}
	defer f.Close()

	var name, version string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			break // body starts after the headers
		}
		if n, ok := strings.CutPrefix(line, "Name: "); ok {
			name = strings.TrimSpace(n)
		} else if v, ok := strings.CutPrefix(line, "Version: "); ok {
			version = strings.TrimSpace(v)
		}
		if name != "" && version != "" {
			break
		}
	}
	if name == "" || version == "" {
		return
	}
	emit(audit.Package{
		Ecosystem: "pypi", // canonical (OSV/PURL); matches upstream catalogs
		Name:      name,
		Version:   version,
		Path:      distInfoDir,
	})
}
