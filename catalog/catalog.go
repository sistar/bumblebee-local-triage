package catalog

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Entry is one catalog row. We accept both the lightbee-native shape
// (matchable name in `name`) and the upstream bumblebee/threat_intel shape
// (matchable name in `package`, with `name` being a human label).
type Entry struct {
	ID        string   `json:"id,omitempty"`
	Ecosystem string   `json:"ecosystem"`
	Name      string   `json:"name,omitempty"`     // human label OR matchable name
	Package   string   `json:"package,omitempty"`  // upstream: actual package identifier
	Versions  []string `json:"versions"`           // "*" matches any
	Severity  string   `json:"severity,omitempty"` // info, low, medium, high, critical
	Source    string   `json:"source,omitempty"`   // CVE id, advisory URL, etc.
	Note      string   `json:"note,omitempty"`

	catalogName string // set on load; identifies the source catalog
}

// CatalogName is the display name of the catalog this entry came from.
func (e Entry) CatalogName() string { return e.catalogName }

// matchKey returns the package identifier to index/match on. Prefers the
// upstream `package` field; falls back to `name` for lightbee-native files.
func (e Entry) matchKey() string {
	if e.Package != "" {
		return e.Package
	}
	return e.Name
}

// Source records one loaded catalog file. Useful for the startup log line.
type Source struct {
	Name    string
	Path    string
	Entries int
}

// Catalog is a combined view across one or more loaded catalog files.
type Catalog struct {
	Sources []Source

	idx map[string][]Entry // key: ecosystem + "\x00" + matchKey (lowercased)
	all []Entry            // flat list for Len()
}

// fileCatalog mirrors the on-disk JSON shape of a single catalog file.
type fileCatalog struct {
	SchemaVersion string  `json:"schema_version,omitempty"`
	Name          string  `json:"name,omitempty"`
	Version       string  `json:"version,omitempty"`
	Entries       []Entry `json:"entries"`
}

// Load reads either a single catalog file or a directory of *.json catalogs
// and returns a combined Catalog. Directory mode is non-recursive (top level
// only) and ignores files whose name starts with '.'.
func Load(path string) (*Catalog, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	c := &Catalog{idx: make(map[string][]Entry)}

	if !st.IsDir() {
		if err := c.loadFile(path); err != nil {
			return nil, err
		}
		return c, nil
	}

	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, err
	}
	files := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		if strings.ToLower(filepath.Ext(e.Name())) != ".json" {
			continue
		}
		files = append(files, filepath.Join(path, e.Name()))
	}
	sort.Strings(files) // stable order = predictable "first match" semantics

	for _, f := range files {
		if err := c.loadFile(f); err != nil {
			return nil, fmt.Errorf("load %s: %w", f, err)
		}
	}
	if len(c.Sources) == 0 {
		return nil, fmt.Errorf("no *.json catalogs found in %s", path)
	}
	return c, nil
}

func (c *Catalog) loadFile(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var fc fileCatalog
	if err := json.Unmarshal(b, &fc); err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}
	name := fc.Name
	if name == "" {
		name = strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	}
	for i := range fc.Entries {
		fc.Entries[i].catalogName = name
		k := key(fc.Entries[i].Ecosystem, fc.Entries[i].matchKey())
		c.idx[k] = append(c.idx[k], fc.Entries[i])
	}
	c.all = append(c.all, fc.Entries...)
	c.Sources = append(c.Sources, Source{Name: name, Path: path, Entries: len(fc.Entries)})
	return nil
}

func (c *Catalog) Len() int { return len(c.all) }

// Name is a short label for logging: the single source's name when there's
// just one, or "N catalogs" when more.
func (c *Catalog) Name() string {
	switch len(c.Sources) {
	case 0:
		return "empty"
	case 1:
		return c.Sources[0].Name
	default:
		return fmt.Sprintf("%d catalogs", len(c.Sources))
	}
}

// Match returns the first matching catalog entry for the given package, or
// nil. Lookup is case-insensitive on ecosystem and package name.
func (c *Catalog) Match(ecosystem, name, version string) *Entry {
	if c == nil || c.idx == nil {
		return nil
	}
	entries, ok := c.idx[key(ecosystem, name)]
	if !ok {
		return nil
	}
	for i := range entries {
		if versionMatches(entries[i].Versions, version) {
			return &entries[i]
		}
	}
	return nil
}

func key(eco, name string) string {
	return strings.ToLower(eco) + "\x00" + strings.ToLower(name)
}

func versionMatches(rules []string, v string) bool {
	if len(rules) == 0 {
		return false
	}
	for _, r := range rules {
		if r == "*" || r == v {
			return true
		}
	}
	return false
}
