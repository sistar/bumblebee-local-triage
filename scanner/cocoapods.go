package scanner

import (
	"bufio"
	"context"
	"io/fs"
	"os"
	"strings"

	"lightbee/audit"
)

type CocoaPods struct{ Root string }

func (CocoaPods) Name() string      { return "cocoapods" }
func (CocoaPods) Ecosystem() string { return "cocoapods" }

// Scan walks Root looking for Podfile.lock files. Each one's PODS section
// lists installed pods as "  - Name (Version)" lines; we emit one record
// per top-level pod entry (nested subspecs are skipped — they share their
// parent's version anyway).
func (s *CocoaPods) Scan(ctx context.Context, emit func(audit.Package)) error {
	return walkPrune(ctx, s.Root, func(path string, d fs.DirEntry) error {
		if d.IsDir() || d.Name() != "Podfile.lock" {
			return nil
		}
		parsePodfileLock(path, emit)
		return nil
	})
}

func parsePodfileLock(path string, emit func(audit.Package)) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)

	inPods := false
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "PODS:") {
			inPods = true
			continue
		}
		if !inPods {
			continue
		}
		// Section ends at the first non-indented, non-blank line.
		if line != "" && !strings.HasPrefix(line, " ") {
			break
		}
		// Top-level pod lines start with exactly two spaces + "- ".
		if !strings.HasPrefix(line, "  - ") || strings.HasPrefix(line, "    - ") {
			continue
		}
		entry := strings.TrimPrefix(line, "  - ")
		entry = strings.Trim(entry, "\"")
		// "Name (Version)" or "Name (Version):" for entries with subdeps.
		open := strings.Index(entry, " (")
		close := strings.LastIndex(entry, ")")
		if open <= 0 || close <= open {
			continue
		}
		name := strings.TrimSpace(entry[:open])
		version := strings.TrimSpace(entry[open+2 : close])
		// Subspec form is "Parent/Sub"; record just the top-level pod.
		if slash := strings.Index(name, "/"); slash > 0 {
			name = name[:slash]
		}
		emit(audit.Package{
			Ecosystem: "cocoapods",
			Name:      name,
			Version:   version,
			Path:      path,
		})
	}
}
