package scanner

import (
	"context"
	"encoding/json"
	"io/fs"
	"os"

	"lightbee/audit"
)

type SwiftPM struct{ Root string }

func (SwiftPM) Name() string      { return "swiftpm" }
func (SwiftPM) Ecosystem() string { return "swiftpm" }

// Scan walks Root for Package.resolved files (SwiftPM lockfiles). Handles
// both the v1 ("object.pins[].package") and v2 ("pins[].identity") layouts.
func (s *SwiftPM) Scan(ctx context.Context, emit func(audit.Package)) error {
	return walkPrune(ctx, s.Root, func(path string, d fs.DirEntry) error {
		if d.IsDir() || d.Name() != "Package.resolved" {
			return nil
		}
		parseSwiftPMResolved(path, emit)
		return nil
	})
}

type swiftPin struct {
	Identity string `json:"identity"` // v2
	Package  string `json:"package"`  // v1
	State    struct {
		Version string `json:"version"`
	} `json:"state"`
}

type swiftResolved struct {
	Version int        `json:"version"`
	Pins    []swiftPin `json:"pins"`   // v2
	Object  struct {
		Pins []swiftPin `json:"pins"`
	} `json:"object"` // v1
}

func parseSwiftPMResolved(path string, emit func(audit.Package)) {
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var r swiftResolved
	if err := json.Unmarshal(b, &r); err != nil {
		return
	}
	pins := r.Pins
	if len(pins) == 0 {
		pins = r.Object.Pins
	}
	for _, p := range pins {
		name := p.Identity
		if name == "" {
			name = p.Package
		}
		if name == "" || p.State.Version == "" {
			continue
		}
		emit(audit.Package{
			Ecosystem: "swiftpm",
			Name:      name,
			Version:   p.State.Version,
			Path:      path,
		})
	}
}
