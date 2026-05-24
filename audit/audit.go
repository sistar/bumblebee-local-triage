package audit

import (
	"encoding/json"
	"os"
	"sync"
	"time"
)

// Package is one inventory record (the "endpoint package inventory" output).
type Package struct {
	TS        time.Time `json:"ts"`
	Ecosystem string    `json:"ecosystem"`
	Name      string    `json:"name"`
	Version   string    `json:"version"`
	Path      string    `json:"path,omitempty"`
}

// Hit is an audit-log record: an inventory package that matched the catalog.
type Hit struct {
	Package
	Catalog  string `json:"catalog"`
	EntryID  string `json:"entry_id,omitempty"`
	Severity string `json:"severity,omitempty"`
	Source   string `json:"source,omitempty"`
	Note     string `json:"note,omitempty"`
}

// Sink is the destination for inventory packages and catalog hits. The
// scanner.Run loop writes through this interface so callers can plug in
// file writers, in-memory collectors, or both via MultiSink.
type Sink interface {
	WritePackage(Package) error
	WriteHit(Hit) error
}

// Writers fans inventory + audit records out to NDJSON files. Safe for
// concurrent use across scanner goroutines.
type Writers struct {
	invFile *os.File
	audFile *os.File
	mu      sync.Mutex
	invEnc  *json.Encoder
	audEnc  *json.Encoder
}

func Open(invPath, audPath string) (*Writers, error) {
	inv, err := os.OpenFile(invPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	aud, err := os.OpenFile(audPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		inv.Close()
		return nil, err
	}
	return &Writers{
		invFile: inv,
		audFile: aud,
		invEnc:  json.NewEncoder(inv),
		audEnc:  json.NewEncoder(aud),
	}, nil
}

func (w *Writers) WritePackage(p Package) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.invEnc.Encode(p)
}

func (w *Writers) WriteHit(h Hit) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.audEnc.Encode(h)
}

func (w *Writers) Close() error {
	err1 := w.invFile.Close()
	err2 := w.audFile.Close()
	if err1 != nil {
		return err1
	}
	return err2
}

// MultiSink fans every write out to all wrapped sinks. The first error from
// any sink is returned, but every sink still receives the write.
type MultiSink struct {
	Sinks []Sink
}

func (m MultiSink) WritePackage(p Package) error {
	var firstErr error
	for _, s := range m.Sinks {
		if err := s.WritePackage(p); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (m MultiSink) WriteHit(h Hit) error {
	var firstErr error
	for _, s := range m.Sinks {
		if err := s.WriteHit(h); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
