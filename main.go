package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"lightbee/audit"
	"lightbee/catalog"
	"lightbee/scanner"
	"lightbee/server"
)

const version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd := os.Args[1]
	args := os.Args[2:]

	switch cmd {
	case "scan":
		os.Exit(runScan(args, false))
	case "watch":
		os.Exit(runScan(args, true))
	case "serve":
		os.Exit(runServe(args))
	case "version", "-v", "--version":
		fmt.Println("lightbee", version)
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", cmd)
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `lightbee — lightweight supply-chain scanner for developer endpoints

usage:
  lightbee scan   [flags]   run a one-shot scan
  lightbee watch  [flags]   keep scanning on an interval
  lightbee serve  [flags]   run scans and serve a triage web UI
  lightbee version

flags:
  --root <path>           root for filesystem walkers (default: $HOME)
  --catalog <path>        exposure catalog: a *.json file OR a directory
                          of *.json catalogs (default: ./catalog/mini-shai-hulud.json)
  --inventory <path>      NDJSON inventory output (default: ./inventory.ndjson)
  --audit <path>          NDJSON audit/hits output (default: ./audit.ndjson)
  --ecosystems <list>     comma-separated subset (default: all)
                          available: npm,pip,brew,gomod,cargo,rubygems,composer,
                                     pub,cocoapods,swiftpm,gradle,editor-extension
  --interval <duration>   watch/serve interval between scans (default: 15m)
  --quiet                 suppress per-scanner stderr summary

serve-only flags:
  --addr <host:port>              listen address (default: localhost:7777)
  --state <path>                  triage state file (default: ./state.json)
  --catalog-update-interval <d>   git-pull the catalog repo every N (default: 1h,
                                  0 disables; only active when --catalog points
                                  inside a git working tree)
`)
}

func runScan(args []string, watch bool) int {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	home, _ := os.UserHomeDir()

	root := fs.String("root", home, "")
	catalogPath := fs.String("catalog", "catalog/mini-shai-hulud.json", "")
	invPath := fs.String("inventory", "inventory.ndjson", "")
	audPath := fs.String("audit", "audit.ndjson", "")
	ecosystems := fs.String("ecosystems", "", "")
	interval := fs.Duration("interval", 15*time.Minute, "")
	quiet := fs.Bool("quiet", false, "")

	_ = fs.Parse(args)

	cat, err := catalog.Load(*catalogPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load catalog: %v\n", err)
		return 1
	}
	if !*quiet {
		fmt.Fprintf(os.Stderr, "loaded %s (%d entries from %d file(s))\n",
			cat.Name(), cat.Len(), len(cat.Sources))
		for _, s := range cat.Sources {
			fmt.Fprintf(os.Stderr, "  - %s (%d)\n", s.Name, s.Entries)
		}
	}

	wanted := parseList(*ecosystems)
	scanners := scanner.All(*root)
	if len(wanted) > 0 {
		scanners = filterScanners(scanners, wanted)
	}
	if len(scanners) == 0 {
		fmt.Fprintln(os.Stderr, "no scanners selected")
		return 2
	}

	// Resolve output paths once so watch mode keeps appending to the same files.
	absInv, _ := filepath.Abs(*invPath)
	absAud, _ := filepath.Abs(*audPath)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigs
		fmt.Fprintln(os.Stderr, "shutting down")
		cancel()
	}()

	runOnce := func() error {
		writers, err := audit.Open(absInv, absAud)
		if err != nil {
			return fmt.Errorf("open writers: %w", err)
		}
		defer writers.Close()

		stats, err := scanner.Run(ctx, scanners, cat, writers, *quiet)
		if err != nil {
			return err
		}
		if !*quiet {
			fmt.Fprintf(os.Stderr, "scan done: %d packages, %d hits across %d scanners\n",
				stats.Packages, stats.Hits, stats.Scanners)
		}
		return nil
	}

	if !watch {
		if err := runOnce(); err != nil {
			fmt.Fprintf(os.Stderr, "scan failed: %v\n", err)
			return 1
		}
		return 0
	}

	if !*quiet {
		fmt.Fprintf(os.Stderr, "watch mode: every %s (ctrl-c to stop)\n", *interval)
	}
	for {
		if err := runOnce(); err != nil {
			fmt.Fprintf(os.Stderr, "scan failed: %v\n", err)
		}
		select {
		case <-ctx.Done():
			return 0
		case <-time.After(*interval):
		}
	}
}

func parseList(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func runServe(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	home, _ := os.UserHomeDir()

	addr := fs.String("addr", "localhost:7777", "")
	root := fs.String("root", home, "")
	catalogPath := fs.String("catalog", "catalog/mini-shai-hulud.json", "")
	invPath := fs.String("inventory", "inventory.ndjson", "")
	audPath := fs.String("audit", "audit.ndjson", "")
	statePath := fs.String("state", "state.json", "")
	ecosystems := fs.String("ecosystems", "", "")
	interval := fs.Duration("interval", 15*time.Minute, "")
	catUpdate := fs.Duration("catalog-update-interval", time.Hour, "")

	_ = fs.Parse(args)

	cat, err := catalog.Load(*catalogPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load catalog: %v\n", err)
		return 1
	}
	fmt.Fprintf(os.Stderr, "loaded %s (%d entries from %d file(s))\n",
		cat.Name(), cat.Len(), len(cat.Sources))

	wanted := parseList(*ecosystems)
	scanners := scanner.All(*root)
	if len(wanted) > 0 {
		scanners = filterScanners(scanners, wanted)
	}
	if len(scanners) == 0 {
		fmt.Fprintln(os.Stderr, "no scanners selected")
		return 2
	}

	absInv, _ := filepath.Abs(*invPath)
	absAud, _ := filepath.Abs(*audPath)
	absState, _ := filepath.Abs(*statePath)

	st, err := server.LoadState(absState)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load state: %v\n", err)
		return 1
	}

	updater, err := server.NewUpdater(*catalogPath, *catUpdate, nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "init catalog updater: %v\n", err)
		return 1
	}
	if s := updater.Status(); s.RepoPath != "" {
		if s.Enabled {
			fmt.Fprintf(os.Stderr, "catalog auto-update: repo=%s every %s\n", s.RepoPath, *catUpdate)
		} else {
			fmt.Fprintf(os.Stderr, "catalog auto-update: disabled (--catalog-update-interval=0)\n")
		}
	} else {
		fmt.Fprintf(os.Stderr, "catalog auto-update: catalog path is not a git repo, skipped\n")
	}

	cfg := server.Config{
		Addr:         *addr,
		Interval:     *interval,
		Catalog:      cat,
		CatalogPath:  *catalogPath,
		Scanners:     scanners,
		StatePath:    absState,
		InventoryDst: absInv,
		AuditDst:     absAud,
		Updater:      updater,
	}
	srv := server.New(cfg, st, server.UIFS())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
	go func() { <-sigs; fmt.Fprintln(os.Stderr, "shutting down"); cancel() }()

	if err := srv.Run(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "serve: %v\n", err)
		return 1
	}
	return 0
}

func filterScanners(all []scanner.Scanner, want []string) []scanner.Scanner {
	set := map[string]bool{}
	for _, w := range want {
		set[w] = true
	}
	out := make([]scanner.Scanner, 0, len(all))
	for _, s := range all {
		if set[s.Name()] {
			out = append(out, s)
		}
	}
	return out
}
