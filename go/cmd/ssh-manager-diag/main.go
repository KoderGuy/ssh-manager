package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/ssh-manager/ssh-manager/internal/codec"
	"github.com/ssh-manager/ssh-manager/internal/engine"
	"github.com/ssh-manager/ssh-manager/internal/graph"
	"github.com/ssh-manager/ssh-manager/internal/ipckey"
	"github.com/ssh-manager/ssh-manager/internal/paths"
	"github.com/ssh-manager/ssh-manager/internal/statekv"
	"github.com/ssh-manager/ssh-manager/internal/store"
	"github.com/ssh-manager/ssh-manager/internal/ui"
	"github.com/ssh-manager/ssh-manager/internal/version"
	"github.com/ssh-manager/ssh-manager/internal/writer"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func usage() {
	fmt.Fprint(os.Stderr, `ssh-manager-diag — Standalone read-only diagnostics & LMDB inspector (dev/testing only)

Usage:
  ssh-manager-diag <subcommand> [flags]

Subcommands:
  db [subdb] [--all] [--keys-only] [--full] [--json] [--color=auto|always|never]
      Show vault.lmdb sub-DB counts/sizes/capacity and inspect records (read-only; redacts identities)
  state [--json] [--color=auto|always|never]
      Inspect flat key-value runtime state entries and sizing in state.lmdb (read-only)
  snapshots [--full] [--json] [--color=auto|always|never]
      Summarize initial_import baseline files and last rendered config snapshots
  writer [--json] [--color=auto|always|never]
      Inspect writer.lock and state.lmdb writer.* ownership state
  audit [--json] [--color=auto|always|never]
      Print the chronological LMDB audit_log entries
  version [--json]
      Show ssh-manager-diag SemVer and build number
`)
}

func run(argv []string) int {
	// Extract global --color flag anywhere in argv so subcommand FlagSets stay simple.
	colorFlag := ""
	var cleanArgv []string
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		if strings.HasPrefix(a, "--color=") {
			colorFlag = strings.TrimPrefix(a, "--color=")
			continue
		}
		if a == "--color" && i+1 < len(argv) {
			colorFlag = argv[i+1]
			i++
			continue
		}
		cleanArgv = append(cleanArgv, a)
	}
	argv = cleanArgv

	if len(argv) == 0 || argv[0] == "-h" || argv[0] == "--help" || argv[0] == "help" {
		usage()
		return 0
	}
	if argv[0] == "--version" || argv[0] == "-v" || argv[0] == "version" {
		if len(argv) > 1 && argv[1] == "--json" {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(version.Current())
			return 0
		}
		fmt.Fprintf(os.Stdout, "ssh-manager-diag %s\n", version.Full())
		return 0
	}

	layout, err := paths.Resolve()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	diagColorEnabled = ui.ResolveColorEnabled(colorFlag, "auto", os.Stdout, false)

	sub := argv[0]
	rest := argv[1:]
	switch sub {
	case "db":
		return runDB(layout, rest)
	case "state":
		return runState(layout, rest)
	case "snapshots":
		return runSnapshots(layout, rest)
	case "writer":
		return runWriter(layout, rest)
	case "audit":
		return runAudit(layout, rest)
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", sub)
		usage()
		return 2
	}
}

var diagColorEnabled bool

func diagPrint(s string) {
	fmt.Print(ui.StyleOutput(s, diagColorEnabled))
}

func openReadOnly(layout *paths.Layout) (*store.Store, error) {
	return store.Open(layout.LMDBDir, store.Options{
		ReadOnly: true,
		Codec:    codec.PassthroughCodec{},
	})
}

func runDB(layout *paths.Layout, argv []string) int {
	fs := flag.NewFlagSet("db", flag.ContinueOnError)
	showAll := fs.Bool("all", false, "dump all sub-databases")
	keysOnly := fs.Bool("keys-only", false, "list keys and sizes without values")
	full := fs.Bool("full", false, "do not truncate large values")
	asJSON := fs.Bool("json", false, "output structured JSON")
	subdbFlag := fs.String("subdb", "", "specific sub-DB to inspect")

	// Allow positional subdb before or after flags.
	var positional []string
	var flagArgs []string
	for i := 0; i < len(argv); i++ {
		if strings.HasPrefix(argv[i], "-") {
			flagArgs = append(flagArgs, argv[i])
			if argv[i] == "--subdb" || argv[i] == "-subdb" {
				if i+1 < len(argv) {
					i++
					flagArgs = append(flagArgs, argv[i])
				}
			}
		} else {
			positional = append(positional, argv[i])
		}
	}
	if err := fs.Parse(flagArgs); err != nil {
		return 2
	}

	selected := *subdbFlag
	if selected == "" && len(positional) > 0 {
		selected = positional[0]
	}

	targetDBs := store.AllSubDBs
	if selected != "" {
		found := false
		for _, db := range store.AllSubDBs {
			if db == selected {
				found = true
				break
			}
		}
		if !found {
			fmt.Fprintf(os.Stderr, "error: unknown sub-db %q (available: %s)\n", selected, strings.Join(store.AllSubDBs, ", "))
			return 2
		}
		targetDBs = []string{selected}
	}

	st, err := openReadOnly(layout)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error opening LMDB read-only: %v\n", err)
		return 1
	}
	defer st.Close()

	type dbEntry struct {
		Key   string `json:"key"`
		Bytes int    `json:"bytes"`
		Value any    `json:"value,omitempty"`
	}
	type dbSection struct {
		Name       string    `json:"name"`
		Count      int       `json:"count"`
		TotalBytes int       `json:"total_bytes"`
		Entries    []dbEntry `json:"entries,omitempty"`
	}

	envStats, _ := st.Stats()

	var sections []dbSection
	err = st.View(func(tx *store.ReadTx) error {
		for _, name := range targetDBs {
			kvs, lerr := tx.ListPrefix(name, nil)
			if lerr != nil {
				return lerr
			}
			sec := dbSection{Name: name, Count: len(kvs)}
			for _, kv := range kvs {
				sec.TotalBytes += len(kv.Key) + len(kv.Value)
				displayKey := string(kv.Key)
				if name == store.DBGraphSkeleton {
					if src, dst, derr := graph.DecodeEdgeKey(kv.Key); derr == nil {
						displayKey = fmt.Sprintf("%s -> %s", src.String(), dst.String())
					}
				}
				ent := dbEntry{Key: displayKey, Bytes: len(kv.Value)}
				if !*keysOnly && (selected != "" || *showAll) {
					if name == store.DBIdentities {
						var idRec store.IdentityRecord
						if json.Unmarshal(kv.Value, &idRec) == nil {
							ent.Value = map[string]any{
								"id":           idRec.ID,
								"algorithm":    idRec.Algorithm,
								"fingerprint":  idRec.Fingerprint,
								"created_at":   idRec.CreatedAt,
								"wrapped_blob": "<redacted>",
								"tags":         idRec.Tags,
							}
						} else {
							ent.Value = "<redacted identity record>"
						}
					} else {
						var parsed any
						if json.Unmarshal(kv.Value, &parsed) == nil {
							ent.Value = parsed
						} else {
							ent.Value = string(kv.Value)
						}
					}
				}
				sec.Entries = append(sec.Entries, ent)
			}
			sections = append(sections, sec)
		}
		return nil
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error reading LMDB: %v\n", err)
		return 1
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{"lmdb_dir": layout.LMDBDir, "schema_version": store.SchemaVersion, "stats": envStats, "sub_dbs": sections})
		return 0
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("=== LMDB Store: %s (Schema v%d, MDB_RDONLY) ===\n", layout.LMDBDir, store.SchemaVersion))
	sb.WriteString(fmt.Sprintf("Capacity:   used=%d KiB / mapsize=%d KiB (%.1f%%), on_disk=%d KiB\n\n",
		envStats.UsedBytes/1024, envStats.MapSize/1024, envStats.UtilizationPct, envStats.OnDiskBytes/1024))
	sb.WriteString(fmt.Sprintf("%-20s %8s %10s\n", "SUB-DB", "KEYS", "BYTES"))
	sb.WriteString(strings.Repeat("-", 42) + "\n")
	for _, sec := range sections {
		sb.WriteString(fmt.Sprintf("%-20s %8d %10d\n", sec.Name, sec.Count, sec.TotalBytes))
	}

	if selected == "" && !*showAll {
		sb.WriteString("\nInspect a specific sub-DB:\n")
		for _, name := range store.AllSubDBs {
			sb.WriteString(fmt.Sprintf("  ssh-manager-diag db %s\n", name))
		}
		sb.WriteString("  ssh-manager-diag db --all [--keys-only] [--full] [--json]\n")
		diagPrint(sb.String())
		return 0
	}

	for _, sec := range sections {
		sb.WriteString(fmt.Sprintf("\n=== %s (%d keys, %d bytes) ===\n", sec.Name, sec.Count, sec.TotalBytes))
		for _, ent := range sec.Entries {
			if *keysOnly {
				sb.WriteString(fmt.Sprintf("  %s (%d bytes)\n", ent.Key, ent.Bytes))
				continue
			}
			sb.WriteString(fmt.Sprintf("\n[%s] (%d bytes)\n", ent.Key, ent.Bytes))
			sb.WriteString(prettyValue(ent.Value, *full))
		}
	}
	diagPrint(sb.String())
	return 0
}

func runState(layout *paths.Layout, argv []string) int {
	fs := flag.NewFlagSet("state", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output structured JSON")
	if err := fs.Parse(argv); err != nil {
		return 2
	}
	sdb, err := statekv.Open(layout.StateLMDBDir, statekv.Options{ReadOnly: true})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error opening state.lmdb: %v\n", err)
		return 1
	}
	defer sdb.Close()

	entries, err := sdb.GetAll()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error reading state.lmdb: %v\n", err)
		return 1
	}
	stats, _ := sdb.Stats()

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"state_lmdb_dir": layout.StateLMDBDir,
			"stats":          stats,
			"entries":        entries,
		})
		return 0
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("=== State LMDB: %s (flat KV, MDB_RDONLY) ===\n", layout.StateLMDBDir))
	sb.WriteString(fmt.Sprintf("Capacity:   used=%d KiB / mapsize=%d KiB (%.1f%%), on_disk=%d KiB\n\n",
		stats.UsedBytes/1024, stats.MapSize/1024, stats.UtilizationPct, stats.OnDiskBytes/1024))
	if len(entries) == 0 {
		sb.WriteString("  (empty)\n")
		diagPrint(sb.String())
		return 0
	}
	sb.WriteString(fmt.Sprintf("%-32s %s\n", "KEY", "VALUE"))
	sb.WriteString(strings.Repeat("-", 72) + "\n")
	for _, e := range entries {
		val := e.Value
		if strings.HasSuffix(e.Key, "_b64") && len(val) > 40 {
			val = val[:40] + "... (redacted/truncated)"
		}
		sb.WriteString(fmt.Sprintf("%-32s %s\n", e.Key, val))
	}
	diagPrint(sb.String())
	return 0
}

func runSnapshots(layout *paths.Layout, argv []string) int {
	fs := flag.NewFlagSet("snapshots", flag.ContinueOnError)
	full := fs.Bool("full", false, "include full snapshot file contents")
	asJSON := fs.Bool("json", false, "output structured JSON")
	if err := fs.Parse(argv); err != nil {
		return 2
	}

	st, err := openReadOnly(layout)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	defer st.Close()

	var (
		initial      *engine.InitialBaseline
		mainS        *engine.Snapshot
		pendingMap   map[string]string
		errorsMap    map[string]string
	)
	_ = st.View(func(tx *store.ReadTx) error {
		if raw, err := tx.Get(store.DBConfigSnapshots, []byte("initial_import")); err == nil {
			var b engine.InitialBaseline
			if json.Unmarshal(raw, &b) == nil {
				initial = &b
			}
		}
		if raw, err := tx.Get(store.DBConfigSnapshots, []byte("last_rendered_main")); err == nil {
			var s engine.Snapshot
			if json.Unmarshal(raw, &s) == nil {
				mainS = &s
			}
		}
		if raw, err := tx.Get(store.DBConfigSnapshots, []byte("last_rendered_pending")); err == nil {
			_ = json.Unmarshal(raw, &pendingMap)
		}
		if raw, err := tx.Get(store.DBConfigSnapshots, []byte("last_rendered_errors")); err == nil {
			_ = json.Unmarshal(raw, &errorsMap)
		}
		return nil
	})

	if *asJSON {
		out := map[string]any{
			"initial_import":        initial,
			"last_rendered_main":    mainS,
			"last_rendered_pending": pendingMap,
			"last_rendered_errors":  errorsMap,
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
		return 0
	}

	fmt.Println("=== Immutable Initial Baseline (config_snapshots/initial_import) ===")
	if initial == nil {
		fmt.Println("  (none)")
	} else {
		fmt.Printf("  CapturedAt: %s (%d file(s))\n", initial.CapturedAt, len(initial.Files))
		if ts := initial.Tags.FormatSummary(); ts != "" {
			fmt.Printf("  Tags:       %s\n", ts)
		}
		for _, f := range initial.Files {
			fmt.Printf("  - rel=%-45s bytes=%-6d sha256=%s... orig=%s\n", f.RelativePath, len(f.Content), shortHash(f.SHA256), f.Path)
			if *full {
				fmt.Printf("    --- content ---\n%s\n    ---------------\n", f.Content)
			}
		}
	}

	fmt.Println("\n=== Last Rendered Snapshots ===")
	if mainS == nil {
		fmt.Println("  main: (none)")
	} else {
		fmt.Printf("  main: path=%s bytes=%d sha256=%s... rendered_at=%s\n", mainS.Path, len(mainS.Content), shortHash(mainS.SHA256), mainS.RenderedAt)
		if ts := mainS.Tags.FormatSummary(); ts != "" {
			fmt.Printf("        tags: %s\n", ts)
		}
		if *full && mainS.Content != "" {
			fmt.Printf("    --- content ---\n%s\n    ---------------\n", mainS.Content)
		}
	}
	fmt.Printf("  conf.pending.d/: %d file(s)\n", len(pendingMap))
	for name, hash := range pendingMap {
		fmt.Printf("    - %s (sha256=%s...)\n", name, shortHash(hash))
	}
	fmt.Printf("  conf.errors.d/:  %d file(s)\n", len(errorsMap))
	for name, hash := range errorsMap {
		fmt.Printf("    - %s (sha256=%s...)\n", name, shortHash(hash))
	}
	return 0
}

func runWriter(layout *paths.Layout, argv []string) int {
	fs := flag.NewFlagSet("writer", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output structured JSON")
	if err := fs.Parse(argv); err != nil {
		return 2
	}

	ks, err := ipckey.DefaultStore(layout)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	coord, err := writer.NewCoordinator(layout, ks, codec.PassthroughCodec{})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	status, err := coord.InspectWriter()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(status)
		return 0
	}
	fmt.Printf("Keystore: %s (%s)\n", ks.Backend(), ks.Location())
	fmt.Printf("LockHeld: %v\n", status.LockHeld)
	if status.Record != nil {
		fmt.Printf("State:    %s\n", status.Record.State)
		if status.Record.OwnerID != "" {
			fmt.Printf("OwnerID:  %s (pid=%d, started=%s)\n", status.Record.OwnerID, status.Record.PID, status.Record.StartedAt)
			fmt.Printf("KeyItem:  %s (present=%v)\n", status.Record.KeychainItem, status.KeyPresent)
			fmt.Printf("SockLive: %v\n", status.SocketAlive)
		}
	} else {
		fmt.Println("State:    NO_WRITER (no record)")
	}
	if status.Diagnostic != "" {
		fmt.Printf("Diag:     %s\n", status.Diagnostic)
	}
	return 0
}

func runAudit(layout *paths.Layout, argv []string) int {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output structured JSON")
	if err := fs.Parse(argv); err != nil {
		return 2
	}

	st, err := openReadOnly(layout)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			fmt.Println("(LMDB store not initialized)")
			return 0
		}
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	defer st.Close()

	var entries []store.AuditEntry
	err = st.View(func(tx *store.ReadTx) error {
		kvs, lerr := tx.ListPrefix(store.DBAuditLog, nil)
		if lerr != nil {
			return lerr
		}
		for _, kv := range kvs {
			var e store.AuditEntry
			if json.Unmarshal(kv.Value, &e) == nil {
				entries = append(entries, e)
			}
		}
		return nil
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(entries)
		return 0
	}
	if len(entries) == 0 {
		fmt.Println("(audit_log empty)")
		return 0
	}
	for _, e := range entries {
		tagSuffix := ""
		if ts := e.Tags.FormatSummary(); ts != "" {
			tagSuffix = "  [" + ts + "]"
		}
		fmt.Printf("%s  %-22s  %s%s\n", e.Timestamp, e.Action, e.Detail, tagSuffix)
	}
	return 0
}

func prettyValue(v any, full bool) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("  ", "  ")
	if err := enc.Encode(v); err != nil {
		return fmt.Sprintf("  %v\n", v)
	}
	s := "  " + strings.TrimSpace(buf.String()) + "\n"
	const maxPreview = 1200
	if !full && len(s) > maxPreview {
		return s[:maxPreview] + "\n  ... (truncated; pass --full to show complete value)\n"
	}
	return s
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}
