package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/ssh-manager/ssh-manager/internal/codec"
	"github.com/ssh-manager/ssh-manager/internal/config"
	"github.com/ssh-manager/ssh-manager/internal/dispatch"
	"github.com/ssh-manager/ssh-manager/internal/engine"
	"github.com/ssh-manager/ssh-manager/internal/idgen"
	"github.com/ssh-manager/ssh-manager/internal/ipckey"
	"github.com/ssh-manager/ssh-manager/internal/paths"
	"github.com/ssh-manager/ssh-manager/internal/sshconfig"
	"github.com/ssh-manager/ssh-manager/internal/statekv"
	"github.com/ssh-manager/ssh-manager/internal/store"
	"github.com/ssh-manager/ssh-manager/internal/version"
	"github.com/ssh-manager/ssh-manager/internal/writer"
)

// App holds dependencies shared by CLI and NDJSON stdio command handlers.
type App struct {
	Layout *paths.Layout
	Router *dispatch.Router
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
}

// NewApp creates a wired App and registers all Phase 1 commands on its Router.
func NewApp(layout *paths.Layout, stdin io.Reader, stdout, stderr io.Writer) *App {
	app := &App{
		Layout: layout,
		Router: dispatch.NewRouter(),
		Stdin:  stdin,
		Stdout: stdout,
		Stderr: stderr,
	}
	app.registerCommands()
	return app
}

func (a *App) coordinator() (*writer.Coordinator, error) {
	ks, err := ipckey.DefaultStore(a.Layout)
	if err != nil {
		return nil, err
	}
	coord, err := writer.NewCoordinator(a.Layout, ks, codec.PassthroughCodec{})
	if err != nil {
		return nil, err
	}
	if idleEnv := os.Getenv("SSH_MANAGER_WRITER_IDLE"); idleEnv != "" {
		if d, derr := time.ParseDuration(idleEnv); derr == nil && d > 0 {
			coord.IdleTimeout = d
		}
	}
	return coord, nil
}

func (a *App) engine() (*engine.Engine, *writer.Coordinator, error) {
	coord, err := a.coordinator()
	if err != nil {
		return nil, nil, err
	}
	return engine.New(a.Layout, coord), coord, nil
}

func (a *App) registerCommands() {
	a.Router.Register(&dispatch.CommandDef{
		Path:    "help",
		Summary: "Show available ssh-manager commands",
		Usage:   "ssh-manager help",
		Handler: a.cmdHelp,
	})

	a.Router.Register(&dispatch.CommandDef{
		Path:    "version",
		Summary: "Show ssh-manager SemVer and build number",
		Usage:   "ssh-manager version [--json]",
		Handler: a.cmdVersion,
	})

	a.Router.Register(&dispatch.CommandDef{
		Path:    "init",
		Summary: "Initialize isolated per-user LMDB store and dedicated keychain",
		Usage:   "ssh-manager init [--password <pass>] [--import] [--no-render] [--on-conflict <strategy>]",
		BoolFlags: map[string]bool{
			"import":    true,
			"no-render": true,
		},
		Handler: a.cmdInit,
	})

	a.Router.Register(&dispatch.CommandDef{
		Path:    "unlock",
		Summary: "Unlock ssh-manager's dedicated per-user keychain",
		Usage:   "ssh-manager unlock [--password <pass>]",
		Handler: a.cmdUnlock,
	})

	a.Router.Register(&dispatch.CommandDef{
		Path:    "import",
		Summary: "Recursively import ~/.ssh/config and all Include files (captures immutable baseline on first import)",
		Usage:   "ssh-manager import [--on-conflict keep-first|keep-last|quarantine|abort|interactive] [--no-render]",
		BoolFlags: map[string]bool{
			"no-render": true,
		},
		Handler: a.cmdImport,
	})

	a.Router.Register(&dispatch.CommandDef{
		Path:    "list",
		Summary: "List managed SSH config blocks, bindings, and statuses",
		Usage:   "ssh-manager list [--status all|active|pending_confirmation|quarantined] [--json]",
		Handler: a.cmdList,
	})

	a.Router.Register(&dispatch.CommandDef{
		Path:    "show",
		Summary: "Show full details and directives for a host alias or block ID",
		Usage:   "ssh-manager show <host-or-id> [--json]",
		Handler: a.cmdShow,
	})

	a.Router.Register(&dispatch.CommandDef{
		Path:    "diff",
		Summary: "Show on-disk drift in ~/.ssh/config, conf.pending.d/, and conf.errors.d/ against LMDB snapshots",
		Usage:   "ssh-manager diff [--json]",
		Handler: a.cmdDiff,
	})

	a.Router.Register(&dispatch.CommandDef{
		Path:    "sync",
		Summary: "Reconcile external edits and conf.pending.d/conf.errors.d edits, validate with OpenSSH, and re-render",
		Usage:   "ssh-manager sync [--json]",
		Handler: a.cmdSync,
	})

	a.Router.Register(&dispatch.CommandDef{
		Path:    "confirm",
		Summary: "Explicitly confirm pending config blocks by UUID (or unique short prefix); --all is disabled",
		Usage:   "ssh-manager confirm <uuid-or-prefix>... [--no-render]",
		BoolFlags: map[string]bool{
			"all":       true, // parsed explicitly so we return a clear refusal message (CR-007)
			"no-render": true,
		},
		Handler: a.cmdConfirm,
	})

	a.Router.Register(&dispatch.CommandDef{
		Path:    "render",
		Summary: "Safely reconcile, validate with OpenSSH, back up, and atomically render ~/.ssh/config",
		Usage:   "ssh-manager render [--json]",
		Handler: a.cmdRender,
	})

	a.Router.Register(&dispatch.CommandDef{
		Path:    "rollback",
		Summary: "Restore ~/.ssh/config from the immutable initial baseline or a timestamped backup",
		Usage:   "ssh-manager rollback [--initial | --backup <name>]",
		BoolFlags: map[string]bool{
			"initial": true,
		},
		Handler: a.cmdRollback,
	})

	a.Router.Register(&dispatch.CommandDef{
		Path:    "doctor",
		Summary: "Diagnose permissions, LMDB health, ephemeral writer state, keychain isolation, and OpenSSH validity",
		Usage:   "ssh-manager doctor [--reset-writer] [--json]",
		BoolFlags: map[string]bool{
			"reset-writer": true,
		},
		Handler: a.cmdDoctor,
	})

	a.Router.Register(&dispatch.CommandDef{
		Path:    "config",
		Summary: "Inspect, update, export, or import durable app configuration domains in vault.lmdb/tool_config",
		Usage:   "ssh-manager config <get [domain[.key]] | set <domain.key> <val> | export [--format yaml|json] [--out <file>] | import <file>>",
		Handler: a.cmdConfig,
	})

	a.Router.Register(&dispatch.CommandDef{
		Path:    "db",
		Summary: "Database maintenance operations (e.g., compact vault.lmdb via MDB_CP_COMPACT)",
		Usage:   "ssh-manager db compact [--json]",
		Handler: a.cmdDB,
	})
}

func (a *App) cmdHelp(_ context.Context, _ *dispatch.Request) *dispatch.Response {
	cmds := a.Router.Commands()
	var sb strings.Builder
	sb.WriteString("ssh-manager — Per-user encrypted SSH configuration manager (Phase 1)\n\nCommands:\n")
	list := make([]map[string]string, 0, len(cmds))
	for _, c := range cmds {
		sb.WriteString(fmt.Sprintf("  %-12s %s\n", c.Path, c.Summary))
		list = append(list, map[string]string{
			"command": c.Path,
			"summary": c.Summary,
			"usage":   c.Usage,
		})
	}
	sb.WriteString("  stdio        Run newline-delimited JSON dispatcher on stdin/stdout (Electron GUI mode)\n")
	sb.WriteString("\nGlobal flags:\n  --color=auto|always|never  Semantic ANSI color mode (honors NO_COLOR; off for --json/pipes)\n  --json                     Output structured JSON\n  --version, -v              Show SemVer + build number\n  --help, -h                 Show help\n")
	return dispatch.OK(map[string]any{"commands": list}, sb.String())
}

func (a *App) cmdVersion(_ context.Context, _ *dispatch.Request) *dispatch.Response {
	info := version.Current()
	return dispatch.OK(info, fmt.Sprintf("ssh-manager %s\n", info.Full))
}

func (a *App) cmdInit(ctx context.Context, req *dispatch.Request) *dispatch.Response {
	for _, d := range []string{a.Layout.SSHDir, a.Layout.ManagerDir, a.Layout.RunDir, a.Layout.BackupsDir, a.Layout.PendingDir, a.Layout.ErrorsDir} {
		if err := paths.EnsureSecureDir(d); err != nil {
			return dispatch.Fail("INIT_DIR_FAILED", err.Error(), nil)
		}
	}

	ks, err := ipckey.DefaultStore(a.Layout)
	if err != nil {
		return dispatch.Fail("KEYSTORE_ERROR", err.Error(), nil)
	}
	password := req.StringFlag("password", os.Getenv("SSH_MANAGER_KEYCHAIN_PASSWORD"))
	if password == "" && ks.Backend() == "macos-isolated-keychain" {
		if _, statErr := os.Lstat(ks.Location()); os.IsNotExist(statErr) {
			password, err = a.promptNewKeychainPassword(ks.Location())
			if err != nil {
				return dispatch.Fail("KEYSTORE_INIT_FAILED", err.Error(), nil)
			}
		}
	}
	if err := ks.Init(password); err != nil {
		return dispatch.Fail("KEYSTORE_INIT_FAILED", fmt.Sprintf("initialize isolated keystore (%s): %v", ks.Backend(), err), nil)
	}

	defCfg := config.Defaults()
	estMapSize := engine.EstimateInitialVaultSize(
		a.Layout.HomeDir,
		a.Layout.SSHDir,
		a.Layout.SSHConfig,
		defCfg.Storage.InitialSizeMultiplier,
		defCfg.Storage.MinVaultMapSizeBytes,
		defCfg.Storage.MaxMapSizeBytes,
	)

	// Initialize Schema v2 vault.lmdb and flat KV state.lmdb, then close before any writer spawns.
	st, err := store.Open(a.Layout.LMDBDir, store.Options{
		ReadOnly:           false,
		Codec:              codec.PassthroughCodec{},
		MapSize:            estMapSize,
		MaxMapSize:         defCfg.Storage.MaxMapSizeBytes,
		ResizeThresholdPct: defCfg.Storage.ResizeThresholdPct,
		GrowthFactor:       defCfg.Storage.GrowthFactor,
	})
	if err != nil {
		return dispatch.Fail("LMDB_INIT_FAILED", err.Error(), nil)
	}
	actualMapSize := st.MapSize()
	_ = st.Close()

	sdb, err := statekv.Open(a.Layout.StateLMDBDir, statekv.Options{
		ReadOnly: false,
		MapSize:  defCfg.Storage.StateMapSizeBytes,
	})
	if err != nil {
		return dispatch.Fail("STATE_DB_INIT_FAILED", err.Error(), nil)
	}
	_ = sdb.Set(statekv.KeyWriterState, string(writer.StateNoWriter))
	_ = sdb.Close()

	result := map[string]any{
		"schema_version":      store.SchemaVersion,
		"manager_dir":         a.Layout.ManagerDir,
		"lmdb_dir":            a.Layout.LMDBDir,
		"state_lmdb_dir":      a.Layout.StateLMDBDir,
		"vault_mapsize_bytes": actualMapSize,
		"keystore_backend":    ks.Backend(),
		"keystore_path":       ks.Location(),
	}
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Initialized ssh-manager vault (Schema v%d) at %s\n", store.SchemaVersion, a.Layout.ManagerDir))
	sb.WriteString(fmt.Sprintf("  Vault LMDB: %s (estimated mapsize: %d KiB, demand-allocated)\n", a.Layout.LMDBDir, actualMapSize/1024))
	sb.WriteString(fmt.Sprintf("  State LMDB: %s (flat KV runtime state)\n", a.Layout.StateLMDBDir))
	sb.WriteString(fmt.Sprintf("  IPC keystore (%s): %s\n", ks.Backend(), ks.Location()))

	if req.BoolFlag("import") {
		if _, err := os.Stat(a.Layout.SSHConfig); err == nil {
			impResp := a.cmdImport(ctx, req)
			if !impResp.OK {
				return impResp
			}
			result["import"] = impResp.Data
			sb.WriteString("\n" + impResp.Text)
		}
	}

	return dispatch.OK(result, sb.String())
}

func (a *App) cmdUnlock(_ context.Context, req *dispatch.Request) *dispatch.Response {
	ks, err := ipckey.DefaultStore(a.Layout)
	if err != nil {
		return dispatch.Fail("KEYSTORE_ERROR", err.Error(), nil)
	}
	password := req.StringFlag("password", os.Getenv("SSH_MANAGER_KEYCHAIN_PASSWORD"))
	if password == "" && ks.Backend() == "macos-isolated-keychain" {
		if _, isTTY := isTerminal(a.Stdin); isTTY {
			password, err = a.promptUnlockKeychainPassword(ks.Location())
			if err != nil {
				return dispatch.Fail("UNLOCK_FAILED", err.Error(), nil)
			}
		}
	}
	if err := ks.Unlock(password); err != nil {
		return dispatch.Fail("UNLOCK_FAILED", err.Error(), nil)
	}
	return dispatch.OK(map[string]any{
		"backend":  ks.Backend(),
		"location": ks.Location(),
		"unlocked": true,
	}, fmt.Sprintf("Unlocked dedicated keystore (%s: %s)\n", ks.Backend(), ks.Location()))
}

func (a *App) cmdImport(ctx context.Context, req *dispatch.Request) *dispatch.Response {
	eng, _, err := a.engine()
	if err != nil {
		return dispatch.Fail("ENGINE_INIT_FAILED", err.Error(), nil)
	}

	strategy := sshconfig.ConflictStrategy(req.StringFlag("on-conflict", string(sshconfig.ConflictKeepFirst)))
	renderNow := !req.BoolFlag("no-render")

	var promptFn sshconfig.ConflictResolutionFunc
	if strategy == sshconfig.ConflictInteractive {
		promptFn = a.interactiveConflictPrompt
	}

	summary, err := eng.Import(ctx, strategy, promptFn, renderNow)
	if err != nil {
		return dispatch.Fail("IMPORT_FAILED", err.Error(), nil)
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Imported %d blocks from %d file(s): %d active, %d quarantined\n",
		summary.TotalBlocks, summary.OriginalFilesCount, summary.ActiveBlocks, summary.QuarantinedBlocks))
	if summary.CapturedBaseline {
		sb.WriteString(fmt.Sprintf("  Captured immutable initial baseline -> %s\n", a.Layout.InitialBackup))
	}
	if summary.Rendered {
		sb.WriteString(fmt.Sprintf("  Rendered managed config -> %s\n", a.Layout.SSHConfig))
		if summary.QuarantinedBlocks > 0 {
			sb.WriteString(fmt.Sprintf("  Quarantined blocks staged -> %s/<uuid>.conf\n", a.Layout.ErrorsDir))
		}
	}
	for _, w := range summary.Warnings {
		sb.WriteString(fmt.Sprintf("  [warning] %s: %s\n", w.Code, w.Message))
	}
	for _, e := range summary.Errors {
		sb.WriteString(fmt.Sprintf("  [error]   %s: %s\n", e.Code, e.Message))
	}
	return dispatch.OK(summary, sb.String())
}

func (a *App) cmdList(_ context.Context, req *dispatch.Request) *dispatch.Response {
	eng, _, err := a.engine()
	if err != nil {
		return dispatch.Fail("ENGINE_INIT_FAILED", err.Error(), nil)
	}
	st, err := eng.LoadState()
	if err != nil {
		return dispatch.Fail("LOAD_STATE_FAILED", err.Error(), nil)
	}

	statusFilter := req.StringFlag("status", "all")
	var items []engine.HostBinding
	var sb strings.Builder
	for _, b := range st.Blocks {
		if statusFilter != "all" && string(b.Status) != statusFilter {
			continue
		}
		hb := engine.HostBinding{
			BlockID:       b.ID,
			Kind:          b.Kind,
			Patterns:      b.Patterns,
			IdentityFiles: b.AllValues("identityfile"),
			SourceFile:    b.SourceFile,
			Status:        b.Status,
			ErrorMessage:  b.ErrorMessage,
			Tags:          b.Tags,
		}
		hb.HostName, _ = b.FirstValue("hostname")
		hb.User, _ = b.FirstValue("user")
		hb.Port, _ = b.FirstValue("port")
		hb.IdentityAgent, _ = b.FirstValue("identityagent")
		hb.ForwardAgent, _ = b.FirstValue("forwardagent")
		hb.ProxyJump, _ = b.FirstValue("proxyjump")
		items = append(items, hb)

		target := hb.HostName
		if target == "" {
			target = "-"
		}
		sb.WriteString(fmt.Sprintf("%-10s %-22s %-24s target=%-20s", idgen.ShortPrefix(b.ID), "["+string(b.Status)+"]", b.DisplayName(), target))
		if hb.User != "" {
			sb.WriteString(" user=" + hb.User)
		}
		if hb.Port != "" {
			sb.WriteString(" port=" + hb.Port)
		}
		if hb.ErrorMessage != "" {
			sb.WriteString(" ERROR=" + hb.ErrorMessage)
		}
		sb.WriteByte('\n')
	}
	if len(items) == 0 {
		sb.WriteString("No managed blocks found.\n")
	}
	return dispatch.OK(map[string]any{"blocks": items, "count": len(items)}, sb.String())
}

func (a *App) cmdShow(_ context.Context, req *dispatch.Request) *dispatch.Response {
	if len(req.Args) == 0 {
		return dispatch.Fail("MISSING_ARGUMENT", "usage: ssh-manager show <host-or-id>", nil)
	}
	query := req.Args[0]
	eng, _, err := a.engine()
	if err != nil {
		return dispatch.Fail("ENGINE_INIT_FAILED", err.Error(), nil)
	}
	st, err := eng.LoadState()
	if err != nil {
		return dispatch.Fail("LOAD_STATE_FAILED", err.Error(), nil)
	}

	var matched []*sshconfig.Block
	allIDs := make([]string, 0, len(st.Blocks))
	byID := make(map[string]*sshconfig.Block, len(st.Blocks))
	for _, b := range st.Blocks {
		allIDs = append(allIDs, b.ID)
		byID[b.ID] = b
		if b.ID == query {
			matched = append(matched, b)
			continue
		}
		for _, p := range b.Patterns {
			if p == query {
				matched = append(matched, b)
				break
			}
		}
	}
	if len(matched) == 0 {
		if resolved, rerr := idgen.ResolvePrefix(query, allIDs); rerr == nil {
			if b, ok := byID[resolved]; ok {
				matched = append(matched, b)
			}
		} else if errors.Is(rerr, idgen.ErrAmbiguousPrefix) {
			return dispatch.Fail("AMBIGUOUS_ID", rerr.Error(), nil)
		}
	}
	if len(matched) == 0 {
		return dispatch.Fail("NOT_FOUND", fmt.Sprintf("no block found matching %q", query), nil)
	}

	issues := engine.FilterIssues(sshconfig.ValidateBlocks(matched, a.Layout.HomeDir, a.Layout.SSHDir), st.AppConfig)
	var sb strings.Builder
	for i, b := range matched {
		if i > 0 {
			sb.WriteString("\n---\n")
		}
		sb.WriteString(fmt.Sprintf("ID:     %s\nStatus: %s\nSource: %s:%d\n", b.ID, b.Status, b.SourceFile, b.SourceLine))
		if b.ErrorMessage != "" {
			sb.WriteString(fmt.Sprintf("Error:  %s\n", b.ErrorMessage))
		}
		if b.Suggestion != "" {
			sb.WriteString(fmt.Sprintf("# SUGGESTION: %s\n", b.Suggestion))
		}
		sb.WriteString("\n" + sshconfig.RenderBlock(b))
	}
	for _, iss := range issues {
		sb.WriteString(fmt.Sprintf("\n[%s] %s: %s", iss.Severity, iss.Code, iss.Message))
	}
	sb.WriteByte('\n')
	return dispatch.OK(map[string]any{"blocks": matched, "issues": issues}, sb.String())
}

func (a *App) cmdDiff(_ context.Context, _ *dispatch.Request) *dispatch.Response {
	eng, _, err := a.engine()
	if err != nil {
		return dispatch.Fail("ENGINE_INIT_FAILED", err.Error(), nil)
	}
	rep, err := eng.Diff()
	if err != nil {
		return dispatch.Fail("DIFF_FAILED", err.Error(), nil)
	}
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Main config drifted:      %v\n", rep.MainDrifted))
	sb.WriteString(fmt.Sprintf("conf.pending.d/ drifted:  %v\n", rep.PendingDrifted))
	sb.WriteString(fmt.Sprintf("conf.errors.d/ drifted:   %v\n", rep.ErrorsDrifted))
	sb.WriteString(fmt.Sprintf("Pending confirmation:     %d\n", rep.PendingCount))
	sb.WriteString(fmt.Sprintf("Quarantined blocks:       %d\n", rep.QuarantinedCount))
	if len(rep.AddedOrChanged) > 0 {
		sb.WriteString("Added/changed on disk:    " + strings.Join(rep.AddedOrChanged, ", ") + "\n")
	}
	if len(rep.RemovedFromMain) > 0 {
		sb.WriteString("Removed from disk:        " + strings.Join(rep.RemovedFromMain, ", ") + "\n")
	}
	if len(rep.EditedPendingIDs) > 0 {
		sb.WriteString("Edited pending entries:   " + strings.Join(rep.EditedPendingIDs, ", ") + "\n")
	}
	if len(rep.EditedErrorIDs) > 0 {
		sb.WriteString("Edited error entries:     " + strings.Join(rep.EditedErrorIDs, ", ") + "\n")
	}
	return dispatch.OK(rep, sb.String())
}

func (a *App) cmdSync(ctx context.Context, _ *dispatch.Request) *dispatch.Response {
	eng, _, err := a.engine()
	if err != nil {
		return dispatch.Fail("ENGINE_INIT_FAILED", err.Error(), nil)
	}
	sum, err := eng.Sync(ctx)
	if err != nil {
		return dispatch.Fail("SYNC_FAILED", err.Error(), nil)
	}
	return dispatch.OK(sum, formatSyncSummary(sum, a.Layout))
}

func (a *App) cmdRender(ctx context.Context, _ *dispatch.Request) *dispatch.Response {
	eng, _, err := a.engine()
	if err != nil {
		return dispatch.Fail("ENGINE_INIT_FAILED", err.Error(), nil)
	}
	sum, err := eng.Render(ctx)
	if err != nil {
		return dispatch.Fail("RENDER_FAILED", err.Error(), nil)
	}
	return dispatch.OK(sum, formatSyncSummary(sum, a.Layout))
}

func (a *App) cmdConfirm(ctx context.Context, req *dispatch.Request) *dispatch.Response {
	if req.BoolFlag("all") {
		return dispatch.Fail("CONFIRM_ALL_DISABLED", "confirm --all is disabled by design (CR-007); review and confirm each pending block explicitly by UUID or unique short prefix", nil)
	}
	if len(req.Args) == 0 {
		return dispatch.Fail("MISSING_ARGUMENT", "specify one or more pending block UUIDs (or unique short prefixes); --all is disabled", nil)
	}
	eng, _, err := a.engine()
	if err != nil {
		return dispatch.Fail("ENGINE_INIT_FAILED", err.Error(), nil)
	}
	renderIfClear := !req.BoolFlag("no-render")
	res, err := eng.Confirm(ctx, req.Args, renderIfClear)
	if err != nil {
		return dispatch.Fail("CONFIRM_FAILED", err.Error(), nil)
	}
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Confirmed %d block(s): %s\n", len(res.ConfirmedIDs), strings.Join(res.ConfirmedIDs, ", ")))
	if res.Rendered {
		sb.WriteString(fmt.Sprintf("0 pending reviews remaining — auto-rendered into %s\n", a.Layout.SSHConfig))
	} else if res.RemainingPending > 0 {
		sb.WriteString(fmt.Sprintf("Batched in LMDB (%d pending review(s) remain; dirty_at=%s). Run 'ssh-manager render' anytime or confirm remaining blocks to auto-render.\n",
			res.RemainingPending, res.DirtyAt))
	} else if res.BlockedReason != "" {
		sb.WriteString(fmt.Sprintf("Confirmed in LMDB (dirty_at=%s), auto-render deferred (%s). Run 'ssh-manager render' when ready.\n",
			res.DirtyAt, res.BlockedReason))
	}
	return dispatch.OK(res, sb.String())
}

func (a *App) cmdRollback(ctx context.Context, req *dispatch.Request) *dispatch.Response {
	eng, _, err := a.engine()
	if err != nil {
		return dispatch.Fail("ENGINE_INIT_FAILED", err.Error(), nil)
	}
	initial := req.BoolFlag("initial")
	backupName := req.StringFlag("backup", "")
	restored, err := eng.Rollback(ctx, backupName, initial)
	if err != nil {
		return dispatch.Fail("ROLLBACK_FAILED", err.Error(), nil)
	}
	return dispatch.OK(map[string]any{
		"initial":        initial,
		"restored_files": restored,
	}, fmt.Sprintf("Restored %d file(s): %s\n", len(restored), strings.Join(restored, ", ")))
}

func (a *App) cmdDoctor(ctx context.Context, req *dispatch.Request) *dispatch.Response {
	eng, coord, err := a.engine()
	if err != nil {
		return dispatch.Fail("ENGINE_INIT_FAILED", err.Error(), nil)
	}

	report := map[string]any{
		"manager_dir":      a.Layout.ManagerDir,
		"keystore_backend": coord.KeyStore.Backend(),
		"keystore_path":    coord.KeyStore.Location(),
	}
	var sb strings.Builder
	healthy := true

	// 1. Check directory permissions.
	dirErr := paths.VerifySecureDir(a.Layout.ManagerDir)
	report["manager_dir_ok"] = dirErr == nil
	if dirErr != nil {
		healthy = false
		sb.WriteString(fmt.Sprintf("[FAIL] manager dir: %v\n", dirErr))
	} else {
		sb.WriteString(fmt.Sprintf("[OK]   manager dir (%s, 0700)\n", a.Layout.ManagerDir))
	}

	// 2. Writer state / optional reset.
	if req.BoolFlag("reset-writer") {
		recov, rerr := coord.ResetWriter(ctx, true)
		if rerr != nil {
			healthy = false
			report["reset_error"] = rerr.Error()
			sb.WriteString(fmt.Sprintf("[FAIL] writer reset: %v\n", rerr))
		} else {
			report["recovery"] = recov
			sb.WriteString(fmt.Sprintf("[OK]   writer reset complete (stale=%v, cleared_readers=%d)\n", recov.HadStaleRecord, recov.ClearedLMDBReaders))
		}
	}

	wStatus, werr := coord.InspectWriter()
	if werr != nil {
		healthy = false
		report["writer_error"] = werr.Error()
		sb.WriteString(fmt.Sprintf("[FAIL] writer inspect: %v\n", werr))
	} else {
		report["writer"] = wStatus
		if wStatus.NeedsRecover {
			healthy = false
			sb.WriteString(fmt.Sprintf("[WARN] writer: %s\n", wStatus.Diagnostic))
		} else {
			stateName := "NO_WRITER"
			if wStatus.Record != nil && wStatus.Record.State != "" {
				stateName = string(wStatus.Record.State)
			}
			sb.WriteString(fmt.Sprintf("[OK]   writer state=%s lock_held=%v\n", stateName, wStatus.LockHeld))
		}
	}

	// 3. OpenSSH verification of current ~/.ssh/config + conf.pending.d/*.conf if present.
	if rawMain, rerr := os.ReadFile(a.Layout.SSHConfig); rerr == nil {
		pendingFiles := make(map[string]string)
		if ents, derr := os.ReadDir(a.Layout.PendingDir); derr == nil {
			for _, ent := range ents {
				if !ent.IsDir() && strings.HasSuffix(ent.Name(), ".conf") {
					if b, berr := os.ReadFile(a.Layout.PendingDir + "/" + ent.Name()); berr == nil {
						pendingFiles[ent.Name()] = string(b)
					}
				}
			}
		}
		if verr := eng.Verifier.VerifyConfig(string(rawMain), pendingFiles, nil); verr != nil {
			healthy = false
			report["openssh_ok"] = false
			report["openssh_error"] = verr.Error()
			sb.WriteString(fmt.Sprintf("[FAIL] OpenSSH validation: %v\n", verr))
		} else {
			report["openssh_ok"] = true
			sb.WriteString("[OK]   OpenSSH config validation passed (ssh -F -G)\n")
		}
	} else if !errors.Is(rerr, os.ErrNotExist) {
		healthy = false
		sb.WriteString(fmt.Sprintf("[FAIL] read %s: %v\n", a.Layout.SSHConfig, rerr))
	}

	// 4. Initial baseline & LMDB capacity telemetry check.
	if st, serr := eng.LoadState(); serr == nil {
		hasInitial := st.Initial != nil && len(st.Initial.Files) > 0
		report["has_initial_baseline"] = hasInitial
		if hasInitial {
			sb.WriteString(fmt.Sprintf("[OK]   immutable initial baseline preserved (%d file(s))\n", len(st.Initial.Files)))
		} else {
			sb.WriteString("[INFO] no initial baseline yet (run 'ssh-manager import')\n")
		}
	}

	if vst, verr := store.Open(a.Layout.LMDBDir, store.Options{ReadOnly: true, Codec: codec.PassthroughCodec{}}); verr == nil {
		if stats, serr := vst.Stats(); serr == nil {
			report["vault_storage"] = stats
			sb.WriteString(fmt.Sprintf("[OK]   vault.lmdb (Schema v%d): used=%d KiB / mapsize=%d KiB (%.1f%%), on_disk=%d KiB\n",
				store.SchemaVersion, stats.UsedBytes/1024, stats.MapSize/1024, stats.UtilizationPct, stats.OnDiskBytes/1024))
		}
		_ = vst.Close()
	}
	if sdb, serr := statekv.Open(a.Layout.StateLMDBDir, statekv.Options{ReadOnly: true}); serr == nil {
		if stats, sterr := sdb.Stats(); sterr == nil {
			report["state_storage"] = stats
			sb.WriteString(fmt.Sprintf("[OK]   state.lmdb (flat KV): %d key(s), used=%d KiB / mapsize=%d KiB (%.1f%%)\n",
				stats.Entries, stats.UsedBytes/1024, stats.MapSize/1024, stats.UtilizationPct))
		}
		_ = sdb.Close()
	}

	if dStatus, derr := eng.CheckDirtyOnStartup(ctx, false); derr == nil && dStatus != nil && dStatus.Dirty {
		report["dirty_status"] = dStatus
		if dStatus.Expired {
			sb.WriteString(fmt.Sprintf("[WARN] %s\n", dStatus.Message))
		} else {
			sb.WriteString(fmt.Sprintf("[INFO] unrendered confirmed changes pending since %s (blocked=%s)\n", dStatus.DirtyAt, dStatus.BlockedReason))
		}
	}

	report["healthy"] = healthy
	return dispatch.OK(report, sb.String())
}

func (a *App) cmdConfig(ctx context.Context, req *dispatch.Request) *dispatch.Response {
	if len(req.Args) == 0 {
		return dispatch.Fail("MISSING_ARGUMENT", "usage: ssh-manager config <get [domain[.key]] | set <domain.key> <val> | export [--format yaml|json] [--out <file>] | import <file>>", nil)
	}
	eng, _, err := a.engine()
	if err != nil {
		return dispatch.Fail("ENGINE_INIT_FAILED", err.Error(), nil)
	}

	sub := strings.ToLower(req.Args[0])
	switch sub {
	case "get":
		cfg, err := eng.LoadConfig()
		if err != nil {
			return dispatch.Fail("LOAD_CONFIG_FAILED", err.Error(), nil)
		}
		key := ""
		if len(req.Args) > 1 {
			key = req.Args[1]
		}
		val, err := cfg.Get(key)
		if err != nil {
			return dispatch.Fail("UNKNOWN_CONFIG_KEY", err.Error(), nil)
		}
		if key == "" {
			return dispatch.OK(val, cfg.MarshalYAML())
		}
		b, _ := json.MarshalIndent(val, "", "  ")
		return dispatch.OK(map[string]any{"key": key, "value": val}, fmt.Sprintf("%s = %s\n", key, string(b)))

	case "set":
		if len(req.Args) < 3 {
			return dispatch.Fail("MISSING_ARGUMENT", "usage: ssh-manager config set <domain.key> <value>", nil)
		}
		key, val := req.Args[1], req.Args[2]
		cfg, err := eng.LoadConfig()
		if err != nil {
			return dispatch.Fail("LOAD_CONFIG_FAILED", err.Error(), nil)
		}
		if err := cfg.Set(key, val); err != nil {
			return dispatch.Fail("INVALID_CONFIG_VALUE", err.Error(), nil)
		}
		if err := eng.SaveConfig(ctx, cfg, fmt.Sprintf("config set %s=%s", key, val)); err != nil {
			return dispatch.Fail("SAVE_CONFIG_FAILED", err.Error(), nil)
		}
		got, _ := cfg.Get(key)
		return dispatch.OK(map[string]any{"key": key, "value": got}, fmt.Sprintf("Updated %s = %v\n", key, got))

	case "export":
		cfg, err := eng.LoadConfig()
		if err != nil {
			return dispatch.Fail("LOAD_CONFIG_FAILED", err.Error(), nil)
		}
		format := strings.ToLower(req.StringFlag("format", "yaml"))
		var outStr string
		switch format {
		case "yaml", "yml":
			outStr = cfg.MarshalYAML()
		case "json":
			b, merr := json.MarshalIndent(cfg, "", "  ")
			if merr != nil {
				return dispatch.Fail("EXPORT_FAILED", merr.Error(), nil)
			}
			outStr = string(b) + "\n"
		default:
			return dispatch.Fail("INVALID_FORMAT", fmt.Sprintf("unsupported format %q (use yaml or json)", format), nil)
		}
		if outPath := req.StringFlag("out", ""); outPath != "" {
			if werr := os.WriteFile(outPath, []byte(outStr), 0o600); werr != nil {
				return dispatch.Fail("EXPORT_WRITE_FAILED", werr.Error(), nil)
			}
			return dispatch.OK(map[string]any{"format": format, "out": outPath}, fmt.Sprintf("Exported %s config to %s\n", format, outPath))
		}
		return dispatch.OK(cfg, outStr)

	case "import":
		if len(req.Args) < 2 {
			return dispatch.Fail("MISSING_ARGUMENT", "usage: ssh-manager config import <file.yaml|file.json>", nil)
		}
		inPath := req.Args[1]
		raw, err := os.ReadFile(inPath)
		if err != nil {
			return dispatch.Fail("IMPORT_READ_FAILED", err.Error(), nil)
		}
		cfg, err := config.ParseImport(raw)
		if err != nil {
			return dispatch.Fail("INVALID_CONFIG_FILE", err.Error(), nil)
		}
		if err := eng.SaveConfig(ctx, cfg, fmt.Sprintf("config import from %s", inPath)); err != nil {
			return dispatch.Fail("SAVE_CONFIG_FAILED", err.Error(), nil)
		}
		return dispatch.OK(cfg, fmt.Sprintf("Imported durable configuration from %s into vault.lmdb/tool_config\n", inPath))

	case "suppress":
		if len(req.Args) < 3 {
			return dispatch.Fail("MISSING_ARGUMENT", "usage: ssh-manager config suppress <block-uuid-or-prefix> <WARNING_CODE>", nil)
		}
		st, serr := eng.LoadState()
		if serr != nil {
			return dispatch.Fail("LOAD_STATE_FAILED", serr.Error(), nil)
		}
		var allIDs []string
		for _, b := range st.Blocks {
			allIDs = append(allIDs, b.ID)
		}
		resolvedID, rerr := idgen.ResolvePrefix(req.Args[1], allIDs)
		if rerr != nil {
			return dispatch.Fail("RESOLVE_ID_FAILED", rerr.Error(), nil)
		}
		code := strings.ToUpper(strings.TrimSpace(req.Args[2]))
		cfg, err := eng.LoadConfig()
		if err != nil {
			return dispatch.Fail("LOAD_CONFIG_FAILED", err.Error(), nil)
		}
		cfg.SuppressWarning(resolvedID, code)
		if err := eng.SaveConfig(ctx, cfg, fmt.Sprintf("suppress warning %s on %s", code, resolvedID)); err != nil {
			return dispatch.Fail("SAVE_CONFIG_FAILED", err.Error(), nil)
		}
		return dispatch.OK(map[string]any{"block_id": resolvedID, "suppressed_code": code},
			fmt.Sprintf("Suppressed warning %s for block %s\n", code, resolvedID))

	default:
		return dispatch.Fail("UNKNOWN_SUBCOMMAND", fmt.Sprintf("unknown config subcommand %q (use get, set, export, import, or suppress)", sub), nil)
	}
}

func (a *App) cmdDB(ctx context.Context, req *dispatch.Request) *dispatch.Response {
	if len(req.Args) == 0 || strings.ToLower(req.Args[0]) != "compact" {
		return dispatch.Fail("MISSING_ARGUMENT", "usage: ssh-manager db compact [--json]", nil)
	}
	eng, _, err := a.engine()
	if err != nil {
		return dispatch.Fail("ENGINE_INIT_FAILED", err.Error(), nil)
	}
	before, after, err := eng.CompactVault(ctx)
	if err != nil {
		return dispatch.Fail("DB_COMPACT_FAILED", err.Error(), nil)
	}
	return dispatch.OK(map[string]any{
		"before_bytes": before,
		"after_bytes":  after,
	}, fmt.Sprintf("Compacted vault.lmdb (MDB_CP_COMPACT): %d bytes -> %d bytes\n", before, after))
}

func (a *App) interactiveConflictPrompt(iss sshconfig.Issue, existing, incoming *sshconfig.Block) (sshconfig.ConflictStrategy, error) {
	fmt.Fprintf(a.Stderr, "\nConflict detected: %s\n", iss.Message)
	fmt.Fprintf(a.Stderr, "  Existing: %s (%s:%d)\n", existing.DisplayName(), existing.SourceFile, existing.SourceLine)
	fmt.Fprintf(a.Stderr, "  Incoming: %s (%s:%d)\n", incoming.DisplayName(), incoming.SourceFile, incoming.SourceLine)
	fmt.Fprintf(a.Stderr, "Choose [1] keep-first (OpenSSH default), [2] keep-last, [3] quarantine incoming, [4] abort: ")
	line, err := bufio.NewReader(a.Stdin).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	switch strings.TrimSpace(strings.ToLower(line)) {
	case "1", "keep-first", "":
		return sshconfig.ConflictKeepFirst, nil
	case "2", "keep-last":
		return sshconfig.ConflictKeepLast, nil
	case "3", "quarantine":
		return sshconfig.ConflictQuarantine, nil
	case "4", "abort":
		return sshconfig.ConflictAbort, nil
	default:
		return sshconfig.ConflictQuarantine, nil
	}
}

func formatSyncSummary(sum *engine.SyncSummary, layout *paths.Layout) string {
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Synced & rendered %s\n", layout.SSHConfig))
	if len(sum.NewPending) > 0 {
		sb.WriteString(fmt.Sprintf("  Staged pending confirmation (%s/<uuid>.conf): %s\n", layout.PendingDir, strings.Join(sum.NewPending, ", ")))
	}
	if len(sum.NewQuarantined) > 0 {
		sb.WriteString(fmt.Sprintf("  Quarantined invalid/conflicting blocks (%s/<uuid>.conf): %s\n", layout.ErrorsDir, strings.Join(sum.NewQuarantined, ", ")))
	}
	if len(sum.PromotedFromQuarant) > 0 {
		sb.WriteString(fmt.Sprintf("  Fixed & promoted from conf.errors.d -> conf.pending.d: %s\n", strings.Join(sum.PromotedFromQuarant, ", ")))
	}
	if len(sum.UpdatedQuarantined) > 0 {
		sb.WriteString(fmt.Sprintf("  Still invalid (updated debug headers in %s/<uuid>.conf): %s\n", layout.ErrorsDir, strings.Join(sum.UpdatedQuarantined, ", ")))
	}
	return sb.String()
}
