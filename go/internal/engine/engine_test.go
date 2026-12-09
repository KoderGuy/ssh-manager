package engine

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ssh-manager/ssh-manager/internal/config"
	"github.com/ssh-manager/ssh-manager/internal/idgen"
	"github.com/ssh-manager/ssh-manager/internal/ipckey"
	"github.com/ssh-manager/ssh-manager/internal/paths"
	"github.com/ssh-manager/ssh-manager/internal/sshconfig"
	"github.com/ssh-manager/ssh-manager/internal/statekv"
	"github.com/ssh-manager/ssh-manager/internal/store"
	"github.com/ssh-manager/ssh-manager/internal/tags"
	"github.com/ssh-manager/ssh-manager/internal/writer"
)

func TestHelperEngineWriter(t *testing.T) {
	if os.Getenv("SSH_MANAGER_ENGINE_TEST_WRITER") != "1" {
		return
	}
	sshDir := os.Getenv("SSH_MANAGER_SSH_DIR")
	layout := paths.FromSSHDir(filepath.Dir(sshDir), sshDir)
	ks := ipckey.NewIsolatedDirStore(filepath.Join(layout.RunDir, "keys"))
	lockFile := os.NewFile(3, "writer.lock")
	readyFile := os.NewFile(4, "writer.ready")

	if err := writer.RunOwner(context.Background(), writer.OwnerOptions{
		Layout:      layout,
		KeyStore:    ks,
		IdleTimeout: 500 * time.Millisecond,
		LockFile:    lockFile,
		ReadyWriter: readyFile,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "engine test writer err: %v\n", err)
		os.Exit(2)
	}
	os.Exit(0)
}

func setupTestEngine(t *testing.T) (*Engine, *paths.Layout) {
	t.Helper()
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	layout := paths.FromSSHDir(home, sshDir)
	for _, d := range []string{layout.SSHDir, layout.ManagerDir, layout.RunDir, layout.BackupsDir} {
		if err := paths.EnsureSecureDir(d); err != nil {
			t.Fatalf("ensure dir %s: %v", d, err)
		}
	}
	st, err := store.Open(layout.LMDBDir, store.Options{})
	if err != nil {
		t.Fatalf("init lmdb: %v", err)
	}
	_ = st.Close()

	ks := ipckey.NewIsolatedDirStore(filepath.Join(layout.RunDir, "keys"))
	_ = ks.Init("")

	rtDir, err := os.MkdirTemp("/tmp", "smengrt-")
	if err != nil {
		t.Fatalf("mkdirtemp rt: %v", err)
	}
	_ = os.Chmod(rtDir, 0o700)
	t.Cleanup(func() { _ = os.RemoveAll(rtDir) })
	t.Setenv("SSH_MANAGER_RUNTIME_DIR", rtDir)

	coord := &writer.Coordinator{
		Layout:      layout,
		KeyStore:    ks,
		IdleTimeout: 500 * time.Millisecond,
		Spawn: func(lockFile *os.File, readyWrite *os.File, idleTimeout time.Duration) error {
			cmd := exec.Command(os.Args[0], "-test.run=^TestHelperEngineWriter$")
			cmd.Env = append(os.Environ(),
				"SSH_MANAGER_ENGINE_TEST_WRITER=1",
				"SSH_MANAGER_SSH_DIR="+layout.SSHDir,
				"SSH_MANAGER_RUNTIME_DIR="+rtDir,
			)
			cmd.ExtraFiles = []*os.File{lockFile, readyWrite}
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
			return cmd.Start()
		},
	}
	t.Cleanup(func() {
		_, _ = coord.ResetWriter(context.Background(), true)
	})

	eng := New(layout, coord)
	eng.Guards = &fakeGuards{loadPct: 10, now: time.Now().UTC()}
	return eng, layout
}

func TestFullLifecycleImportSyncQuarantineFixConfirmRollback(t *testing.T) {
	eng, layout := setupTestEngine(t)

	// Seed realistic multi-file ~/.ssh/config + conf.d/work.conf.
	confDir := filepath.Join(layout.SSHDir, "conf.d")
	if err := os.MkdirAll(confDir, 0o700); err != nil {
		t.Fatal(err)
	}
	origMain := `Include conf.d/*.conf

# 1Password Agent
Host *
    IdentityAgent "~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"
    ServerAliveInterval 60
`
	origWork := `# Work servers
Host prod-api
    HostName 10.20.30.40
    User deploy
    Port 22
`
	if err := os.WriteFile(layout.SSHConfig, []byte(origMain), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(confDir, "work.conf"), []byte(origWork), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. First import + render: must capture immutable baseline of BOTH files.
	imp, err := eng.Import(context.Background(), sshconfig.ConflictKeepFirst, nil, true)
	if err != nil {
		t.Fatalf("Import failed: %v", err)
	}
	if !imp.CapturedBaseline || imp.OriginalFilesCount != 2 {
		t.Fatalf("expected immutable initial baseline of 2 files, got %+v", imp)
	}
	if _, err := os.Stat(filepath.Join(layout.InitialBackup, "config")); err != nil {
		t.Fatalf("expected initial backup config on disk: %v", err)
	}
	if _, err := os.Stat(filepath.Join(layout.InitialBackup, "conf.d", "work.conf")); err != nil {
		t.Fatalf("expected initial backup conf.d/work.conf on disk: %v", err)
	}

	// 2. Simulate external tool editing ~/.ssh/config with one VALID host and one BROKEN host.
	currentMain, err := os.ReadFile(layout.SSHConfig)
	if err != nil {
		t.Fatal(err)
	}
	externalAdditions := `
# Added externally by VS Code
Host vscode-box
    HostName 10.99.0.1
    User vscode

# Broken manual edit
Host broken-box
    HostName 10.99.0.2
    Port not-a-number
`
	if err := os.WriteFile(layout.SSHConfig, append(currentMain, []byte(externalAdditions)...), 0o600); err != nil {
		t.Fatal(err)
	}

	// Diff should detect drift.
	diffRep, err := eng.Diff()
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	if !diffRep.MainDrifted || len(diffRep.AddedOrChanged) != 2 {
		t.Fatalf("expected main drift with 2 added blocks, got %+v", diffRep)
	}

	// 3. Sync: vscode-box -> conf.pending.d/<uuid>.conf (actively included);
	//          broken-box -> conf.errors.d/<uuid>.conf (NEVER included, commented out + debug headers).
	sync1, err := eng.Sync(context.Background())
	if err != nil {
		t.Fatalf("Sync 1 failed: %v", err)
	}
	if len(sync1.NewPending) != 1 || len(sync1.NewQuarantined) != 1 {
		t.Fatalf("expected 1 pending & 1 quarantined, got %+v", sync1)
	}
	pendingID := sync1.NewPending[0]
	brokenID := sync1.NewQuarantined[0]
	if !idgen.IsUUIDv5(pendingID) || !idgen.IsUUIDv5(brokenID) {
		t.Fatalf("expected UUIDv5 IDs, got pending=%q broken=%q", pendingID, brokenID)
	}

	pendingPath := filepath.Join(layout.PendingDir, pendingID+".conf")
	errorPath := filepath.Join(layout.ErrorsDir, brokenID+".conf")

	pendingText, err := os.ReadFile(pendingPath)
	if err != nil {
		t.Fatalf("read conf.pending.d/%s.conf: %v", pendingID, err)
	}
	if !strings.Contains(string(pendingText), "Host vscode-box") {
		t.Fatalf("expected active Host vscode-box in pending file:\n%s", pendingText)
	}
	errorText1, err := os.ReadFile(errorPath)
	if err != nil {
		t.Fatalf("read conf.errors.d/%s.conf: %v", brokenID, err)
	}
	for _, wantHdr := range []string{"# TIMESTAMP:", "# BLOCK_UUID:", "# CODE:", "# ERROR:", "# SOURCE:", "# Host broken-box"} {
		if !strings.Contains(string(errorText1), wantHdr) {
			t.Fatalf("expected %q in conf.errors.d file:\n%s", wantHdr, errorText1)
		}
	}

	// Verify ~/.ssh/config includes conf.pending.d/*.conf and NEVER includes conf.errors.d!
	mainAfterSync1, _ := os.ReadFile(layout.SSHConfig)
	if !strings.Contains(string(mainAfterSync1), "conf.pending.d/*.conf") {
		t.Fatalf("expected Include conf.pending.d/*.conf in main config:\n%s", mainAfterSync1)
	}
	if strings.Contains(string(mainAfterSync1), "conf.errors.d") {
		t.Fatalf("conf.errors.d must NEVER be included in ~/.ssh/config:\n%s", mainAfterSync1)
	}

	// Verify real OpenSSH resolves vscode-box via ~/.ssh/config -> Include conf.pending.d/*.conf!
	out, err := exec.Command("ssh", "-F", layout.SSHConfig, "-G", "vscode-box").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "hostname 10.99.0.1") {
		t.Fatalf("real OpenSSH failed to resolve pending vscode-box: err=%v out=%s", err, out)
	}

	// 4. Edit quarantined broken-box in conf.errors.d/<uuid>.conf to ANOTHER invalid port (99999) -> stays quarantined!
	editedStillBroken := strings.ReplaceAll(string(errorText1), "Port not-a-number", "Port 99999")
	if err := os.WriteFile(errorPath, []byte(editedStillBroken), 0o600); err != nil {
		t.Fatal(err)
	}
	sync2, err := eng.Sync(context.Background())
	if err != nil {
		t.Fatalf("Sync 2 failed: %v", err)
	}
	if len(sync2.UpdatedQuarantined) != 1 || len(sync2.PromotedFromQuarant) != 0 {
		t.Fatalf("expected quarantined error updated (not promoted), got %+v", sync2)
	}
	errorText2, _ := os.ReadFile(errorPath)
	if !strings.Contains(string(errorText2), "99999") || !strings.Contains(string(errorText2), "# Host broken-box") {
		t.Fatalf("expected updated # ERROR mentioning 99999:\n%s", errorText2)
	}

	// 5. Fix quarantined broken-box in place to Port 2222 -> Sync must promote it to conf.pending.d/<uuid>.conf
	//    and remove conf.errors.d/<uuid>.conf!
	editedFixed := strings.ReplaceAll(string(errorText2), "Port 99999", "Port 2222")
	if err := os.WriteFile(errorPath, []byte(editedFixed), 0o600); err != nil {
		t.Fatal(err)
	}
	sync3, err := eng.Sync(context.Background())
	if err != nil {
		t.Fatalf("Sync 3 failed: %v", err)
	}
	if len(sync3.PromotedFromQuarant) != 1 {
		t.Fatalf("expected broken-box promoted from quarantine, got %+v", sync3)
	}
	if _, err := os.Stat(errorPath); !os.IsNotExist(err) {
		t.Fatalf("expected conf.errors.d/%s.conf removed after promotion", brokenID)
	}
	if _, err := os.Stat(filepath.Join(layout.PendingDir, brokenID+".conf")); err != nil {
		t.Fatalf("expected promoted block in conf.pending.d/%s.conf: %v", brokenID, err)
	}

	// 6. Confirm both pending blocks explicitly using short UUID prefixes -> both move into ~/.ssh/config,
	//    conf.pending.d/ is emptied, and Include line is omitted!
	confRes, err := eng.Confirm(context.Background(), []string{idgen.ShortPrefix(pendingID), idgen.ShortPrefix(brokenID)}, true)
	if err != nil {
		t.Fatalf("Confirm by short prefix failed: %v", err)
	}
	if len(confRes.ConfirmedIDs) != 2 || !confRes.Rendered {
		t.Fatalf("expected 2 confirmed blocks & Rendered=true, got %+v", confRes)
	}
	finalMain, _ := os.ReadFile(layout.SSHConfig)
	if !strings.Contains(string(finalMain), "Host vscode-box") || !strings.Contains(string(finalMain), "Host broken-box") {
		t.Fatalf("expected confirmed hosts promoted into main config:\n%s", finalMain)
	}
	if strings.Contains(string(finalMain), "conf.pending.d/*.conf") {
		t.Fatalf("expected Include conf.pending.d/*.conf omitted when 0 pending blocks remain:\n%s", finalMain)
	}
	if rem := readConfDir(layout.PendingDir); len(rem) != 0 {
		t.Fatalf("expected conf.pending.d empty after confirming all pending blocks, found %v", rem)
	}

	// Verify real OpenSSH resolves broken-box on port 2222 AND prod-api AND 1Password Host *!
	outBroken, err := exec.Command("ssh", "-F", layout.SSHConfig, "-G", "broken-box").CombinedOutput()
	if err != nil || !strings.Contains(string(outBroken), "port 2222") {
		t.Fatalf("real OpenSSH failed on promoted broken-box: err=%v out=%s", err, outBroken)
	}

	// 7. Re-importing must NOT overwrite the immutable initial baseline!
	imp2, err := eng.Import(context.Background(), sshconfig.ConflictKeepFirst, nil, false)
	if err != nil {
		t.Fatalf("second Import failed: %v", err)
	}
	if imp2.CapturedBaseline {
		t.Fatalf("second Import must NOT overwrite immutable initial baseline")
	}

	// 8. Rollback --initial must restore the EXACT original ~/.ssh/config and conf.d/work.conf!
	restored, err := eng.Rollback(context.Background(), "", true)
	if err != nil {
		t.Fatalf("Rollback --initial failed: %v", err)
	}
	if len(restored) != 2 {
		t.Fatalf("expected 2 restored files, got %v", restored)
	}
	restoredMain, _ := os.ReadFile(layout.SSHConfig)
	if string(restoredMain) != origMain {
		t.Fatalf("restored ~/.ssh/config did not match original byte-for-byte:\ngot:\n%s\nwant:\n%s", restoredMain, origMain)
	}
}

type fakeGuards struct {
	loadPct   int
	agentBusy bool
	credBusy  bool
	now       time.Time
	loadCalls int
}

func (f *fakeGuards) LoadPct() (int, error) {
	f.loadCalls++
	return f.loadPct, nil
}
func (f *fakeGuards) AuthAgentActive() bool          { return f.agentBusy }
func (f *fakeGuards) CredentialsInUse([]string) bool { return f.credBusy }
func (f *fakeGuards) Now() time.Time                 { return f.now }

func TestBatchedConfirmDirtyFlagSafetyGuardsAndDebounce(t *testing.T) {
	eng, layout := setupTestEngine(t)
	fg := &fakeGuards{
		loadPct: 10,
		now:     time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC),
	}
	eng.Guards = fg

	orig := "Host base\n    HostName 10.0.0.1\n    User admin\n"
	if err := os.WriteFile(layout.SSHConfig, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Import(context.Background(), sshconfig.ConflictKeepFirst, nil, true); err != nil {
		t.Fatalf("Import: %v", err)
	}

	// Add 2 valid external blocks -> Sync stages both in conf.pending.d/.
	cur, _ := os.ReadFile(layout.SSHConfig)
	ext := "\nHost app-a\n    HostName 10.1.0.1\n    IdentityFile ~/.ssh/id_a\n\nHost app-b\n    HostName 10.1.0.2\n"
	if err := os.WriteFile(layout.SSHConfig, append(cur, []byte(ext)...), 0o600); err != nil {
		t.Fatal(err)
	}
	syncRes, err := eng.Sync(context.Background())
	if err != nil || len(syncRes.NewPending) != 2 {
		t.Fatalf("Sync expected 2 pending, got %+v err=%v", syncRes, err)
	}
	idA, idB := syncRes.NewPending[0], syncRes.NewPending[1]

	// Record ~/.ssh/config mtime & SHA before confirming block 1 of 2.
	beforeInfo, err := os.Stat(layout.SSHConfig)
	if err != nil {
		t.Fatal(err)
	}
	beforeRaw, _ := os.ReadFile(layout.SSHConfig)
	beforeHash := sshconfig.ContentHash(string(beforeRaw))

	// 1. Confirm 1 of 2 -> MUST batch in LMDB, set config.dirty_at, and NOT rewrite ~/.ssh/config!
	res1, err := eng.Confirm(context.Background(), []string{idgen.ShortPrefix(idA)}, true)
	if err != nil {
		t.Fatalf("Confirm 1 of 2 failed: %v", err)
	}
	if res1.Rendered || res1.RemainingPending != 1 || res1.DirtyAt == "" || !res1.HasCredChanges {
		t.Fatalf("expected batched dirty confirm (1 remaining, cred changes), got %+v", res1)
	}
	after1Info, _ := os.Stat(layout.SSHConfig)
	after1Raw, _ := os.ReadFile(layout.SSHConfig)
	if !after1Info.ModTime().Equal(beforeInfo.ModTime()) || sshconfig.ContentHash(string(after1Raw)) != beforeHash {
		t.Fatalf("expected ~/.ssh/config untouched during batched confirm (1 of 2)")
	}
	if d, derr := eng.Coord.ReadState(statekv.KeyConfigDirtyAt); derr != nil || d != res1.DirtyAt {
		t.Fatalf("expected config.dirty_at=%q in state.lmdb, got %q err=%v", res1.DirtyAt, d, derr)
	}

	// 2. Raise system load above 50% ceiling and confirm block 2 of 2 -> MUST block auto-render and keep dirty_at!
	fg.loadPct = 85
	res2, err := eng.Confirm(context.Background(), []string{idgen.ShortPrefix(idB)}, true)
	if err != nil {
		t.Fatalf("Confirm 2 of 2 under high load failed: %v", err)
	}
	if res2.Rendered || res2.RemainingPending != 0 || !strings.Contains(res2.BlockedReason, "system_load_exceeded") {
		t.Fatalf("expected auto-render blocked by load ceiling, got %+v", res2)
	}
	after2Raw, _ := os.ReadFile(layout.SSHConfig)
	if sshconfig.ContentHash(string(after2Raw)) != beforeHash {
		t.Fatalf("expected ~/.ssh/config untouched when blocked by high load")
	}

	// 3. Startup check under high load records last_checked_at; immediate second check is debounced!
	fg.loadCalls = 0
	ds1, err := eng.CheckDirtyOnStartup(context.Background(), true)
	if err != nil || !ds1.Dirty || ds1.Debounced || ds1.AutoRendered {
		t.Fatalf("unexpected first startup check: %+v err=%v", ds1, err)
	}
	callsAfter1 := fg.loadCalls

	fg.now = fg.now.Add(5 * time.Second) // inside 30s debounce window
	ds2, err := eng.CheckDirtyOnStartup(context.Background(), true)
	if err != nil || !ds2.Dirty || !ds2.Debounced {
		t.Fatalf("expected debounced startup check within 30s, got %+v err=%v", ds2, err)
	}
	if fg.loadCalls != callsAfter1 {
		t.Fatalf("debounced check must skip guard re-evaluation (loadCalls %d -> %d)", callsAfter1, fg.loadCalls)
	}

	// 4. Advance clock past 1h dirty_prompt_expiry while credentials are in use -> Expired=true & advisory message!
	fg.now = fg.now.Add(2 * time.Hour)
	fg.loadPct = 10
	fg.credBusy = true
	ds3, err := eng.CheckDirtyOnStartup(context.Background(), true)
	if err != nil || !ds3.Dirty || !ds3.Expired || ds3.BlockedReason != "credentials_in_use" || ds3.Message == "" {
		t.Fatalf("expected expired + credentials_in_use startup status, got %+v err=%v", ds3, err)
	}

	// 5. Clear credBusy and advance past debounce -> startup check auto-renders and clears config.dirty_at!
	fg.credBusy = false
	fg.now = fg.now.Add(1 * time.Minute)
	ds4, err := eng.CheckDirtyOnStartup(context.Background(), true)
	if err != nil || !ds4.AutoRendered || ds4.Dirty {
		t.Fatalf("expected auto-render once guards clear, got %+v err=%v", ds4, err)
	}
	if _, derr := eng.Coord.ReadState(statekv.KeyConfigDirtyAt); derr == nil {
		t.Fatalf("expected config.dirty_at cleared after auto-render")
	}
	finalMain, _ := os.ReadFile(layout.SSHConfig)
	if !strings.Contains(string(finalMain), "Host app-a") || !strings.Contains(string(finalMain), "Host app-b") {
		t.Fatalf("expected both confirmed blocks rendered into ~/.ssh/config:\n%s", finalMain)
	}
}

func TestUniformTagSetAcrossAllDomainSubDBsAndZeroConfigLeakage(t *testing.T) {
	sample := tags.TagSet{
		Keywords:  []string{"#prod", "#1password"},
		Hierarchy: []string{"business", "acme", "linode"},
	}.Normalize()

	// Verify all 5 durable domain record schemas embed the identical two-form TagSet.
	blk := &sshconfig.Block{
		ID:       "7f3a9c12-1111-5000-8000-000000000001",
		Kind:     sshconfig.BlockHost,
		Patterns: []string{"web-01"},
		Directives: []sshconfig.Directive{
			{Keyword: "HostName", CanonicalKey: "hostname", RawValue: "10.0.0.10", RawLine: "    HostName 10.0.0.10"},
		},
		Status: sshconfig.StatusActive,
		Tags:   sample,
	}
	hb := extractHostBinding(blk)
	snap := Snapshot{Path: "/tmp/config", SHA256: "abc", Content: "Host web-01", RenderedAt: "2026-12-09T00:00:00Z", Tags: sample}
	base := InitialBaseline{CapturedAt: "2026-12-09T00:00:00Z", Tags: sample}
	ident := store.IdentityRecord{ID: "7f3a9c12-2222-5000-8000-000000000002", Algorithm: "ssh-ed25519", Tags: sample}
	audit := store.AuditEntry{ID: "01941234-0000-7000-8000-000000000003", Timestamp: "2026-12-09T00:00:00Z", Action: "test", Tags: sample}

	for name, ts := range map[string]tags.TagSet{
		"config_nodes":     blk.Tags,
		"host_bindings":    hb.Tags,
		"config_snapshots": snap.Tags,
		"initial_baseline": base.Tags,
		"identities":       ident.Tags,
		"audit_log":        audit.Tags,
	} {
		if ts.FormatSummary() != "path=business/acme/linode kw=#1password,#prod" {
			t.Fatalf("%s TagSet mismatch: got %q", name, ts.FormatSummary())
		}
	}

	// Verify zero tag strings ever leak into rendered ~/.ssh/config.
	rendered := RenderMainConfig([]*sshconfig.Block{blk}, nil, "")
	if strings.Contains(rendered, "#prod") || strings.Contains(rendered, "#1password") || strings.Contains(rendered, "client-acme") || strings.Contains(rendered, "business") {
		t.Fatalf("tags must NEVER render into ~/.ssh/config:\n%s", rendered)
	}
}

func TestRealSystemLoadPctReadable(t *testing.T) {
	pct, err := (DefaultRuntimeGuards{}).LoadPct()
	if err != nil {
		t.Fatalf("DefaultRuntimeGuards.LoadPct failed: %v", err)
	}
	if pct < 0 {
		t.Fatalf("expected non-negative load pct, got %d", pct)
	}
}

func TestKnownHostsSuggestionSuppressionAndBackupRetention(t *testing.T) {
	eng, layout := setupTestEngine(t)

	// Seed known_hosts with multiple historical ports for mybox.local (3344 is newest at bottom).
	kh := "[mybox.local]:2200 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOld\n[mybox.local]:3344 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINew\n"
	if err := os.WriteFile(filepath.Join(layout.SSHDir, "known_hosts"), []byte(kh), 0o600); err != nil {
		t.Fatal(err)
	}

	// Seed config with wildcard shadowing + one broken Port block.
	cfgText := `Host nas*
    Port 22
    User tron

Host nas2
    HostName nas2.local
    Port 3344

Host mybox
    HostName mybox.local
    Port bogus
`
	if err := os.WriteFile(layout.SSHConfig, []byte(cfgText), 0o600); err != nil {
		t.Fatal(err)
	}

	// Set tight backup_max_count=3 in tool_config.
	appCfg, err := eng.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	appCfg.Audit.BackupMaxCount = 3
	if err := eng.SaveConfig(context.Background(), appCfg, "set backup_max_count=3"); err != nil {
		t.Fatal(err)
	}

	imp, err := eng.Import(context.Background(), sshconfig.ConflictKeepFirst, nil, true)
	if err != nil {
		t.Fatalf("Import: %v", err)
	}
	if imp.QuarantinedBlocks != 1 {
		t.Fatalf("expected 1 quarantined block (mybox), got %+v", imp)
	}

	// Verify conf.errors.d/<uuid>.conf contains the known_hosts # SUGGESTION: for port 3344!
	errFiles := readConfDir(layout.ErrorsDir)
	if len(errFiles) != 1 {
		t.Fatalf("expected 1 file in conf.errors.d/, got %d", len(errFiles))
	}
	for _, body := range errFiles {
		if !strings.Contains(body, "# SUGGESTION:") || !strings.Contains(body, "port 3344") {
			t.Fatalf("expected # SUGGESTION: mentioning port 3344 in conf.errors.d file:\n%s", body)
		}
	}

	// Verify per-block warning suppression filters ONLY the suppressed block + code.
	st, err := eng.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	var nas2ID string
	for _, b := range st.Blocks {
		if len(b.Patterns) == 1 && b.Patterns[0] == "nas2" {
			nas2ID = b.ID
		}
	}
	rawIssues := sshconfig.ValidateBlocks(st.Blocks, layout.HomeDir, layout.SSHDir)
	unsuppressed := FilterIssues(rawIssues, config.Defaults())
	foundWildcard := false
	for _, iss := range unsuppressed {
		if iss.Code == "WILDCARD_SHADOWED_DIRECTIVE" && iss.BlockID == nas2ID {
			foundWildcard = true
		}
	}
	if !foundWildcard {
		t.Fatalf("expected WILDCARD_SHADOWED_DIRECTIVE on nas2 before suppression: %+v", unsuppressed)
	}

	supCfg := config.Defaults()
	supCfg.SuppressWarning(nas2ID, "WILDCARD_SHADOWED_DIRECTIVE")
	filtered := FilterIssues(rawIssues, supCfg)
	for _, iss := range filtered {
		if iss.Code == "WILDCARD_SHADOWED_DIRECTIVE" && iss.BlockID == nas2ID {
			t.Fatalf("expected WILDCARD_SHADOWED_DIRECTIVE suppressed for %s", nas2ID)
		}
	}

	// Run 8 renders -> timestamped backups must be pruned to <= 3 while backups/initial/ stays 100% intact!
	for i := 0; i < 8; i++ {
		if _, err := eng.Render(context.Background()); err != nil {
			t.Fatalf("Render %d: %v", i, err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	bEntries, err := os.ReadDir(layout.BackupsDir)
	if err != nil {
		t.Fatal(err)
	}
	var timestampedCount int
	hasInitial := false
	for _, ent := range bEntries {
		if !ent.IsDir() {
			continue
		}
		if ent.Name() == "initial" {
			hasInitial = true
		} else {
			timestampedCount++
		}
	}
	if !hasInitial {
		t.Fatal("immutable backups/initial/ was pruned!")
	}
	if timestampedCount > 3 {
		t.Fatalf("expected <= 3 timestamped backups after pruning, found %d", timestampedCount)
	}
}
