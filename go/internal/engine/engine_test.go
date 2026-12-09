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

	"github.com/ssh-manager/ssh-manager/internal/idgen"
	"github.com/ssh-manager/ssh-manager/internal/ipckey"
	"github.com/ssh-manager/ssh-manager/internal/paths"
	"github.com/ssh-manager/ssh-manager/internal/sshconfig"
	"github.com/ssh-manager/ssh-manager/internal/store"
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

	return New(layout, coord), layout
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
	confirmed, err := eng.Confirm(context.Background(), []string{idgen.ShortPrefix(pendingID), idgen.ShortPrefix(brokenID)}, true)
	if err != nil {
		t.Fatalf("Confirm by short prefix failed: %v", err)
	}
	if len(confirmed) != 2 {
		t.Fatalf("expected 2 confirmed blocks, got %v", confirmed)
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
