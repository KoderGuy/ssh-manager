package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ssh-manager/ssh-manager/internal/dispatch"
)

func buildTestBinaries(t *testing.T) (mainBin, diagBin string) {
	t.Helper()
	binDir := t.TempDir()
	mainBin = filepath.Join(binDir, "ssh-manager")
	diagBin = filepath.Join(binDir, "ssh-manager-diag")

	ldflags := "-X github.com/ssh-manager/ssh-manager/internal/version.SemVer=v0.0.1 -X github.com/ssh-manager/ssh-manager/internal/version.Build=42"
	for _, target := range []struct{ out, pkg string }{
		{mainBin, "."},
		{diagBin, "../ssh-manager-diag"},
	} {
		cmd := exec.Command("go", "build", "-ldflags", ldflags, "-o", target.out, target.pkg)
		cmd.Env = append(os.Environ(), "CGO_CFLAGS=-O2 -g")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("go build %s failed: %v\n%s", target.pkg, err, out)
		}
	}
	return mainBin, diagBin
}

func TestCompiledBinaryEndToEndCLIAndStdio(t *testing.T) {
	binPath, diagPath := buildTestBinaries(t)

	// Verify OBJ-00 stamped SemVer + build number on both binaries.
	if vOut, err := exec.Command(binPath, "--version").CombinedOutput(); err != nil || strings.TrimSpace(string(vOut)) != "ssh-manager v0.0.1+42" {
		t.Fatalf("ssh-manager --version = %q err=%v", strings.TrimSpace(string(vOut)), err)
	}
	if vOut, err := exec.Command(diagPath, "--version").CombinedOutput(); err != nil || strings.TrimSpace(string(vOut)) != "ssh-manager-diag v0.0.1+42" {
		t.Fatalf("ssh-manager-diag --version = %q err=%v", strings.TrimSpace(string(vOut)), err)
	}

	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	confDir := filepath.Join(sshDir, "conf.d")
	if err := os.MkdirAll(confDir, 0o700); err != nil {
		t.Fatal(err)
	}

	rtDir, err := os.MkdirTemp("/tmp", "sme2e-")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(rtDir, 0o700)
	t.Cleanup(func() { _ = os.RemoveAll(rtDir) })

	// Seed multi-file SSH config with 1Password annotation + Include.
	origConfig := `Include conf.d/*.conf

# 1Password SSH Agent
Host *
    IdentityAgent "~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"
    ServerAliveInterval 30
`
	origInclude := `# Staging cluster
Host stage-web
    HostName 10.50.0.10
    User ubuntu
    Port 2200
`
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte(origConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(confDir, "staging.conf"), []byte(origInclude), 0o600); err != nil {
		t.Fatal(err)
	}

	baseEnv := append(os.Environ(),
		"HOME="+home,
		"SSH_MANAGER_SSH_DIR="+sshDir,
		"SSH_MANAGER_IPC_BACKEND=dir",
		"SSH_MANAGER_RUNTIME_DIR="+rtDir,
		"SSH_MANAGER_WRITER_IDLE=300ms",
	)

	runBin := func(bin string, extraEnv []string, args ...string) (string, error) {
		cmd := exec.Command(bin, args...)
		cmd.Env = append(append([]string(nil), baseEnv...), extraEnv...)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		if err != nil {
			return stdout.String() + stderr.String(), err
		}
		return stdout.String(), nil
	}
	runCLI := func(args ...string) (string, error) { return runBin(binPath, nil, args...) }
	runDiag := func(args ...string) (string, error) { return runBin(diagPath, nil, args...) }

	// 1. init --import (Schema v2 + 3x LMDB sizing + state.lmdb)
	out, err := runCLI("init", "--import", "--json")
	if err != nil {
		t.Fatalf("init --import failed: %v\n%s", err, out)
	}
	var initResp dispatch.Response
	if err := json.Unmarshal([]byte(out), &initResp); err != nil || !initResp.OK {
		t.Fatalf("unexpected init JSON response: err=%v resp=%+v raw=%s", err, initResp, out)
	}
	// Ensure auto-render isn't blocked if host Mac CPU load spikes during parallel `go test`.
	if _, err := runCLI("config", "set", "render.auto_render_max_load_pct", "100"); err != nil {
		t.Fatalf("config set load pct failed: %v", err)
	}

	// 2. Verify OBJ-01 config export/import (YAML) and strict LMDB-only invariant (zero loose config files).
	exportPath := filepath.Join(t.TempDir(), "exported.yaml")
	if expOut, err := runCLI("config", "export", "--format", "yaml", "--out", exportPath); err != nil {
		t.Fatalf("config export failed: %v\n%s", err, expOut)
	}
	expBytes, err := os.ReadFile(exportPath)
	if err != nil {
		t.Fatal(err)
	}
	modYAML := strings.ReplaceAll(string(expBytes), "backup_max_count: 25", "backup_max_count: 15")
	if err := os.WriteFile(exportPath, []byte(modYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if impOut, err := runCLI("config", "import", exportPath); err != nil {
		t.Fatalf("config import failed: %v\n%s", err, impOut)
	}
	if getOut, err := runCLI("config", "get", "audit.backup_max_count"); err != nil || !strings.Contains(getOut, "15") {
		t.Fatalf("expected imported backup_max_count=15, got %q err=%v", getOut, err)
	}
	// Confirm NO loose .yaml/.json config files exist inside ~/.ssh/ssh-manager/.
	mgrEnts, _ := os.ReadDir(filepath.Join(sshDir, "ssh-manager"))
	for _, ent := range mgrEnts {
		if strings.HasSuffix(ent.Name(), ".yaml") || strings.HasSuffix(ent.Name(), ".json") {
			t.Fatalf("found forbidden loose config file inside ssh-manager dir: %s", ent.Name())
		}
	}

	// 3. Query via NDJSON stdio (simulating Phase 4 Electron GUI!) and verify ZERO ANSI bytes.
	stdioCmd := exec.Command(binPath, "stdio")
	stdioCmd.Env = baseEnv
	stdioInput := `{"id":"gui-1","command":["list"],"flags":{"status":"active"}}` + "\n" +
		`{"id":"gui-2","command":["doctor"],"flags":{}}` + "\n"
	stdioCmd.Stdin = strings.NewReader(stdioInput)
	stdioOut, err := stdioCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("stdio command failed: %v\n%s", err, stdioOut)
	}
	if strings.Contains(string(stdioOut), "\x1b[") {
		t.Fatalf("stdio NDJSON output must never contain ANSI escape sequences:\n%q", string(stdioOut))
	}
	lines := strings.Split(strings.TrimSpace(string(stdioOut)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 NDJSON response lines, got %d:\n%s", len(lines), stdioOut)
	}
	var r1, r2 dispatch.Response
	if err := json.Unmarshal([]byte(lines[0]), &r1); err != nil || !r1.OK || r1.ID != "gui-1" {
		t.Fatalf("unexpected gui-1 stdio response: %+v raw=%s", r1, lines[0])
	}
	if err := json.Unmarshal([]byte(lines[1]), &r2); err != nil || !r2.OK || r2.ID != "gui-2" {
		t.Fatalf("unexpected gui-2 stdio response: %+v raw=%s", r2, lines[1])
	}

	// 4. Verify OBJ-10 ANSI color behavior (--color=always vs --color=never / NO_COLOR / --json).
	coloredList, err := runCLI("list", "--color=always")
	if err != nil || !strings.Contains(coloredList, "\x1b[") {
		t.Fatalf("expected ANSI sequences with --color=always, got err=%v out=%q", err, coloredList)
	}
	plainList, err := runCLI("list", "--color=never")
	if err != nil || strings.Contains(plainList, "\x1b[") {
		t.Fatalf("expected zero ANSI sequences with --color=never, got err=%v out=%q", err, plainList)
	}
	noColorList, err := runBin(binPath, []string{"NO_COLOR=1"}, "list")
	if err != nil || strings.Contains(noColorList, "\x1b[") {
		t.Fatalf("expected zero ANSI sequences with NO_COLOR=1, got err=%v out=%q", err, noColorList)
	}
	jsonList, err := runCLI("list", "--json", "--color=always")
	if err != nil || strings.Contains(jsonList, "\x1b[") {
		t.Fatalf("expected zero ANSI sequences with --json, got err=%v out=%q", err, jsonList)
	}

	// 5. External edit (valid + invalid) -> sync -> fix in conf.errors.d -> batched confirms -> rollback --initial
	curCfg, _ := os.ReadFile(filepath.Join(sshDir, "config"))
	ext := "\nHost dev-box\n    HostName 10.60.0.5\n    User dev\n\nHost bad-box\n    Port bogus\n"
	if err := os.WriteFile(filepath.Join(sshDir, "config"), append(curCfg, []byte(ext)...), 0o600); err != nil {
		t.Fatal(err)
	}

	syncOut, err := runCLI("sync", "--json")
	if err != nil {
		t.Fatalf("sync failed: %v\n%s", err, syncOut)
	}
	var syncResp struct {
		OK   bool `json:"ok"`
		Data struct {
			NewPending     []string `json:"new_pending"`
			NewQuarantined []string `json:"new_quarantined"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(syncOut), &syncResp); err != nil || !syncResp.OK || len(syncResp.Data.NewPending) != 1 || len(syncResp.Data.NewQuarantined) != 1 {
		t.Fatalf("unexpected sync JSON response: err=%v raw=%s", err, syncOut)
	}
	devID := syncResp.Data.NewPending[0]
	badID := syncResp.Data.NewQuarantined[0]

	// Fix quarantined bad-box in ~/.ssh/ssh-manager/conf.errors.d/<uuid>.conf.
	errPath := filepath.Join(sshDir, "ssh-manager", "conf.errors.d", badID+".conf")
	errBytes, err := os.ReadFile(errPath)
	if err != nil {
		t.Fatalf("read conf.errors.d/%s.conf: %v", badID, err)
	}
	fixedErr := strings.ReplaceAll(string(errBytes), "Port bogus", "Port 2222")
	if err := os.WriteFile(errPath, []byte(fixedErr), 0o600); err != nil {
		t.Fatal(err)
	}

	sync2Out, err := runCLI("sync")
	if err != nil {
		t.Fatalf("sync 2 failed: %v\n%s", err, sync2Out)
	}
	if !strings.Contains(sync2Out, "promoted from conf.errors.d") {
		t.Fatalf("expected promotion from conf.errors.d:\n%s", sync2Out)
	}

	// confirm --all MUST be rejected (CR-007 / OBJ-04).
	if allOut, allErr := runCLI("confirm", "--all"); allErr == nil {
		t.Fatalf("expected confirm --all to be rejected, but succeeded:\n%s", allOut)
	}

	// Batched confirm #1 (1 remaining -> must NOT rewrite ~/.ssh/config).
	beforeConfirmCfg, _ := os.ReadFile(filepath.Join(sshDir, "config"))
	c1Out, err := runCLI("confirm", devID[:8])
	if err != nil || !strings.Contains(c1Out, "Batched in LMDB") {
		t.Fatalf("expected batched confirm #1, got err=%v out=%s", err, c1Out)
	}
	afterC1Cfg, _ := os.ReadFile(filepath.Join(sshDir, "config"))
	if string(afterC1Cfg) != string(beforeConfirmCfg) {
		t.Fatalf("expected ~/.ssh/config untouched after batched confirm #1")
	}

	// Confirm #2 (0 remaining -> auto-renders both into ~/.ssh/config!).
	c2Out, err := runCLI("confirm", badID[:8])
	if err != nil || !strings.Contains(c2Out, "auto-rendered") {
		t.Fatalf("expected auto-render on final confirm #2, got err=%v out=%s", err, c2Out)
	}

	// 6. Verify ssh-manager-diag state, db, and audit read-only inspection + color hygiene.
	if diagState, err := runDiag("state"); err != nil || !strings.Contains(diagState, "State LMDB:") || strings.Contains(diagState, "\x1b[") {
		t.Fatalf("unexpected diag state output: err=%v out=%q", err, diagState)
	}
	if diagDB, err := runDiag("db", "--color=always"); err != nil || !strings.Contains(diagDB, "graph_skeleton") || !strings.Contains(diagDB, "\x1b[") {
		t.Fatalf("unexpected diag db --color=always output: err=%v out=%q", err, diagDB)
	}
	if diagAudit, err := runDiag("audit"); err != nil || !strings.Contains(diagAudit, "confirm_and_render") {
		t.Fatalf("unexpected diag audit output: err=%v out=%q", err, diagAudit)
	}

	// 7. Verify doctor reports healthy & Schema v2 storage telemetry.
	docOut, err := runCLI("doctor")
	if err != nil {
		t.Fatalf("doctor failed: %v\n%s", err, docOut)
	}
	if !strings.Contains(docOut, "[OK]   OpenSSH config validation passed") || !strings.Contains(docOut, "Schema v2") {
		t.Fatalf("unexpected doctor output:\n%s", docOut)
	}

	// 8. Rollback --initial restores exact byte-for-byte original files.
	rbOut, err := runCLI("rollback", "--initial")
	if err != nil {
		t.Fatalf("rollback --initial failed: %v\n%s", err, rbOut)
	}
	if !strings.Contains(rbOut, "Restored 2 file(s)") {
		t.Fatalf("unexpected rollback output:\n%s", rbOut)
	}
	restoredCfg, _ := os.ReadFile(filepath.Join(sshDir, "config"))
	if string(restoredCfg) != origConfig {
		t.Fatalf("rollback --initial did not restore original config byte-for-byte")
	}

	_, _ = runCLI("doctor", "--reset-writer")
}

// TestRealWorldUATDirectiveFidelityOBJ14 validates OBJ-14 against the real system OpenSSH
// binary (`ssh -F <rendered> -G <host>`) across every directive required for v0.0.2 UAT-01..UAT-03:
//   - Recursive Include merging
//   - IdentityFile-only remotes (IdentitiesOnly yes)
//   - OpenSSH ssh-agent remote
//   - 1Password IdentityAgent paths (both ~/.config/1Password/... and macOS Group Containers with spaces)
//   - Managed LocalForward MariaDB tunnel (127.0.0.1:13306 -> 127.0.0.1:3306)
//   - Multi-hop ForwardAgent (both `ForwardAgent yes` and explicit agent path)
func TestRealWorldUATDirectiveFidelityOBJ14(t *testing.T) {
	binPath, _ := buildTestBinaries(t)

	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	incDir := filepath.Join(home, "dev.local", ".linode")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(incDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Create dummy key files so MISSING_IDENTITY_FILE doesn't warn.
	if err := os.WriteFile(filepath.Join(sshDir, "id_remote1"), []byte("dummy"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "id_remote2"), []byte("dummy"), 0o600); err != nil {
		t.Fatal(err)
	}

	rtDir, err := os.MkdirTemp("/tmp", "smuat-")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(rtDir, 0o700)
	t.Cleanup(func() { _ = os.RemoveAll(rtDir) })

	rootCfg := `Include ~/dev.local/.linode/*.conf

Host remote-key1
    HostName 10.70.0.11
    User ops
    Port 2222
    IdentityFile ~/.ssh/id_remote1
    IdentitiesOnly yes

Host remote-key2
    HostName 10.70.0.12
    User deploy
    IdentityFile ~/.ssh/id_remote2
    IdentitiesOnly yes

Host remote-sshagent
    HostName 10.70.0.20
    User admin
    AddKeysToAgent yes
    ForwardAgent yes

Host remote-1password
    HostName 10.70.0.30
    User dev
    IdentityAgent "~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"
    ForwardAgent yes

Host *
    ServerAliveInterval 30
    ServerAliveCountMax 3
`
	incCfg := `# Managed MariaDB SSH tunnel (UAT-02) & jump hop (UAT-03)
Host mariadb-tunnel
    HostName 10.70.0.40
    User dbuser
    Port 2202
    IdentityAgent ~/.config/1Password/ssh/agent.sock
    LocalForward 127.0.0.1:13306 127.0.0.1:3306
    ExitOnForwardFailure yes
    ServerAliveInterval 30

Host hop-target
    HostName 10.70.0.50
    User relay
    ForwardAgent yes
`
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte(rootCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(incDir, "tunnels.conf"), []byte(incCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	env := append(os.Environ(),
		"HOME="+home,
		"SSH_MANAGER_SSH_DIR="+sshDir,
		"SSH_MANAGER_IPC_BACKEND=dir",
		"SSH_MANAGER_RUNTIME_DIR="+rtDir,
		"SSH_MANAGER_WRITER_IDLE=300ms",
	)
	initCmd := exec.Command(binPath, "init", "--import", "--json")
	initCmd.Env = env
	if out, err := initCmd.CombinedOutput(); err != nil {
		t.Fatalf("init --import failed: %v\n%s", err, out)
	}
	defer func() {
		stop := exec.Command(binPath, "doctor", "--reset-writer")
		stop.Env = env
		_ = stop.Run()
	}()

	renderedPath := filepath.Join(sshDir, "config")
	checkSSH := func(host string, wantLines ...string) {
		t.Helper()
		cmd := exec.Command("ssh", "-F", renderedPath, "-G", host)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("ssh -F %s -G %s failed: %v\n%s", renderedPath, host, err, out)
		}
		text := string(out)
		for _, want := range wantLines {
			if !strings.Contains(text, want) {
				t.Fatalf("ssh -G %s missing %q;\nfull output:\n%s", host, want, text)
			}
		}
	}

	// UAT-01a: IdentityFile-only remotes
	checkSSH("remote-key1", "hostname 10.70.0.11", "user ops", "port 2222", "identitiesonly yes", "id_remote1")
	checkSSH("remote-key2", "hostname 10.70.0.12", "user deploy", "identitiesonly yes", "id_remote2")
	// UAT-01b: OpenSSH ssh-agent + ForwardAgent (OpenSSH -G prints `addkeystoagent true`)
	checkSSH("remote-sshagent", "hostname 10.70.0.20", "addkeystoagent true", "forwardagent yes")
	// UAT-01c: 1Password IdentityAgent with spaces/quotes + ForwardAgent
	checkSSH("remote-1password", "hostname 10.70.0.30", "2BUA8C4S2C.com.1password/t/agent.sock", "forwardagent yes")
	// UAT-02: Managed LocalForward MariaDB tunnel (merged from recursive Include!)
	checkSSH("mariadb-tunnel", "hostname 10.70.0.40", "port 2202", "localforward [127.0.0.1]:13306 [127.0.0.1]:3306", "exitonforwardfailure yes", "1Password/ssh/agent.sock")
	// UAT-03: Multi-hop ForwardAgent target (merged from recursive Include!)
	checkSSH("hop-target", "hostname 10.70.0.50", "user relay", "forwardagent yes")
}
