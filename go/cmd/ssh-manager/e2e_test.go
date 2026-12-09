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

func TestCompiledBinaryEndToEndCLIAndStdio(t *testing.T) {
	// Build the real ssh-manager binary into a temp dir.
	binDir := t.TempDir()
	binPath := filepath.Join(binDir, "ssh-manager")
	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	buildCmd.Env = append(os.Environ(), "CGO_CFLAGS=-O2 -g")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, out)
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

	runCLI := func(args ...string) (string, error) {
		cmd := exec.Command(binPath, args...)
		cmd.Env = baseEnv
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		if err != nil {
			return stdout.String() + stderr.String(), err
		}
		return stdout.String(), nil
	}

	// 1. init --import
	out, err := runCLI("init", "--import", "--json")
	if err != nil {
		t.Fatalf("init --import failed: %v\n%s", err, out)
	}
	var initResp dispatch.Response
	if err := json.Unmarshal([]byte(out), &initResp); err != nil || !initResp.OK {
		t.Fatalf("unexpected init JSON response: err=%v resp=%+v raw=%s", err, initResp, out)
	}

	// 2. Query via NDJSON stdio (simulating Phase 4 Electron GUI!)
	stdioCmd := exec.Command(binPath, "stdio")
	stdioCmd.Env = baseEnv
	stdioInput := `{"id":"gui-1","command":["list"],"flags":{"status":"active"}}` + "\n" +
		`{"id":"gui-2","command":["doctor"],"flags":{}}` + "\n"
	stdioCmd.Stdin = strings.NewReader(stdioInput)
	stdioOut, err := stdioCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("stdio command failed: %v\n%s", err, stdioOut)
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

	// 3. External edit (valid + invalid) -> sync -> fix quarantine -> confirm -> rollback --initial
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

	// Confirm both pending blocks explicitly using short 8-char UUID prefixes.
	confOut, err := runCLI("confirm", devID[:8], badID[:8])
	if err != nil {
		t.Fatalf("confirm by short prefixes failed: %v\n%s", err, confOut)
	}
	if !strings.Contains(confOut, "Confirmed 2 block(s)") {
		t.Fatalf("expected 2 confirmed blocks:\n%s", confOut)
	}

	// Verify doctor reports healthy and OpenSSH resolves stage-web + dev-box + bad-box!
	docOut, err := runCLI("doctor")
	if err != nil {
		t.Fatalf("doctor failed: %v\n%s", err, docOut)
	}
	if !strings.Contains(docOut, "[OK]   OpenSSH config validation passed") || !strings.Contains(docOut, "immutable initial baseline preserved (2 file(s))") {
		t.Fatalf("unexpected doctor output:\n%s", docOut)
	}

	// Rollback --initial restores exact original files.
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

	// Cleanly stop ephemeral writer before temp dir cleanup.
	_, _ = runCLI("doctor", "--reset-writer")
}
