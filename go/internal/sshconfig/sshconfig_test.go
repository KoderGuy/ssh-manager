package sshconfig

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseAndRoundTripPreserves1PasswordAndOrder(t *testing.T) {
	input := `# Global header comment
Include conf.d/*.conf

# 1Password SSH Agent configuration
Host *
    IdentityAgent "~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"
    AddKeysToAgent yes

# Production bastion
Host prod-bastion *.prod.internal !bad.prod.internal
    HostName 10.0.1.5
    User ops
    Port 2222
    IdentityFile ~/.ssh/id_ed25519
    IdentitiesOnly yes

Match host *.staging exec "test -f /tmp/staging-ok"
    User deploy
    ForwardAgent ~/.ssh/custom-fwd.sock
`

	doc, err := Parse("/home/test/.ssh/config", input)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if len(doc.Blocks) != 4 {
		t.Fatalf("expected 4 blocks (Include, Host *, Host prod-bastion, Match), got %d", len(doc.Blocks))
	}
	if doc.Blocks[0].Kind != BlockInclude || doc.Blocks[0].Patterns[0] != "conf.d/*.conf" {
		t.Fatalf("unexpected block 0: %+v", doc.Blocks[0])
	}
	if doc.Blocks[1].Kind != BlockHost || len(doc.Blocks[1].LeadingComments) == 0 || !strings.Contains(doc.Blocks[1].LeadingComments[0], "1Password") {
		t.Fatalf("expected 1Password comment attached to Host *, got %+v", doc.Blocks[1].LeadingComments)
	}
	// Verify quoted IdentityAgent with spaces parsed into a single arg.
	var agentArg string
	for _, d := range doc.Blocks[1].Directives {
		if d.CanonicalKey == "identityagent" {
			if len(d.Args) != 1 {
				t.Fatalf("expected 1 quoted arg for IdentityAgent, got %v", d.Args)
			}
			agentArg = d.Args[0]
		}
	}
	if !strings.Contains(agentArg, "Group Containers") {
		t.Fatalf("expected space-preserving IdentityAgent path, got %q", agentArg)
	}

	rendered := RenderBlocks(doc.Blocks, doc.TrailingComments)
	if !strings.Contains(rendered, "# 1Password SSH Agent configuration") {
		t.Fatalf("rendered output lost 1Password comment:\n%s", rendered)
	}
	if !strings.Contains(rendered, `"~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"`) {
		t.Fatalf("rendered output lost quoted IdentityAgent:\n%s", rendered)
	}
}

func TestRecursiveImportCapturesAllFilesAndHandlesCycles(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	confDir := filepath.Join(sshDir, "conf.d")
	if err := os.MkdirAll(confDir, 0o700); err != nil {
		t.Fatalf("mkdir conf.d: %v", err)
	}

	rootCfg := `Include conf.d/*.conf

Host app-main
    HostName 10.1.1.10
    User alice

Host *
    ServerAliveInterval 60
`
	workCfg := `# Work hosts
Host work-db
    HostName db.work.internal
    User dba
    Include config
`
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte(rootCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(confDir, "01-work.conf"), []byte(workCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := ImportRecursive(ImportOptions{
		HomeDir:        home,
		SSHDir:         sshDir,
		RootConfigPath: filepath.Join(sshDir, "config"),
	})
	if err != nil {
		t.Fatalf("ImportRecursive failed: %v", err)
	}

	// Both config and conf.d/01-work.conf must be captured verbatim for immutable initial baseline.
	if len(res.OriginalFiles) != 2 {
		t.Fatalf("expected 2 captured original files, got %d", len(res.OriginalFiles))
	}
	// Exact OpenSSH order: work-db (from Include) comes BEFORE app-main and Host *.
	if len(res.Blocks) < 3 {
		t.Fatalf("expected at least 3 blocks, got %d", len(res.Blocks))
	}
	if res.Blocks[0].Patterns[0] != "work-db" || res.Blocks[1].Patterns[0] != "app-main" || res.Blocks[2].Patterns[0] != "*" {
		t.Fatalf("unexpected block ordering: %s, %s, %s", res.Blocks[0].DisplayName(), res.Blocks[1].DisplayName(), res.Blocks[2].DisplayName())
	}

	// Cyclic Include back to ../config should have produced a warning, not an infinite loop.
	foundCycle := false
	for _, w := range res.Warnings {
		if w.Code == "INCLUDE_CYCLE" {
			foundCycle = true
		}
	}
	if !foundCycle {
		t.Fatalf("expected INCLUDE_CYCLE warning, got %+v", res.Warnings)
	}
}

func TestValidationAndConflictStrategies(t *testing.T) {
	cfg := `Host dup-box
    HostName 10.0.0.1
    Port 22

Host dup-box
    HostName 10.0.0.2
    Port not-a-number
    IdentityFile ~/.ssh/id_dsa
`
	doc, err := Parse("config", cfg)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	issues := ValidateBlocks(doc.Blocks, "", "")
	if !HasErrors(issues) {
		t.Fatalf("expected validation error for Port not-a-number, got %+v", issues)
	}

	codes := map[string]bool{}
	for _, iss := range issues {
		codes[iss.Code] = true
	}
	for _, want := range []string{"DUPLICATE_HOST", "INVALID_PORT", "WEAK_KEY_TYPE"} {
		if !codes[want] {
			t.Fatalf("expected issue %s, got %+v", want, issues)
		}
	}

	// ConflictQuarantine should quarantine the second dup-box.
	resolved, _, err := ResolveConflicts(doc.Blocks, ConflictQuarantine, nil)
	if err != nil {
		t.Fatalf("ResolveConflicts quarantine: %v", err)
	}
	if resolved[1].Status != StatusQuarantined {
		t.Fatalf("expected second dup-box quarantined, got %s", resolved[1].Status)
	}
	qText := RenderQuarantineBlock(resolved[1])
	if !strings.Contains(qText, "# >>> ssh-manager:quarantine:") || !strings.Contains(qText, "# ERROR:") || !strings.Contains(qText, "# Host dup-box") {
		t.Fatalf("unexpected quarantine rendering:\n%s", qText)
	}

	// ConflictAbort should return an error.
	if _, _, err := ResolveConflicts(doc.Blocks, ConflictAbort, nil); err == nil {
		t.Fatalf("expected error on ConflictAbort")
	}
}

func TestExternalIncludeBackupPathAndUnmatchedPreservation(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	orbDir := filepath.Join(home, ".orbstack", "ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(orbDir, 0o700); err != nil {
		t.Fatal(err)
	}

	rootCfg := `Include ~/.orbstack/ssh/config
Include ~/optional/missing.conf

Host *
    ServerAliveInterval 60
    Include ~/dev.local/.linode/config
`
	orbCfg := `Host orb
    HostName 127.0.0.1
    Port 32222
`
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte(rootCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(orbDir, "config"), []byte(orbCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := ImportRecursive(ImportOptions{
		HomeDir:        home,
		SSHDir:         sshDir,
		RootConfigPath: filepath.Join(sshDir, "config"),
	})
	if err != nil {
		t.Fatalf("ImportRecursive: %v", err)
	}

	// Verify both files named "config" got distinct RelativePaths (no collision!).
	if len(res.OriginalFiles) != 2 {
		t.Fatalf("expected 2 original files, got %d", len(res.OriginalFiles))
	}
	relPaths := map[string]bool{}
	for _, f := range res.OriginalFiles {
		relPaths[f.RelativePath] = true
	}
	if !relPaths["config"] || !relPaths[filepath.Join("external", "home", ".orbstack", "ssh", "config")] {
		t.Fatalf("expected unique backup relative paths, got %+v", res.OriginalFiles)
	}

	// Verify both unmatched Include directives (top-level and conditional) are preserved on render.
	rendered := RenderBlocks(res.Blocks, res.TrailingComments)
	if !strings.Contains(rendered, "Include ~/optional/missing.conf") {
		t.Fatalf("expected unmatched top-level Include preserved in rendered output:\n%s", rendered)
	}
	if !strings.Contains(rendered, "Include ~/dev.local/.linode/config") {
		t.Fatalf("expected unmatched conditional Include preserved in rendered output:\n%s", rendered)
	}
}
