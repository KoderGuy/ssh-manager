package engine

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/ssh-manager/ssh-manager/internal/sshconfig"
)

// OpenSSHVerifier validates rendered OpenSSH configurations using the system's
// actual `ssh -F <temp-config> -G <host>` binary as a ground-truth oracle.
type OpenSSHVerifier struct {
	SSHBinary string
}

// DefaultVerifier returns an OpenSSHVerifier using `ssh` from PATH.
func DefaultVerifier() *OpenSSHVerifier {
	bin, err := exec.LookPath("ssh")
	if err != nil {
		bin = "ssh"
	}
	return &OpenSSHVerifier{SSHBinary: bin}
}

// VerifyConfig writes mainContent and all pendingFiles (<uuid>.conf -> content) into
// an isolated temporary directory and runs `ssh -F <main> -G <probeHost>` to confirm
// OpenSSH accepts the complete configuration with zero syntax or semantic errors.
func (v *OpenSSHVerifier) VerifyConfig(mainContent string, pendingFiles map[string]string, probeHosts []string) error {
	if v == nil || v.SSHBinary == "" {
		return nil
	}
	tmpDir, err := os.MkdirTemp("", "ssh-manager-verify-*")
	if err != nil {
		return fmt.Errorf("create verify temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)
	_ = os.Chmod(tmpDir, 0o700)

	pendingDirTmp := filepath.Join(tmpDir, "conf.pending.d")
	if err := os.MkdirAll(pendingDirTmp, 0o700); err != nil {
		return fmt.Errorf("create verify conf.pending.d: %w", err)
	}
	for name, content := range pendingFiles {
		p := filepath.Join(pendingDirTmp, filepath.Base(name))
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			return fmt.Errorf("write verify pending file %s: %w", name, err)
		}
	}

	// Rewrite our managed conf.pending.d/*.conf include to point at the temp pending dir.
	pendingGlobTmp := filepath.Join(pendingDirTmp, "*.conf")
	testMain := rewritePendingIncludeForTemp(mainContent, pendingGlobTmp)
	mainTmp := filepath.Join(tmpDir, "config")
	if err := os.WriteFile(mainTmp, []byte(testMain), 0o600); err != nil {
		return fmt.Errorf("write verify main config: %w", err)
	}

	hosts := []string{"ssh-manager-verify-probe"}
	seen := map[string]bool{"ssh-manager-verify-probe": true}
	for _, h := range probeHosts {
		if h == "" || !sshconfig.IsExactHostAlias(h) || seen[h] {
			continue
		}
		seen[h] = true
		hosts = append(hosts, h)
		if len(hosts) >= 16 {
			break
		}
	}

	for _, h := range hosts {
		args := []string{"-F", mainTmp, "-G"}
		if os.Getenv("SSH_MANAGER_IGNORE_MACOS_OPTS") == "1" {
			args = append([]string{"-o", "IgnoreUnknown=UseKeychain"}, args...)
		}
		args = append(args, h)
		cmd := exec.Command(v.SSHBinary, args...)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			msg := strings.TrimSpace(stderr.String())
			if msg == "" {
				msg = err.Error()
			}
			msg = strings.ReplaceAll(msg, mainTmp, "~/.ssh/config")
			msg = strings.ReplaceAll(msg, pendingDirTmp, "~/.ssh/ssh-manager/conf.pending.d")
			return fmt.Errorf("OpenSSH validation failed for host %q: %s", h, msg)
		}
	}
	return nil
}

// VerifySingleBlock validates an individual Block against `ssh -F <tmp> -G`.
func (v *OpenSSHVerifier) VerifySingleBlock(b *sshconfig.Block) error {
	if v == nil || v.SSHBinary == "" || b == nil {
		return nil
	}
	raw := sshconfig.RenderBlock(b)
	probes := []string{"ssh-manager-verify-probe"}
	if b.Kind == sshconfig.BlockHost {
		for _, p := range b.Patterns {
			if sshconfig.IsExactHostAlias(p) {
				probes = append(probes, p)
				break
			}
		}
	}
	return v.VerifyConfig(raw, nil, probes)
}

func rewritePendingIncludeForTemp(mainContent, tempPendingGlob string) string {
	lines := strings.Split(mainContent, "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)
		if strings.HasPrefix(lower, "include ") && strings.Contains(trimmed, "conf.pending.d") {
			lines[i] = fmt.Sprintf("Include %q", tempPendingGlob)
		}
	}
	return strings.Join(lines, "\n")
}
