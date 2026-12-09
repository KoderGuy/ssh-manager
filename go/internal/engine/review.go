package engine

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/ssh-manager/ssh-manager/internal/idgen"
	"github.com/ssh-manager/ssh-manager/internal/sshconfig"
)

const (
	managedMainBanner    = "# Managed by ssh-manager. Pending external edits live in ~/.ssh/ssh-manager/conf.pending.d/."
	pendingFileBanner    = "# Managed by ssh-manager — pending confirmation"
	errorFileBanner      = "# Managed by ssh-manager — QUARANTINED (never included in ~/.ssh/config)"
)

// RenderPendingBlockFile renders a single valid pending_confirmation block into
// its dedicated ~/.ssh/ssh-manager/conf.pending.d/<uuid>.conf file.
func RenderPendingBlockFile(b *sshconfig.Block) string {
	var sb strings.Builder
	sb.WriteString(pendingFileBanner + "\n")
	sb.WriteString(fmt.Sprintf("# BLOCK_UUID: %s\n", b.ID))
	sb.WriteString(fmt.Sprintf("# CONFIRM:    ssh-manager confirm %s\n\n", idgen.ShortPrefix(b.ID)))
	sb.WriteString(sshconfig.RenderBlock(b))
	return sb.String()
}

// RenderErrorBlockFile renders a single broken/conflicting quarantined block into
// its dedicated ~/.ssh/ssh-manager/conf.errors.d/<uuid>.conf file (never included in ~/.ssh/config),
// fully commented out with structured debug-log headers.
func RenderErrorBlockFile(b *sshconfig.Block) string {
	var sb strings.Builder
	sb.WriteString(errorFileBanner + "\n")
	sb.WriteString(fmt.Sprintf("# TIMESTAMP:      %s\n", time.Now().UTC().Format(time.RFC3339)))
	sb.WriteString(fmt.Sprintf("# BLOCK_UUID:     %s\n", b.ID))
	code := strings.TrimSpace(b.ErrorCode)
	if code == "" {
		code = "CONFIG_ERROR"
	}
	sb.WriteString(fmt.Sprintf("# CODE:           %s\n", code))

	errMsg := strings.TrimSpace(b.ErrorMessage)
	if errMsg == "" {
		errMsg = "configuration error or conflict"
	}
	for _, line := range strings.Split(errMsg, "\n") {
		sb.WriteString("# ERROR:          ")
		sb.WriteString(strings.TrimSpace(line))
		sb.WriteByte('\n')
	}

	source := b.SourceFile
	if b.SourceLine > 0 {
		source = fmt.Sprintf("%s:%d", b.SourceFile, b.SourceLine)
	}
	if source != "" {
		sb.WriteString(fmt.Sprintf("# SOURCE:         %s\n", source))
	}
	if out := strings.TrimSpace(b.OpenSSHOutput); out != "" {
		for _, line := range strings.Split(out, "\n") {
			sb.WriteString("# OPENSSH_OUTPUT: ")
			sb.WriteString(strings.TrimSpace(line))
			sb.WriteByte('\n')
		}
	}
	if sug := strings.TrimSpace(b.Suggestion); sug != "" {
		for _, line := range strings.Split(sug, "\n") {
			sb.WriteString("# SUGGESTION:     ")
			sb.WriteString(strings.TrimSpace(line))
			sb.WriteByte('\n')
		}
	}
	sb.WriteString("# ACTION:         Fix and uncomment below, then run 'ssh-manager sync'\n\n")

	raw := strings.TrimRight(sshconfig.RenderBlock(b), "\n")
	for _, line := range strings.Split(raw, "\n") {
		if line == "" {
			sb.WriteString("#")
		} else {
			sb.WriteString("# ")
			sb.WriteString(line)
		}
		sb.WriteByte('\n')
	}
	return sb.String()
}

// ParsePendingBlockFile strips ssh-manager's managed header comments from a
// conf.pending.d/<uuid>.conf file and returns the raw OpenSSH config text.
func ParsePendingBlockFile(content string) string {
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	var body []string
	headerDone := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !headerDone {
			if trimmed == "" ||
				strings.HasPrefix(trimmed, "# Managed by ssh-manager") ||
				strings.HasPrefix(trimmed, "# BLOCK_UUID:") ||
				strings.HasPrefix(trimmed, "# CONFIRM:") {
				continue
			}
			headerDone = true
		}
		body = append(body, line)
	}
	return strings.Join(body, "\n") + "\n"
}

// ParseErrorBlockFile strips ssh-manager's structured debug headers from a
// conf.errors.d/<uuid>.conf file and removes one comment layer from the body
// so edited blocks (whether uncommented by the user or edited in-comment) parse cleanly.
func ParseErrorBlockFile(content string) (uncommented string, wasCommented bool) {
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	var body []string
	headerDone := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !headerDone {
			if trimmed == "" || isErrorHeaderLine(trimmed) {
				continue
			}
			headerDone = true
		}
		body = append(body, line)
	}
	return stripQuarantineComments(body)
}

func isErrorHeaderLine(trimmed string) bool {
	prefixes := []string{
		"# Managed by ssh-manager",
		"# TIMESTAMP:",
		"# BLOCK_UUID:",
		"# CODE:",
		"# ERROR:",
		"# SOURCE:",
		"# OPENSSH_OUTPUT:",
		"# SUGGESTION:",
		"# ACTION:",
	}
	for _, p := range prefixes {
		if strings.HasPrefix(trimmed, p) {
			return true
		}
	}
	return false
}

// RenderMainConfig renders the managed ~/.ssh/config file. When pendingGlob is non-empty,
// `Include <pendingGlob>` is placed unconditionally at the very top (before the first
// Host/Match block, since OpenSSH treats an Include after any Host/Match as conditional
// on that preceding Host/Match!). When empty, the Include is omitted completely.
func RenderMainConfig(active []*sshconfig.Block, trailing []string, pendingGlob string) string {
	var sb strings.Builder
	sb.WriteString(managedMainBanner + "\n")

	hasPending := pendingGlob != ""
	pendingInserted := !hasPending
	var includeLine string
	if hasPending {
		if strings.ContainsAny(pendingGlob, " \t") {
			includeLine = fmt.Sprintf("Include %q\n", pendingGlob)
		} else {
			includeLine = fmt.Sprintf("Include %s\n", pendingGlob)
		}
	}

	insertBeforeIdx := 0
	if hasPending {
		for insertBeforeIdx < len(active) && active[insertBeforeIdx].Kind == sshconfig.BlockGlobal {
			insertBeforeIdx++
		}
	}

	for i, b := range active {
		if !pendingInserted && i == insertBeforeIdx {
			sb.WriteByte('\n')
			sb.WriteString(includeLine)
			pendingInserted = true
		}
		sb.WriteByte('\n')
		sb.WriteString(sshconfig.RenderBlock(b))
	}

	if !pendingInserted {
		sb.WriteByte('\n')
		sb.WriteString(includeLine)
	}

	if len(trailing) > 0 {
		sb.WriteByte('\n')
		for _, c := range trailing {
			sb.WriteString(c)
			sb.WriteByte('\n')
		}
	}

	return sb.String()
}

func pendingBlockFilename(id string) string {
	return id + ".conf"
}

func errorBlockFilename(id string) string {
	return id + ".conf"
}

func blockIDFromConfFilename(name string) string {
	base := filepath.Base(name)
	return strings.TrimSuffix(base, ".conf")
}

func isCatchAllHost(b *sshconfig.Block) bool {
	if b.Kind != sshconfig.BlockHost {
		return false
	}
	for _, p := range b.Patterns {
		if p == "*" {
			return true
		}
	}
	return false
}

// stripQuarantineComments uncomments one layer of `# ` / `#` prefixes from a
// quarantined block so edits made either with or without uncommenting are re-parsed cleanly.
func stripQuarantineComments(lines []string) (string, bool) {
	var out []string
	allCommented := true
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			out = append(out, "")
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			idx := strings.IndexByte(line, '#')
			rest := line[idx+1:]
			if strings.HasPrefix(rest, " ") {
				rest = rest[1:]
			}
			out = append(out, rest)
		} else {
			allCommented = false
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n") + "\n", allCommented
}
