package engine

import (
	"fmt"
	"strings"

	"github.com/ssh-manager/ssh-manager/internal/sshconfig"
)

const (
	managedMainBanner   = "# Managed by ssh-manager. External edits are staged in ssh-manager-review.conf."
	managedReviewBanner = "# Managed by ssh-manager (staging & quarantine review file)."
	pendingStartPrefix  = "# >>> ssh-manager:pending:"
	pendingEndPrefix    = "# <<< ssh-manager:pending:"
	quarantineStartPref = "# >>> ssh-manager:quarantine:"
	quarantineEndPref   = "# <<< ssh-manager:quarantine:"
)

// ReviewEntry represents a parsed section extracted from ~/.ssh/ssh-manager-review.conf.
type ReviewEntry struct {
	ID           string
	Kind         string // "pending", "quarantine", or "freeform"
	Uncommented  string // normalized uncommented config text ready for parsing/validation
	RawSection   string
	WasCommented bool
}

// RenderReviewFile renders pending_confirmation blocks (uncommented, active) and
// quarantined blocks (commented out with # ERROR: diagnostics) into review file text.
func RenderReviewFile(pending, quarantined []*sshconfig.Block) string {
	if len(pending) == 0 && len(quarantined) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.WriteString(managedReviewBanner + "\n")
	sb.WriteString("# - Pending blocks are active immediately; run 'ssh-manager confirm <id|--all>' to promote them to ~/.ssh/config.\n")
	sb.WriteString("# - Quarantined blocks are commented out with # ERROR: notes; edit them in place and run 'ssh-manager sync'.\n")

	for _, b := range pending {
		sb.WriteByte('\n')
		sb.WriteString(fmt.Sprintf("%s%s\n", pendingStartPrefix, b.ID))
		sb.WriteString(fmt.Sprintf("# PENDING CONFIRMATION: run 'ssh-manager confirm %s' to promote to ~/.ssh/config\n", b.ID))
		sb.WriteString(sshconfig.RenderBlock(b))
		sb.WriteString(fmt.Sprintf("%s%s\n", pendingEndPrefix, b.ID))
	}

	for _, b := range quarantined {
		sb.WriteByte('\n')
		sb.WriteString(sshconfig.RenderQuarantineBlock(b))
	}

	return sb.String()
}

// RenderMainConfig renders the managed ~/.ssh/config file. When reviewPath is non-empty,
// `Include <reviewPath>` is placed unconditionally at the top (before the first
// Host/Match block, since OpenSSH treats an Include after any Host/Match as conditional
// on that preceding Host/Match!).
func RenderMainConfig(active []*sshconfig.Block, trailing []string, reviewPath string) string {
	var sb strings.Builder
	sb.WriteString(managedMainBanner + "\n")

	hasReview := reviewPath != ""
	reviewInserted := !hasReview
	var reviewLine string
	if hasReview {
		if strings.ContainsAny(reviewPath, " \t") {
			reviewLine = fmt.Sprintf("Include %q\n", reviewPath)
		} else {
			reviewLine = fmt.Sprintf("Include %s\n", reviewPath)
		}
	}

	// Place Include before the first Host/Match block (after any leading global directives)
	// so it is always unconditional and has first-match-wins precedence over Host *.
	insertBeforeIdx := 0
	if hasReview {
		for insertBeforeIdx < len(active) && active[insertBeforeIdx].Kind == sshconfig.BlockGlobal {
			insertBeforeIdx++
		}
	}

	for i, b := range active {
		if !reviewInserted && i == insertBeforeIdx {
			sb.WriteByte('\n')
			sb.WriteString(reviewLine)
			reviewInserted = true
		}
		sb.WriteByte('\n')
		sb.WriteString(sshconfig.RenderBlock(b))
	}

	if !reviewInserted {
		sb.WriteByte('\n')
		sb.WriteString(reviewLine)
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

// ParseReviewFile extracts all delimited pending & quarantine sections (as well as
// any freeform blocks added outside markers) from on-disk ~/.ssh/ssh-manager-review.conf.
func ParseReviewFile(content string) []ReviewEntry {
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")

	var (
		entries      []ReviewEntry
		inKind       string
		inID         string
		bodyLines    []string
		freeform     []string
		rawSection   []string
	)

	flushFreeform := func() {
		var meaningful []string
		for _, l := range freeform {
			t := strings.TrimSpace(l)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			meaningful = append(meaningful, l)
		}
		if len(meaningful) > 0 {
			entries = append(entries, ReviewEntry{
				Kind:        "freeform",
				Uncommented: strings.Join(freeform, "\n") + "\n",
				RawSection:  strings.Join(freeform, "\n"),
			})
		}
		freeform = nil
	}

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)

		if inKind == "" {
			if strings.HasPrefix(trimmed, pendingStartPrefix) {
				flushFreeform()
				inKind = "pending"
				inID = strings.TrimSpace(strings.TrimPrefix(trimmed, pendingStartPrefix))
				bodyLines = nil
				rawSection = []string{line}
				continue
			}
			if strings.HasPrefix(trimmed, quarantineStartPref) {
				flushFreeform()
				inKind = "quarantine"
				inID = strings.TrimSpace(strings.TrimPrefix(trimmed, quarantineStartPref))
				bodyLines = nil
				rawSection = []string{line}
				continue
			}
			// Ignore managed banner lines.
			if strings.HasPrefix(trimmed, "# Managed by ssh-manager") ||
				strings.HasPrefix(trimmed, "# - Pending blocks") ||
				strings.HasPrefix(trimmed, "# - Quarantined blocks") {
				continue
			}
			freeform = append(freeform, line)
			continue
		}

		rawSection = append(rawSection, line)
		if inKind == "pending" && strings.HasPrefix(trimmed, pendingEndPrefix) {
			entries = append(entries, ReviewEntry{
				ID:          inID,
				Kind:        "pending",
				Uncommented: strings.Join(bodyLines, "\n") + "\n",
				RawSection:  strings.Join(rawSection, "\n"),
			})
			inKind = ""
			inID = ""
			bodyLines = nil
			rawSection = nil
			continue
		}
		if inKind == "quarantine" && strings.HasPrefix(trimmed, quarantineEndPref) {
			uncommented, wasCommented := stripQuarantineComments(bodyLines)
			entries = append(entries, ReviewEntry{
				ID:           inID,
				Kind:         "quarantine",
				Uncommented:  uncommented,
				RawSection:   strings.Join(rawSection, "\n"),
				WasCommented: wasCommented,
			})
			inKind = ""
			inID = ""
			bodyLines = nil
			rawSection = nil
			continue
		}

		// Skip managed metadata headers inside pending/quarantine blocks.
		if inKind == "pending" && strings.HasPrefix(trimmed, "# PENDING CONFIRMATION:") {
			continue
		}
		if inKind == "quarantine" && strings.HasPrefix(trimmed, "# ERROR:") {
			continue
		}
		bodyLines = append(bodyLines, line)
	}
	flushFreeform()
	return entries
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
			// Remove leading '#' plus at most one single space (preserving directive indentation!).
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
