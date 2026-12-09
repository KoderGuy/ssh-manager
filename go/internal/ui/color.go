package ui

import (
	"os"
	"strings"
)

const (
	ansiReset   = "\x1b[0m"
	ansiDim     = "\x1b[2m"
	ansiRed     = "\x1b[31m"
	ansiGreen   = "\x1b[32m"
	ansiYellow  = "\x1b[33m"
	ansiBlue    = "\x1b[34m"
	ansiMagenta = "\x1b[35m"
	ansiCyan    = "\x1b[36m"
)

// ResolveColorEnabled determines whether ANSI color output should be enabled
// given an explicit CLI flag (--color=auto|always|never), durable config mode,
// target output file, and whether structured JSON/stdio output is requested.
func ResolveColorEnabled(flagMode, configMode string, out *os.File, structuredJSON bool) bool {
	if structuredJSON {
		return false
	}
	f := strings.ToLower(strings.TrimSpace(flagMode))
	switch f {
	case "always":
		return true
	case "never":
		return false
	}
	// Honor standard NO_COLOR environment variable unless explicitly overridden with --color=always.
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	c := strings.ToLower(strings.TrimSpace(configMode))
	switch c {
	case "always":
		return true
	case "never":
		return false
	default: // "auto" or empty
		return IsTerminal(out)
	}
}

// IsTerminal reports whether f refers to an interactive character-device TTY.
func IsTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

// StyleOutput applies calm, accessible semantic ANSI anchoring to plain CLI/diag text.
// When enabled is false, raw is returned completely unmodified (zero escape bytes).
func StyleOutput(raw string, enabled bool) string {
	if !enabled || raw == "" {
		return raw
	}
	lines := strings.Split(raw, "\n")
	for i, line := range lines {
		lines[i] = styleLine(line)
	}
	return strings.Join(lines, "\n")
}

func styleLine(line string) string {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return line
	}

	// Section headings & dividers.
	if strings.HasPrefix(trimmed, "===") && strings.HasSuffix(trimmed, "===") {
		return ansiCyan + line + ansiReset
	}
	if strings.HasPrefix(trimmed, "# >>>") || strings.HasPrefix(trimmed, "# <<<") {
		return ansiMagenta + line + ansiReset
	}
	if strings.HasPrefix(trimmed, "---") && strings.Trim(trimmed, "-") == "" {
		return ansiDim + line + ansiReset
	}

	// Whole-line diagnostic badges.
	switch {
	case strings.HasPrefix(trimmed, "[OK]"):
		return strings.Replace(line, "[OK]", ansiGreen+"[OK]"+ansiReset, 1)
	case strings.HasPrefix(trimmed, "[FAIL]"):
		return strings.Replace(line, "[FAIL]", ansiRed+"[FAIL]"+ansiReset, 1)
	case strings.HasPrefix(trimmed, "[WARN]"):
		return strings.Replace(line, "[WARN]", ansiYellow+"[WARN]"+ansiReset, 1)
	case strings.HasPrefix(trimmed, "[INFO]"):
		return strings.Replace(line, "[INFO]", ansiCyan+"[INFO]"+ansiReset, 1)
	case strings.HasPrefix(trimmed, "[warning]"):
		return strings.Replace(line, "[warning]", ansiYellow+"[warning]"+ansiReset, 1)
	case strings.HasPrefix(trimmed, "[error]"):
		return strings.Replace(line, "[error]", ansiRed+"[error]"+ansiReset, 1)
	case strings.HasPrefix(trimmed, "# ERROR:"):
		return ansiRed + line + ansiReset
	case strings.HasPrefix(trimmed, "# SUGGESTION:"):
		return ansiYellow + line + ansiReset
	case strings.HasPrefix(trimmed, "Host ") || strings.HasPrefix(trimmed, "Match "):
		return ansiCyan + line + ansiReset
	}

	// Inline status badges (e.g. `ssh-manager list`).
	styled := line
	styled = strings.ReplaceAll(styled, "[active]", ansiGreen+"[active]"+ansiReset)
	styled = strings.ReplaceAll(styled, "[pending_confirmation]", ansiYellow+"[pending_confirmation]"+ansiReset)
	styled = strings.ReplaceAll(styled, "[quarantined]", ansiRed+"[quarantined]"+ansiReset)
	styled = strings.ReplaceAll(styled, "ERROR=", ansiRed+"ERROR="+ansiReset)

	// Highlight leading 8-char hex UUID short prefix in tabular `list` lines calmly in blue.
	if len(line) >= 10 && isHexPrefix(line[:8]) && line[8] == ' ' {
		styled = ansiBlue + styled[:8] + ansiReset + styled[8:]
	}
	return styled
}

func isHexPrefix(s string) bool {
	if len(s) != 8 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}
