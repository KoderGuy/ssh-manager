package ui

import (
	"strings"
	"testing"
)

func TestColorResolutionAndHygiene(t *testing.T) {
	t.Setenv("NO_COLOR", "")

	// JSON / stdio ALWAYS disables ANSI regardless of flagMode.
	if ResolveColorEnabled("always", "always", nil, true) {
		t.Fatal("structuredJSON must ALWAYS disable color")
	}

	// Explicit --color=always enables color; --color=never disables it.
	if !ResolveColorEnabled("always", "never", nil, false) {
		t.Fatal("--color=always must enable color")
	}
	if ResolveColorEnabled("never", "always", nil, false) {
		t.Fatal("--color=never must disable color")
	}

	// NO_COLOR disables auto and config always, unless explicit --color=always.
	t.Setenv("NO_COLOR", "1")
	if ResolveColorEnabled("auto", "always", nil, false) {
		t.Fatal("NO_COLOR must disable color when flagMode=auto")
	}
	if !ResolveColorEnabled("always", "auto", nil, false) {
		t.Fatal("explicit --color=always should override NO_COLOR")
	}

	// Verify StyleOutput emits semantic ANSI codes when enabled and ZERO escape bytes when disabled.
	sample := strings.Join([]string{
		"=== Status ===",
		"[OK]   manager dir",
		"[FAIL] broken check",
		"# SUGGESTION: known_hosts saw port 3344",
		"7f3a9c12   [active]               Host web",
		"91b4e208   [pending_confirmation] Host stage",
		"4c881a01   [quarantined]          Host bad ERROR=invalid port",
	}, "\n")

	plain := StyleOutput(sample, false)
	if strings.Contains(plain, "\x1b[") || plain != sample {
		t.Fatalf("disabled StyleOutput emitted escape bytes or altered text: %q", plain)
	}

	colored := StyleOutput(sample, true)
	for _, tok := range []string{ansiGreen, ansiYellow, ansiRed, ansiCyan, ansiBlue, ansiReset} {
		if !strings.Contains(colored, tok) {
			t.Fatalf("expected ANSI token %q in styled output:\n%q", tok, colored)
		}
	}
}
