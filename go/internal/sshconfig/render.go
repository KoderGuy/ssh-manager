package sshconfig

import (
	"fmt"
	"strings"
)

// RenderBlock renders a single Block back to OpenSSH config syntax, preserving
// leading comments, third-party annotations, and directive formatting.
func RenderBlock(b *Block) string {
	var sb strings.Builder
	for _, c := range b.LeadingComments {
		sb.WriteString(c)
		sb.WriteByte('\n')
	}

	switch b.Kind {
	case BlockHost, BlockMatch, BlockInclude:
		if b.HeaderRaw != "" {
			sb.WriteString(b.HeaderRaw)
		} else {
			kw := b.HeaderKeyword
			if kw == "" {
				switch b.Kind {
				case BlockHost:
					kw = "Host"
				case BlockMatch:
					kw = "Match"
				case BlockInclude:
					kw = "Include"
				}
			}
			sb.WriteString(kw)
			if len(b.Patterns) > 0 {
				sb.WriteByte(' ')
				sb.WriteString(strings.Join(b.Patterns, " "))
			}
		}
		sb.WriteByte('\n')
	case BlockGlobal:
		// No header line for global directives.
	}

	for _, d := range b.Directives {
		if d.IsBlank {
			sb.WriteByte('\n')
			continue
		}
		if d.IsComment {
			sb.WriteString(d.RawLine)
			sb.WriteByte('\n')
			continue
		}
		if d.RawLine != "" {
			sb.WriteString(d.RawLine)
		} else {
			indent := d.Indent
			if indent == "" && (b.Kind == BlockHost || b.Kind == BlockMatch) {
				indent = "    "
			}
			sb.WriteString(indent)
			sb.WriteString(d.Keyword)
			if d.RawValue != "" {
				sb.WriteByte(' ')
				sb.WriteString(d.RawValue)
			}
		}
		sb.WriteByte('\n')
	}
	return sb.String()
}

// RenderBlocks renders an ordered slice of blocks separated by clean blank lines.
func RenderBlocks(blocks []*Block, trailingComments []string) string {
	var sb strings.Builder
	first := true
	for _, b := range blocks {
		if !first {
			sb.WriteByte('\n')
		}
		first = false
		sb.WriteString(RenderBlock(b))
	}
	if len(trailingComments) > 0 {
		if !first {
			sb.WriteByte('\n')
		}
		for _, c := range trailingComments {
			sb.WriteString(c)
			sb.WriteByte('\n')
		}
	}
	return sb.String()
}

// RenderQuarantineBlock renders an invalid or conflicting block completely commented
// out inside delimited markers with inline `# ERROR:` diagnostics so a user can edit
// it directly in `~/.ssh/ssh-manager-review.conf`.
func RenderQuarantineBlock(b *Block) string {
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("# >>> ssh-manager:quarantine:%s\n", b.ID))
	errMsg := strings.TrimSpace(b.ErrorMessage)
	if errMsg == "" {
		errMsg = "configuration error or conflict"
	}
	for _, line := range strings.Split(errMsg, "\n") {
		sb.WriteString("# ERROR: ")
		sb.WriteString(strings.TrimSpace(line))
		sb.WriteByte('\n')
	}
	raw := strings.TrimRight(RenderBlock(b), "\n")
	for _, line := range strings.Split(raw, "\n") {
		if line == "" {
			sb.WriteString("#")
		} else {
			sb.WriteString("# ")
			sb.WriteString(line)
		}
		sb.WriteByte('\n')
	}
	sb.WriteString(fmt.Sprintf("# <<< ssh-manager:quarantine:%s\n", b.ID))
	return sb.String()
}
