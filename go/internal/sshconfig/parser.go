package sshconfig

import (
	"fmt"
	"strings"
	"unicode"
)

// Parse parses raw OpenSSH config text into a lossless Document AST.
// Comments, blank lines, indentation, third-party annotations (e.g. 1Password),
// quoted paths with spaces, Host/Match blocks, and Include directives are all preserved.
func Parse(sourcePath, content string) (*Document, error) {
	// Normalize CRLF -> LF for clean cross-platform parsing.
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	// Avoid creating a spurious trailing empty line if input ends with '\n'.
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}

	doc := &Document{
		SourcePath: sourcePath,
		SHA256:     ContentHash(normalized),
	}

	var (
		current         *Block
		pendingComments []string
		blockSeq        int
	)

	flushCurrent := func() {
		if current == nil {
			return
		}
		// Trim trailing blank lines inside block directives? Preserve comments inside block,
		// but don't lose trailing comments that actually belong to the NEXT block.
		doc.Blocks = append(doc.Blocks, current)
		current = nil
	}

	nextBlockID := func(kind BlockKind, lineNum int) string {
		blockSeq++
		return fmt.Sprintf("blk-%04d-%s-L%d", blockSeq, kind, lineNum)
	}

	for idx, rawLine := range lines {
		lineNum := idx + 1
		trimmed := strings.TrimSpace(rawLine)

		// Blank line
		if trimmed == "" {
			if current == nil {
				if len(pendingComments) > 0 {
					pendingComments = append(pendingComments, "")
				}
			} else {
				// Keep blank line as potential separator; if followed by comments+new block,
				// we'll detach trailing comments below.
				current.Directives = append(current.Directives, Directive{
					RawLine: rawLine,
					LineNum: lineNum,
					IsBlank: true,
				})
			}
			continue
		}

		// Comment line (OpenSSH only treats '#' at start of trimmed line as a comment).
		if strings.HasPrefix(trimmed, "#") {
			if current == nil {
				pendingComments = append(pendingComments, rawLine)
			} else {
				current.Directives = append(current.Directives, Directive{
					RawLine:   rawLine,
					Indent:    leadingWhitespace(rawLine),
					LineNum:   lineNum,
					IsComment: true,
				})
			}
			continue
		}

		// Parse directive keyword and arguments.
		indent := leadingWhitespace(rawLine)
		kw, rawVal, args := splitDirective(trimmed)
		canon := strings.ToLower(kw)

		switch canon {
		case "host", "match":
			// Detach any trailing comment/blank block from the previous block so comments
			// immediately preceding a Host/Match header attach to that new block!
			var detached []string
			if current != nil {
				detached = detachTrailingComments(current)
			}
			flushCurrent()

			var leading []string
			leading = append(leading, pendingComments...)
			leading = append(leading, detached...)
			pendingComments = nil

			kind := BlockHost
			if canon == "match" {
				kind = BlockMatch
			}
			current = &Block{
				ID:              nextBlockID(kind, lineNum),
				Kind:            kind,
				Patterns:        args,
				HeaderKeyword:   kw,
				HeaderRaw:       trimmed,
				LeadingComments: trimLeadingBlanks(leading),
				SourceFile:      sourcePath,
				SourceLine:      lineNum,
				Status:          StatusActive,
			}

		case "include":
			if current == nil {
				// Top-level Include gets its own BlockInclude so order is preserved exactly.
				b := &Block{
					ID:              nextBlockID(BlockInclude, lineNum),
					Kind:            BlockInclude,
					Patterns:        args,
					HeaderKeyword:   kw,
					HeaderRaw:       trimmed,
					LeadingComments: trimLeadingBlanks(pendingComments),
					SourceFile:      sourcePath,
					SourceLine:      lineNum,
					Status:          StatusActive,
				}
				pendingComments = nil
				doc.Blocks = append(doc.Blocks, b)
			} else {
				// Conditional Include inside a Host/Match block stays inside the block.
				current.Directives = append(current.Directives, Directive{
					Keyword:      kw,
					CanonicalKey: canon,
					Args:         args,
					RawValue:     rawVal,
					RawLine:      rawLine,
					Indent:       indent,
					LineNum:      lineNum,
				})
			}

		default:
			if current == nil {
				// Global directive before any Host/Match block.
				current = &Block{
					ID:              nextBlockID(BlockGlobal, lineNum),
					Kind:            BlockGlobal,
					LeadingComments: trimLeadingBlanks(pendingComments),
					SourceFile:      sourcePath,
					SourceLine:      lineNum,
					Status:          StatusActive,
				}
				pendingComments = nil
			}
			current.Directives = append(current.Directives, Directive{
				Keyword:      kw,
				CanonicalKey: canon,
				Args:         args,
				RawValue:     rawVal,
				RawLine:      rawLine,
				Indent:       indent,
				LineNum:      lineNum,
			})
		}
	}

	if current != nil {
		// Trim trailing blank lines at EOF cleanly.
		trimTrailingBlanks(current)
		flushCurrent()
	}
	if len(pendingComments) > 0 {
		doc.TrailingComments = trimLeadingBlanks(pendingComments)
	}

	for i, b := range doc.Blocks {
		b.Order = i
	}
	return doc, nil
}

// splitDirective splits an OpenSSH directive line into (keyword, rawValue, parsedArgs).
// Handles both whitespace and '=' separators and double-quoted arguments with spaces.
func splitDirective(trimmed string) (keyword, rawVal string, args []string) {
	// Find end of keyword (first whitespace or '=').
	i := 0
	for i < len(trimmed) && !unicode.IsSpace(rune(trimmed[i])) && trimmed[i] != '=' {
		i++
	}
	keyword = trimmed[:i]
	rest := trimmed[i:]
	rest = strings.TrimLeftFunc(rest, unicode.IsSpace)
	if strings.HasPrefix(rest, "=") {
		rest = strings.TrimLeftFunc(rest[1:], unicode.IsSpace)
	}
	rawVal = rest
	args = tokenizeArgs(rest)
	return keyword, rawVal, args
}

// tokenizeArgs splits OpenSSH directive arguments respecting double quotes.
func tokenizeArgs(s string) []string {
	var args []string
	var cur strings.Builder
	inQuotes := false
	hasToken := false

	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '"' {
			inQuotes = !inQuotes
			hasToken = true
			continue
		}
		if !inQuotes && unicode.IsSpace(rune(ch)) {
			if hasToken {
				args = append(args, cur.String())
				cur.Reset()
				hasToken = false
			}
			continue
		}
		cur.WriteByte(ch)
		hasToken = true
	}
	if hasToken {
		args = append(args, cur.String())
	}
	return args
}

func leadingWhitespace(s string) string {
	i := 0
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	return s[:i]
}

// detachTrailingComments detaches trailing comment/blank lines after the last
// real directive of a block so comments immediately above the next Host/Match
// header attach cleanly to the next block (preserving section comments & 1Password headers).
func detachTrailingComments(b *Block) []string {
	lastDirIdx := -1
	for i := len(b.Directives) - 1; i >= 0; i-- {
		if !b.Directives[i].IsComment && !b.Directives[i].IsBlank {
			lastDirIdx = i
			break
		}
	}
	// If there are comments after a blank separator (or at the very end with no indent),
	// detach them for the next block. Indented comments right below a directive stay inside b.
	splitAt := len(b.Directives)
	for i := len(b.Directives) - 1; i > lastDirIdx; i-- {
		d := b.Directives[i]
		if d.IsBlank {
			splitAt = i
			continue
		}
		if d.IsComment && d.Indent == "" {
			splitAt = i
			continue
		}
		break
	}
	if splitAt >= len(b.Directives) {
		trimTrailingBlanks(b)
		return nil
	}
	var detached []string
	for _, d := range b.Directives[splitAt:] {
		if d.IsComment {
			detached = append(detached, d.RawLine)
		}
	}
	b.Directives = b.Directives[:splitAt]
	trimTrailingBlanks(b)
	return detached
}

func trimTrailingBlanks(b *Block) {
	for len(b.Directives) > 0 && b.Directives[len(b.Directives)-1].IsBlank {
		b.Directives = b.Directives[:len(b.Directives)-1]
	}
}

func trimLeadingBlanks(lines []string) []string {
	start := 0
	for start < len(lines) && strings.TrimSpace(lines[start]) == "" {
		start++
	}
	end := len(lines)
	for end > start && strings.TrimSpace(lines[end-1]) == "" {
		end--
	}
	if start >= end {
		return nil
	}
	out := make([]string, end-start)
	copy(out, lines[start:end])
	return out
}
