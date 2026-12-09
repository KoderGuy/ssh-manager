package sshconfig

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/ssh-manager/ssh-manager/internal/tags"
)

// BlockKind identifies the structural type of an OpenSSH configuration block.
type BlockKind string

const (
	BlockGlobal  BlockKind = "global"
	BlockHost    BlockKind = "host"
	BlockMatch   BlockKind = "match"
	BlockInclude BlockKind = "include"
)

// BlockStatus tracks lifecycle ownership inside ssh-manager.
type BlockStatus string

const (
	StatusActive              BlockStatus = "active"
	StatusPendingConfirmation BlockStatus = "pending_confirmation"
	StatusQuarantined         BlockStatus = "quarantined"
)

// Directive represents a single line inside a Block (either a key/value SSH
// directive, a preserved comment/annotation line, or a blank line).
type Directive struct {
	Keyword      string   `json:"keyword,omitempty"`
	CanonicalKey string   `json:"canonical_key,omitempty"`
	Args         []string `json:"args,omitempty"`
	RawValue     string   `json:"raw_value,omitempty"`
	RawLine      string   `json:"raw_line"`
	Indent       string   `json:"indent,omitempty"`
	LineNum      int      `json:"line_num,omitempty"`
	IsComment    bool     `json:"is_comment,omitempty"`
	IsBlank      bool     `json:"is_blank,omitempty"`
}

// Block represents an ordered top-level section in an OpenSSH config file.
type Block struct {
	ID              string      `json:"id"`
	Order           int         `json:"order"`
	Kind            BlockKind   `json:"kind"`
	Patterns        []string    `json:"patterns,omitempty"`
	HeaderKeyword   string      `json:"header_keyword,omitempty"`
	HeaderRaw       string      `json:"header_raw,omitempty"`
	LeadingComments []string    `json:"leading_comments,omitempty"`
	Directives      []Directive `json:"directives,omitempty"`
	SourceFile      string      `json:"source_file,omitempty"`
	SourceLine      int         `json:"source_line,omitempty"`
	Status          BlockStatus `json:"status"`
	ErrorCode       string      `json:"error_code,omitempty"`
	ErrorMessage    string      `json:"error_message,omitempty"`
	OpenSSHOutput   string      `json:"openssh_output,omitempty"`
	Suggestion      string      `json:"suggestion,omitempty"`
	Tags            tags.TagSet `json:"tags,omitempty"`
}

// Document is the lossless AST of a single parsed OpenSSH config file.
type Document struct {
	SourcePath       string   `json:"source_path"`
	Blocks           []*Block `json:"blocks"`
	TrailingComments []string `json:"trailing_comments,omitempty"`
	SHA256           string   `json:"sha256"`
}

// CapturedFile preserves an exact raw snapshot of an original config file for
// the immutable initial-import baseline.
type CapturedFile struct {
	Path         string `json:"path"`
	RelativePath string `json:"relative_path"`
	Mode         uint32 `json:"mode"`
	SHA256       string `json:"sha256"`
	Content      string `json:"content"`
}

// ContentHash computes a hex SHA-256 hash of content.
func ContentHash(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

// CanonicalSignature returns a normalized fingerprint of a block's semantic content
// (header + active directives + comments) used for diffing external edits.
func (b *Block) CanonicalSignature() string {
	var sb strings.Builder
	sb.WriteString(string(b.Kind))
	sb.WriteByte('|')
	sb.WriteString(strings.Join(b.Patterns, " "))
	for _, c := range b.LeadingComments {
		tc := strings.TrimSpace(c)
		if tc == "" {
			continue
		}
		sb.WriteByte('\n')
		sb.WriteString("C:")
		sb.WriteString(tc)
	}
	for _, d := range b.Directives {
		if d.IsBlank {
			continue
		}
		if d.IsComment {
			sb.WriteByte('\n')
			sb.WriteString("C:")
			sb.WriteString(strings.TrimSpace(d.RawLine))
			continue
		}
		sb.WriteByte('\n')
		sb.WriteString("D:")
		sb.WriteString(d.CanonicalKey)
		sb.WriteByte('=')
		sb.WriteString(strings.TrimSpace(d.RawValue))
	}
	return ContentHash(sb.String())
}

// Clone deep-copies a Block.
func (b *Block) Clone() *Block {
	if b == nil {
		return nil
	}
	cp := *b
	if b.Patterns != nil {
		cp.Patterns = append([]string(nil), b.Patterns...)
	}
	if b.LeadingComments != nil {
		cp.LeadingComments = append([]string(nil), b.LeadingComments...)
	}
	cp.Tags = b.Tags.Clone()
	if b.Directives != nil {
		cp.Directives = make([]Directive, len(b.Directives))
		for i, d := range b.Directives {
			dc := d
			if d.Args != nil {
				dc.Args = append([]string(nil), d.Args...)
			}
			cp.Directives[i] = dc
		}
	}
	return &cp
}

// DisplayName returns a concise human-readable label for a block.
func (b *Block) DisplayName() string {
	switch b.Kind {
	case BlockHost:
		return "Host " + strings.Join(b.Patterns, " ")
	case BlockMatch:
		return "Match " + strings.Join(b.Patterns, " ")
	case BlockInclude:
		return "Include " + strings.Join(b.Patterns, " ")
	case BlockGlobal:
		return "(global)"
	default:
		return fmt.Sprintf("(%s)", b.Kind)
	}
}

// FirstValue returns the first active value of a canonical lowercase directive key in this block.
func (b *Block) FirstValue(canonicalKey string) (string, bool) {
	for _, d := range b.Directives {
		if d.IsComment || d.IsBlank {
			continue
		}
		if d.CanonicalKey == canonicalKey {
			return strings.TrimSpace(d.RawValue), true
		}
	}
	return "", false
}

// AllValues returns all active values of a canonical lowercase directive key in this block.
func (b *Block) AllValues(canonicalKey string) []string {
	var vals []string
	for _, d := range b.Directives {
		if d.IsComment || d.IsBlank {
			continue
		}
		if d.CanonicalKey == canonicalKey {
			vals = append(vals, strings.TrimSpace(d.RawValue))
		}
	}
	return vals
}

// IsExactHostAlias returns true if pattern contains no OpenSSH wildcard/negation chars.
func IsExactHostAlias(pattern string) bool {
	return pattern != "" && !strings.ContainsAny(pattern, "*?!")
}
