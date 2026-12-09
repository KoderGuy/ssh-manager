package sshconfig

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ImportOptions configures recursive OpenSSH config import.
type ImportOptions struct {
	HomeDir            string
	SSHDir             string
	RootConfigPath     string
	SkipPaths          []string // e.g. ssh-manager-review.conf so managed staging isn't double-imported
	PreserveIncludeDir bool     // keep unresolved/external Include warnings
}

// ImportResult contains the flattened, order-preserving block list, all captured
// original files (for the immutable initial baseline), and any import warnings.
type ImportResult struct {
	Blocks           []*Block       `json:"blocks"`
	TrailingComments []string       `json:"trailing_comments,omitempty"`
	OriginalFiles    []CapturedFile `json:"original_files"`
	Warnings         []Issue        `json:"warnings,omitempty"`
}

// ImportRecursive parses RootConfigPath and recursively expands all Include globs
// in exact OpenSSH evaluation order, capturing every read file verbatim for backup.
func ImportRecursive(opts ImportOptions) (*ImportResult, error) {
	if opts.RootConfigPath == "" {
		opts.RootConfigPath = filepath.Join(opts.SSHDir, "config")
	}

	skipSet := make(map[string]bool, len(opts.SkipPaths))
	for _, sp := range opts.SkipPaths {
		if abs, err := canonicalPath(sp); err == nil {
			skipSet[abs] = true
		}
	}

	canonSSHDir, err := canonicalPath(opts.SSHDir)
	if err != nil {
		canonSSHDir = opts.SSHDir
	}
	canonHomeDir, err := canonicalPath(opts.HomeDir)
	if err != nil {
		canonHomeDir = opts.HomeDir
	}

	res := &ImportResult{}
	capturedSet := make(map[string]bool)
	activeStack := make(map[string]bool)

	var visit func(filePath string, enclosing *Block) error
	visit = func(filePath string, enclosing *Block) error {
		absPath, err := canonicalPath(filePath)
		if err != nil {
			return err
		}
		if skipSet[absPath] {
			return nil
		}
		if activeStack[absPath] {
			res.Warnings = append(res.Warnings, Issue{
				Severity: "warning",
				Code:     "INCLUDE_CYCLE",
				File:     filePath,
				Message:  fmt.Sprintf("cyclic Include detected for %s; skipping recursive loop", filePath),
			})
			return nil
		}

		fi, err := os.Stat(absPath)
		if err != nil {
			return err
		}
		rawBytes, err := os.ReadFile(absPath)
		if err != nil {
			return fmt.Errorf("read %s: %w", absPath, err)
		}
		raw := string(rawBytes)

		if !capturedSet[absPath] {
			capturedSet[absPath] = true
			rel := uniqueBackupRelPath(canonSSHDir, canonHomeDir, absPath)
			res.OriginalFiles = append(res.OriginalFiles, CapturedFile{
				Path:         absPath,
				RelativePath: rel,
				Mode:         uint32(fi.Mode().Perm()),
				SHA256:       ContentHash(raw),
				Content:      raw,
			})
		}

		doc, err := Parse(absPath, raw)
		if err != nil {
			return fmt.Errorf("parse %s: %w", absPath, err)
		}

		activeStack[absPath] = true
		defer delete(activeStack, absPath)

		for _, blk := range doc.Blocks {
			switch blk.Kind {
			case BlockInclude:
				var unmatchedPats []string
				for _, pat := range blk.Patterns {
					matches, matchedAny, merr := resolveIncludePattern(pat, opts.HomeDir, opts.SSHDir)
					if merr != nil {
						res.Warnings = append(res.Warnings, Issue{
							Severity: "warning",
							Code:     "INVALID_INCLUDE",
							File:     absPath,
							Line:     blk.SourceLine,
							Message:  fmt.Sprintf("invalid Include pattern %q: %v", pat, merr),
						})
						unmatchedPats = append(unmatchedPats, pat)
						continue
					}
					if !matchedAny {
						res.Warnings = append(res.Warnings, Issue{
							Severity: "warning",
							Code:     "MISSING_INCLUDE",
							File:     absPath,
							Line:     blk.SourceLine,
							Message:  fmt.Sprintf("Include pattern %q matched no files", pat),
						})
						unmatchedPats = append(unmatchedPats, pat)
						continue
					}
					for _, m := range matches {
						if err := visit(m, enclosing); err != nil {
							res.Warnings = append(res.Warnings, Issue{
								Severity: "warning",
								Code:     "INCLUDE_READ_ERROR",
								File:     m,
								Line:     blk.SourceLine,
								Message:  fmt.Sprintf("failed to import included file %s: %v", m, err),
							})
						}
					}
				}
				// Preserve unmatched/optional Include directives so external tool or unmounted
				// includes are never silently dropped on render.
				if len(unmatchedPats) > 0 {
					kept := blk.Clone()
					kept.Patterns = unmatchedPats
					kept.HeaderRaw = ""
					res.Blocks = append(res.Blocks, kept)
				}

			case BlockGlobal:
				// If a global block appears inside a file included from within a Host/Match block,
				// OpenSSH scopes those directives under the enclosing Host/Match condition.
				if enclosing != nil {
					scoped := enclosing.Clone()
					scoped.ID = ""
					scoped.SourceFile = absPath
					scoped.SourceLine = blk.SourceLine
					scoped.LeadingComments = append([]string(nil), blk.LeadingComments...)
					scoped.Directives = append([]Directive(nil), blk.Directives...)
					res.Blocks = append(res.Blocks, scoped)
				} else {
					res.Blocks = append(res.Blocks, blk.Clone())
				}

			case BlockHost, BlockMatch:
				// Check for conditional Include directives inside this Host/Match block.
				expanded := blk.Clone()
				expanded.Directives = nil
				var condIncludes []Directive
				for _, d := range blk.Directives {
					if !d.IsComment && !d.IsBlank && d.CanonicalKey == "include" {
						condIncludes = append(condIncludes, d)
						continue
					}
					expanded.Directives = append(expanded.Directives, d)
				}
				// Evaluate conditional includes: import matched files, and preserve any unmatched
				// Include directives inside the block so optional/unmounted files aren't dropped.
				type matchedInclude struct {
					line  int
					files []string
				}
				var toVisit []matchedInclude
				for _, inc := range condIncludes {
					var unmatched []string
					var matchedFiles []string
					for _, pat := range inc.Args {
						matches, matchedAny, merr := resolveIncludePattern(pat, opts.HomeDir, opts.SSHDir)
						if merr != nil || !matchedAny {
							res.Warnings = append(res.Warnings, Issue{
								Severity: "warning",
								Code:     "MISSING_INCLUDE",
								File:     absPath,
								Line:     inc.LineNum,
								Message:  fmt.Sprintf("conditional Include %q matched no files", pat),
							})
							unmatched = append(unmatched, pat)
							continue
						}
						matchedFiles = append(matchedFiles, matches...)
					}
					if len(unmatched) > 0 {
						keptInc := inc
						keptInc.Args = unmatched
						if len(unmatched) != len(inc.Args) {
							keptInc.RawValue = strings.Join(unmatched, " ")
							keptInc.RawLine = ""
						}
						expanded.Directives = append(expanded.Directives, keptInc)
					}
					if len(matchedFiles) > 0 {
						toVisit = append(toVisit, matchedInclude{line: inc.LineNum, files: matchedFiles})
					}
				}
				// Append the block itself (if it has directives or comments, or even empty Host).
				if len(expanded.Directives) > 0 || len(toVisit) == 0 {
					res.Blocks = append(res.Blocks, expanded)
				}
				// Recursively import matched conditional includes scoped to this Host/Match header.
				scopeHdr := &Block{
					Kind:          blk.Kind,
					Patterns:      append([]string(nil), blk.Patterns...),
					HeaderKeyword: blk.HeaderKeyword,
					HeaderRaw:     blk.HeaderRaw,
					Status:        StatusActive,
				}
				for _, item := range toVisit {
					for _, m := range item.files {
						if err := visit(m, scopeHdr); err != nil {
							res.Warnings = append(res.Warnings, Issue{
								Severity: "warning",
								Code:     "INCLUDE_READ_ERROR",
								File:     m,
								Line:     item.line,
								Message:  fmt.Sprintf("failed to import conditional include %s: %v", m, err),
							})
						}
					}
				}
			}
		}

		if len(doc.TrailingComments) > 0 && enclosing == nil {
			res.TrailingComments = append(res.TrailingComments, doc.TrailingComments...)
		}
		return nil
	}

	if err := visit(opts.RootConfigPath, nil); err != nil {
		return nil, err
	}

	// Assign clean, stable sequential IDs & orders across the merged configuration.
	for i, b := range res.Blocks {
		b.Order = i
		b.ID = fmt.Sprintf("blk-%04d-%s", i+1, b.Kind)
	}
	return res, nil
}

// resolveIncludePattern expands ~ and relative paths (anchored to ~/.ssh per OpenSSH rules)
// and returns sorted matching regular file paths.
func resolveIncludePattern(pattern, homeDir, sshDir string) ([]string, bool, error) {
	expanded := ExpandPath(pattern, homeDir, sshDir)
	matches, err := filepath.Glob(expanded)
	if err != nil {
		return nil, false, err
	}
	sort.Strings(matches)
	var files []string
	for _, m := range matches {
		fi, serr := os.Stat(m)
		if serr == nil && !fi.IsDir() {
			files = append(files, m)
		}
	}
	return files, len(files) > 0, nil
}

// ExpandPath resolves '~' against homeDir and relative paths against baseDir.
func ExpandPath(p, homeDir, baseDir string) string {
	if p == "" {
		return ""
	}
	if p == "~" {
		return homeDir
	}
	if strings.HasPrefix(p, "~/") {
		return filepath.Join(homeDir, p[2:])
	}
	if filepath.IsAbs(p) {
		return filepath.Clean(p)
	}
	return filepath.Join(baseDir, p)
}

func canonicalPath(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		return real, nil
	}
	return filepath.Clean(abs), nil
}

// uniqueBackupRelPath computes a collision-free relative backup path for any
// captured config file so external includes named "config" (e.g. ~/.orbstack/ssh/config)
// never overwrite backups/initial/config.
func uniqueBackupRelPath(canonSSHDir, canonHomeDir, absPath string) string {
	if rel, err := filepath.Rel(canonSSHDir, absPath); err == nil && !strings.HasPrefix(rel, "..") {
		return rel
	}
	if canonHomeDir != "" {
		if rel, err := filepath.Rel(canonHomeDir, absPath); err == nil && !strings.HasPrefix(rel, "..") {
			return filepath.Join("external", "home", rel)
		}
	}
	return filepath.Join("external", "abs", strings.TrimLeft(filepath.Clean(absPath), string(filepath.Separator)))
}
