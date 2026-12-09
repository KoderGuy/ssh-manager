package sshconfig

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Issue describes a syntax error, conflict, or security warning discovered during validation.
type Issue struct {
	Severity    string `json:"severity"` // "error" or "warning"
	Code        string `json:"code"`
	BlockID     string `json:"block_id,omitempty"`
	HostPattern string `json:"host_pattern,omitempty"`
	File        string `json:"file,omitempty"`
	Line        int    `json:"line,omitempty"`
	Message     string `json:"message"`
}

// ConflictStrategy controls unattended conflict resolution during import.
type ConflictStrategy string

const (
	ConflictKeepFirst   ConflictStrategy = "keep-first"
	ConflictKeepLast    ConflictStrategy = "keep-last"
	ConflictQuarantine  ConflictStrategy = "quarantine"
	ConflictAbort       ConflictStrategy = "abort"
	ConflictInteractive ConflictStrategy = "interactive"
)

// ConflictResolutionFunc is invoked for each conflict when using ConflictInteractive.
// It should return one of ConflictKeepFirst, ConflictKeepLast, ConflictQuarantine, or ConflictAbort.
type ConflictResolutionFunc func(issue Issue, existing, incoming *Block) (ConflictStrategy, error)

// multiValueDirectives accumulate in OpenSSH rather than using first-match-wins.
var multiValueDirectives = map[string]bool{
	"identityfile":     true,
	"localforward":     true,
	"remoteforward":    true,
	"dynamicforward":   true,
	"sendenv":          true,
	"setenv":           true,
	"certificatefile":  true,
	"canonicaldomains": true,
	"include":          true,
	"permitremoteopen": true,
	"permitlocalcommand": false,
}

// strictBoolDirectives accept only yes/no in OpenSSH.
var strictBoolDirectives = map[string]bool{
	"identitiesonly":        true,
	"batchmode":             true,
	"compression":           true,
	"checkhostip":           true,
	"clearallforwardings":   true,
	"enablesshkeysign":      true,
	"exitonforwardfailure":  true,
	"forwardx11":            true,
	"forwardx11trusted":     true,
	"gatewayports":          true,
	"gssapiauthentication":  true,
	"gssapidelegatecredentials": true,
	"hashknownhosts":        true,
	"hostbasedauthentication": true,
	"kbdinteractiveauthentication": true,
	"nohostauthenticationforlocalhost": true,
	"passwordauthentication": true,
	"permitlocalcommand":    true,
	"pubkeyauthentication":  true,
	"stdinnull":             true,
	"tcpkeepalive":          true,
	"usekeychain":           true, // macOS Apple OpenSSH extension
	"visualhostkey":         true,
}

// knownOpenSSHKeywords covers modern OpenSSH 10.x + macOS Apple OpenSSH client keywords.
var knownOpenSSHKeywords = map[string]bool{
	"addkeystoagent": true, "addressfamily": true, "batchmode": true,
	"bindaddress": true, "bindinterface": true, "canonicaldomains": true,
	"canonicalizefallbacklocal": true, "canonicalizehostname": true,
	"canonicalizemaxdots": true, "canonicalizepermittedcnames": true,
	"casignaturealgorithms": true, "certificatefile": true, "channeltimeout": true,
	"checkhostip": true, "ciphers": true, "clearallforwardings": true,
	"compression": true, "connectionattempts": true, "connecttimeout": true,
	"controlmaster": true, "controlpath": true, "controlpersist": true,
	"dynamicforward": true, "enableescapecommandline": true, "enablesshkeysign": true,
	"escapechar": true, "exitonforwardfailure": true, "fingerprinthash": true,
	"forkafterauthentication": true, "forwardagent": true, "forwardx11": true,
	"forwardx11timeout": true, "forwardx11trusted": true, "gatewayports": true,
	"globalknownhostsfile": true, "gssapiauthentication": true,
	"gssapidelegatecredentials": true, "hashknownhosts": true, "host": true,
	"hostbasedacceptedalgorithms": true, "hostbasedauthentication": true,
	"hostkeyalgorithms": true, "hostkeyalias": true, "hostname": true,
	"identitiesonly": true, "identityagent": true, "identityfile": true,
	"ignoreunknown": true, "include": true, "ipqos": true,
	"kbdinteractiveauthentication": true, "kbdinteractivedevices": true,
	"kexalgorithms": true, "knownhostscommand": true, "localcommand": true,
	"localforward": true, "loglevel": true, "logverbose": true, "macs": true,
	"match": true, "nohostauthenticationforlocalhost": true,
	"numberofpasswordprompts": true, "obscurekeystroketiming": true,
	"passwordauthentication": true, "permitlocalcommand": true,
	"permitremoteopen": true, "pkcs11provider": true, "port": true,
	"preferredauthentications": true, "proxycommand": true, "proxyjump": true,
	"proxyusefdpass": true, "pubkeyacceptedalgorithms": true,
	"pubkeyacceptedkeytypes": true, "pubkeyauthentication": true,
	"rekeylimit": true, "remotecommand": true, "remoteforward": true,
	"requesttty": true, "requiredrsasize": true, "revokedhostkeys": true,
	"securitykeyprovider": true, "sendenv": true, "serveralivecountmax": true,
	"serveraliveinterval": true, "sessiontype": true, "setenv": true,
	"stdinnull": true, "streamlocalbindmask": true, "streamlocalbindunlink": true,
	"stricthostkeychecking": true, "syslogfacility": true, "tag": true,
	"tcpkeepalive": true, "tunnel": true, "tunneldevice": true,
	"updatehostkeys": true, "usekeychain": true, "user": true,
	"userknownhostsfile": true, "verifyhostkeydns": true, "versionaddendum": true,
	"visualhostkey": true, "xauthlocation": true,
}

// ValidateBlocks runs semantic validation, duplicate/conflict detection, and
// security hygiene checks (missing IdentityFiles, weak algorithms/keys).
func ValidateBlocks(blocks []*Block, homeDir, sshDir string) []Issue {
	var issues []Issue

	// Track exact Host aliases to detect duplicate Host blocks.
	seenExactHosts := make(map[string]*Block)

	for _, b := range blocks {
		if b.Status == StatusQuarantined {
			continue
		}
		if b.Kind == BlockHost && len(b.Patterns) == 0 {
			issues = append(issues, Issue{
				Severity: "error",
				Code:     "EMPTY_HOST_HEADER",
				BlockID:  b.ID,
				File:     b.SourceFile,
				Line:     b.SourceLine,
				Message:  "Host block has no host pattern",
			})
		}
		if b.Kind == BlockMatch && len(b.Patterns) == 0 {
			issues = append(issues, Issue{
				Severity: "error",
				Code:     "EMPTY_MATCH_HEADER",
				BlockID:  b.ID,
				File:     b.SourceFile,
				Line:     b.SourceLine,
				Message:  "Match block has no match criteria",
			})
		}

		// Check duplicate exact Host aliases across blocks.
		if b.Kind == BlockHost {
			for _, pat := range b.Patterns {
				if !IsExactHostAlias(pat) {
					continue
				}
				if prev, exists := seenExactHosts[pat]; exists {
					issues = append(issues, Issue{
						Severity:    "warning",
						Code:        "DUPLICATE_HOST",
						BlockID:     b.ID,
						HostPattern: pat,
						File:        b.SourceFile,
						Line:        b.SourceLine,
						Message:     fmt.Sprintf("duplicate Host alias %q (already defined in %s at %s:%d); OpenSSH first-match-wins may shadow directives", pat, prev.ID, prev.SourceFile, prev.SourceLine),
					})
				} else {
					seenExactHosts[pat] = b
				}
			}
		}

		seenSingle := make(map[string]Directive)
		hasIdentityFile := false
		hasCertFile := false
		identitiesOnly := false
		identityAgentNone := false
		forwardAgentYes := false

		for _, d := range b.Directives {
			if d.IsBlank || d.IsComment {
				continue
			}
			k := d.CanonicalKey
			if !knownOpenSSHKeywords[k] {
				issues = append(issues, Issue{
					Severity:    "error",
					Code:        "UNKNOWN_DIRECTIVE",
					BlockID:     b.ID,
					HostPattern: b.DisplayName(),
					File:        b.SourceFile,
					Line:        d.LineNum,
					Message:     fmt.Sprintf("unknown OpenSSH directive %q", d.Keyword),
				})
				continue
			}
			if len(d.Args) == 0 {
				issues = append(issues, Issue{
					Severity:    "error",
					Code:        "MISSING_ARGUMENT",
					BlockID:     b.ID,
					HostPattern: b.DisplayName(),
					File:        b.SourceFile,
					Line:        d.LineNum,
					Message:     fmt.Sprintf("directive %s requires a value", d.Keyword),
				})
				continue
			}

			// Type-specific validation.
			switch k {
			case "port":
				port, err := strconv.Atoi(d.Args[0])
				if err != nil || port < 1 || port > 65535 {
					issues = append(issues, Issue{
						Severity:    "error",
						Code:        "INVALID_PORT",
						BlockID:     b.ID,
						HostPattern: b.DisplayName(),
						File:        b.SourceFile,
						Line:        d.LineNum,
						Message:     fmt.Sprintf("invalid Port %q (must be 1-65535)", d.Args[0]),
					})
				}
			case "connecttimeout", "connectionattempts", "serveraliveinterval", "serveralivecountmax":
				n, err := strconv.Atoi(d.Args[0])
				if err != nil || n < 0 {
					issues = append(issues, Issue{
						Severity:    "error",
						Code:        "INVALID_INTEGER",
						BlockID:     b.ID,
						HostPattern: b.DisplayName(),
						File:        b.SourceFile,
						Line:        d.LineNum,
						Message:     fmt.Sprintf("invalid integer value %q for %s", d.Args[0], d.Keyword),
					})
				}
			case "identityfile":
				hasIdentityFile = true
				checkIdentityFileHygiene(b, d, homeDir, sshDir, &issues)
			case "certificatefile":
				hasCertFile = true
			case "identitiesonly":
				if strings.EqualFold(d.Args[0], "yes") {
					identitiesOnly = true
				}
			case "identityagent":
				if strings.EqualFold(d.Args[0], "none") {
					identityAgentNone = true
				}
			case "forwardagent":
				if strings.EqualFold(d.Args[0], "yes") {
					forwardAgentYes = true
				}
			case "pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes", "hostkeyalgorithms":
				valLower := strings.ToLower(d.RawValue)
				if strings.Contains(valLower, "ssh-dss") || strings.Contains(valLower, "ssh-rsa") {
					issues = append(issues, Issue{
						Severity:    "warning",
						Code:        "WEAK_ALGORITHM",
						BlockID:     b.ID,
						HostPattern: b.DisplayName(),
						File:        b.SourceFile,
						Line:        d.LineNum,
						Message:     fmt.Sprintf("%s allows legacy SHA-1/DSA algorithm (%s)", d.Keyword, d.RawValue),
					})
				}
			}

			if strictBoolDirectives[k] {
				v := strings.ToLower(d.Args[0])
				if v != "yes" && v != "no" {
					issues = append(issues, Issue{
						Severity:    "error",
						Code:        "INVALID_BOOLEAN",
						BlockID:     b.ID,
						HostPattern: b.DisplayName(),
						File:        b.SourceFile,
						Line:        d.LineNum,
						Message:     fmt.Sprintf("%s expects 'yes' or 'no', got %q", d.Keyword, d.Args[0]),
					})
				}
			}

			// Detect shadowed duplicate single-value directives inside the same block.
			if !multiValueDirectives[k] {
				if prev, dup := seenSingle[k]; dup {
					if !strings.EqualFold(strings.TrimSpace(prev.RawValue), strings.TrimSpace(d.RawValue)) {
						issues = append(issues, Issue{
							Severity:    "warning",
							Code:        "SHADOWED_DIRECTIVE",
							BlockID:     b.ID,
							HostPattern: b.DisplayName(),
							File:        b.SourceFile,
							Line:        d.LineNum,
							Message:     fmt.Sprintf("%s %q is shadowed by earlier %s %q (line %d) in same block", d.Keyword, d.RawValue, prev.Keyword, prev.RawValue, prev.LineNum),
						})
					}
				} else {
					seenSingle[k] = d
				}
			}
		}

		if identitiesOnly && !hasIdentityFile && !hasCertFile && b.Kind == BlockHost {
			// Skip wildcard blocks like Host * which may inherit or set defaults.
			isWildcard := false
			for _, p := range b.Patterns {
				if !IsExactHostAlias(p) {
					isWildcard = true
					break
				}
			}
			if !isWildcard {
				issues = append(issues, Issue{
					Severity:    "warning",
					Code:        "IDENTITIES_ONLY_NO_KEY",
					BlockID:     b.ID,
					HostPattern: b.DisplayName(),
					File:        b.SourceFile,
					Line:        b.SourceLine,
					Message:     "IdentitiesOnly yes is set without any IdentityFile or CertificateFile in this Host block",
				})
			}
		}
		if identityAgentNone && forwardAgentYes {
			issues = append(issues, Issue{
				Severity:    "warning",
				Code:        "CONFLICTING_AGENT_SETTINGS",
				BlockID:     b.ID,
				HostPattern: b.DisplayName(),
				File:        b.SourceFile,
				Line:        b.SourceLine,
				Message:     "IdentityAgent none conflicts with ForwardAgent yes",
			})
		}
	}

	// Cross-block wildcard shadowing detection (CR-003):
	// Under OpenSSH's first-match-wins semantics, an earlier wildcard Host block
	// (e.g., `Host nas*` setting `Port 22`) silently overrides single-value directives
	// in more specific Host blocks below it (e.g., `Host nas2` setting `Port 3344`).
	issues = append(issues, detectWildcardShadowing(blocks)...)

	return issues
}

// MatchesHostPatterns evaluates OpenSSH Host pattern-list matching rules
// (positive glob match with `*`/`?`, rejected if any `!negated` pattern matches).
func MatchesHostPatterns(host string, patterns []string) bool {
	if host == "" || len(patterns) == 0 {
		return false
	}
	matchedPositive := false
	for _, pat := range patterns {
		if pat == "" {
			continue
		}
		if strings.HasPrefix(pat, "!") {
			if matchOpenSSHGlob(pat[1:], host) {
				return false
			}
			continue
		}
		if matchOpenSSHGlob(pat, host) {
			matchedPositive = true
		}
	}
	return matchedPositive
}

// matchOpenSSHGlob matches s against an OpenSSH pattern containing '*' and '?'.
func matchOpenSSHGlob(pattern, s string) bool {
	pi, si := 0, 0
	starIdx, matchIdx := -1, 0
	for si < len(s) {
		if pi < len(pattern) && (pattern[pi] == '?' || pattern[pi] == s[si]) {
			pi++
			si++
		} else if pi < len(pattern) && pattern[pi] == '*' {
			starIdx = pi
			matchIdx = si
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
		} else {
			return false
		}
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}

func isWildcardHostBlock(b *Block) bool {
	if b.Kind != BlockHost {
		return false
	}
	for _, p := range b.Patterns {
		if strings.ContainsAny(p, "*?") {
			return true
		}
	}
	return false
}

func detectWildcardShadowing(blocks []*Block) []Issue {
	type earlierDirective struct {
		block *Block
		dir   Directive
	}
	var earlierWildcards []*Block
	var issues []Issue

	for _, b := range blocks {
		if b.Status == StatusQuarantined || b.Kind != BlockHost {
			continue
		}

		// Collect first active occurrence of each single-value directive in b.
		laterDirs := make(map[string]Directive)
		for _, d := range b.Directives {
			if d.IsBlank || d.IsComment || d.CanonicalKey == "" || multiValueDirectives[d.CanonicalKey] {
				continue
			}
			if _, exists := laterDirs[d.CanonicalKey]; !exists {
				laterDirs[d.CanonicalKey] = d
			}
		}

		// For every exact Host alias in b, check if any earlier wildcard block matches it
		// and already defines any of b's single-value directives.
		for _, pat := range b.Patterns {
			if !IsExactHostAlias(pat) {
				continue
			}
			shadowedBy := make(map[string]earlierDirective)
			for _, w := range earlierWildcards {
				if !MatchesHostPatterns(pat, w.Patterns) {
					continue
				}
				for _, wd := range w.Directives {
					if wd.IsBlank || wd.IsComment || wd.CanonicalKey == "" || multiValueDirectives[wd.CanonicalKey] {
						continue
					}
					if _, already := shadowedBy[wd.CanonicalKey]; !already {
						shadowedBy[wd.CanonicalKey] = earlierDirective{block: w, dir: wd}
					}
				}
			}

			for _, d := range b.Directives {
				if d.IsBlank || d.IsComment || d.CanonicalKey == "" || multiValueDirectives[d.CanonicalKey] {
					continue
				}
				// Only check the first occurrence of each directive in b.
				if first, ok := laterDirs[d.CanonicalKey]; !ok || first.LineNum != d.LineNum || first.RawLine != d.RawLine {
					continue
				}
				if ed, shadowed := shadowedBy[d.CanonicalKey]; shadowed {
					issues = append(issues, Issue{
						Severity:    "warning",
						Code:        "WILDCARD_SHADOWED_DIRECTIVE",
						BlockID:     b.ID,
						HostPattern: pat,
						File:        b.SourceFile,
						Line:        d.LineNum,
						Message: fmt.Sprintf("%s %q (block %s, line %d) is shadowed by earlier wildcard %s (block %s, line %d) setting %s %q",
							d.Keyword, strings.TrimSpace(d.RawValue), b.ID, d.LineNum,
							ed.block.DisplayName(), ed.block.ID, ed.dir.LineNum,
							ed.dir.Keyword, strings.TrimSpace(ed.dir.RawValue)),
					})
				}
			}
		}

		if isWildcardHostBlock(b) {
			earlierWildcards = append(earlierWildcards, b)
		}
	}

	return issues
}

func checkIdentityFileHygiene(b *Block, d Directive, homeDir, sshDir string, issues *[]Issue) {
	rawPath := d.Args[0]
	// Skip OpenSSH token paths like ~/.ssh/%r_%h_id_ed25519
	if strings.Contains(rawPath, "%") {
		return
	}
	expanded := ExpandPath(rawPath, homeDir, sshDir)
	lower := strings.ToLower(expanded)
	if strings.Contains(lower, "id_dsa") || strings.HasSuffix(lower, "_dsa") {
		*issues = append(*issues, Issue{
			Severity:    "warning",
			Code:        "WEAK_KEY_TYPE",
			BlockID:     b.ID,
			HostPattern: b.DisplayName(),
			File:        b.SourceFile,
			Line:        d.LineNum,
			Message:     fmt.Sprintf("IdentityFile %s appears to be a deprecated DSA key", rawPath),
		})
	}
	if homeDir != "" && sshDir != "" {
		if _, err := os.Stat(expanded); os.IsNotExist(err) {
			// Also check .pub counterpart (common with IdentityAgent/1Password setups).
			if _, pubErr := os.Stat(expanded + ".pub"); os.IsNotExist(pubErr) {
				*issues = append(*issues, Issue{
					Severity:    "warning",
					Code:        "MISSING_IDENTITY_FILE",
					BlockID:     b.ID,
					HostPattern: b.DisplayName(),
					File:        b.SourceFile,
					Line:        d.LineNum,
					Message:     fmt.Sprintf("IdentityFile %s does not exist on disk", rawPath),
				})
			}
		}
	}
}

// HasErrors reports whether any Issue has Severity == "error".
func HasErrors(issues []Issue) bool {
	for _, iss := range issues {
		if iss.Severity == "error" {
			return true
		}
	}
	return false
}

// ResolveConflicts resolves duplicate exact Host conflicts across blocks according
// to strategy (keep-first, keep-last, quarantine, abort, or interactive).
func ResolveConflicts(blocks []*Block, strategy ConflictStrategy, prompt ConflictResolutionFunc) ([]*Block, []Issue, error) {
	if strategy == "" {
		strategy = ConflictKeepFirst
	}

	out := make([]*Block, 0, len(blocks))
	seenIdx := make(map[string]int) // exact alias -> index in out
	var resolvedIssues []Issue

	for _, orig := range blocks {
		b := orig.Clone()
		if b.Kind != BlockHost || b.Status == StatusQuarantined {
			out = append(out, b)
			continue
		}

		// Find if any exact alias in b collides with an earlier block in out.
		var conflictAlias string
		conflictPos := -1
		for _, pat := range b.Patterns {
			if !IsExactHostAlias(pat) {
				continue
			}
			if pos, exists := seenIdx[pat]; exists {
				conflictAlias = pat
				conflictPos = pos
				break
			}
		}

		if conflictPos < 0 {
			pos := len(out)
			out = append(out, b)
			for _, pat := range b.Patterns {
				if IsExactHostAlias(pat) {
					seenIdx[pat] = pos
				}
			}
			continue
		}

		existing := out[conflictPos]
		iss := Issue{
			Severity:    "warning",
			Code:        "DUPLICATE_HOST",
			BlockID:     b.ID,
			HostPattern: conflictAlias,
			File:        b.SourceFile,
			Line:        b.SourceLine,
			Message:     fmt.Sprintf("duplicate Host alias %q conflicts with %s (%s:%d)", conflictAlias, existing.ID, existing.SourceFile, existing.SourceLine),
		}

		choice := strategy
		if strategy == ConflictInteractive {
			if prompt == nil {
				return nil, nil, fmt.Errorf("interactive conflict resolution requested without prompt handler: %s", iss.Message)
			}
			var err error
			choice, err = prompt(iss, existing, b)
			if err != nil {
				return nil, nil, err
			}
		}

		switch choice {
		case ConflictAbort:
			return nil, append(resolvedIssues, iss), fmt.Errorf("conflict aborted import: %s", iss.Message)
		case ConflictKeepFirst:
			// Keep OpenSSH's native first-match-wins order; preserve block as active
			// while recording the warning (so non-overlapping directives still apply per OpenSSH).
			resolvedIssues = append(resolvedIssues, iss)
			out = append(out, b)
		case ConflictKeepLast:
			// Promote incoming block ahead of the earlier conflicting block.
			resolvedIssues = append(resolvedIssues, iss)
			out = append(out[:conflictPos], append([]*Block{b}, out[conflictPos:]...)...)
			// Rebuild seenIdx positions.
			seenIdx = make(map[string]int)
			for i, blk := range out {
				if blk.Kind == BlockHost && blk.Status != StatusQuarantined {
					for _, pat := range blk.Patterns {
						if IsExactHostAlias(pat) {
							if _, ok := seenIdx[pat]; !ok {
								seenIdx[pat] = i
							}
						}
					}
				}
			}
		case ConflictQuarantine:
			b.Status = StatusQuarantined
			b.ErrorMessage = iss.Message
			resolvedIssues = append(resolvedIssues, iss)
			out = append(out, b)
		default:
			return nil, nil, fmt.Errorf("unsupported conflict strategy %q", choice)
		}
	}

	for i, b := range out {
		b.Order = i
	}
	return out, resolvedIssues, nil
}
