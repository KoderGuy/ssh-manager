package sshconfig

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// PortSuggestion holds an advisory port match discovered in ~/.ssh/known_hosts.
type PortSuggestion struct {
	Host       string `json:"host"`
	Port       int    `json:"port"`
	SourceFile string `json:"source_file"`
	Hashed     bool   `json:"hashed,omitempty"`
}

// SuggestPortFromKnownHosts performs a read-only bottom-to-top scan of known_hosts
// (most recently appended entries first) to find the last known port used for b's
// HostName or exact Host alias. Returns nil if no match is found.
func SuggestPortFromKnownHosts(b *Block, homeDir, sshDir string) *PortSuggestion {
	if b == nil {
		return nil
	}
	var targets []string
	seenTarget := make(map[string]bool)
	addTarget := func(h string) {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" || strings.ContainsAny(h, "*?!") || seenTarget[h] {
			return
		}
		seenTarget[h] = true
		targets = append(targets, h)
	}

	if hn, ok := b.FirstValue("hostname"); ok {
		addTarget(hn)
	}
	if b.Kind == BlockHost {
		for _, p := range b.Patterns {
			if IsExactHostAlias(p) {
				addTarget(p)
			}
		}
	}
	if len(targets) == 0 {
		return nil
	}

	var files []string
	seenFile := make(map[string]bool)
	addFile := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" || strings.EqualFold(p, "none") || p == "/dev/null" {
			return
		}
		exp := ExpandPath(p, homeDir, sshDir)
		if !seenFile[exp] {
			seenFile[exp] = true
			files = append(files, exp)
		}
	}
	for _, rawVal := range b.AllValues("userknownhostsfile") {
		for _, tok := range strings.Fields(rawVal) {
			addFile(strings.Trim(tok, `"'`))
		}
	}
	if sshDir != "" {
		addFile(filepath.Join(sshDir, "known_hosts"))
	}

	for _, khPath := range files {
		raw, err := os.ReadFile(khPath)
		if err != nil {
			continue
		}
		if sug := scanKnownHostsBottomUp(string(raw), targets, khPath); sug != nil {
			return sug
		}
	}
	return nil
}

func scanKnownHostsBottomUp(content string, targets []string, sourcePath string) *PortSuggestion {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		hostField := fields[0]
		if strings.HasPrefix(hostField, "@") {
			if strings.EqualFold(hostField, "@revoked") {
				continue
			}
			if len(fields) < 4 {
				continue
			}
			hostField = fields[1]
		}

		for _, entry := range strings.Split(hostField, ",") {
			entry = strings.TrimSpace(entry)
			if entry == "" || strings.HasPrefix(entry, "!") {
				continue
			}
			if strings.HasPrefix(entry, "|1|") {
				for _, target := range targets {
					if matchHashedKnownHost(entry, target) {
						return &PortSuggestion{
							Host:       target,
							Port:       22,
							SourceFile: sourcePath,
							Hashed:     true,
						}
					}
				}
				continue
			}

			hostPart, port, ok := parseKnownHostEntry(entry)
			if !ok {
				continue
			}
			lowerHost := strings.ToLower(hostPart)
			for _, target := range targets {
				if lowerHost == target {
					return &PortSuggestion{
						Host:       target,
						Port:       port,
						SourceFile: sourcePath,
					}
				}
			}
		}
	}
	return nil
}

func parseKnownHostEntry(entry string) (host string, port int, ok bool) {
	if strings.HasPrefix(entry, "[") {
		idx := strings.Index(entry, "]:")
		if idx <= 1 {
			return "", 0, false
		}
		h := entry[1:idx]
		pStr := entry[idx+2:]
		p, err := strconv.Atoi(pStr)
		if err != nil || p < 1 || p > 65535 {
			return "", 0, false
		}
		return h, p, true
	}
	if strings.ContainsAny(entry, "*?") {
		return "", 0, false
	}
	return entry, 22, true
}

func matchHashedKnownHost(entry, host string) bool {
	// Format: |1|<base64-salt>|<base64-hmac-sha1(salt, host)>
	parts := strings.Split(entry, "|")
	if len(parts) != 4 || parts[1] != "1" {
		return false
	}
	salt, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	wantMAC, err := base64.StdEncoding.DecodeString(parts[3])
	if err != nil {
		return false
	}
	mac := hmac.New(sha1.New, salt)
	mac.Write([]byte(host))
	return hmac.Equal(mac.Sum(nil), wantMAC)
}

// FormatSuggestion formats a PortSuggestion into a clear advisory string.
func (p *PortSuggestion) Format() string {
	if p == nil {
		return ""
	}
	note := ""
	if p.Hashed {
		note = " (hashed entry)"
	}
	return fmt.Sprintf("known_hosts (%s) most recently saw %s on port %d%s", p.SourceFile, p.Host, p.Port, note)
}
