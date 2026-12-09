package sshconfig

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func makeHashedEntry(host string, salt []byte) string {
	mac := hmac.New(sha1.New, salt)
	mac.Write([]byte(host))
	return "|1|" + base64.StdEncoding.EncodeToString(salt) + "|" + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func TestSuggestPortFromKnownHostsBottomUpAndHashed(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}

	hashedLine := makeHashedEntry("hashed.example.local", []byte("0123456789abcdef0123")) + " ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest\n"
	kh := strings.Join([]string{
		"# older entry first",
		"[mybox.local]:2200 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOld",
		"barebox.local ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBare",
		"@revoked [mybox.local]:9999 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIRevoked",
		"# newer entry at bottom (must win!)",
		"[mybox.local]:3344 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINew",
		hashedLine,
	}, "\n")
	if err := os.WriteFile(filepath.Join(sshDir, "known_hosts"), []byte(kh), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Most recent non-22 port wins bottom-to-top (3344 over 2200 and ignoring @revoked 9999).
	blk1 := &Block{
		Kind:     BlockHost,
		Patterns: []string{"mybox"},
		Directives: []Directive{
			{Keyword: "HostName", CanonicalKey: "hostname", RawValue: "mybox.local"},
			{Keyword: "Port", CanonicalKey: "port", RawValue: "bogus"},
		},
	}
	sug1 := SuggestPortFromKnownHosts(blk1, home, sshDir)
	if sug1 == nil || sug1.Port != 3344 || sug1.Host != "mybox.local" {
		t.Fatalf("expected port 3344 suggestion for mybox.local, got %+v", sug1)
	}

	// 2. Bare entry resolves to port 22.
	blk2 := &Block{
		Kind:     BlockHost,
		Patterns: []string{"barebox.local"},
	}
	sug2 := SuggestPortFromKnownHosts(blk2, home, sshDir)
	if sug2 == nil || sug2.Port != 22 {
		t.Fatalf("expected port 22 for barebox.local, got %+v", sug2)
	}

	// 3. Hashed |1|... entry matches port 22.
	blk3 := &Block{
		Kind:     BlockHost,
		Patterns: []string{"hashed.example.local"},
	}
	sug3 := SuggestPortFromKnownHosts(blk3, home, sshDir)
	if sug3 == nil || sug3.Port != 22 || !sug3.Hashed {
		t.Fatalf("expected hashed port 22 suggestion, got %+v", sug3)
	}
}

func TestWildcardShadowingAndNegation(t *testing.T) {
	raw := `Host nas* !nas-exempt
    User tron
    Port 22

Host nas2
    HostName nasback2.local
    Port 3344

Host nas-exempt
    HostName exempt.local
    Port 4455
`
	doc, err := Parse("/tmp/config", raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	doc.Blocks[0].ID = "wild-001"
	doc.Blocks[1].ID = "nas2-002"
	doc.Blocks[2].ID = "exmp-003"

	issues := ValidateBlocks(doc.Blocks, "", "")

	foundNas2 := false
	foundExempt := false
	for _, iss := range issues {
		if iss.Code == "WILDCARD_SHADOWED_DIRECTIVE" {
			if iss.BlockID == "nas2-002" && strings.Contains(iss.Message, "wild-001") && strings.Contains(iss.Message, "3344") && strings.Contains(iss.Message, "22") {
				foundNas2 = true
			}
			if iss.BlockID == "exmp-003" {
				foundExempt = true
			}
		}
	}
	if !foundNas2 {
		t.Fatalf("expected WILDCARD_SHADOWED_DIRECTIVE for nas2 shadowed by nas*, got issues: %+v", issues)
	}
	if foundExempt {
		t.Fatalf("negated pattern !nas-exempt must NOT trigger WILDCARD_SHADOWED_DIRECTIVE: %+v", issues)
	}
}
