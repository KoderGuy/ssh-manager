//go:build darwin

package ipckey

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/ssh-manager/ssh-manager/internal/paths"
)

const macOSServiceName = "ssh-manager-ipc"

// MacOSKeychainStore manages keys strictly inside ssh-manager's dedicated
// per-user keychain file (~/.ssh/ssh-manager/ssh-manager.keychain-db).
//
// Every invocation passes the explicit keychain path and drives `/usr/bin/security -i`
// over stdin so secrets never appear in process argv (`ps`) and general OS keychains
// (login.keychain-db, iCloud, System.keychain) are NEVER searched or modified.
type MacOSKeychainStore struct {
	keychainPath       string
	lockTimeoutSeconds int
}

// NewMacOSKeychainStore creates a store bound exclusively to keychainPath.
func NewMacOSKeychainStore(keychainPath string) *MacOSKeychainStore {
	return &MacOSKeychainStore{
		keychainPath:       keychainPath,
		lockTimeoutSeconds: 3600,
	}
}

func platformDefaultStore(layout *paths.Layout) (Store, error) {
	return NewMacOSKeychainStore(layout.KeychainPath), nil
}

func (s *MacOSKeychainStore) Backend() string  { return "macos-isolated-keychain" }
func (s *MacOSKeychainStore) Location() string { return s.keychainPath }

func (s *MacOSKeychainStore) Init(password string) error {
	if err := paths.EnsureSecureDir(filepath.Dir(s.keychainPath)); err != nil {
		return err
	}
	if _, err := os.Lstat(s.keychainPath); err == nil {
		// Keychain already exists; tighten perms and unlock if password provided.
		_ = os.Chmod(s.keychainPath, 0o600)
		if password != "" {
			return s.Unlock(password)
		}
		return nil
	}
	if password == "" {
		return fmt.Errorf("a password is required to initialize dedicated keychain %s", s.keychainPath)
	}
	script := fmt.Sprintf(
		"create-keychain -p %s %s\nset-keychain-settings -l -t %d %s\nunlock-keychain -p %s %s\n",
		quoteSecurityArg(password),
		quoteSecurityArg(s.keychainPath),
		s.lockTimeoutSeconds,
		quoteSecurityArg(s.keychainPath),
		quoteSecurityArg(password),
		quoteSecurityArg(s.keychainPath),
	)
	if _, err := runSecurityInteractive(script); err != nil {
		return fmt.Errorf("create dedicated keychain %s: %w", s.keychainPath, err)
	}
	_ = os.Chmod(s.keychainPath, 0o600)
	return nil
}

func (s *MacOSKeychainStore) Unlock(password string) error {
	if _, err := os.Lstat(s.keychainPath); os.IsNotExist(err) {
		return ErrKeystoreNotInitialized
	}
	if password == "" {
		// Check if already unlocked via show-keychain-info.
		cmd := exec.Command("/usr/bin/security", "show-keychain-info", s.keychainPath)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("%w: %s", ErrKeystoreLocked, strings.TrimSpace(string(out)))
		}
		return nil
	}
	script := fmt.Sprintf("unlock-keychain -p %s %s\n", quoteSecurityArg(password), quoteSecurityArg(s.keychainPath))
	if _, err := runSecurityInteractive(script); err != nil {
		return fmt.Errorf("unlock dedicated keychain: %w", err)
	}
	return nil
}

func (s *MacOSKeychainStore) SetKey(itemName string, key []byte) error {
	if err := ValidateItemName(itemName); err != nil {
		return err
	}
	if _, err := os.Lstat(s.keychainPath); os.IsNotExist(err) {
		return ErrKeystoreNotInitialized
	}
	encoded := hex.EncodeToString(key)
	// Explicit keychain path + -U (update if exists) strictly scopes the write
	// to ssh-manager.keychain-db.
	script := fmt.Sprintf(
		"add-generic-password -U -s %s -a %s -w %s %s\n",
		quoteSecurityArg(macOSServiceName),
		quoteSecurityArg(itemName),
		quoteSecurityArg(encoded),
		quoteSecurityArg(s.keychainPath),
	)
	if _, err := runSecurityInteractive(script); err != nil {
		if isLockedErr(err) {
			return ErrKeystoreLocked
		}
		return fmt.Errorf("store ipc key in dedicated keychain: %w", err)
	}
	return nil
}

func (s *MacOSKeychainStore) GetKey(itemName string) ([]byte, error) {
	if err := ValidateItemName(itemName); err != nil {
		return nil, err
	}
	if _, err := os.Lstat(s.keychainPath); os.IsNotExist(err) {
		return nil, ErrKeystoreNotInitialized
	}
	// Passing s.keychainPath as the final argument restricts search exclusively
	// to ssh-manager's dedicated keychain.
	cmd := exec.Command("/usr/bin/security", "find-generic-password", "-s", macOSServiceName, "-a", itemName, "-w", s.keychainPath)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := stderr.String()
		if strings.Contains(msg, "could not be found") || strings.Contains(msg, "-25300") {
			return nil, ErrKeyNotFound
		}
		if strings.Contains(msg, "User interaction is not allowed") || strings.Contains(msg, "-25308") {
			return nil, ErrKeystoreLocked
		}
		return nil, fmt.Errorf("read ipc key from dedicated keychain: %w (%s)", err, strings.TrimSpace(msg))
	}
	raw := strings.TrimSpace(stdout.String())
	key, err := hex.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("decode ipc key from keychain: %w", err)
	}
	return key, nil
}

func (s *MacOSKeychainStore) DeleteKey(itemName string) error {
	if err := ValidateItemName(itemName); err != nil {
		return err
	}
	if _, err := os.Lstat(s.keychainPath); os.IsNotExist(err) {
		return nil
	}
	cmd := exec.Command("/usr/bin/security", "delete-generic-password", "-s", macOSServiceName, "-a", itemName, s.keychainPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := string(out)
		if strings.Contains(msg, "could not be found") || strings.Contains(msg, "-25300") {
			return nil
		}
		return fmt.Errorf("delete ipc key from dedicated keychain: %w (%s)", err, strings.TrimSpace(msg))
	}
	return nil
}

func runSecurityInteractive(script string) (string, error) {
	cmd := exec.Command("/usr/bin/security", "-i")
	cmd.Stdin = strings.NewReader(script)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return stdout.String(), fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	// security -i may exit 0 even if an individual command printed an error on stderr.
	if errText := strings.TrimSpace(stderr.String()); errText != "" && strings.Contains(errText, "security:") {
		return stdout.String(), fmt.Errorf("%s", errText)
	}
	return stdout.String(), nil
}

func quoteSecurityArg(s string) string {
	return strconv.Quote(s)
}

func isLockedErr(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "User interaction is not allowed") || strings.Contains(msg, "-25308")
}
