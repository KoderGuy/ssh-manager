package ipckey

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"

	"github.com/ssh-manager/ssh-manager/internal/paths"
)

// ErrKeyNotFound is returned when an IPC owner key is absent from the dedicated keystore.
var ErrKeyNotFound = errors.New("ipc key not found")

// ErrKeystoreLocked is returned when the dedicated keychain is locked and must be unlocked.
var ErrKeystoreLocked = errors.New("dedicated keychain is locked")

// ErrKeystoreNotInitialized is returned when the dedicated keychain has not been created yet.
var ErrKeystoreNotInitialized = errors.New("dedicated keychain not initialized")

var validItemName = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,128}$`)

// Store provides strictly isolated storage for ephemeral per-owner writer IPC keys.
// Implementations MUST ONLY access ssh-manager's own dedicated keystore and MUST NEVER
// read from or write to general OS keychains (such as macOS login.keychain-db).
type Store interface {
	Backend() string
	Location() string
	Init(password string) error
	Unlock(password string) error
	SetKey(itemName string, key []byte) error
	GetKey(itemName string) ([]byte, error)
	DeleteKey(itemName string) error
}

// ValidateItemName enforces safe, shell/path-safe item identifiers.
func ValidateItemName(name string) error {
	if !validItemName.MatchString(name) {
		return fmt.Errorf("invalid ipc keychain item name %q", name)
	}
	return nil
}

// DefaultStore selects the platform-appropriate isolated IPCKeyStore.
// Setting SSH_MANAGER_IPC_BACKEND=dir selects the isolated 0700 directory store
// (useful on headless systems and in automated/sandboxed test environments).
func DefaultStore(layout *paths.Layout) (Store, error) {
	if os.Getenv("SSH_MANAGER_IPC_BACKEND") == "dir" {
		dir := filepath.Join(layout.RunDir, "keys")
		return NewIsolatedDirStore(dir), nil
	}
	return platformDefaultStore(layout)
}
