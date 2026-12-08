//go:build darwin

package ipckey

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMacOSIsolatedKeychainLifecycle(t *testing.T) {
	kcPath := filepath.Join(t.TempDir(), "ssh-manager.keychain-db")
	ks := NewMacOSKeychainStore(kcPath)

	if err := ks.Init("test-isolated-passphrase-123"); err != nil {
		// Inside restricted sandboxes where securityd Mach IPC is blocked, skip cleanly.
		if strings.Contains(err.Error(), "-50") || strings.Contains(err.Error(), "-60008") {
			t.Skipf("skipping live macOS keychain test in restricted sandbox: %v", err)
		}
		t.Fatalf("Init isolated keychain: %v", err)
	}
	fi, err := os.Lstat(kcPath)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 dedicated keychain file, got %v err=%v", fi.Mode().Perm(), err)
	}

	key := bytes.Repeat([]byte{0x42}, 32)
	item := "ssh-manager.ipc.darwin-test-owner"
	if err := ks.SetKey(item, key); err != nil {
		t.Fatalf("SetKey: %v", err)
	}
	got, err := ks.GetKey(item)
	if err != nil {
		t.Fatalf("GetKey: %v", err)
	}
	if !bytes.Equal(got, key) {
		t.Fatalf("key mismatch")
	}
	if err := ks.DeleteKey(item); err != nil {
		t.Fatalf("DeleteKey: %v", err)
	}
	if _, err := ks.GetKey(item); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("expected ErrKeyNotFound after delete, got %v", err)
	}
}
