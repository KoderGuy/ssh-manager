package ipckey

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestIsolatedDirStoreLifecycle(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	s := NewIsolatedDirStore(dir)

	if err := s.Init(""); err != nil {
		t.Fatalf("Init: %v", err)
	}
	key := bytes.Repeat([]byte{0xAB}, 32)
	item := "ssh-manager.ipc.test-owner-1"

	if err := s.SetKey(item, key); err != nil {
		t.Fatalf("SetKey: %v", err)
	}
	fi, err := os.Lstat(filepath.Join(dir, item+".key"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 key file, got %v err=%v", fi.Mode().Perm(), err)
	}

	got, err := s.GetKey(item)
	if err != nil {
		t.Fatalf("GetKey: %v", err)
	}
	if !bytes.Equal(got, key) {
		t.Fatalf("key mismatch")
	}

	if err := s.DeleteKey(item); err != nil {
		t.Fatalf("DeleteKey: %v", err)
	}
	if _, err := s.GetKey(item); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("expected ErrKeyNotFound after delete, got %v", err)
	}
	// Deleting an already-deleted key is idempotent.
	if err := s.DeleteKey(item); err != nil {
		t.Fatalf("idempotent DeleteKey failed: %v", err)
	}

	// Reject path traversal item names.
	if err := s.SetKey("../escape", key); err == nil {
		t.Fatalf("expected error on path traversal item name")
	}
}
