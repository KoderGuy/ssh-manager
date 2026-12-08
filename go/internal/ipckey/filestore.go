package ipckey

import (
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ssh-manager/ssh-manager/internal/paths"
)

// IsolatedDirStore stores ephemeral IPC keys as 0600 files inside a strictly
// verified 0700 directory dedicated to ssh-manager, zero-wiping before deletion.
type IsolatedDirStore struct {
	dir string
}

// NewIsolatedDirStore returns an IsolatedDirStore rooted at dir.
func NewIsolatedDirStore(dir string) *IsolatedDirStore {
	return &IsolatedDirStore{dir: dir}
}

func (s *IsolatedDirStore) Backend() string  { return "isolated-dir" }
func (s *IsolatedDirStore) Location() string { return s.dir }

func (s *IsolatedDirStore) Init(_ string) error {
	return paths.EnsureSecureDir(s.dir)
}

func (s *IsolatedDirStore) Unlock(_ string) error {
	return paths.EnsureSecureDir(s.dir)
}

func (s *IsolatedDirStore) keyPath(itemName string) (string, error) {
	if err := ValidateItemName(itemName); err != nil {
		return "", err
	}
	return filepath.Join(s.dir, itemName+".key"), nil
}

func (s *IsolatedDirStore) SetKey(itemName string, key []byte) error {
	if err := paths.EnsureSecureDir(s.dir); err != nil {
		return err
	}
	p, err := s.keyPath(itemName)
	if err != nil {
		return err
	}
	encoded := []byte(hex.EncodeToString(key))
	tmp := p + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("create temp ipc key: %w", err)
	}
	if _, err := f.Write(encoded); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, p)
}

func (s *IsolatedDirStore) GetKey(itemName string) ([]byte, error) {
	if err := paths.VerifySecureDir(s.dir); err != nil {
		if os.IsNotExist(err) {
			return nil, ErrKeyNotFound
		}
		return nil, err
	}
	p, err := s.keyPath(itemName)
	if err != nil {
		return nil, err
	}
	fi, err := os.Lstat(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrKeyNotFound
		}
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("security violation: ipc key %s must not be a symlink", p)
	}
	if err := paths.VerifyOwnerUID(p, fi); err != nil {
		return nil, err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("security violation: ipc key %s has overly permissive mode %04o", p, fi.Mode().Perm())
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, fmt.Errorf("decode ipc key: %w", err)
	}
	return key, nil
}

func (s *IsolatedDirStore) DeleteKey(itemName string) error {
	p, err := s.keyPath(itemName)
	if err != nil {
		return err
	}
	fi, err := os.Lstat(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink == 0 && fi.Mode().IsRegular() {
		// Best-effort zero-overwrite before unlinking.
		if f, oerr := os.OpenFile(p, os.O_WRONLY, 0o600); oerr == nil {
			zeros := make([]byte, fi.Size())
			_, _ = f.WriteAt(zeros, 0)
			_ = f.Sync()
			_ = f.Close()
		}
	}
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
