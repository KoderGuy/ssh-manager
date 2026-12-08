//go:build !darwin

package ipckey

import (
	"os"
	"path/filepath"

	"github.com/ssh-manager/ssh-manager/internal/paths"
)

func platformDefaultStore(layout *paths.Layout) (Store, error) {
	// Prefer RAM-backed XDG_RUNTIME_DIR/sm/keys (0700, tmpfs, auto-wiped on reboot) on Linux,
	// falling back to ~/.ssh/ssh-manager/run/keys (0700).
	if xdg := os.Getenv("XDG_RUNTIME_DIR"); xdg != "" {
		dir := filepath.Join(xdg, "sm", "keys")
		if err := paths.EnsureSecureDir(dir); err == nil {
			return NewIsolatedDirStore(dir), nil
		}
	}
	return NewIsolatedDirStore(filepath.Join(layout.RunDir, "keys")), nil
}
