package paths

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
)

// MaxUnixSocketPathLen leaves margin below macOS's 104-byte sockaddr_un.sun_path cap.
const MaxUnixSocketPathLen = 96

// Layout resolves all per-user ssh-manager paths from a user's home or SSH directory.
type Layout struct {
	HomeDir        string
	SSHDir         string
	SSHConfig      string
	ReviewConfig   string
	ManagerDir     string
	LMDBDir        string
	StateLMDBDir   string
	PendingDir     string
	ErrorsDir      string
	KeychainPath   string
	RunDir         string
	WriterLockPath string
	BackupsDir     string
	InitialBackup  string
	SocketsDir     string
	FallbackRunDir string
}

// Resolve builds a Layout using SSH_MANAGER_SSH_DIR (if set), or $HOME/.ssh.
func Resolve() (*Layout, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("resolve home dir: %w", err)
	}
	sshDir := os.Getenv("SSH_MANAGER_SSH_DIR")
	if sshDir == "" {
		sshDir = filepath.Join(home, ".ssh")
	}
	return FromSSHDir(home, sshDir), nil
}

// FromSSHDir constructs a Layout rooted at a specific .ssh directory (handy for tests).
func FromSSHDir(homeDir, sshDir string) *Layout {
	mgrDir := filepath.Join(sshDir, "ssh-manager")
	runDir := filepath.Join(mgrDir, "run")
	backupsDir := filepath.Join(mgrDir, "backups")
	return &Layout{
		HomeDir:        homeDir,
		SSHDir:         sshDir,
		SSHConfig:      filepath.Join(sshDir, "config"),
		ReviewConfig:   filepath.Join(sshDir, "ssh-manager-review.conf"),
		ManagerDir:     mgrDir,
		LMDBDir:        filepath.Join(mgrDir, "vault.lmdb"),
		StateLMDBDir:   filepath.Join(mgrDir, "state.lmdb"),
		PendingDir:     filepath.Join(mgrDir, "conf.pending.d"),
		ErrorsDir:      filepath.Join(mgrDir, "conf.errors.d"),
		KeychainPath:   filepath.Join(mgrDir, "ssh-manager.keychain-db"),
		RunDir:         runDir,
		WriterLockPath: filepath.Join(runDir, "writer.lock"),
		BackupsDir:     backupsDir,
		InitialBackup:  filepath.Join(backupsDir, "initial"),
		SocketsDir:     filepath.Join(mgrDir, "s"),
		FallbackRunDir: filepath.Join(mgrDir, "r"),
	}
}

// EnsureSecureDir creates dir with 0700 permissions if missing, and verifies that it is
// a real directory (not a symlink), owned by the current UID, and strictly mode 0700.
func EnsureSecureDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	// Tighten permissions in case parent/dir already existed with looser mode.
	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("lstat %s: %w", dir, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("security violation: %s must not be a symlink", dir)
	}
	if !fi.IsDir() {
		return fmt.Errorf("security violation: %s is not a directory", dir)
	}
	if err := VerifyOwnerUID(dir, fi); err != nil {
		return err
	}
	if fi.Mode().Perm() != 0o700 {
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("chmod 0700 %s: %w", dir, err)
		}
	}
	return nil
}

// VerifySecureDir checks that an existing directory is not a symlink, owned by current UID,
// and has mode 0700 (no group/other permissions).
func VerifySecureDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("security violation: %s must not be a symlink", dir)
	}
	if !fi.IsDir() {
		return fmt.Errorf("security violation: %s is not a directory", dir)
	}
	if err := VerifyOwnerUID(dir, fi); err != nil {
		return err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("security violation: %s has overly permissive mode %04o (expected 0700)", dir, fi.Mode().Perm())
	}
	return nil
}

// VerifyOwnerUID confirms a file/directory is owned by os.Getuid().
func VerifyOwnerUID(path string, fi os.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	uid := uint32(os.Getuid())
	if st.Uid != uid {
		return fmt.Errorf("security violation: %s owned by uid %d, expected %d", path, st.Uid, uid)
	}
	return nil
}

// EphemeralSocketDir returns a verified 0700 user-private runtime directory suitable
// for binding short randomized Unix domain sockets (< 104 bytes total path).
func (l *Layout) EphemeralSocketDir() (string, error) {
	uid := os.Getuid()
	var candidates []string

	if override := os.Getenv("SSH_MANAGER_RUNTIME_DIR"); override != "" {
		candidates = append(candidates, override)
	}
	if runtime.GOOS == "linux" {
		if xdg := os.Getenv("XDG_RUNTIME_DIR"); xdg != "" {
			candidates = append(candidates, filepath.Join(xdg, "sm"))
		}
	}
	if tmp := os.Getenv("TMPDIR"); tmp != "" {
		candidates = append(candidates, filepath.Join(tmp, fmt.Sprintf("sm-%d", uid)))
	}
	candidates = append(candidates, l.FallbackRunDir)

	// UUID socket filename is "<36 chars>.sock" = 41 chars + "/".
	const sockNameLen = 42
	for _, dir := range candidates {
		dir = filepath.Clean(dir)
		if len(dir)+sockNameLen > MaxUnixSocketPathLen {
			continue
		}
		if err := EnsureSecureDir(dir); err != nil {
			continue
		}
		return dir, nil
	}

	// Final fallback: short path under /tmp/sm-<uid> if everything else was too long.
	shortDir := filepath.Join("/tmp", fmt.Sprintf("sm-%d", uid))
	if err := EnsureSecureDir(shortDir); err != nil {
		return "", fmt.Errorf("create runtime socket dir: %w", err)
	}
	return shortDir, nil
}
