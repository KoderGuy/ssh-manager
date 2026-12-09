package writer

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ssh-manager/ssh-manager/internal/codec"
	"github.com/ssh-manager/ssh-manager/internal/ipckey"
	"github.com/ssh-manager/ssh-manager/internal/paths"
	"github.com/ssh-manager/ssh-manager/internal/statekv"
	"github.com/ssh-manager/ssh-manager/internal/store"
	"golang.org/x/sys/unix"
)

// ErrWriterHung indicates a live process holds flock but is unresponsive on its socket.
var ErrWriterHung = errors.New("active writer process appears hung; run 'ssh-manager doctor --reset-writer'")

// SpawnFunc launches an ephemeral writer owner given an already-locked writer.lock
// file descriptor and a ready pipe write-end. Defaults to spawning a detached
// `ssh-manager __writer` subprocess.
type SpawnFunc func(lockFile *os.File, readyWrite *os.File, idleTimeout time.Duration) error

// Coordinator is the Phase 1/2 StoreClient seam:
// - Read() accesses LMDB directly via MDB_RDONLY.
// - Commit() coordinates with (or spawns) the single ephemeral authenticated writer.
type Coordinator struct {
	Layout      *paths.Layout
	KeyStore    ipckey.Store
	Codec       codec.RecordCodec
	IdleTimeout time.Duration
	Spawn       SpawnFunc
}

// WriterStatus describes the current state of the writer lock and LMDB metadata.
type WriterStatus struct {
	LockHeld     bool          `json:"lock_held"`
	Record       *WriterRecord `json:"record,omitempty"`
	SocketAlive  bool          `json:"socket_alive"`
	KeyPresent   bool          `json:"key_present"`
	NeedsRecover bool          `json:"needs_recovery"`
	Diagnostic   string        `json:"diagnostic,omitempty"`
}

// NewCoordinator constructs a Coordinator with platform defaults.
func NewCoordinator(layout *paths.Layout, ks ipckey.Store, c codec.RecordCodec) (*Coordinator, error) {
	if ks == nil {
		var err error
		ks, err = ipckey.DefaultStore(layout)
		if err != nil {
			return nil, err
		}
	}
	coord := &Coordinator{
		Layout:      layout,
		KeyStore:    ks,
		Codec:       c,
		IdleTimeout: DefaultIdleTimeout,
	}
	coord.Spawn = coord.spawnSubprocessWriter
	return coord, nil
}

// Read executes fn directly against LMDB using MDB_RDONLY (zero daemon/IPC).
func (c *Coordinator) Read(fn func(tx *store.ReadTx) error) error {
	st, err := store.Open(c.Layout.LMDBDir, store.Options{
		ReadOnly: true,
		Codec:    c.Codec,
	})
	if err != nil {
		return err
	}
	defer st.Close()
	return st.View(fn)
}

// Commit submits an atomic TxBatch through the active ephemeral writer (spawning
// one if no writer currently owns the lock).
func (c *Coordinator) Commit(ctx context.Context, batch TxBatch) error {
	if err := paths.EnsureSecureDir(c.Layout.RunDir); err != nil {
		return err
	}

	const maxAttempts = 5
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		// Probe writer.lock: if free, spawn a detached ephemeral writer inheriting the lock.
		lockFile, err := acquireWriterLock(c.Layout.WriterLockPath)
		if err == nil {
			if serr := c.launchWriterWithLock(ctx, lockFile); serr != nil {
				lastErr = serr
				time.Sleep(50 * time.Millisecond)
				continue
			}
		} else if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			return fmt.Errorf("probe writer lock: %w", err)
		}

		// Wait until _meta/writer transitions to HAS_WRITER and send our authenticated batch.
		rec, err := c.waitForHasWriter(ctx)
		if err != nil {
			lastErr = err
			// If writer just exited on idle boundary, retry and assume ownership.
			time.Sleep(40 * time.Millisecond)
			continue
		}

		if err := c.sendBatchToOwner(ctx, rec, batch); err != nil {
			lastErr = err
			// Retry transient shutdown races (EOF / ECONNREFUSED / ENOENT as idle writer exited).
			if isRetryableTransportErr(err) {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return err
		}
		return nil
	}
	return fmt.Errorf("commit via ephemeral writer failed after %d attempts: %w", maxAttempts, lastErr)
}

func (c *Coordinator) launchWriterWithLock(ctx context.Context, lockFile *os.File) error {
	readyR, readyW, err := os.Pipe()
	if err != nil {
		_ = unix.Flock(int(lockFile.Fd()), unix.LOCK_UN)
		_ = lockFile.Close()
		return err
	}

	spawnFn := c.Spawn
	if spawnFn == nil {
		spawnFn = c.spawnSubprocessWriter
	}
	if err := spawnFn(lockFile, readyW, c.IdleTimeout); err != nil {
		_ = readyR.Close()
		_ = readyW.Close()
		_ = unix.Flock(int(lockFile.Fd()), unix.LOCK_UN)
		_ = lockFile.Close()
		return err
	}
	// Close parent copies; child holds LOCK_EX until exit.
	_ = readyW.Close()
	_ = lockFile.Close()
	defer readyR.Close()

	// Wait for READY signal from child (bounded by 5s).
	done := make(chan error, 1)
	go func() {
		line, rerr := bufio.NewReader(readyR).ReadString('\n')
		if rerr != nil {
			done <- fmt.Errorf("writer exited before ready: %w", rerr)
			return
		}
		if strings.TrimSpace(line) != "READY" {
			done <- fmt.Errorf("unexpected writer ready message: %q", line)
			return
		}
		done <- nil
	}()

	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		return errors.New("timed out waiting for ephemeral writer startup")
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *Coordinator) spawnSubprocessWriter(lockFile *os.File, readyWrite *os.File, idleTimeout time.Duration) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable: %w", err)
	}
	cmd := exec.Command(
		exe,
		"__writer",
		"--lock-fd=3",
		"--ready-fd=4",
		"--idle-timeout="+idleTimeout.String(),
	)
	cmd.Env = append(os.Environ(),
		"SSH_MANAGER_SSH_DIR="+c.Layout.SSHDir,
	)
	cmd.ExtraFiles = []*os.File{lockFile, readyWrite}
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	return cmd.Start()
}

func (c *Coordinator) waitForHasWriter(ctx context.Context) (*WriterRecord, error) {
	deadline := time.Now().Add(2 * time.Second)
	backoff := 10 * time.Millisecond
	for {
		rec, err := c.readWriterMeta()
		if err == nil && rec != nil {
			switch rec.State {
			case StateHasWriter:
				return rec, nil
			case StateAssumingWriter:
				// Writer is mid-boot; keep polling until deadline.
			case StateNoWriter, "":
				return nil, errors.New("writer transitioned to NO_WRITER")
			}
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("%w (stuck in state=%v)", ErrWriterHung, stateOf(rec))
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(backoff):
			if backoff < 100*time.Millisecond {
				backoff *= 2
			}
		}
	}
}

func (c *Coordinator) sendBatchToOwner(ctx context.Context, rec *WriterRecord, batch TxBatch) error {
	if rec.KeychainItem == "" {
		return errors.New("writer record missing keychain_item")
	}
	ownerKey, err := c.KeyStore.GetKey(rec.KeychainItem)
	if err != nil {
		return fmt.Errorf("fetch owner ipc key %q: %w", rec.KeychainItem, err)
	}
	defer zeroBytes(ownerKey)

	payload, err := DecryptPayload(ownerKey, rec.OwnerID, rec.EncryptedPayload)
	if err != nil {
		return err
	}
	defer zeroBytes(payload.SessionNonce)

	authKey, err := deriveAuthKey(ownerKey, payload.SessionNonce)
	if err != nil {
		return err
	}
	defer zeroBytes(authKey)

	var d net.Dialer
	d.Timeout = 2 * time.Second
	conn, err := d.DialContext(ctx, "unix", payload.SocketPath)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	// Step 1: Server hello challenge.
	var hello serverHello
	if err := readFrame(conn, &hello); err != nil {
		return fmt.Errorf("read writer hello: %w", err)
	}

	// Step 2: Client auth MAC + client challenge for mutual auth.
	clientChallenge := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, clientChallenge); err != nil {
		return err
	}
	cMAC := computeMAC(authKey, "client", hello.Challenge, rec.OwnerID)
	if err := writeFrame(conn, clientAuth{
		OwnerID:         rec.OwnerID,
		ClientMAC:       cMAC,
		ClientChallenge: clientChallenge,
	}); err != nil {
		return fmt.Errorf("send client auth: %w", err)
	}

	// Step 3: Verify server MAC.
	var sAuth serverAuthResp
	if err := readFrame(conn, &sAuth); err != nil {
		return fmt.Errorf("read server auth response: %w", err)
	}
	if !sAuth.OK {
		return fmt.Errorf("writer rejected authentication: %s", sAuth.Error)
	}
	wantSMAC := computeMAC(authKey, "server", clientChallenge, rec.OwnerID)
	if !hmac.Equal(sAuth.ServerMAC, wantSMAC) {
		return errors.New("writer server MAC verification failed (possible spoofing)")
	}

	// Step 4: Send TxBatch and await commit confirmation.
	if err := writeFrame(conn, batch); err != nil {
		return fmt.Errorf("send tx batch: %w", err)
	}
	var resp commitResp
	if err := readFrame(conn, &resp); err != nil {
		return fmt.Errorf("read commit confirmation: %w", err)
	}
	if !resp.OK {
		return fmt.Errorf("writer commit error: %s", resp.Error)
	}
	return nil
}

// ReadState reads a single flat key from state.lmdb directly (MDB_RDONLY).
// If state.lmdb does not exist yet (e.g., wiped/rebuilding), returns statekv.ErrNotFound.
func (c *Coordinator) ReadState(key string) (string, error) {
	if _, err := os.Stat(c.Layout.StateLMDBDir); os.IsNotExist(err) {
		return "", statekv.ErrNotFound
	}
	sdb, err := statekv.Open(c.Layout.StateLMDBDir, statekv.Options{ReadOnly: true})
	if err != nil {
		return "", err
	}
	defer sdb.Close()
	return sdb.Get(key)
}

// ReadAllState returns all flat key-value pairs from state.lmdb directly (MDB_RDONLY).
func (c *Coordinator) ReadAllState() ([]statekv.Entry, error) {
	if _, err := os.Stat(c.Layout.StateLMDBDir); os.IsNotExist(err) {
		return nil, nil
	}
	sdb, err := statekv.Open(c.Layout.StateLMDBDir, statekv.Options{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer sdb.Close()
	return sdb.GetAll()
}

func (c *Coordinator) readWriterMeta() (*WriterRecord, error) {
	if _, err := os.Stat(c.Layout.StateLMDBDir); os.IsNotExist(err) {
		return &WriterRecord{State: StateNoWriter}, nil
	}
	sdb, err := statekv.Open(c.Layout.StateLMDBDir, statekv.Options{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer sdb.Close()
	rec, err := readWriterState(sdb)
	if errors.Is(err, statekv.ErrNotFound) {
		return &WriterRecord{State: StateNoWriter}, nil
	}
	return rec, err
}

// InspectWriter reports lock status, LMDB writer state, keychain presence, and socket health.
func (c *Coordinator) InspectWriter() (*WriterStatus, error) {
	status := &WriterStatus{}
	if _, err := os.Stat(c.Layout.LMDBDir); os.IsNotExist(err) {
		status.Diagnostic = "LMDB store not initialized"
		return status, nil
	}

	if f, err := acquireWriterLock(c.Layout.WriterLockPath); err == nil {
		status.LockHeld = false
		_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
		_ = f.Close()
	} else if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
		status.LockHeld = true
	}

	rec, err := c.readWriterMeta()
	if err == nil && rec != nil {
		status.Record = rec
		if rec.State == StateHasWriter && rec.KeychainItem != "" {
			if k, kerr := c.KeyStore.GetKey(rec.KeychainItem); kerr == nil {
				status.KeyPresent = true
				if p, derr := DecryptPayload(k, rec.OwnerID, rec.EncryptedPayload); derr == nil {
					status.SocketAlive = !isDeadSocket(p.SocketPath)
				}
				zeroBytes(k)
			}
		}
		if !status.LockHeld && rec.State != "" && rec.State != StateNoWriter {
			status.NeedsRecover = true
			status.Diagnostic = fmt.Sprintf("stale writer state %s (pid=%d) with released lock; will auto-recover on next write or via doctor --reset-writer", rec.State, rec.PID)
		} else if status.LockHeld && rec.State == StateHasWriter && !status.SocketAlive {
			status.NeedsRecover = true
			status.Diagnostic = fmt.Sprintf("writer lock held (pid=%d) but socket is unreachable; run 'ssh-manager doctor --reset-writer'", rec.PID)
		}
	}
	return status, nil
}

// ResetWriter recovers a crashed writer immediately, or—when forceTerminate is true—
// verifies and cleanly terminates a hung ssh-manager __writer holding flock.
func (c *Coordinator) ResetWriter(ctx context.Context, forceTerminate bool) (*RecoveryReport, error) {
	if err := paths.EnsureSecureDir(c.Layout.RunDir); err != nil {
		return nil, err
	}
	sockDir, err := c.Layout.EphemeralSocketDir()
	if err != nil {
		return nil, err
	}

	lockFile, err := acquireWriterLock(c.Layout.WriterLockPath)
	if err != nil {
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			return nil, err
		}
		if !forceTerminate {
			return nil, ErrWriterHung
		}
		// Inspect stored PID and verify before sending SIGTERM.
		rec, rerr := c.readWriterMeta()
		if rerr != nil || rec == nil || rec.PID <= 1 || rec.PID == os.Getpid() {
			return nil, errors.New("writer lock is held by an unidentifiable process; refusing to signal")
		}
		if !isLikelyOurWriterPID(rec.PID) {
			return nil, fmt.Errorf("refusing to terminate pid %d: does not appear to be an ssh-manager __writer process owned by current user", rec.PID)
		}
		_ = syscall.Kill(rec.PID, syscall.SIGTERM)

		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			lockFile, err = acquireWriterLock(c.Layout.WriterLockPath)
			if err == nil {
				break
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(50 * time.Millisecond):
			}
		}
		if lockFile == nil {
			return nil, fmt.Errorf("hung writer pid %d did not release flock after SIGTERM", rec.PID)
		}
	}
	defer func() {
		_ = unix.Flock(int(lockFile.Fd()), unix.LOCK_UN)
		_ = lockFile.Close()
	}()

	st, err := store.Open(c.Layout.LMDBDir, store.Options{ReadOnly: false, Codec: c.Codec})
	if err != nil {
		return nil, err
	}
	defer st.Close()

	stateDB, err := statekv.Open(c.Layout.StateLMDBDir, statekv.Options{ReadOnly: false})
	if err != nil {
		return nil, err
	}
	defer stateDB.Close()

	report, err := recoverStaleWhileLocked(st, stateDB, c.KeyStore, sockDir)
	if err != nil {
		return report, err
	}
	if err := writeWriterState(stateDB, WriterRecord{State: StateNoWriter}); err != nil {
		return report, err
	}
	return report, nil
}

func isLikelyOurWriterPID(pid int) bool {
	// Verify process exists and belongs to current UID via `ps -o uid=,command= -p <pid>`.
	out, err := exec.Command("ps", "-o", "uid=,command=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return false
	}
	line := strings.TrimSpace(string(out))
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return false
	}
	uid, err := strconv.Atoi(fields[0])
	if err != nil || uid != os.Getuid() {
		return false
	}
	cmdStr := strings.Join(fields[1:], " ")
	return strings.Contains(cmdStr, "__writer") || strings.Contains(cmdStr, "ssh-manager") || strings.Contains(cmdStr, "TestHelper")
}

func isRetryableTransportErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, ipckey.ErrKeyNotFound) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "connection refused") || strings.Contains(msg, "no such file") || strings.Contains(msg, "EOF")
}

func stateOf(rec *WriterRecord) WriterState {
	if rec == nil {
		return ""
	}
	return rec.State
}
