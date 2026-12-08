package writer

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/ssh-manager/ssh-manager/internal/codec"
	"github.com/ssh-manager/ssh-manager/internal/ipckey"
	"github.com/ssh-manager/ssh-manager/internal/paths"
	"github.com/ssh-manager/ssh-manager/internal/store"
	"golang.org/x/sys/unix"
)

// DefaultIdleTimeout is the inactivity duration after which an ephemeral writer
// cleans up its socket, keychain item, and LMDB owner state, then exits.
const DefaultIdleTimeout = 5 * time.Second

var umaskMu sync.Mutex

// OwnerOptions configures an ephemeral writer owner instance.
type OwnerOptions struct {
	Layout      *paths.Layout
	KeyStore    ipckey.Store
	Codec       codec.RecordCodec
	IdleTimeout time.Duration
	// LockFile, if non-nil, is an already-locked flock file descriptor inherited
	// from the spawning process (eliminating any race window on handoff).
	LockFile *os.File
	// ReadyWriter, if non-nil, receives "READY\n" once HAS_WRITER is committed and
	// the socket is listening, then is closed.
	ReadyWriter *os.File
}

// RecoveryReport summarizes cleanup performed when resetting a crashed/stale writer.
type RecoveryReport struct {
	HadStaleRecord     bool     `json:"had_stale_record"`
	PreviousState      string   `json:"previous_state,omitempty"`
	PreviousOwnerID    string   `json:"previous_owner_id,omitempty"`
	PreviousPID        int      `json:"previous_pid,omitempty"`
	RemovedSockets     []string `json:"removed_sockets,omitempty"`
	RemovedKeychainKey string   `json:"removed_keychain_key,omitempty"`
	ClearedLMDBReaders int      `json:"cleared_lmdb_readers"`
}

// RunOwner assumes single-writer ownership of the LMDB database, listens on a
// fresh randomized Unix socket authenticated by a per-owner keychain key, serves
// incoming atomic TxBatch commits, and cleanly terminates after IdleTimeout.
func RunOwner(ctx context.Context, opts OwnerOptions) error {
	if opts.Layout == nil {
		return errors.New("layout is required")
	}
	if opts.KeyStore == nil {
		ks, err := ipckey.DefaultStore(opts.Layout)
		if err != nil {
			return err
		}
		opts.KeyStore = ks
	}
	if opts.IdleTimeout <= 0 {
		opts.IdleTimeout = DefaultIdleTimeout
	}

	if err := paths.EnsureSecureDir(opts.Layout.RunDir); err != nil {
		return err
	}

	lockFile := opts.LockFile
	if lockFile == nil {
		var err error
		lockFile, err = acquireWriterLock(opts.Layout.WriterLockPath)
		if err != nil {
			return err
		}
	}
	defer func() {
		_ = unix.Flock(int(lockFile.Fd()), unix.LOCK_UN)
		_ = lockFile.Close()
	}()

	sockDir, err := opts.Layout.EphemeralSocketDir()
	if err != nil {
		return fmt.Errorf("ephemeral socket dir: %w", err)
	}

	st, err := store.Open(opts.Layout.LMDBDir, store.Options{
		ReadOnly: false,
		Codec:    opts.Codec,
	})
	if err != nil {
		return fmt.Errorf("open lmdb for writing: %w", err)
	}
	defer st.Close()

	// Step 1: Crash recovery if a previous writer died holding non-NO_WRITER state.
	if _, err := recoverStaleWhileLocked(st, opts.KeyStore, sockDir); err != nil {
		return fmt.Errorf("crash recovery: %w", err)
	}

	// Step 2: Transition LMDB _meta/writer -> ASSUMING_WRITER.
	ownerID := uuid.NewString()
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	assuming := WriterRecord{
		State:     StateAssumingWriter,
		OwnerID:   ownerID,
		PID:       os.Getpid(),
		StartedAt: nowStr,
	}
	if err := writeWriterRecord(st, assuming); err != nil {
		return fmt.Errorf("commit ASSUMING_WRITER: %w", err)
	}

	// Ensure clean rollback to NO_WRITER if startup fails midway.
	var (
		keychainItem string
		sockPath     string
		ownerKey     []byte
		sessionNonce []byte
		authKey      []byte
		ln           net.Listener
	)
	cleanup := func() {
		if ln != nil {
			_ = ln.Close()
		}
		_ = writeWriterRecord(st, WriterRecord{State: StateNoWriter})
		if keychainItem != "" {
			_ = opts.KeyStore.DeleteKey(keychainItem)
		}
		if sockPath != "" {
			_ = safeRemoveSocket(sockDir, sockPath)
		}
		zeroBytes(ownerKey)
		zeroBytes(sessionNonce)
		zeroBytes(authKey)
	}

	// Step 3: Generate fresh per-owner key & session nonce, store in isolated keychain.
	ownerKey = make([]byte, 32)
	sessionNonce = make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, ownerKey); err != nil {
		cleanup()
		return err
	}
	if _, err := io.ReadFull(rand.Reader, sessionNonce); err != nil {
		cleanup()
		return err
	}
	authKey, err = deriveAuthKey(ownerKey, sessionNonce)
	if err != nil {
		cleanup()
		return err
	}

	keychainItem = "ssh-manager.ipc." + ownerID
	if err := opts.KeyStore.SetKey(keychainItem, ownerKey); err != nil {
		cleanup()
		return fmt.Errorf("store owner ipc key: %w", err)
	}

	// Step 4: Bind randomized UUID Unix socket with 0600 permissions atomically.
	sockPath = filepath.Join(sockDir, uuid.NewString()+".sock")
	ln, err = listenSecureUnix(sockPath)
	if err != nil {
		cleanup()
		return fmt.Errorf("listen %s: %w", sockPath, err)
	}

	// Step 5: Encrypt {socket_path, session_nonce, owner_id} and commit HAS_WRITER.
	encPayload, err := EncryptPayload(ownerKey, SocketPayload{
		SocketPath:   sockPath,
		SessionNonce: sessionNonce,
		OwnerID:      ownerID,
	})
	if err != nil {
		cleanup()
		return err
	}
	hasWriter := WriterRecord{
		State:            StateHasWriter,
		OwnerID:          ownerID,
		PID:              os.Getpid(),
		StartedAt:        nowStr,
		KeychainItem:     keychainItem,
		EncryptedPayload: encPayload,
	}
	if err := writeWriterRecord(st, hasWriter); err != nil {
		cleanup()
		return fmt.Errorf("commit HAS_WRITER: %w", err)
	}

	// Notify spawning parent immediately if a readiness pipe was provided.
	if opts.ReadyWriter != nil {
		_, _ = opts.ReadyWriter.WriteString("READY\n")
		_ = opts.ReadyWriter.Close()
	}

	// Step 6: Serve authenticated TxBatch commits until IdleTimeout expires with 0 active clients.
	var (
		wg          sync.WaitGroup
		activeConns atomic.Int64
		activityCh  = make(chan struct{}, 64)
		stopOnce    sync.Once
	)
	stopAccept := func() {
		stopOnce.Do(func() {
			_ = ln.Close()
		})
	}

	// Idle & context monitor goroutine.
	monitorDone := make(chan struct{})
	go func() {
		defer close(monitorDone)
		timer := time.NewTimer(opts.IdleTimeout)
		defer timer.Stop()

		for {
			select {
			case <-ctx.Done():
				stopAccept()
				return
			case <-activityCh:
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(opts.IdleTimeout)
			case <-timer.C:
				if activeConns.Load() == 0 {
					stopAccept()
					return
				}
				// A write is still in-flight; re-arm timer.
				timer.Reset(opts.IdleTimeout)
			}
		}
	}()

	var writeMu sync.Mutex
	for {
		conn, aerr := ln.Accept()
		if aerr != nil {
			if errors.Is(aerr, net.ErrClosed) {
				break
			}
			// Transient error; check if cancelled.
			if ctx.Err() != nil {
				break
			}
			continue
		}
		activeConns.Add(1)
		signalActivity(activityCh)
		wg.Add(1)
		go func(c net.Conn) {
			defer func() {
				_ = c.Close()
				activeConns.Add(-1)
				signalActivity(activityCh)
				wg.Done()
			}()
			handleClientConn(c, st, &writeMu, ownerID, authKey)
		}(conn)
	}

	// Drain all in-flight write requests before tearing down LMDB, keychain, and socket.
	wg.Wait()
	stopAccept()
	<-monitorDone
	cleanup()
	return nil
}

func handleClientConn(conn net.Conn, st *store.Store, writeMu *sync.Mutex, ownerID string, authKey []byte) {
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	// Layer 1: Kernel peer UID check.
	if err := verifyPeerUID(conn); err != nil {
		_ = writeFrame(conn, serverAuthResp{OK: false, Error: "peer uid rejected"})
		return
	}

	// Layer 2: Mutual HMAC-SHA256 challenge-response.
	challenge := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, challenge); err != nil {
		return
	}
	if err := writeFrame(conn, serverHello{Challenge: challenge}); err != nil {
		return
	}
	var cAuth clientAuth
	if err := readFrame(conn, &cAuth); err != nil {
		return
	}
	if cAuth.OwnerID != ownerID || len(cAuth.ClientChallenge) < 16 {
		_ = writeFrame(conn, serverAuthResp{OK: false, Error: "invalid owner or challenge"})
		return
	}
	wantMAC := computeMAC(authKey, "client", challenge, ownerID)
	if !hmac.Equal(cAuth.ClientMAC, wantMAC) {
		_ = writeFrame(conn, serverAuthResp{OK: false, Error: "authentication failed"})
		return
	}
	sMAC := computeMAC(authKey, "server", cAuth.ClientChallenge, ownerID)
	if err := writeFrame(conn, serverAuthResp{OK: true, ServerMAC: sMAC}); err != nil {
		return
	}

	// Layer 3: Receive and atomically execute TxBatch.
	var batch TxBatch
	if err := readFrame(conn, &batch); err != nil {
		_ = writeFrame(conn, commitResp{OK: false, Error: fmt.Sprintf("read batch: %v", err)})
		return
	}

	writeMu.Lock()
	err := executeBatch(st, batch)
	writeMu.Unlock()
	if err != nil {
		_ = writeFrame(conn, commitResp{OK: false, Error: err.Error()})
		return
	}
	_ = writeFrame(conn, commitResp{OK: true})
}

func executeBatch(st *store.Store, batch TxBatch) error {
	return st.Update(func(tx *store.WriteTx) error {
		for _, op := range batch.Ops {
			switch op.Type {
			case OpPut:
				if op.SubDB == store.DBMeta && string(op.Key) == string(MetaWriterKey) {
					return errors.New("clients may not overwrite _meta/writer directly")
				}
				if err := tx.Put(op.SubDB, op.Key, op.Value); err != nil {
					return err
				}
			case OpDelete:
				if op.SubDB == store.DBMeta && string(op.Key) == string(MetaWriterKey) {
					return errors.New("clients may not delete _meta/writer directly")
				}
				if err := tx.Delete(op.SubDB, op.Key); err != nil {
					return err
				}
			case OpAudit:
				if err := tx.AppendAudit(op.AuditAction, op.AuditDetail, op.AuditMeta); err != nil {
					return err
				}
			default:
				return fmt.Errorf("unknown tx op type %q", op.Type)
			}
		}
		return nil
	})
}

func recoverStaleWhileLocked(st *store.Store, ks ipckey.Store, sockDir string) (*RecoveryReport, error) {
	report := &RecoveryReport{}
	cleared, err := st.ReaderCheck()
	if err == nil {
		report.ClearedLMDBReaders = cleared
	}

	rec, err := readWriterRecord(st)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return report, err
	}
	if rec == nil || rec.State == "" || rec.State == StateNoWriter {
		return report, nil
	}

	// Lock is held exclusively by us, so any non-NO_WRITER record is guaranteed stale/crashed.
	report.HadStaleRecord = true
	report.PreviousState = string(rec.State)
	report.PreviousOwnerID = rec.OwnerID
	report.PreviousPID = rec.PID

	if rec.KeychainItem != "" {
		if oldKey, kerr := ks.GetKey(rec.KeychainItem); kerr == nil {
			if payload, derr := DecryptPayload(oldKey, rec.OwnerID, rec.EncryptedPayload); derr == nil {
				if err := safeRemoveSocket(sockDir, payload.SocketPath); err == nil {
					report.RemovedSockets = append(report.RemovedSockets, payload.SocketPath)
				}
			}
			zeroBytes(oldKey)
		}
		if derr := ks.DeleteKey(rec.KeychainItem); derr == nil {
			report.RemovedKeychainKey = rec.KeychainItem
		}
	}

	// Sweep any orphaned dead *.sock files inside our verified 0700 runtime dir.
	if entries, rerr := os.ReadDir(sockDir); rerr == nil {
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ".sock") {
				continue
			}
			p := filepath.Join(sockDir, e.Name())
			if isDeadSocket(p) {
				if safeRemoveSocket(sockDir, p) == nil {
					report.RemovedSockets = append(report.RemovedSockets, p)
				}
			}
		}
	}

	_ = st.Update(func(tx *store.WriteTx) error {
		return tx.AppendAudit("writer_crash_recovery", "recovered stale writer ownership after crash", map[string]any{
			"previous_state":       report.PreviousState,
			"previous_owner_id":    report.PreviousOwnerID,
			"previous_pid":         report.PreviousPID,
			"removed_sockets":      report.RemovedSockets,
			"removed_keychain_key": report.RemovedKeychainKey,
			"cleared_lmdb_readers": report.ClearedLMDBReaders,
		})
	})

	return report, nil
}

func listenSecureUnix(sockPath string) (net.Listener, error) {
	umaskMu.Lock()
	old := syscall.Umask(0o177)
	ln, err := net.Listen("unix", sockPath)
	syscall.Umask(old)
	umaskMu.Unlock()
	if err != nil {
		return nil, err
	}
	_ = os.Chmod(sockPath, 0o600)
	return ln, nil
}

func safeRemoveSocket(sockDir, candidate string) error {
	cleanDir := filepath.Clean(sockDir)
	cleanPath := filepath.Clean(candidate)
	if filepath.Dir(cleanPath) != cleanDir {
		return fmt.Errorf("refusing to remove path outside runtime dir: %s", candidate)
	}
	fi, err := os.Lstat(cleanPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("refusing to remove non-socket: %s", candidate)
	}
	return os.Remove(cleanPath)
}

func isDeadSocket(path string) bool {
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode()&os.ModeSocket == 0 {
		return false
	}
	c, err := net.DialTimeout("unix", path, 150*time.Millisecond)
	if err != nil {
		return true
	}
	_ = c.Close()
	return false
}

func acquireWriterLock(lockPath string) (*os.File, error) {
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open writer lock %s: %w", lockPath, err)
	}
	_ = os.Chmod(lockPath, 0o600)
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func writeWriterRecord(st *store.Store, rec WriterRecord) error {
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return st.Put(store.DBMeta, MetaWriterKey, raw)
}

func readWriterRecord(st *store.Store) (*WriterRecord, error) {
	raw, err := st.Get(store.DBMeta, MetaWriterKey)
	if err != nil {
		return nil, err
	}
	var rec WriterRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

func signalActivity(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}
