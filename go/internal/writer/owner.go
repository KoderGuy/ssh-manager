package writer

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/ssh-manager/ssh-manager/internal/codec"
	"github.com/ssh-manager/ssh-manager/internal/ipckey"
	"github.com/ssh-manager/ssh-manager/internal/paths"
	"github.com/ssh-manager/ssh-manager/internal/statekv"
	"github.com/ssh-manager/ssh-manager/internal/store"
	"golang.org/x/sys/unix"
)

// DefaultIdleTimeout is the inactivity duration after which an ephemeral writer
// cleans up its socket, keychain item, and state.lmdb owner state, then exits.
const DefaultIdleTimeout = 5 * time.Second

var umaskMu sync.Mutex

// OwnerOptions configures an ephemeral writer owner instance.
type OwnerOptions struct {
	Layout      *paths.Layout
	KeyStore    ipckey.Store
	Codec       codec.RecordCodec
	IdleTimeout time.Duration
	LockFile    *os.File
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

// RunOwner assumes single-writer ownership of vault.lmdb + state.lmdb, listens on a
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
		return fmt.Errorf("open vault.lmdb for writing: %w", err)
	}
	defer st.Close()

	stateDB, err := statekv.Open(opts.Layout.StateLMDBDir, statekv.Options{
		ReadOnly: false,
	})
	if err != nil {
		return fmt.Errorf("open state.lmdb for writing: %w", err)
	}
	defer stateDB.Close()

	// Step 1: Crash recovery if a previous writer died holding non-NO_WRITER state.
	if _, err := recoverStaleWhileLocked(st, stateDB, opts.KeyStore, sockDir); err != nil {
		return fmt.Errorf("crash recovery: %w", err)
	}

	// Step 2: Transition state.lmdb writer.* -> ASSUMING_WRITER.
	ownerID := uuid.NewString()
	nowStr := time.Now().UTC().Format(time.RFC3339Nano)
	assuming := WriterRecord{
		State:     StateAssumingWriter,
		OwnerID:   ownerID,
		PID:       os.Getpid(),
		StartedAt: nowStr,
	}
	if err := writeWriterState(stateDB, assuming); err != nil {
		return fmt.Errorf("commit ASSUMING_WRITER: %w", err)
	}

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
		_ = writeWriterState(stateDB, WriterRecord{State: StateNoWriter})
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

	// Step 5: Encrypt {socket_path, session_nonce, owner_id} and commit HAS_WRITER in state.lmdb.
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
	if err := writeWriterState(stateDB, hasWriter); err != nil {
		cleanup()
		return fmt.Errorf("commit HAS_WRITER: %w", err)
	}
	refreshStorageTelemetry(st, stateDB)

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
			handleClientConn(c, st, stateDB, &writeMu, ownerID, authKey)
		}(conn)
	}

	wg.Wait()
	stopAccept()
	<-monitorDone
	cleanup()
	return nil
}

func handleClientConn(conn net.Conn, st *store.Store, stateDB *statekv.StateDB, writeMu *sync.Mutex, ownerID string, authKey []byte) {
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
	err := executeBatch(st, stateDB, batch)
	writeMu.Unlock()
	if err != nil {
		_ = writeFrame(conn, commitResp{OK: false, Error: err.Error()})
		return
	}
	_ = writeFrame(conn, commitResp{OK: true})
}

func executeBatch(st *store.Store, stateDB *statekv.StateDB, batch TxBatch) error {
	if len(batch.Ops) > 0 {
		if err := st.Update(func(tx *store.WriteTx) error {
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
		}); err != nil {
			return err
		}
	}

	if len(batch.StatePuts) > 0 || len(batch.StateDeletes) > 0 {
		// Prevent clients from clobbering writer.* state keys directly.
		for k := range batch.StatePuts {
			if strings.HasPrefix(k, "writer.") {
				return fmt.Errorf("clients may not overwrite runtime key %q directly", k)
			}
		}
		for _, k := range batch.StateDeletes {
			if strings.HasPrefix(k, "writer.") {
				return fmt.Errorf("clients may not delete runtime key %q directly", k)
			}
		}
		if err := stateDB.SetMany(batch.StatePuts, batch.StateDeletes); err != nil {
			return fmt.Errorf("update state.lmdb: %w", err)
		}
	}

	_ = stateDB.Set(statekv.KeyWriterHeartbeat, time.Now().UTC().Format(time.RFC3339Nano))
	refreshStorageTelemetry(st, stateDB)
	return nil
}

func refreshStorageTelemetry(st *store.Store, stateDB *statekv.StateDB) {
	puts := make(map[string]string, 5)
	if vst, err := st.Stats(); err == nil {
		puts[statekv.KeyStorageVaultMapSize] = strconv.FormatInt(vst.MapSize, 10)
		puts[statekv.KeyStorageVaultUsedBytes] = strconv.FormatInt(vst.UsedBytes, 10)
		puts[statekv.KeyStorageVaultUtilPct] = fmt.Sprintf("%.2f", vst.UtilizationPct)
	}
	if sst, err := stateDB.Stats(); err == nil {
		puts[statekv.KeyStorageStateMapSize] = strconv.FormatInt(sst.MapSize, 10)
		puts[statekv.KeyStorageStateUsedBytes] = strconv.FormatInt(sst.UsedBytes, 10)
	}
	if len(puts) > 0 {
		_ = stateDB.SetMany(puts, nil)
	}
}

func recoverStaleWhileLocked(st *store.Store, stateDB *statekv.StateDB, ks ipckey.Store, sockDir string) (*RecoveryReport, error) {
	report := &RecoveryReport{}
	if cleared, err := st.ReaderCheck(); err == nil {
		report.ClearedLMDBReaders += cleared
	}
	if cleared, err := stateDB.ReaderCheck(); err == nil {
		report.ClearedLMDBReaders += cleared
	}

	rec, err := readWriterState(stateDB)
	if err != nil && !errors.Is(err, statekv.ErrNotFound) {
		return report, err
	}
	if rec == nil || rec.State == "" || rec.State == StateNoWriter {
		return report, nil
	}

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

// writeWriterState writes WriterRecord fields as flat scalar keys in state.lmdb.
func writeWriterState(stateDB *statekv.StateDB, rec WriterRecord) error {
	puts := map[string]string{
		statekv.KeyWriterState:     string(rec.State),
		statekv.KeyWriterHeartbeat: time.Now().UTC().Format(time.RFC3339Nano),
	}
	var dels []string
	setOrDel := func(k, v string) {
		if v == "" {
			dels = append(dels, k)
		} else {
			puts[k] = v
		}
	}
	setOrDel(statekv.KeyWriterOwnerID, rec.OwnerID)
	if rec.PID > 0 {
		puts[statekv.KeyWriterPID] = strconv.Itoa(rec.PID)
	} else {
		dels = append(dels, statekv.KeyWriterPID)
	}
	setOrDel(statekv.KeyWriterStartedAt, rec.StartedAt)
	setOrDel(statekv.KeyWriterKeychainItem, rec.KeychainItem)
	if len(rec.EncryptedPayload) > 0 {
		puts[statekv.KeyWriterEncryptedPayload] = base64.StdEncoding.EncodeToString(rec.EncryptedPayload)
	} else {
		dels = append(dels, statekv.KeyWriterEncryptedPayload)
	}
	return stateDB.SetMany(puts, dels)
}

// readWriterState reconstructs WriterRecord from flat scalar keys in state.lmdb.
func readWriterState(stateDB *statekv.StateDB) (*WriterRecord, error) {
	stStr, err := stateDB.Get(statekv.KeyWriterState)
	if err != nil {
		return nil, err
	}
	rec := &WriterRecord{
		State: WriterState(stStr),
	}
	if v, err := stateDB.Get(statekv.KeyWriterOwnerID); err == nil {
		rec.OwnerID = v
	}
	if v, err := stateDB.Get(statekv.KeyWriterPID); err == nil {
		rec.PID, _ = strconv.Atoi(v)
	}
	if v, err := stateDB.Get(statekv.KeyWriterStartedAt); err == nil {
		rec.StartedAt = v
	}
	if v, err := stateDB.Get(statekv.KeyWriterKeychainItem); err == nil {
		rec.KeychainItem = v
	}
	if v, err := stateDB.Get(statekv.KeyWriterEncryptedPayload); err == nil && v != "" {
		dec, derr := base64.StdEncoding.DecodeString(v)
		if derr != nil {
			return nil, fmt.Errorf("decode writer payload: %w", derr)
		}
		rec.EncryptedPayload = dec
	}
	return rec, nil
}

func signalActivity(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}
