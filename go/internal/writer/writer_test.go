package writer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/ssh-manager/ssh-manager/internal/ipckey"
	"github.com/ssh-manager/ssh-manager/internal/paths"
	"github.com/ssh-manager/ssh-manager/internal/store"
)

// TestHelperWriterProcess is invoked as a subprocess by tests in this package
// to exercise real multi-process LMDB, flock fd inheritance, LOCAL_PEERCRED/SO_PEERCRED,
// and SIGKILL crash recovery.
func TestHelperWriterProcess(t *testing.T) {
	if os.Getenv("SSH_MANAGER_TEST_WRITER_HELPER") != "1" {
		return
	}
	sshDir := os.Getenv("SSH_MANAGER_SSH_DIR")
	idleStr := os.Getenv("SSH_MANAGER_TEST_IDLE")
	idle, err := time.ParseDuration(idleStr)
	if err != nil || idle <= 0 {
		idle = 400 * time.Millisecond
	}

	layout := paths.FromSSHDir(filepath.Dir(sshDir), sshDir)
	ks := ipckey.NewIsolatedDirStore(filepath.Join(layout.RunDir, "keys"))
	lockFile := os.NewFile(3, "writer.lock")
	readyFile := os.NewFile(4, "writer.ready")

	if err := RunOwner(context.Background(), OwnerOptions{
		Layout:      layout,
		KeyStore:    ks,
		IdleTimeout: idle,
		LockFile:    lockFile,
		ReadyWriter: readyFile,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "helper RunOwner error: %v\n", err)
		os.Exit(2)
	}
	os.Exit(0)
}

func newTestCoordinator(t *testing.T, idle time.Duration) (*Coordinator, *paths.Layout, *ipckey.IsolatedDirStore) {
	t.Helper()
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	layout := paths.FromSSHDir(home, sshDir)
	if err := paths.EnsureSecureDir(layout.ManagerDir); err != nil {
		t.Fatalf("EnsureSecureDir manager: %v", err)
	}
	if err := paths.EnsureSecureDir(layout.RunDir); err != nil {
		t.Fatalf("EnsureSecureDir run: %v", err)
	}
	// Initialize LMDB once and close before multi-process writer tests.
	st, err := store.Open(layout.LMDBDir, store.Options{})
	if err != nil {
		t.Fatalf("init lmdb: %v", err)
	}
	_ = st.Close()

	ks := ipckey.NewIsolatedDirStore(filepath.Join(layout.RunDir, "keys"))
	if err := ks.Init(""); err != nil {
		t.Fatalf("init keystore: %v", err)
	}

	rtDir, err := os.MkdirTemp("/tmp", "smrt-")
	if err != nil {
		t.Fatalf("mkdir short runtime dir: %v", err)
	}
	_ = os.Chmod(rtDir, 0o700)
	t.Cleanup(func() { _ = os.RemoveAll(rtDir) })

	coord := &Coordinator{
		Layout:      layout,
		KeyStore:    ks,
		IdleTimeout: idle,
		Spawn: func(lockFile *os.File, readyWrite *os.File, idleTimeout time.Duration) error {
			cmd := exec.Command(os.Args[0], "-test.run=^TestHelperWriterProcess$")
			cmd.Env = append(os.Environ(),
				"SSH_MANAGER_TEST_WRITER_HELPER=1",
				"SSH_MANAGER_SSH_DIR="+layout.SSHDir,
				"SSH_MANAGER_RUNTIME_DIR="+rtDir,
				"SSH_MANAGER_TEST_IDLE="+idleTimeout.String(),
			)
			cmd.ExtraFiles = []*os.File{lockFile, readyWrite}
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
			return cmd.Start()
		},
	}
	t.Setenv("SSH_MANAGER_RUNTIME_DIR", rtDir)
	return coord, layout, ks
}

func TestEphemeralWriterLifecycleAndIdleCleanup(t *testing.T) {
	coord, layout, ks := newTestCoordinator(t, 350*time.Millisecond)

	err := coord.Commit(context.Background(), TxBatch{
		Ops: []TxOp{
			{Type: OpPut, SubDB: store.DBTags, Key: []byte("env"), Value: []byte("prod")},
			{Type: OpAudit, AuditAction: "unit_test", AuditDetail: "first write"},
		},
	})
	if err != nil {
		t.Fatalf("Commit failed: %v", err)
	}

	// Immediately after commit, writer should be HAS_WRITER with socket alive and key present.
	status, err := coord.InspectWriter()
	if err != nil {
		t.Fatalf("InspectWriter: %v", err)
	}
	if !status.LockHeld || status.Record == nil || status.Record.State != StateHasWriter {
		t.Fatalf("expected active HAS_WRITER right after commit, got %+v", status)
	}
	if !status.KeyPresent || !status.SocketAlive {
		t.Fatalf("expected live socket & keychain item, got %+v", status)
	}
	activeKeyItem := status.Record.KeychainItem

	// Wait past idle timeout and confirm complete automatic teardown.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		st, _ := coord.InspectWriter()
		if st != nil && !st.LockHeld && st.Record != nil && st.Record.State == StateNoWriter {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	finalStatus, err := coord.InspectWriter()
	if err != nil {
		t.Fatalf("InspectWriter final: %v", err)
	}
	if finalStatus.LockHeld {
		t.Fatalf("expected writer lock released after idle timeout")
	}
	if finalStatus.Record == nil || finalStatus.Record.State != StateNoWriter {
		t.Fatalf("expected NO_WRITER after idle exit, got %+v", finalStatus.Record)
	}
	if _, err := ks.GetKey(activeKeyItem); !errors.Is(err, ipckey.ErrKeyNotFound) {
		t.Fatalf("expected owner keychain item %q deleted on shutdown, got err=%v", activeKeyItem, err)
	}
	// Verify zero lingering sockets in runtime dir.
	sockDir, err := layout.EphemeralSocketDir()
	if err != nil {
		t.Fatalf("EphemeralSocketDir: %v", err)
	}
	entries, _ := os.ReadDir(sockDir)
	if len(entries) != 0 {
		t.Fatalf("expected runtime dir %s empty after idle exit, found %d entries", sockDir, len(entries))
	}

	// Verify data persisted via direct MDB_RDONLY Read.
	var gotVal []byte
	if err := coord.Read(func(tx *store.ReadTx) error {
		var gerr error
		gotVal, gerr = tx.Get(store.DBTags, []byte("env"))
		return gerr
	}); err != nil || string(gotVal) != "prod" {
		t.Fatalf("expected 'prod' via direct read, got %q err=%v", gotVal, err)
	}
}

func TestConcurrentWritersShareSingleOwner(t *testing.T) {
	coord, _, _ := newTestCoordinator(t, 450*time.Millisecond)

	const numWriters = 12
	var wg sync.WaitGroup
	errs := make(chan error, numWriters)

	for i := 0; i < numWriters; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			key := []byte(fmt.Sprintf("item-%02d", idx))
			val := []byte(strconv.Itoa(idx))
			errs <- coord.Commit(context.Background(), TxBatch{
				Ops: []TxOp{
					{Type: OpPut, SubDB: store.DBTags, Key: key, Value: val},
				},
			})
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent commit failed: %v", err)
		}
	}

	var count int
	if err := coord.Read(func(tx *store.ReadTx) error {
		kvs, err := tx.ListPrefix(store.DBTags, []byte("item-"))
		if err != nil {
			return err
		}
		count = len(kvs)
		return nil
	}); err != nil {
		t.Fatalf("read back tags: %v", err)
	}
	if count != numWriters {
		t.Fatalf("expected %d committed keys, got %d", numWriters, count)
	}
}

func TestSIGKILLCrashRecoveryAndAuthRejection(t *testing.T) {
	coord, _, ks := newTestCoordinator(t, 2*time.Second)

	// Start a live writer via first commit.
	if err := coord.Commit(context.Background(), TxBatch{
		Ops: []TxOp{{Type: OpPut, SubDB: store.DBTags, Key: []byte("before"), Value: []byte("crash")}},
	}); err != nil {
		t.Fatalf("initial commit: %v", err)
	}

	status, err := coord.InspectWriter()
	if err != nil || status.Record == nil || status.Record.State != StateHasWriter {
		t.Fatalf("expected live HAS_WRITER, got %+v err=%v", status, err)
	}
	oldPID := status.Record.PID
	oldKeyItem := status.Record.KeychainItem

	// Test rogue unauthenticated client against the live socket (must be rejected!).
	oldKey, err := ks.GetKey(oldKeyItem)
	if err != nil {
		t.Fatalf("get live key: %v", err)
	}
	payload, err := DecryptPayload(oldKey, status.Record.OwnerID, status.Record.EncryptedPayload)
	if err != nil {
		t.Fatalf("decrypt live payload: %v", err)
	}
	rogueConn, err := net.DialTimeout("unix", payload.SocketPath, time.Second)
	if err != nil {
		t.Fatalf("dial live socket: %v", err)
	}
	var hello serverHello
	if err := readFrame(rogueConn, &hello); err != nil {
		t.Fatalf("read rogue hello: %v", err)
	}
	_ = writeFrame(rogueConn, clientAuth{
		OwnerID:         status.Record.OwnerID,
		ClientMAC:       make([]byte, 32), // bogus MAC!
		ClientChallenge: make([]byte, 32),
	})
	var authResp serverAuthResp
	if err := readFrame(rogueConn, &authResp); err != nil {
		t.Fatalf("read rogue auth resp: %v", err)
	}
	_ = rogueConn.Close()
	if authResp.OK {
		t.Fatalf("expected rogue client with bogus MAC to be rejected")
	}

	// Simulate abrupt crash with SIGKILL (no chance for writer to clean up!).
	if err := syscall.Kill(oldPID, syscall.SIGKILL); err != nil {
		t.Fatalf("SIGKILL writer pid %d: %v", oldPID, err)
	}
	// Wait briefly for OS kernel to reap process and release flock.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st, _ := coord.InspectWriter()
		if st != nil && !st.LockHeld {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	crashedStatus, err := coord.InspectWriter()
	if err != nil {
		t.Fatalf("InspectWriter after crash: %v", err)
	}
	if !crashedStatus.NeedsRecover {
		t.Fatalf("expected NeedsRecover=true after SIGKILL, got %+v", crashedStatus)
	}

	// Next commit must automatically recover the crashed writer, delete stale socket
	// and stale keychain item, log writer_crash_recovery, and succeed!
	if err := coord.Commit(context.Background(), TxBatch{
		Ops: []TxOp{{Type: OpPut, SubDB: store.DBTags, Key: []byte("after"), Value: []byte("recovered")}},
	}); err != nil {
		t.Fatalf("post-crash commit failed: %v", err)
	}

	if _, err := ks.GetKey(oldKeyItem); !errors.Is(err, ipckey.ErrKeyNotFound) {
		t.Fatalf("expected crashed owner's keychain item %q deleted during recovery, got err=%v", oldKeyItem, err)
	}
	if _, err := os.Lstat(payload.SocketPath); !os.IsNotExist(err) {
		t.Fatalf("expected crashed owner's socket %s removed during recovery, got err=%v", payload.SocketPath, err)
	}

	// Verify audit_log contains writer_crash_recovery entry.
	var foundRecoveryAudit bool
	if err := coord.Read(func(tx *store.ReadTx) error {
		kvs, lerr := tx.ListPrefix(store.DBAuditLog, nil)
		if lerr != nil {
			return lerr
		}
		for _, kv := range kvs {
			var entry store.AuditEntry
			if json.Unmarshal(kv.Value, &entry) == nil && entry.Action == "writer_crash_recovery" {
				foundRecoveryAudit = true
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if !foundRecoveryAudit {
		t.Fatalf("expected writer_crash_recovery entry in audit_log")
	}

	// Cleanly shut down the recovered writer so test temp dir cleans up fast.
	if _, err := coord.ResetWriter(context.Background(), true); err != nil {
		t.Fatalf("cleanup ResetWriter: %v", err)
	}
}

func TestStateDBWipeRebuildsWithoutAffectingVault(t *testing.T) {
	coord, layout, _ := newTestCoordinator(t, 250*time.Millisecond)

	if err := coord.Commit(context.Background(), TxBatch{
		Ops: []TxOp{{Type: OpPut, SubDB: store.DBTags, Key: []byte("durable"), Value: []byte("safe")}},
		StatePuts: map[string]string{
			"config.dirty_at": "2026-12-09T03:00:00Z",
		},
	}); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	// Verify writer state & telemetry exist in state.lmdb (NOT vault.lmdb/_meta).
	entries, err := coord.ReadAllState()
	if err != nil || len(entries) == 0 {
		t.Fatalf("expected flat entries in state.lmdb, got %d err=%v", len(entries), err)
	}
	if err := coord.Read(func(tx *store.ReadTx) error {
		if _, gerr := tx.Get(store.DBMeta, MetaWriterKey); !errors.Is(gerr, store.ErrNotFound) {
			return fmt.Errorf("expected _meta/writer absent in vault.lmdb, got err=%v", gerr)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Shut down writer and wipe state.lmdb completely on disk!
	if _, err := coord.ResetWriter(context.Background(), true); err != nil {
		t.Fatalf("ResetWriter: %v", err)
	}
	if err := os.RemoveAll(layout.StateLMDBDir); err != nil {
		t.Fatalf("wipe state.lmdb: %v", err)
	}

	// Durable data in vault.lmdb must be 100% intact, and next Commit must cleanly rebuild state.lmdb.
	var gotVal []byte
	if err := coord.Read(func(tx *store.ReadTx) error {
		var gerr error
		gotVal, gerr = tx.Get(store.DBTags, []byte("durable"))
		return gerr
	}); err != nil || string(gotVal) != "safe" {
		t.Fatalf("durable vault.lmdb data lost after state.lmdb wipe: got %q err=%v", gotVal, err)
	}
	if err := coord.Commit(context.Background(), TxBatch{
		Ops: []TxOp{{Type: OpPut, SubDB: store.DBTags, Key: []byte("after-wipe"), Value: []byte("ok")}},
	}); err != nil {
		t.Fatalf("Commit after state.lmdb wipe failed: %v", err)
	}
	if _, err := os.Stat(layout.StateLMDBDir); err != nil {
		t.Fatalf("expected state.lmdb recreated automatically: %v", err)
	}
	if _, err := coord.ResetWriter(context.Background(), true); err != nil {
		t.Fatalf("final ResetWriter: %v", err)
	}
}
