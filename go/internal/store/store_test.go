package store

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PowerDNS/lmdb-go/lmdb"
	"github.com/ssh-manager/ssh-manager/internal/idgen"
)

// xorCodec verifies that the Phase 2 RecordCodec seam intercepts every non-_meta/non-graph sub-DB.
type xorCodec struct{ mask byte }

func (x xorCodec) Name() string { return "test-xor" }
func (x xorCodec) Encode(subDB string, key, plaintext []byte) ([]byte, error) {
	out := make([]byte, len(plaintext))
	for i, b := range plaintext {
		out[i] = b ^ x.mask ^ byte(len(subDB)+len(key))
	}
	return out, nil
}
func (x xorCodec) Decode(subDB string, key, stored []byte) ([]byte, error) {
	return x.Encode(subDB, key, stored)
}

func TestStoreCRUDAndCodecSeam(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "vault.lmdb")

	s, err := Open(dir, Options{Codec: xorCodec{mask: 0x5A}})
	if err != nil {
		t.Fatalf("Open write store: %v", err)
	}

	// Verify 0700 directory and 0600 files.
	fi, err := os.Lstat(dir)
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("expected 0700 dir, got %v err=%v", fi.Mode().Perm(), err)
	}
	for _, f := range []string{"data.mdb", "lock.mdb"} {
		ffi, serr := os.Lstat(filepath.Join(dir, f))
		if serr != nil || ffi.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 %s, got %v err=%v", f, ffi.Mode().Perm(), serr)
		}
	}

	// Verify Schema v2 metadata & per-DB UUIDv5 namespace seeds (including graph_skeleton & tool_config).
	ver, err := s.Get(DBMeta, []byte("schema_version"))
	if err != nil || string(ver) != "2" {
		t.Fatalf("expected schema_version=2, got %q err=%v", ver, err)
	}
	for _, sub := range AllSubDBs {
		seed, serr := s.SubDBSeed(sub)
		if serr != nil || !idgen.IsUUIDv5(seed.String()) {
			t.Fatalf("expected UUIDv5 seed for %s, got %v err=%v", sub, seed, serr)
		}
	}

	if err := s.Put(DBConfigNodes, []byte("node/001"), []byte(`{"host":"prod"}`)); err != nil {
		t.Fatalf("Put config_nodes: %v", err)
	}
	if err := s.Put(DBMeta, []byte("custom"), []byte(`raw-meta`)); err != nil {
		t.Fatalf("Put _meta: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close writer: %v", err)
	}

	// Open a read-only handle using the same codec.
	ro, err := Open(dir, Options{ReadOnly: true, Codec: xorCodec{mask: 0x5A}})
	if err != nil {
		t.Fatalf("Open read-only store: %v", err)
	}
	got, err := ro.Get(DBConfigNodes, []byte("node/001"))
	if err != nil {
		t.Fatalf("ReadOnly Get: %v", err)
	}
	if string(got) != `{"host":"prod"}` {
		t.Fatalf("unexpected value: %q", got)
	}
	if err := ro.Put(DBTags, []byte("t1"), []byte("v1")); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("expected ErrReadOnly, got %v", err)
	}
	_ = ro.Close()

	// Reading with a passthrough codec must NOT see plaintext in config_nodes,
	// while _meta remains raw.
	rawRO, err := Open(dir, Options{ReadOnly: true})
	if err != nil {
		t.Fatalf("Open raw read-only store: %v", err)
	}
	defer rawRO.Close()

	rawNode, err := rawRO.Get(DBConfigNodes, []byte("node/001"))
	if err != nil {
		t.Fatalf("raw Get config_nodes: %v", err)
	}
	if bytes.Equal(rawNode, []byte(`{"host":"prod"}`)) {
		t.Fatalf("expected encoded bytes on disk, got plaintext")
	}
	rawMeta, err := rawRO.Get(DBMeta, []byte("custom"))
	if err != nil || string(rawMeta) != `raw-meta` {
		t.Fatalf("expected raw _meta value, got %q err=%v", rawMeta, err)
	}
}

func TestLegacySchemaV1RejectedWithoutMutation(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "legacy-v1.lmdb")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	// Construct a synthetic v1 LMDB database directly.
	env, err := lmdb.NewEnv()
	if err != nil {
		t.Fatalf("NewEnv: %v", err)
	}
	_ = env.SetMaxDBs(16)
	_ = env.SetMapSize(1 << 20)
	if err := env.Open(dir, 0, 0o600); err != nil {
		t.Fatalf("env.Open: %v", err)
	}
	if err := env.Update(func(txn *lmdb.Txn) error {
		dbi, err := txn.OpenDBI(DBMeta, lmdb.Create)
		if err != nil {
			return err
		}
		return txn.Put(dbi, []byte("schema_version"), []byte("1"), 0)
	}); err != nil {
		t.Fatalf("seed v1: %v", err)
	}
	_ = env.Close()

	// Both read-only and read-write opens must reject legacy v1 with ErrLegacySchema.
	if _, err := Open(dir, Options{ReadOnly: true}); !errors.Is(err, ErrLegacySchema) {
		t.Fatalf("expected ErrLegacySchema (RO), got %v", err)
	}
	if _, err := Open(dir, Options{ReadOnly: false}); !errors.Is(err, ErrLegacySchema) {
		t.Fatalf("expected ErrLegacySchema (RW), got %v", err)
	}

	// Verify v1 DB was NOT mutated (schema_version is still "1").
	env2, _ := lmdb.NewEnv()
	_ = env2.SetMaxDBs(16)
	_ = env2.Open(dir, lmdb.Readonly, 0o600)
	defer env2.Close()
	_ = env2.View(func(txn *lmdb.Txn) error {
		dbi, err := txn.OpenDBI(DBMeta, 0)
		if err != nil {
			t.Fatalf("reopen v1 _meta: %v", err)
		}
		v, err := txn.Get(dbi, []byte("schema_version"))
		if err != nil || string(v) != "1" {
			t.Fatalf("legacy v1 DB was mutated: got %q err=%v", v, err)
		}
		return nil
	})
}

func TestUUIDv7AuditOrderingAndEstimate3x(t *testing.T) {
	estSmall := EstimateInitialMapSize(4096, 3, 4<<20, 512<<20)
	if estSmall != 4<<20 {
		t.Fatalf("expected floor 4 MiB for tiny config, got %d", estSmall)
	}
	estLarge := EstimateInitialMapSize(1<<20, 3, 4<<20, 512<<20)
	if estLarge < 24<<20 {
		t.Fatalf("expected >= 24 MiB for 1 MiB config * 8x * 3x, got %d", estLarge)
	}

	dir := filepath.Join(t.TempDir(), "vault.lmdb")
	s, err := Open(dir, Options{MapSize: estSmall})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	// Verify demand-allocated on-disk size is much smaller than virtual MapSize.
	st, err := s.Stats()
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if st.OnDiskBytes >= st.MapSize {
		t.Fatalf("expected demand-allocated data.mdb (%d) < mapsize (%d)", st.OnDiskBytes, st.MapSize)
	}

	// Verify UUIDv7 audit keys sort chronologically.
	for i := 0; i < 5; i++ {
		if err := s.Update(func(tx *WriteTx) error {
			return tx.AppendAudit(fmt.Sprintf("evt_%d", i), "detail", nil)
		}); err != nil {
			t.Fatalf("AppendAudit %d: %v", i, err)
		}
		time.Sleep(2 * time.Millisecond)
	}
	kvs, err := s.ListPrefix(DBAuditLog, nil)
	if err != nil || len(kvs) != 5 {
		t.Fatalf("expected 5 audit entries, got %d err=%v", len(kvs), err)
	}
	var prev string
	for _, kv := range kvs {
		k := string(kv.Key)
		if !idgen.IsUUIDv7(k) {
			t.Fatalf("audit key %q is not UUIDv7", k)
		}
		if prev != "" && k <= prev {
			t.Fatalf("audit keys out of chronological order: %s <= %s", k, prev)
		}
		prev = k
	}
}

func TestAutoGrowOnMapFullAndCompactInPlace(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "vault-grow.lmdb")
	// Start tiny (128 KiB) to force MDB_MAP_FULL / proactive resize.
	s, err := Open(dir, Options{MapSize: 128 << 10, MaxMapSize: 8 << 20, ResizeThresholdPct: 75, GrowthFactor: 2})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	blob := []byte(strings.Repeat("A", 4096))
	for i := 0; i < 60; i++ {
		if err := s.Put(DBConfigNodes, []byte(fmt.Sprintf("node/%03d", i)), blob); err != nil {
			t.Fatalf("Put %d failed: %v", i, err)
		}
	}
	if s.MapSize() <= 128<<10 {
		t.Fatalf("expected MapSize to auto-grow above 128 KiB, got %d", s.MapSize())
	}
	cfg, err := s.LoadAppConfig()
	if err != nil {
		t.Fatalf("LoadAppConfig: %v", err)
	}
	if cfg.Storage.VaultMapSizeBytes != s.MapSize() {
		t.Fatalf("expected persisted VaultMapSizeBytes=%d, got %d", s.MapSize(), cfg.Storage.VaultMapSizeBytes)
	}

	// Delete most records to create fragmented free pages, then compact in-place.
	for i := 5; i < 60; i++ {
		if err := s.Delete(DBConfigNodes, []byte(fmt.Sprintf("node/%03d", i))); err != nil {
			t.Fatalf("Delete %d: %v", i, err)
		}
	}
	_ = s.Close()

	before, after, err := CompactInPlace(dir, nil)
	if err != nil {
		t.Fatalf("CompactInPlace: %v", err)
	}
	if after <= 0 || after > before {
		t.Fatalf("expected compacted size (%d) <= original (%d)", after, before)
	}

	// Verify remaining 5 records survived intact.
	reopen, err := Open(dir, Options{ReadOnly: true})
	if err != nil {
		t.Fatalf("reopen after compact: %v", err)
	}
	defer reopen.Close()
	kvs, err := reopen.ListPrefix(DBConfigNodes, []byte("node/"))
	if err != nil || len(kvs) != 5 {
		t.Fatalf("expected 5 surviving nodes after compact, got %d err=%v", len(kvs), err)
	}
}

// TestSubprocessReaderRecoversFromMapResized verifies OBJ-13: an already-open MDB_RDONLY
// reader in another OS process transparently recovers from MDB_MAP_RESIZED when a writer grows mapsize.
func TestSubprocessReaderRecoversFromMapResized(t *testing.T) {
	if os.Getenv("SSH_MANAGER_STORE_GROW_HELPER") == "1" {
		dir := os.Getenv("SSH_MANAGER_STORE_GROW_DIR")
		w, err := Open(dir, Options{MapSize: 128 << 10, MaxMapSize: 8 << 20})
		if err != nil {
			fmt.Fprintf(os.Stderr, "helper open: %v\n", err)
			os.Exit(1)
		}
		blob := []byte(strings.Repeat("Z", 4096))
		for i := 0; i < 60; i++ {
			if err := w.Put(DBConfigNodes, []byte(fmt.Sprintf("grown/%03d", i)), blob); err != nil {
				fmt.Fprintf(os.Stderr, "helper put %d: %v\n", i, err)
				os.Exit(1)
			}
		}
		_ = w.Close()
		os.Exit(0)
	}

	dir := filepath.Join(t.TempDir(), "vault-resized.lmdb")
	w, err := Open(dir, Options{MapSize: 128 << 10, MaxMapSize: 8 << 20})
	if err != nil {
		t.Fatalf("init open: %v", err)
	}
	if err := w.Put(DBConfigNodes, []byte("seed"), []byte("ok")); err != nil {
		t.Fatalf("seed put: %v", err)
	}
	_ = w.Close()

	// Keep an MDB_RDONLY handle open in this process while a subprocess writer grows the mapsize.
	ro, err := Open(dir, Options{ReadOnly: true})
	if err != nil {
		t.Fatalf("open RO: %v", err)
	}
	defer ro.Close()
	if _, err := ro.Get(DBConfigNodes, []byte("seed")); err != nil {
		t.Fatalf("initial RO get: %v", err)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestSubprocessReaderRecoversFromMapResized$")
	cmd.Env = append(os.Environ(), "SSH_MANAGER_STORE_GROW_HELPER=1", "SSH_MANAGER_STORE_GROW_DIR="+dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("helper writer failed: %v\n%s", err, string(out))
	}

	// Reading on the already-open RO handle must transparently recover from MDB_MAP_RESIZED!
	kvs, err := ro.ListPrefix(DBConfigNodes, []byte("grown/"))
	if err != nil {
		t.Fatalf("RO ListPrefix after writer resize failed: %v", err)
	}
	if len(kvs) != 60 {
		t.Fatalf("expected 60 grown entries, got %d", len(kvs))
	}
}

func TestConcurrentGoroutineReadersAndReaderCheck(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "vault.lmdb")
	w, err := Open(dir, Options{})
	if err != nil {
		t.Fatalf("Open writer: %v", err)
	}
	if err := w.Update(func(tx *WriteTx) error {
		for i := 0; i < 20; i++ {
			k := []byte{byte('a' + i)}
			if err := tx.Put(DBTags, k, []byte("val")); err != nil {
				return err
			}
		}
		return tx.AppendAudit("test", "seeded 20 tags", nil)
	}); err != nil {
		t.Fatalf("seed update: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close writer: %v", err)
	}

	ro, err := Open(dir, Options{ReadOnly: true})
	if err != nil {
		t.Fatalf("Open read-only: %v", err)
	}
	defer ro.Close()

	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			kvs, lerr := ro.ListPrefix(DBTags, nil)
			if lerr != nil {
				errs <- lerr
				return
			}
			if len(kvs) != 20 {
				errs <- errors.New("unexpected tag count")
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent reader error: %v", err)
	}
	if _, err := ro.ReaderCheck(); err != nil {
		t.Fatalf("ReaderCheck failed: %v", err)
	}
}

func TestAuditLogFIFORetentionPruning(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "vault-prune.lmdb")
	s, err := Open(dir, Options{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	// Configure tight retention caps in tool_config (max_entries=12, max_bytes=4096).
	cfg, err := s.LoadAppConfig()
	if err != nil {
		t.Fatalf("LoadAppConfig: %v", err)
	}
	cfg.Audit.MaxEntries = 12
	cfg.Audit.MaxBytes = 4096
	doms, err := cfg.MarshalDomains()
	if err != nil {
		t.Fatalf("MarshalDomains: %v", err)
	}
	if err := s.Put(DBToolConfig, []byte("domain/audit"), doms["domain/audit"]); err != nil {
		t.Fatalf("Put domain/audit: %v", err)
	}

	// Write 30 audit entries -> oldest entries must be pruned FIFO so count <= 12 and bytes <= 4096.
	for i := 0; i < 30; i++ {
		if err := s.Update(func(tx *WriteTx) error {
			return tx.AppendAudit(fmt.Sprintf("act_%02d", i), strings.Repeat("d", 80), nil)
		}); err != nil {
			t.Fatalf("AppendAudit %d: %v", i, err)
		}
		time.Sleep(time.Millisecond)
	}

	kvs, err := s.ListPrefix(DBAuditLog, nil)
	if err != nil {
		t.Fatalf("ListPrefix audit_log: %v", err)
	}
	if len(kvs) > 12 || len(kvs) == 0 {
		t.Fatalf("expected 1..12 retained audit entries, got %d", len(kvs))
	}
	var totalBytes int64
	for _, kv := range kvs {
		totalBytes += int64(len(kv.Key) + len(kv.Value))
	}
	if totalBytes > 4096 {
		t.Fatalf("expected total audit bytes <= 4096, got %d", totalBytes)
	}
	// Newest entry (act_29) MUST survive; oldest (act_00) MUST be pruned.
	lastVal := string(kvs[len(kvs)-1].Value)
	firstVal := string(kvs[0].Value)
	if !strings.Contains(lastVal, "act_29") {
		t.Fatalf("expected newest audit entry act_29 preserved, got %s", lastVal)
	}
	if strings.Contains(firstVal, "act_00") {
		t.Fatalf("expected oldest audit entry act_00 pruned, still found %s", firstVal)
	}

	// Verify max_age pruning explicitly.
	future := time.Now().UTC().Add(200 * 24 * time.Hour)
	if err := s.Update(func(tx *WriteTx) error {
		pruned, perr := tx.PruneAuditLog(100, 90*24*time.Hour, 10<<20, future)
		if perr != nil {
			return perr
		}
		if pruned == 0 {
			return errors.New("expected max_age pruning to delete aged entries")
		}
		return nil
	}); err != nil {
		t.Fatalf("max_age prune: %v", err)
	}
}
