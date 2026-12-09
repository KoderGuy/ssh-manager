package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/PowerDNS/lmdb-go/lmdb"
	"github.com/google/uuid"
	"github.com/ssh-manager/ssh-manager/internal/codec"
	"github.com/ssh-manager/ssh-manager/internal/config"
	"github.com/ssh-manager/ssh-manager/internal/idgen"
	"github.com/ssh-manager/ssh-manager/internal/paths"
	"github.com/ssh-manager/ssh-manager/internal/tags"
)

// Named LMDB sub-databases in Schema v2 vault.lmdb.
const (
	DBMeta            = "_meta"
	DBToolConfig      = "tool_config"
	DBConfigNodes     = "config_nodes"
	DBConfigSnapshots = "config_snapshots"
	DBIdentities      = "identities"
	DBHostBindings    = "host_bindings"
	DBTags            = "tags"
	DBGraphSkeleton   = "graph_skeleton"
	DBAuditLog        = "audit_log"
)

// AllSubDBs lists every named sub-database created during Schema v2 initialization.
var AllSubDBs = []string{
	DBMeta,
	DBToolConfig,
	DBConfigNodes,
	DBConfigSnapshots,
	DBIdentities,
	DBHostBindings,
	DBTags,
	DBGraphSkeleton,
	DBAuditLog,
}

const (
	SchemaVersion      = 2
	DefaultMapSize     = 4 << 20   // 4 MiB default floor (demand-allocated on disk)
	DefaultMaxMapSize  = 512 << 20 // 512 MiB default growth ceiling
	DefaultGrowthRatio = 2
	DefaultResizePct   = 75
	MaxNamedDBs        = 24
)

var (
	// ErrNotFound is returned when a requested LMDB key does not exist.
	ErrNotFound = errors.New("key not found")
	// ErrReadOnly is returned when a write is attempted on a read-only Store handle.
	ErrReadOnly = errors.New("store opened read-only")
	// ErrLegacySchema is returned when opening an older Schema v1 vault without fresh init.
	ErrLegacySchema = errors.New("vault uses legacy schema v1; Schema v2 requires a fresh 'ssh-manager init'")
)

// Options configures opening an LMDB Store.
type Options struct {
	ReadOnly           bool
	Codec              codec.RecordCodec
	MapSize            int64
	MaxMapSize         int64
	ResizeThresholdPct int
	GrowthFactor       int
}

// KV is a decoded key-value pair returned from prefix scans.
type KV struct {
	Key   []byte
	Value []byte
}

// EnvStats reports live LMDB environment capacity and utilization metrics.
type EnvStats struct {
	MapSize        int64   `json:"mapsize_bytes"`
	PageSize       uint64  `json:"page_size"`
	LastPNO        int64   `json:"last_pgno"`
	UsedBytes      int64   `json:"used_bytes"`
	OnDiskBytes    int64   `json:"on_disk_bytes"`
	UtilizationPct float64 `json:"utilization_pct"`
}

// AuditEntry is appended to audit_log on significant state transitions (keyed by UUIDv7).
type AuditEntry struct {
	ID        string         `json:"id,omitempty"`
	Timestamp string         `json:"timestamp"`
	Action    string         `json:"action"`
	Detail    string         `json:"detail,omitempty"`
	Meta      map[string]any `json:"meta,omitempty"`
	Tags      tags.TagSet    `json:"tags,omitempty"`
}

// IdentityRecord is the Phase 2-ready schema for managed SSH identities stored in
// vault.lmdb/identities (opaque UUIDv5 ID + wrapped key blob + uniform two-form TagSet).
type IdentityRecord struct {
	ID          string      `json:"id"`
	Algorithm   string      `json:"algorithm,omitempty"`
	Fingerprint string      `json:"fingerprint,omitempty"`
	CreatedAt   string      `json:"created_at,omitempty"`
	WrappedBlob []byte      `json:"wrapped_blob,omitempty"`
	Tags        tags.TagSet `json:"tags,omitempty"`
}

// Store wraps a Schema v2 vault.lmdb environment with named sub-DBs, seeded UUIDv5
// namespaces, dynamic mapsize growth, and a Phase 2 RecordCodec seam.
type Store struct {
	dir                string
	readOnly           bool
	codec              codec.RecordCodec
	mapSize            int64
	maxMapSize         int64
	resizeThresholdPct int
	growthFactor       int
	env                *lmdb.Env
	dbis               map[string]lmdb.DBI
	mu                 sync.RWMutex
	closed             bool
}

// EstimateInitialMapSize calculates a page-aligned initial LMDB mapsize equal to
// multiplier (default 3) × expected storage footprint (raw SSH config bytes × B-tree,
// snapshot, initial baseline, and audit overhead), clamped to [minBytes, maxBytes].
func EstimateInitialMapSize(rawSSHBytes int64, multiplier int, minBytes, maxBytes int64) int64 {
	if multiplier < 1 {
		multiplier = 3
	}
	if minBytes <= 0 {
		minBytes = DefaultMapSize
	}
	if maxBytes < minBytes {
		maxBytes = DefaultMaxMapSize
	}
	if rawSSHBytes < 0 {
		rawSSHBytes = 0
	}
	// Expected working footprint for today's configs:
	// raw files (initial baseline) + AST/nodes + bindings + rendered snapshot + B-tree overhead (~8x raw) + 256 KiB base metadata.
	expectedFootprint := (rawSSHBytes * 8) + (256 << 10)
	est := expectedFootprint * int64(multiplier)
	if est < minBytes {
		est = minBytes
	}
	if est > maxBytes {
		est = maxBytes
	}
	return alignToPage(est)
}

// Open opens (or initializes, when ReadOnly is false) a Schema v2 vault.lmdb at dir.
func Open(dir string, opts Options) (*Store, error) {
	if opts.Codec == nil {
		opts.Codec = codec.PassthroughCodec{}
	}
	if opts.MapSize <= 0 {
		opts.MapSize = DefaultMapSize
	}
	if opts.MaxMapSize <= 0 {
		opts.MaxMapSize = DefaultMaxMapSize
	}
	if opts.MapSize > opts.MaxMapSize {
		opts.MaxMapSize = opts.MapSize
	}
	if opts.ResizeThresholdPct <= 0 {
		opts.ResizeThresholdPct = DefaultResizePct
	}
	if opts.GrowthFactor < 2 {
		opts.GrowthFactor = DefaultGrowthRatio
	}
	opts.MapSize = alignToPage(opts.MapSize)

	if opts.ReadOnly {
		if err := paths.VerifySecureDir(dir); err != nil {
			return nil, fmt.Errorf("verify lmdb dir: %w", err)
		}
	} else {
		if err := paths.EnsureSecureDir(dir); err != nil {
			return nil, fmt.Errorf("ensure lmdb dir: %w", err)
		}
	}

	env, err := lmdb.NewEnv()
	if err != nil {
		return nil, fmt.Errorf("lmdb new env: %w", err)
	}
	if err := env.SetMaxDBs(MaxNamedDBs); err != nil {
		_ = env.Close()
		return nil, fmt.Errorf("lmdb set max dbs: %w", err)
	}

	// Only set explicit mapsize when creating or enlarging; for existing DBs adopt the
	// larger of existing mapsize and requested mapsize so we never shrink.
	dataPath := filepath.Join(dir, "data.mdb")
	_, dataExistsErr := os.Stat(dataPath)
	isFresh := os.IsNotExist(dataExistsErr)
	if !opts.ReadOnly && isFresh {
		if err := env.SetMapSize(opts.MapSize); err != nil {
			_ = env.Close()
			return nil, fmt.Errorf("lmdb set map size: %w", err)
		}
	}

	var flags uint
	if opts.ReadOnly {
		flags = lmdb.Readonly
	}
	if err := env.Open(dir, flags, 0o600); err != nil {
		_ = env.Close()
		return nil, fmt.Errorf("lmdb open %s: %w", dir, err)
	}

	// If opening an existing DB for writes and requested MapSize > current MapSize, grow cleanly.
	info, _ := env.Info()
	currentMapSize := opts.MapSize
	if info != nil && info.MapSize > 0 {
		currentMapSize = info.MapSize
		if !opts.ReadOnly && !isFresh && opts.MapSize > currentMapSize {
			if serr := env.SetMapSize(opts.MapSize); serr == nil {
				currentMapSize = opts.MapSize
			}
		}
	}

	s := &Store{
		dir:                dir,
		readOnly:           opts.ReadOnly,
		codec:              opts.Codec,
		mapSize:            currentMapSize,
		maxMapSize:         opts.MaxMapSize,
		resizeThresholdPct: opts.ResizeThresholdPct,
		growthFactor:       opts.GrowthFactor,
		env:                env,
		dbis:               make(map[string]lmdb.DBI, len(AllSubDBs)),
	}

	if opts.ReadOnly {
		err = env.View(func(txn *lmdb.Txn) error {
			for _, name := range AllSubDBs {
				dbi, derr := txn.OpenDBI(name, 0)
				if derr != nil {
					if lmdb.IsNotFound(derr) {
						continue
					}
					return fmt.Errorf("open sub-db %s: %w", name, derr)
				}
				s.dbis[name] = dbi
			}
			// Enforce Schema v2 gate strictly (fail fast on legacy v1).
			if metaDBI, ok := s.dbis[DBMeta]; ok {
				if rawVer, gerr := txn.Get(metaDBI, []byte("schema_version")); gerr == nil {
					if err := checkSchemaVersion(string(rawVer)); err != nil {
						return err
					}
				}
			}
			return nil
		})
	} else {
		// First check existing schema version read-only so we NEVER mutate a legacy v1 vault.
		if !isFresh {
			if verr := env.View(func(txn *lmdb.Txn) error {
				metaDBI, derr := txn.OpenDBI(DBMeta, 0)
				if derr != nil {
					if lmdb.IsNotFound(derr) {
						return nil
					}
					return derr
				}
				if rawVer, gerr := txn.Get(metaDBI, []byte("schema_version")); gerr == nil {
					return checkSchemaVersion(string(rawVer))
				}
				return nil
			}); verr != nil {
				_ = env.Close()
				return nil, verr
			}
		}

		err = env.Update(func(txn *lmdb.Txn) error {
			for _, name := range AllSubDBs {
				dbi, derr := txn.OpenDBI(name, lmdb.Create)
				if derr != nil {
					return fmt.Errorf("create sub-db %s: %w", name, derr)
				}
				s.dbis[name] = dbi
			}
			metaDBI := s.dbis[DBMeta]
			if rawVer, gerr := txn.Get(metaDBI, []byte("schema_version")); lmdb.IsNotFound(gerr) {
				ver := strconv.Itoa(SchemaVersion)
				if perr := txn.Put(metaDBI, []byte("schema_version"), []byte(ver), 0); perr != nil {
					return perr
				}
			} else if gerr == nil {
				if cerr := checkSchemaVersion(string(rawVer)); cerr != nil {
					return cerr
				}
			} else {
				return gerr
			}

			// Ensure vault_root_uuid and per-sub-DB UUIDv5 namespace seeds exist.
			var rootUUID uuid.UUID
			if rawRoot, gerr := txn.Get(metaDBI, []byte("vault_root_uuid")); lmdb.IsNotFound(gerr) {
				rootUUID = uuid.New()
				if perr := txn.Put(metaDBI, []byte("vault_root_uuid"), []byte(rootUUID.String()), 0); perr != nil {
					return perr
				}
			} else if gerr == nil {
				parsed, perr := uuid.Parse(string(rawRoot))
				if perr != nil {
					return fmt.Errorf("invalid vault_root_uuid in _meta: %w", perr)
				}
				rootUUID = parsed
			} else {
				return gerr
			}

			for _, name := range AllSubDBs {
				seedKey := []byte("seed/" + name)
				if _, gerr := txn.Get(metaDBI, seedKey); lmdb.IsNotFound(gerr) {
					seed := idgen.DeriveSubDBSeed(rootUUID, name)
					if perr := txn.Put(metaDBI, seedKey, []byte(seed.String()), 0); perr != nil {
						return perr
					}
				}
			}

			// Seed default durable tool_config domains if not present yet.
			cfgDBI := s.dbis[DBToolConfig]
			defCfg := config.Defaults()
			defCfg.Storage.VaultMapSizeBytes = currentMapSize
			doms, merr := defCfg.MarshalDomains()
			if merr != nil {
				return merr
			}
			for domKey, domVal := range doms {
				if _, gerr := txn.Get(cfgDBI, []byte(domKey)); lmdb.IsNotFound(gerr) {
					stored, eerr := s.codec.Encode(DBToolConfig, []byte(domKey), domVal)
					if eerr != nil {
						return eerr
					}
					if perr := txn.Put(cfgDBI, []byte(domKey), stored, 0); perr != nil {
						return perr
					}
				}
			}
			return nil
		})
		if err == nil {
			for _, fname := range []string{"data.mdb", "lock.mdb"} {
				p := filepath.Join(dir, fname)
				if _, statErr := os.Lstat(p); statErr == nil {
					_ = os.Chmod(p, 0o600)
				}
			}
		}
	}

	if err != nil {
		_ = env.Close()
		return nil, err
	}

	// Load configured resize thresholds if present.
	if cfg, cerr := s.LoadAppConfig(); cerr == nil && cfg != nil {
		if cfg.Storage.MaxMapSizeBytes > 0 {
			s.maxMapSize = cfg.Storage.MaxMapSizeBytes
		}
		if cfg.Storage.ResizeThresholdPct >= 10 && cfg.Storage.ResizeThresholdPct <= 99 {
			s.resizeThresholdPct = cfg.Storage.ResizeThresholdPct
		}
		if cfg.Storage.GrowthFactor >= 2 {
			s.growthFactor = cfg.Storage.GrowthFactor
		}
	}

	return s, nil
}

func checkSchemaVersion(raw string) error {
	v, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid schema_version %q in _meta", raw)
	}
	if v < SchemaVersion {
		return fmt.Errorf("%w (found schema v%d)", ErrLegacySchema, v)
	}
	if v > SchemaVersion {
		return fmt.Errorf("vault schema v%d is newer than this binary supports (v%d)", v, SchemaVersion)
	}
	return nil
}

// Close closes the underlying LMDB environment.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	return s.env.Close()
}

// Dir returns the LMDB directory path.
func (s *Store) Dir() string { return s.dir }

// ReadOnly reports whether the Store was opened with MDB_RDONLY.
func (s *Store) ReadOnly() bool { return s.readOnly }

// MapSize returns the current virtual LMDB mapsize in bytes.
func (s *Store) MapSize() int64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.mapSize
}

// ReaderCheck clears stale slots from the LMDB reader lock table (e.g. after a crash).
func (s *Store) ReaderCheck() (int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return 0, errors.New("store closed")
	}
	return s.env.ReaderCheck()
}

// Stats returns live capacity and utilization metrics for this LMDB environment.
func (s *Store) Stats() (EnvStats, error) {
	var out EnvStats
	err := s.View(func(tx *ReadTx) error {
		info, ierr := s.env.Info()
		if ierr != nil {
			return ierr
		}
		stat, serr := s.env.Stat()
		if serr != nil {
			return serr
		}
		used := int64(info.LastPNO+1) * int64(stat.PSize)
		var pct float64
		if info.MapSize > 0 {
			pct = (float64(used) / float64(info.MapSize)) * 100.0
		}
		var onDisk int64
		if fi, ferr := os.Stat(filepath.Join(s.dir, "data.mdb")); ferr == nil {
			onDisk = fi.Size()
		}
		out = EnvStats{
			MapSize:        info.MapSize,
			PageSize:       uint64(stat.PSize),
			LastPNO:        info.LastPNO,
			UsedBytes:      used,
			OnDiskBytes:    onDisk,
			UtilizationPct: pct,
		}
		return nil
	})
	return out, err
}

// CompactTo writes a compacted copy (MDB_CP_COMPACT) of vault.lmdb into destDir.
func (s *Store) CompactTo(destDir string) error {
	if err := paths.EnsureSecureDir(destDir); err != nil {
		return err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return errors.New("store closed")
	}
	if err := s.env.CopyFlag(destDir, lmdb.CopyCompact); err != nil {
		return fmt.Errorf("lmdb compact copy to %s: %w", destDir, err)
	}
	for _, fname := range []string{"data.mdb", "lock.mdb"} {
		p := filepath.Join(destDir, fname)
		if _, statErr := os.Lstat(p); statErr == nil {
			_ = os.Chmod(p, 0o600)
		}
	}
	return nil
}

// CompactInPlace compacts the LMDB environment at dir via MDB_CP_COMPACT into a
// verified sibling directory and atomically swaps it into place. Caller must ensure
// no other handle to dir is open in this process (and hold writer.lock).
func CompactInPlace(dir string, recCodec codec.RecordCodec) (beforeBytes, afterBytes int64, err error) {
	if fi, serr := os.Stat(filepath.Join(dir, "data.mdb")); serr == nil {
		beforeBytes = fi.Size()
	}
	src, err := Open(dir, Options{ReadOnly: true, Codec: recCodec})
	if err != nil {
		return beforeBytes, 0, fmt.Errorf("open source for compact: %w", err)
	}
	origMapSize := src.MapSize()
	tmpDir := fmt.Sprintf("%s.compact-%d", dir, time.Now().UnixNano())
	backupDir := fmt.Sprintf("%s.pre-compact-%d", dir, time.Now().UnixNano())

	if cerr := src.CompactTo(tmpDir); cerr != nil {
		_ = src.Close()
		_ = os.RemoveAll(tmpDir)
		return beforeBytes, 0, cerr
	}
	_ = src.Close()

	// Verify compacted DB opens cleanly with Schema v2 and preserves mapsize.
	verify, verr := Open(tmpDir, Options{ReadOnly: false, Codec: recCodec, MapSize: origMapSize})
	if verr != nil {
		_ = os.RemoveAll(tmpDir)
		return beforeBytes, 0, fmt.Errorf("verify compacted db: %w", verr)
	}
	_ = verify.Close()

	if fi, serr := os.Stat(filepath.Join(tmpDir, "data.mdb")); serr == nil {
		afterBytes = fi.Size()
	}

	if rerr := os.Rename(dir, backupDir); rerr != nil {
		_ = os.RemoveAll(tmpDir)
		return beforeBytes, afterBytes, fmt.Errorf("stage old db dir: %w", rerr)
	}
	if rerr := os.Rename(tmpDir, dir); rerr != nil {
		// Roll back original dir immediately on failure.
		_ = os.Rename(backupDir, dir)
		_ = os.RemoveAll(tmpDir)
		return beforeBytes, afterBytes, fmt.Errorf("swap compacted db dir: %w", rerr)
	}
	_ = os.RemoveAll(backupDir)
	return beforeBytes, afterBytes, nil
}

// SubDBSeed returns the persisted UUIDv5 namespace seed for subDB.
func (s *Store) SubDBSeed(subDB string) (uuid.UUID, error) {
	var id uuid.UUID
	err := s.View(func(tx *ReadTx) error {
		var gerr error
		id, gerr = tx.SubDBSeed(subDB)
		return gerr
	})
	return id, err
}

// LoadAppConfig loads the full structured AppConfig from vault.lmdb/tool_config.
func (s *Store) LoadAppConfig() (*config.AppConfig, error) {
	var cfg *config.AppConfig
	err := s.View(func(tx *ReadTx) error {
		var lerr error
		cfg, lerr = tx.LoadAppConfig()
		return lerr
	})
	return cfg, err
}

// ReadTx provides read-only access inside a single LMDB snapshot transaction.
type ReadTx struct {
	s   *Store
	txn *lmdb.Txn
}

// WriteTx provides read/write access inside a single atomic LMDB write transaction.
type WriteTx struct {
	ReadTx
}

// View runs fn inside a read-only LMDB transaction, transparently recovering from
// MDB_MAP_RESIZED by adopting the new mapsize via SetMapSize(0) and retrying.
func (s *Store) View(fn func(tx *ReadTx) error) error {
	for attempt := 0; attempt < 3; attempt++ {
		s.mu.RLock()
		if s.closed {
			s.mu.RUnlock()
			return errors.New("store closed")
		}
		err := s.env.View(func(txn *lmdb.Txn) error {
			txn.RawRead = true
			return fn(&ReadTx{s: s, txn: txn})
		})
		s.mu.RUnlock()

		if err == nil || !lmdb.IsErrno(err, lmdb.MapResized) {
			return err
		}
		s.mu.Lock()
		if !s.closed {
			_ = s.env.SetMapSize(0)
			if info, ierr := s.env.Info(); ierr == nil && info.MapSize > 0 {
				s.mapSize = info.MapSize
			}
		}
		s.mu.Unlock()
	}
	return errors.New("lmdb view failed after MDB_MAP_RESIZED retries")
}

// Update runs fn inside an atomic LMDB write transaction. If MDB_MAP_FULL is hit
// (or post-commit utilization crosses ResizeThresholdPct), it automatically expands
// mapsize via SetMapSize and retries cleanly.
func (s *Store) Update(fn func(tx *WriteTx) error) error {
	if s.readOnly {
		return ErrReadOnly
	}

	var grewTo int64
	for attempt := 0; attempt < 5; attempt++ {
		s.mu.RLock()
		if s.closed {
			s.mu.RUnlock()
			return errors.New("store closed")
		}
		err := s.env.Update(func(txn *lmdb.Txn) error {
			txn.RawRead = true
			return fn(&WriteTx{ReadTx: ReadTx{s: s, txn: txn}})
		})
		s.mu.RUnlock()

		if err == nil {
			// Check proactive resize threshold after successful commit.
			if newSize, ok := s.maybeProactiveGrow(); ok {
				grewTo = newSize
			}
			if grewTo > 0 {
				_ = s.persistStorageMapSize(grewTo)
			}
			return nil
		}

		if !lmdb.IsErrno(err, lmdb.MapFull) && !lmdb.IsErrno(err, lmdb.MapResized) {
			return err
		}

		newSize, gerr := s.growMapSize(lmdb.IsErrno(err, lmdb.MapResized))
		if gerr != nil {
			return fmt.Errorf("%w (original error: %v)", gerr, err)
		}
		grewTo = newSize
	}
	return errors.New("lmdb update failed after auto-grow retries")
}

func (s *Store) maybeProactiveGrow() (int64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.readOnly {
		return 0, false
	}
	info, err := s.env.Info()
	if err != nil || info.MapSize <= 0 {
		return 0, false
	}
	stat, err := s.env.Stat()
	if err != nil {
		return 0, false
	}
	used := int64(info.LastPNO+1) * int64(stat.PSize)
	pct := (float64(used) / float64(info.MapSize)) * 100.0
	if pct < float64(s.resizeThresholdPct) {
		return 0, false
	}
	nextSize := alignToPage(info.MapSize * int64(s.growthFactor))
	if nextSize > s.maxMapSize {
		nextSize = alignToPage(s.maxMapSize)
	}
	if nextSize <= info.MapSize {
		return 0, false
	}
	if err := s.env.SetMapSize(nextSize); err != nil {
		return 0, false
	}
	s.mapSize = nextSize
	return nextSize, true
}

func (s *Store) growMapSize(adoptOnly bool) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, errors.New("store closed")
	}
	if adoptOnly {
		if err := s.env.SetMapSize(0); err != nil {
			return 0, err
		}
		if info, err := s.env.Info(); err == nil && info.MapSize > 0 {
			s.mapSize = info.MapSize
		}
		return s.mapSize, nil
	}
	nextSize := alignToPage(s.mapSize * int64(s.growthFactor))
	if nextSize > s.maxMapSize {
		nextSize = alignToPage(s.maxMapSize)
	}
	if nextSize <= s.mapSize {
		return 0, fmt.Errorf("vault.lmdb reached configured max mapsize (%d bytes)", s.maxMapSize)
	}
	if err := s.env.SetMapSize(nextSize); err != nil {
		return 0, fmt.Errorf("grow vault.lmdb mapsize to %d: %w", nextSize, err)
	}
	s.mapSize = nextSize
	return nextSize, nil
}

func (s *Store) persistStorageMapSize(newSize int64) error {
	s.mu.RLock()
	if s.closed || s.readOnly {
		s.mu.RUnlock()
		return nil
	}
	err := s.env.Update(func(txn *lmdb.Txn) error {
		txn.RawRead = true
		rtx := &ReadTx{s: s, txn: txn}
		cfg, err := rtx.LoadAppConfig()
		if err != nil {
			cfg = config.Defaults()
		}
		cfg.Storage.VaultMapSizeBytes = newSize
		doms, err := cfg.MarshalDomains()
		if err != nil {
			return err
		}
		raw := doms[config.DomainStorage]
		wtx := &WriteTx{ReadTx: *rtx}
		return wtx.Put(DBToolConfig, []byte(config.DomainStorage), raw)
	})
	s.mu.RUnlock()
	return err
}

func (tx *ReadTx) dbi(subDB string) (lmdb.DBI, error) {
	dbi, ok := tx.s.dbis[subDB]
	if !ok {
		return 0, fmt.Errorf("unknown sub-db %q", subDB)
	}
	return dbi, nil
}

// SubDBSeed returns the persisted UUIDv5 namespace seed for subDB within this transaction.
func (tx *ReadTx) SubDBSeed(subDB string) (uuid.UUID, error) {
	raw, err := tx.Get(DBMeta, []byte("seed/"+subDB))
	if err != nil {
		return uuid.Nil, fmt.Errorf("read seed/%s: %w", subDB, err)
	}
	u, err := uuid.Parse(string(raw))
	if err != nil {
		return uuid.Nil, fmt.Errorf("parse seed/%s: %w", subDB, err)
	}
	return u, nil
}

// LoadAppConfig reads all structured logical domains from tool_config onto Defaults().
func (tx *ReadTx) LoadAppConfig() (*config.AppConfig, error) {
	cfg := config.Defaults()
	kvs, err := tx.ListPrefix(DBToolConfig, []byte("domain/"))
	if err != nil {
		if strings.Contains(err.Error(), "unknown sub-db") {
			return cfg, nil
		}
		return nil, err
	}
	for _, kv := range kvs {
		if uerr := cfg.UnmarshalDomain(string(kv.Key), kv.Value); uerr != nil {
			return nil, fmt.Errorf("unmarshal tool_config %s: %w", string(kv.Key), uerr)
		}
	}
	return cfg, nil
}

// Get reads and decodes a value from subDB via the configured RecordCodec.
func (tx *ReadTx) Get(subDB string, key []byte) ([]byte, error) {
	dbi, err := tx.dbi(subDB)
	if err != nil {
		return nil, err
	}
	raw, err := tx.txn.Get(dbi, key)
	if err != nil {
		if lmdb.IsNotFound(err) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if subDB == DBMeta || subDB == DBGraphSkeleton {
		out := make([]byte, len(raw))
		copy(out, raw)
		return out, nil
	}
	return tx.s.codec.Decode(subDB, key, raw)
}

// ListPrefix returns all keys in subDB starting with prefix (or all keys when prefix is empty).
func (tx *ReadTx) ListPrefix(subDB string, prefix []byte) ([]KV, error) {
	dbi, err := tx.dbi(subDB)
	if err != nil {
		return nil, err
	}
	cur, err := tx.txn.OpenCursor(dbi)
	if err != nil {
		return nil, err
	}
	defer cur.Close()

	var (
		k, v []byte
		gerr error
	)
	if len(prefix) > 0 {
		k, v, gerr = cur.Get(prefix, nil, lmdb.SetRange)
	} else {
		k, v, gerr = cur.Get(nil, nil, lmdb.First)
	}

	var out []KV
	for gerr == nil {
		if len(prefix) > 0 && !bytes.HasPrefix(k, prefix) {
			break
		}
		keyCopy := make([]byte, len(k))
		copy(keyCopy, k)
		var valCopy []byte
		if subDB == DBMeta || subDB == DBGraphSkeleton {
			valCopy = make([]byte, len(v))
			copy(valCopy, v)
		} else {
			valCopy, err = tx.s.codec.Decode(subDB, keyCopy, v)
			if err != nil {
				return nil, fmt.Errorf("decode %s/%x: %w", subDB, keyCopy, err)
			}
		}
		out = append(out, KV{Key: keyCopy, Value: valCopy})
		k, v, gerr = cur.Get(nil, nil, lmdb.Next)
	}
	if gerr != nil && !lmdb.IsNotFound(gerr) {
		return nil, gerr
	}
	return out, nil
}

// Put encodes and stores a value in subDB via the configured RecordCodec.
func (tx *WriteTx) Put(subDB string, key, val []byte) error {
	dbi, err := tx.dbi(subDB)
	if err != nil {
		return err
	}
	stored := val
	if subDB != DBMeta && subDB != DBGraphSkeleton {
		stored, err = tx.s.codec.Encode(subDB, key, val)
		if err != nil {
			return fmt.Errorf("encode %s: %w", subDB, err)
		}
	}
	return tx.txn.Put(dbi, key, stored, 0)
}

// Delete removes a key from subDB (no-op if not found).
func (tx *WriteTx) Delete(subDB string, key []byte) error {
	dbi, err := tx.dbi(subDB)
	if err != nil {
		return err
	}
	err = tx.txn.Del(dbi, key, nil)
	if err != nil && lmdb.IsNotFound(err) {
		return nil
	}
	return err
}

// AppendAudit records a chronologically-sorted UUIDv7 audit event inside the current
// write transaction and enforces configured FIFO retention bounds (CR-012) so audit_log
// can never grow unbounded.
func (tx *WriteTx) AppendAudit(action, detail string, meta map[string]any) error {
	id, err := idgen.NewTemporalID()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	entry := AuditEntry{
		ID:        id,
		Timestamp: now.Format(time.RFC3339Nano),
		Action:    action,
		Detail:    detail,
		Meta:      meta,
	}
	payload, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	if err := tx.Put(DBAuditLog, []byte(id), payload); err != nil {
		return err
	}

	cfg, cerr := tx.LoadAppConfig()
	if cerr != nil || cfg == nil {
		cfg = config.Defaults()
	}
	maxAge, aerr := config.ParseDuration(cfg.Audit.MaxAge)
	if aerr != nil {
		maxAge = 90 * 24 * time.Hour
	}
	_, _ = tx.PruneAuditLog(cfg.Audit.MaxEntries, maxAge, cfg.Audit.MaxBytes, now)
	return nil
}

// PruneAuditLog removes oldest UUIDv7 audit_log entries FIFO inside the current write
// transaction until entry count <= maxEntries, total bytes <= maxBytes, and age <= maxAge.
func (tx *WriteTx) PruneAuditLog(maxEntries int, maxAge time.Duration, maxBytes int64, now time.Time) (int, error) {
	kvs, err := tx.ListPrefix(DBAuditLog, nil)
	if err != nil {
		return 0, err
	}
	if len(kvs) == 0 {
		return 0, nil
	}

	totalBytes := int64(0)
	for _, kv := range kvs {
		totalBytes += int64(len(kv.Key) + len(kv.Value))
	}

	pruned := 0
	remaining := len(kvs)
	for _, kv := range kvs {
		// Always retain at least the newest single entry so the current write is preserved.
		if remaining <= 1 {
			break
		}
		expired := false
		if maxAge > 0 {
			var e AuditEntry
			if json.Unmarshal(kv.Value, &e) == nil && e.Timestamp != "" {
				if ts, perr := time.Parse(time.RFC3339Nano, e.Timestamp); perr == nil {
					if now.Sub(ts) > maxAge {
						expired = true
					}
				}
			}
		}
		overCount := maxEntries > 0 && remaining > maxEntries
		overBytes := maxBytes > 0 && totalBytes > maxBytes
		if !expired && !overCount && !overBytes {
			// Because UUIDv7 keys are sorted oldest-first, once count/bytes are within bounds
			// and the current oldest entry isn't expired, all newer entries are also valid.
			break
		}
		if derr := tx.Delete(DBAuditLog, kv.Key); derr != nil {
			return pruned, derr
		}
		totalBytes -= int64(len(kv.Key) + len(kv.Value))
		remaining--
		pruned++
	}
	return pruned, nil
}

// Convenience top-level helpers.

func (s *Store) Get(subDB string, key []byte) ([]byte, error) {
	var val []byte
	err := s.View(func(tx *ReadTx) error {
		var gerr error
		val, gerr = tx.Get(subDB, key)
		return gerr
	})
	return val, err
}

func (s *Store) Put(subDB string, key, val []byte) error {
	return s.Update(func(tx *WriteTx) error {
		return tx.Put(subDB, key, val)
	})
}

func (s *Store) Delete(subDB string, key []byte) error {
	return s.Update(func(tx *WriteTx) error {
		return tx.Delete(subDB, key)
	})
}

func (s *Store) ListPrefix(subDB string, prefix []byte) ([]KV, error) {
	var out []KV
	err := s.View(func(tx *ReadTx) error {
		var lerr error
		out, lerr = tx.ListPrefix(subDB, prefix)
		return lerr
	})
	return out, err
}

func alignToPage(size int64) int64 {
	ps := int64(os.Getpagesize())
	if ps <= 0 {
		ps = 4096
	}
	if size <= 0 {
		return ps
	}
	rem := size % ps
	if rem == 0 {
		return size
	}
	return size + (ps - rem)
}
