package statekv

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"github.com/PowerDNS/lmdb-go/lmdb"
	"github.com/ssh-manager/ssh-manager/internal/paths"
)

// Flat scalar key names stored in ~/.ssh/ssh-manager/state.lmdb.
// All values are compact, flat scalars (timestamps, ints, bools, UUIDs, base64)
// so high-churn state transitions update cleanly without blob churn or risk to vault.lmdb.
const (
	KeyWriterState            = "writer.state"
	KeyWriterOwnerID          = "writer.owner_id"
	KeyWriterPID              = "writer.pid"
	KeyWriterStartedAt        = "writer.started_at"
	KeyWriterKeychainItem     = "writer.keychain_item"
	KeyWriterEncryptedPayload = "writer.encrypted_payload_b64"
	KeyWriterHeartbeat        = "writer.heartbeat"

	KeyConfigDirtyAt             = "config.dirty_at"
	KeyConfigDirtyHasCredChanges = "config.dirty_has_cred_changes"
	KeyConfigDirtyAffectedIDs    = "config.dirty_affected_ids"
	KeyConfigDirtyLastCheckedAt  = "config.dirty_last_checked_at"
	KeyConfigLastRenderedAt      = "config.last_rendered_at"

	KeyStagingPendingCount = "staging.pending_count"
	KeyStagingErrorCount   = "staging.error_count"

	KeyStorageVaultMapSize   = "storage.vault_mapsize_bytes"
	KeyStorageVaultUsedBytes = "storage.vault_used_bytes"
	KeyStorageVaultUtilPct   = "storage.vault_utilization_pct"
	KeyStorageStateMapSize   = "storage.state_mapsize_bytes"
	KeyStorageStateUsedBytes = "storage.state_used_bytes"
)

const (
	DefaultMapSize = 2 << 20  // 2 MiB sparse/demand-grown flat KV ceiling
	DefaultMaxSize = 64 << 20 // 64 MiB safety cap
)

var (
	// ErrNotFound is returned when a flat state key does not exist.
	ErrNotFound = errors.New("state key not found")
	// ErrReadOnly is returned when writing to a read-only StateDB.
	ErrReadOnly = errors.New("state db opened read-only")
)

// Options configures opening state.lmdb.
type Options struct {
	ReadOnly   bool
	MapSize    int64
	MaxMapSize int64
}

// Entry is a single flat key-value pair in state.lmdb.
type Entry struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// Stats reports physical and virtual sizing telemetry for state.lmdb.
type Stats struct {
	MapSize        int64   `json:"mapsize_bytes"`
	PageSize       uint64  `json:"page_size"`
	UsedBytes      int64   `json:"used_bytes"`
	OnDiskBytes    int64   `json:"on_disk_bytes"`
	UtilizationPct float64 `json:"utilization_pct"`
	Entries        uint64  `json:"entries"`
}

// StateDB wraps the dedicated flat key-value runtime state LMDB environment.
type StateDB struct {
	dir        string
	readOnly   bool
	mapSize    int64
	maxMapSize int64
	env        *lmdb.Env
	dbi        lmdb.DBI
	mu         sync.RWMutex
	closed     bool
}

// Open opens (or initializes when ReadOnly is false) state.lmdb at dir.
func Open(dir string, opts Options) (*StateDB, error) {
	if opts.MapSize <= 0 {
		opts.MapSize = DefaultMapSize
	}
	if opts.MaxMapSize <= 0 {
		opts.MaxMapSize = DefaultMaxSize
	}
	if opts.MapSize > opts.MaxMapSize {
		opts.MaxMapSize = opts.MapSize
	}
	opts.MapSize = alignToPage(opts.MapSize)

	if opts.ReadOnly {
		if err := paths.VerifySecureDir(dir); err != nil {
			return nil, fmt.Errorf("verify state.lmdb dir: %w", err)
		}
	} else {
		if err := paths.EnsureSecureDir(dir); err != nil {
			return nil, fmt.Errorf("ensure state.lmdb dir: %w", err)
		}
	}

	env, err := lmdb.NewEnv()
	if err != nil {
		return nil, fmt.Errorf("state.lmdb new env: %w", err)
	}
	if err := env.SetMaxDBs(2); err != nil {
		_ = env.Close()
		return nil, err
	}
	if !opts.ReadOnly {
		if err := env.SetMapSize(opts.MapSize); err != nil {
			_ = env.Close()
			return nil, err
		}
	}

	var flags uint
	if opts.ReadOnly {
		flags = lmdb.Readonly
	}
	if err := env.Open(dir, flags, 0o600); err != nil {
		_ = env.Close()
		return nil, fmt.Errorf("open state.lmdb %s: %w", dir, err)
	}

	var dbi lmdb.DBI
	if opts.ReadOnly {
		err = env.View(func(txn *lmdb.Txn) error {
			var derr error
			dbi, derr = txn.OpenRoot(0)
			return derr
		})
	} else {
		err = env.Update(func(txn *lmdb.Txn) error {
			var derr error
			dbi, derr = txn.OpenRoot(0)
			return derr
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

	info, _ := env.Info()
	actualMapSize := opts.MapSize
	if info != nil && info.MapSize > 0 {
		actualMapSize = info.MapSize
	}

	return &StateDB{
		dir:        dir,
		readOnly:   opts.ReadOnly,
		mapSize:    actualMapSize,
		maxMapSize: opts.MaxMapSize,
		env:        env,
		dbi:        dbi,
	}, nil
}

// Close closes the underlying LMDB environment.
func (s *StateDB) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	return s.env.Close()
}

// ReaderCheck clears stale slots from state.lmdb's reader lock table.
func (s *StateDB) ReaderCheck() (int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return 0, errors.New("state db closed")
	}
	return s.env.ReaderCheck()
}

// Get retrieves a flat scalar value by key (recovering transparently from MDB_MAP_RESIZED).
func (s *StateDB) Get(key string) (string, error) {
	var out string
	err := s.viewWithRetry(func(txn *lmdb.Txn) error {
		raw, gerr := txn.Get(s.dbi, []byte(key))
		if gerr != nil {
			if lmdb.IsNotFound(gerr) {
				return ErrNotFound
			}
			return gerr
		}
		out = string(raw)
		return nil
	})
	return out, err
}

// GetAll returns all flat key-value pairs sorted by key.
func (s *StateDB) GetAll() ([]Entry, error) {
	var entries []Entry
	err := s.viewWithRetry(func(txn *lmdb.Txn) error {
		entries = nil
		cur, cerr := txn.OpenCursor(s.dbi)
		if cerr != nil {
			return cerr
		}
		defer cur.Close()
		k, v, gerr := cur.Get(nil, nil, lmdb.First)
		for gerr == nil {
			entries = append(entries, Entry{Key: string(k), Value: string(v)})
			k, v, gerr = cur.Get(nil, nil, lmdb.Next)
		}
		if gerr != nil && !lmdb.IsNotFound(gerr) {
			return gerr
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Key < entries[j].Key })
	return entries, nil
}

// Set atomically sets a single flat scalar key.
func (s *StateDB) Set(key, value string) error {
	return s.SetMany(map[string]string{key: value}, nil)
}

// Delete removes a single key (no-op if missing).
func (s *StateDB) Delete(key string) error {
	return s.SetMany(nil, []string{key})
}

// SetMany atomically applies puts and deletes inside a single LMDB write transaction,
// auto-growing mapsize cleanly if MDB_MAP_FULL is encountered.
func (s *StateDB) SetMany(puts map[string]string, deletes []string) error {
	if s.readOnly {
		return ErrReadOnly
	}
	return s.updateWithAutoGrow(func(txn *lmdb.Txn) error {
		for _, k := range deletes {
			if derr := txn.Del(s.dbi, []byte(k), nil); derr != nil && !lmdb.IsNotFound(derr) {
				return derr
			}
		}
		for k, v := range puts {
			if perr := txn.Put(s.dbi, []byte(k), []byte(v), 0); perr != nil {
				return perr
			}
		}
		return nil
	})
}

// Stats returns live sizing & utilization telemetry for state.lmdb.
func (s *StateDB) Stats() (Stats, error) {
	var st Stats
	err := s.viewWithRetry(func(txn *lmdb.Txn) error {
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
		st = Stats{
			MapSize:        info.MapSize,
			PageSize:       uint64(stat.PSize),
			UsedBytes:      used,
			OnDiskBytes:    onDisk,
			UtilizationPct: pct,
			Entries:        stat.Entries,
		}
		return nil
	})
	return st, err
}

func (s *StateDB) viewWithRetry(fn func(txn *lmdb.Txn) error) error {
	for attempt := 0; attempt < 3; attempt++ {
		s.mu.RLock()
		if s.closed {
			s.mu.RUnlock()
			return errors.New("state db closed")
		}
		err := s.env.View(func(txn *lmdb.Txn) error {
			txn.RawRead = true
			return fn(txn)
		})
		s.mu.RUnlock()

		if err == nil || !lmdb.IsErrno(err, lmdb.MapResized) {
			return err
		}
		// Adopt resized environment mapsize and retry cleanly.
		s.mu.Lock()
		if !s.closed {
			_ = s.env.SetMapSize(0)
			if info, ierr := s.env.Info(); ierr == nil && info.MapSize > 0 {
				s.mapSize = info.MapSize
			}
		}
		s.mu.Unlock()
	}
	return errors.New("state.lmdb view failed after map resize retries")
}

func (s *StateDB) updateWithAutoGrow(fn func(txn *lmdb.Txn) error) error {
	for attempt := 0; attempt < 4; attempt++ {
		s.mu.RLock()
		if s.closed {
			s.mu.RUnlock()
			return errors.New("state db closed")
		}
		err := s.env.Update(func(txn *lmdb.Txn) error {
			txn.RawRead = true
			return fn(txn)
		})
		s.mu.RUnlock()

		if err == nil {
			return nil
		}
		if !lmdb.IsErrno(err, lmdb.MapFull) && !lmdb.IsErrno(err, lmdb.MapResized) {
			return err
		}

		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return errors.New("state db closed")
		}
		if lmdb.IsErrno(err, lmdb.MapResized) {
			_ = s.env.SetMapSize(0)
			if info, ierr := s.env.Info(); ierr == nil && info.MapSize > 0 {
				s.mapSize = info.MapSize
			}
			s.mu.Unlock()
			continue
		}
		nextSize := alignToPage(s.mapSize * 2)
		if nextSize > s.maxMapSize {
			nextSize = alignToPage(s.maxMapSize)
		}
		if nextSize <= s.mapSize {
			s.mu.Unlock()
			return fmt.Errorf("state.lmdb reached max mapsize (%d bytes): %w", s.maxMapSize, err)
		}
		if serr := s.env.SetMapSize(nextSize); serr != nil {
			s.mu.Unlock()
			return fmt.Errorf("grow state.lmdb mapsize to %d: %w", nextSize, serr)
		}
		s.mapSize = nextSize
		s.mu.Unlock()
	}
	return errors.New("state.lmdb update failed after auto-grow retries")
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
