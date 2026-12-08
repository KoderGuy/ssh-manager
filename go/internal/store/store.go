package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/PowerDNS/lmdb-go/lmdb"
	"github.com/ssh-manager/ssh-manager/internal/codec"
	"github.com/ssh-manager/ssh-manager/internal/paths"
)

// Named LMDB sub-databases.
const (
	DBMeta            = "_meta"
	DBConfigNodes     = "config_nodes"
	DBConfigSnapshots = "config_snapshots"
	DBIdentities      = "identities"
	DBHostBindings    = "host_bindings"
	DBTags            = "tags"
	DBAuditLog        = "audit_log"
)

// AllSubDBs lists every named sub-database created during initialization.
var AllSubDBs = []string{
	DBMeta,
	DBConfigNodes,
	DBConfigSnapshots,
	DBIdentities,
	DBHostBindings,
	DBTags,
	DBAuditLog,
}

const (
	SchemaVersion  = 1
	DefaultMapSize = 128 << 20 // 128 MiB sparse file
	MaxNamedDBs    = 16
)

// ErrNotFound is returned when a requested LMDB key does not exist.
var ErrNotFound = errors.New("key not found")

// ErrReadOnly is returned when a write is attempted on a read-only Store handle.
var ErrReadOnly = errors.New("store opened read-only")

// Options configures opening an LMDB Store.
type Options struct {
	ReadOnly bool
	Codec    codec.RecordCodec
	MapSize  int64
}

// KV is a decoded key-value pair returned from prefix scans.
type KV struct {
	Key   []byte
	Value []byte
}

// AuditEntry is appended to audit_log on significant state transitions.
type AuditEntry struct {
	Timestamp string         `json:"timestamp"`
	Action    string         `json:"action"`
	Detail    string         `json:"detail,omitempty"`
	Meta      map[string]any `json:"meta,omitempty"`
}

// Store wraps an LMDB environment with named sub-DBs and a Phase 2 RecordCodec seam.
type Store struct {
	dir      string
	readOnly bool
	codec    codec.RecordCodec
	env      *lmdb.Env
	dbis     map[string]lmdb.DBI
	mu       sync.RWMutex
	closed   bool
}

// Open opens (or initializes, when ReadOnly is false) an LMDB environment at dir.
func Open(dir string, opts Options) (*Store, error) {
	if opts.Codec == nil {
		opts.Codec = codec.PassthroughCodec{}
	}
	if opts.MapSize <= 0 {
		opts.MapSize = DefaultMapSize
	}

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
	if err := env.SetMapSize(opts.MapSize); err != nil {
		_ = env.Close()
		return nil, fmt.Errorf("lmdb set map size: %w", err)
	}

	var flags uint
	if opts.ReadOnly {
		flags = lmdb.Readonly
	}
	if err := env.Open(dir, flags, 0o600); err != nil {
		_ = env.Close()
		return nil, fmt.Errorf("lmdb open %s: %w", dir, err)
	}

	s := &Store{
		dir:      dir,
		readOnly: opts.ReadOnly,
		codec:    opts.Codec,
		env:      env,
		dbis:     make(map[string]lmdb.DBI, len(AllSubDBs)),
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
			return nil
		})
	} else {
		err = env.Update(func(txn *lmdb.Txn) error {
			for _, name := range AllSubDBs {
				dbi, derr := txn.OpenDBI(name, lmdb.Create)
				if derr != nil {
					return fmt.Errorf("create sub-db %s: %w", name, derr)
				}
				s.dbis[name] = dbi
			}
			// Record schema version if not yet present.
			metaDBI := s.dbis[DBMeta]
			if _, gerr := txn.Get(metaDBI, []byte("schema_version")); lmdb.IsNotFound(gerr) {
				ver := fmt.Sprintf("%d", SchemaVersion)
				if perr := txn.Put(metaDBI, []byte("schema_version"), []byte(ver), 0); perr != nil {
					return perr
				}
			}
			return nil
		})
		if err == nil {
			// Enforce 0600 on data.mdb and lock.mdb.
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
	return s, nil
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

// ReaderCheck clears stale slots from the LMDB reader lock table (e.g. after a crash).
func (s *Store) ReaderCheck() (int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return 0, errors.New("store closed")
	}
	return s.env.ReaderCheck()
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

// View runs fn inside a read-only LMDB transaction.
func (s *Store) View(fn func(tx *ReadTx) error) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return errors.New("store closed")
	}
	return s.env.View(func(txn *lmdb.Txn) error {
		txn.RawRead = true
		return fn(&ReadTx{s: s, txn: txn})
	})
}

// Update runs fn inside an atomic LMDB write transaction.
func (s *Store) Update(fn func(tx *WriteTx) error) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return errors.New("store closed")
	}
	if s.readOnly {
		return ErrReadOnly
	}
	return s.env.Update(func(txn *lmdb.Txn) error {
		txn.RawRead = true
		return fn(&WriteTx{ReadTx: ReadTx{s: s, txn: txn}})
	})
}

func (tx *ReadTx) dbi(subDB string) (lmdb.DBI, error) {
	dbi, ok := tx.s.dbis[subDB]
	if !ok {
		return 0, fmt.Errorf("unknown sub-db %q", subDB)
	}
	return dbi, nil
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
	if subDB == DBMeta {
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
		if subDB == DBMeta {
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
	if subDB != DBMeta {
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

// AppendAudit records an audit event inside the current write transaction.
func (tx *WriteTx) AppendAudit(action, detail string, meta map[string]any) error {
	now := time.Now().UTC()
	key := []byte(fmt.Sprintf("%020d-%s", now.UnixNano(), action))
	entry := AuditEntry{
		Timestamp: now.Format(time.RFC3339Nano),
		Action:    action,
		Detail:    detail,
		Meta:      meta,
	}
	payload, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	return tx.Put(DBAuditLog, key, payload)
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
