package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// xorCodec verifies that the Phase 2 RecordCodec seam intercepts every non-_meta sub-DB.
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

	if err := s.Put(DBConfigNodes, []byte("node/001"), []byte(`{"host":"prod"}`)); err != nil {
		t.Fatalf("Put config_nodes: %v", err)
	}
	if err := s.Put(DBMeta, []byte("writer"), []byte(`{"state":"NO_WRITER"}`)); err != nil {
		t.Fatalf("Put _meta: %v", err)
	}
	// Close before re-opening in the same OS process (LMDB forbids two handles in one PID).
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

	// Writes on read-only handle must fail with ErrReadOnly.
	if err := ro.Put(DBTags, []byte("t1"), []byte("v1")); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("expected ErrReadOnly, got %v", err)
	}
	_ = ro.Close()

	// Reading with a passthrough codec must NOT see plaintext in config_nodes,
	// confirming RecordCodec actually encoded on disk, while _meta remains raw.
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
	rawMeta, err := rawRO.Get(DBMeta, []byte("writer"))
	if err != nil || string(rawMeta) != `{"state":"NO_WRITER"}` {
		t.Fatalf("expected raw _meta value, got %q err=%v", rawMeta, err)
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
