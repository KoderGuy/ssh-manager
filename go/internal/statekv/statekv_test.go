package statekv

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFlatKVOperationsAndRebuildSafety(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state.lmdb")

	db, err := Open(dir, Options{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := db.SetMany(map[string]string{
		KeyWriterState:        "HAS_WRITER",
		KeyWriterPID:          "12345",
		KeyConfigDirtyAt:      "2026-12-09T03:00:00Z",
		KeyStagingPendingCount: "2",
	}, nil); err != nil {
		t.Fatalf("SetMany: %v", err)
	}

	got, err := db.Get(KeyWriterState)
	if err != nil || got != "HAS_WRITER" {
		t.Fatalf("Get(writer.state) = %q, %v", got, err)
	}
	if _, err := db.Get("missing.key"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	entries, err := db.GetAll()
	if err != nil || len(entries) != 4 {
		t.Fatalf("GetAll = %d entries, err=%v", len(entries), err)
	}
	if err := db.Delete(KeyConfigDirtyAt); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := db.Get(KeyConfigDirtyAt); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}

	st, err := db.Stats()
	if err != nil || st.MapSize <= 0 || st.UsedBytes <= 0 {
		t.Fatalf("unexpected stats: %+v, err=%v", st, err)
	}
	_ = db.Close()

	// Wipe state.lmdb completely and confirm clean rebuild.
	if err := os.RemoveAll(dir); err != nil {
		t.Fatalf("RemoveAll: %v", err)
	}
	rebuilt, err := Open(dir, Options{})
	if err != nil {
		t.Fatalf("Open after wipe: %v", err)
	}
	defer rebuilt.Close()
	if err := rebuilt.Set(KeyWriterState, "NO_WRITER"); err != nil {
		t.Fatalf("Set after rebuild: %v", err)
	}
}

func TestAutoGrowOnTinyMapSize(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state-grow.lmdb")
	// Start tiny (64 KiB) and write enough flat KV entries to force MDB_MAP_FULL auto-grow.
	db, err := Open(dir, Options{MapSize: 64 << 10, MaxMapSize: 4 << 20})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer db.Close()

	payload := strings.Repeat("x", 1024)
	for i := 0; i < 120; i++ {
		if err := db.Set("k."+string(rune('a'+(i%26)))+"."+strings.Repeat("0", i%5)+string(rune('0'+(i/26))), payload); err != nil {
			t.Fatalf("Set %d failed: %v", i, err)
		}
	}
	st, err := db.Stats()
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if st.MapSize <= 64<<10 {
		t.Fatalf("expected state.lmdb mapsize to auto-grow above 64 KiB, got %d", st.MapSize)
	}
}
