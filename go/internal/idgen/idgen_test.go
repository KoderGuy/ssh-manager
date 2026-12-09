package idgen

import (
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestSeededUUIDv5AndNeverRecycled(t *testing.T) {
	root := uuid.New()
	seedNodes := DeriveSubDBSeed(root, "config_nodes")
	seedIdent := DeriveSubDBSeed(root, "identities")
	if seedNodes == seedIdent {
		t.Fatal("distinct sub-DBs must have distinct namespace seeds")
	}
	if !IsUUIDv5(seedNodes.String()) {
		t.Fatalf("seed should be UUIDv5, got %s", seedNodes)
	}

	id1 := NewObjectID(seedNodes, "host:web-01", nil, nil)
	if !IsUUIDv5(id1) {
		t.Fatalf("expected UUIDv5, got %s", id1)
	}

	// Retired ID must never be recycled for the same canonical input.
	retired := map[string]bool{id1: true}
	id2 := NewObjectID(seedNodes, "host:web-01", nil, retired)
	if !IsUUIDv5(id2) || id2 == id1 {
		t.Fatalf("expected fresh non-recycled UUIDv5, got id1=%s id2=%s", id1, id2)
	}
}

func TestUUIDv7ChronologicalOrder(t *testing.T) {
	var prev string
	for i := 0; i < 10; i++ {
		id, err := NewTemporalID()
		if err != nil {
			t.Fatalf("NewTemporalID: %v", err)
		}
		if !IsUUIDv7(id) {
			t.Fatalf("expected UUIDv7, got %s", id)
		}
		if prev != "" && id < prev {
			t.Fatalf("UUIDv7 not monotonic: %s < %s", id, prev)
		}
		prev = id
		time.Sleep(time.Millisecond)
	}
}

func TestResolvePrefix(t *testing.T) {
	cands := []string{
		"7f3a9c12-1111-5000-8000-000000000001",
		"7f3a9d88-2222-5000-8000-000000000002",
		"91b4e208-3333-5000-8000-000000000003",
	}

	// Exact match.
	got, err := ResolvePrefix(cands[0], cands)
	if err != nil || got != cands[0] {
		t.Fatalf("exact match failed: got=%q err=%v", got, err)
	}
	// Unique short prefix (case-insensitive).
	got, err = ResolvePrefix("7F3A9C", cands)
	if err != nil || got != cands[0] {
		t.Fatalf("unique prefix failed: got=%q err=%v", got, err)
	}
	// Ambiguous prefix.
	_, err = ResolvePrefix("7f3a9", cands)
	if !errors.Is(err, ErrAmbiguousPrefix) {
		t.Fatalf("expected ErrAmbiguousPrefix, got %v", err)
	}
	// Not found.
	_, err = ResolvePrefix("deadbeef", cands)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}
