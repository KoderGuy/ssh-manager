package graph

import (
	"bytes"
	"testing"

	"github.com/google/uuid"
)

func TestEdgeKeyEncodeDecodeAndPrefixOrder(t *testing.T) {
	a := uuid.NewSHA1(uuid.NameSpaceDNS, []byte("node-a"))
	b := uuid.NewSHA1(uuid.NameSpaceDNS, []byte("node-b"))
	c := uuid.NewSHA1(uuid.NameSpaceDNS, []byte("node-c"))

	ab := EncodeEdgeKey(a, b)
	ac := EncodeEdgeKey(a, c)
	ba := EncodeEdgeKey(b, a)

	if len(ab) != EdgeKeySize {
		t.Fatalf("len(ab) = %d, want %d", len(ab), EdgeKeySize)
	}
	gotSrc, gotDst, err := DecodeEdgeKey(ab)
	if err != nil {
		t.Fatalf("DecodeEdgeKey: %v", err)
	}
	if gotSrc != a || gotDst != b {
		t.Fatalf("decoded (%s, %s), want (%s, %s)", gotSrc, gotDst, a, b)
	}

	// Prefix seeks for SrcPrefix(a) must match both (a->b) and (a->c), never (b->a).
	prefA := SrcPrefix(a)
	if !bytes.HasPrefix(ab, prefA) || !bytes.HasPrefix(ac, prefA) {
		t.Fatal("expected outgoing edges from a to share SrcPrefix(a)")
	}
	if bytes.HasPrefix(ba, prefA) {
		t.Fatal("edge (b->a) must not match SrcPrefix(a)")
	}

	if _, _, err := DecodeEdgeKey([]byte("too-short")); err == nil {
		t.Fatal("expected error for malformed key length")
	}
}
