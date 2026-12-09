package graph

import (
	"fmt"

	"github.com/google/uuid"
)

// EdgeKeySize is the fixed binary length of a directed edge key in graph_skeleton:
// 16-byte source UUID followed immediately by 16-byte destination UUID.
const EdgeKeySize = 32

// EdgeMeta holds optional lightweight metadata stored as the LMDB value for a
// directed edge row. It intentionally carries zero sensitive payloads.
type EdgeMeta struct {
	EdgeType  string `json:"edge_type,omitempty"`
	CreatedAt string `json:"created_at,omitempty"`
	Flags     uint32 `json:"flags,omitempty"`
}

// EncodeEdgeKey encodes a directed edge (src -> dst) into a fixed 32-byte key.
// Bidirectional edges are represented by writing both EncodeEdgeKey(a, b) and EncodeEdgeKey(b, a).
func EncodeEdgeKey(src, dst uuid.UUID) []byte {
	key := make([]byte, EdgeKeySize)
	copy(key[:16], src[:])
	copy(key[16:], dst[:])
	return key
}

// DecodeEdgeKey decodes a 32-byte graph_skeleton key into (src, dst) UUIDs.
func DecodeEdgeKey(key []byte) (uuid.UUID, uuid.UUID, error) {
	if len(key) != EdgeKeySize {
		return uuid.Nil, uuid.Nil, fmt.Errorf("invalid graph_skeleton key length %d (expected %d)", len(key), EdgeKeySize)
	}
	var src, dst uuid.UUID
	copy(src[:], key[:16])
	copy(dst[:], key[16:])
	return src, dst, nil
}

// SrcPrefix returns the 16-byte prefix used for LMDB SetRange prefix seeks
// starting at all outgoing edges from src.
func SrcPrefix(src uuid.UUID) []byte {
	p := make([]byte, 16)
	copy(p, src[:])
	return p
}
