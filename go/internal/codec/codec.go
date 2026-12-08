package codec

// RecordCodec is the per-sub-DB record encoding seam.
//
// In Phase 1, PassthroughCodec stores plaintext JSON/bytes directly.
// In Phase 2, an AEADCodec replaces it to encrypt/decrypt each LMDB sub-DB using
// its own 256-bit DEK_<subdb> (wrapped by the sealed Master KEK) with
// (subDB || key || schema_version) bound as AEAD Associated Data.
type RecordCodec interface {
	Name() string
	Encode(subDB string, key, plaintext []byte) ([]byte, error)
	Decode(subDB string, key, stored []byte) ([]byte, error)
}

// PassthroughCodec is the Phase 1 no-op codec.
type PassthroughCodec struct{}

func (PassthroughCodec) Name() string { return "passthrough-v1" }

func (PassthroughCodec) Encode(_ string, _, plaintext []byte) ([]byte, error) {
	out := make([]byte, len(plaintext))
	copy(out, plaintext)
	return out, nil
}

func (PassthroughCodec) Decode(_ string, _, stored []byte) ([]byte, error) {
	out := make([]byte, len(stored))
	copy(out, stored)
	return out, nil
}
