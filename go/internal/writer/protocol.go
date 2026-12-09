package writer

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

// MetaWriterKey is the key under LMDB sub-DB `_meta` storing WriterRecord.
var MetaWriterKey = []byte("writer")

// WriterState models the 3-state ephemeral writer ownership lifecycle.
type WriterState string

const (
	StateNoWriter       WriterState = "NO_WRITER"
	StateAssumingWriter WriterState = "ASSUMING_WRITER"
	StateHasWriter      WriterState = "HAS_WRITER"
)

// WriterRecord is stored unencrypted in `_meta/writer`, with socket_path and
// session_nonce AEAD-encrypted inside EncryptedPayload using the per-owner
// key stored in the isolated keychain under KeychainItem.
type WriterRecord struct {
	State            WriterState `json:"state"`
	OwnerID          string      `json:"owner_id,omitempty"`
	PID              int         `json:"pid,omitempty"`
	StartedAt        string      `json:"started_at,omitempty"`
	KeychainItem     string      `json:"keychain_item,omitempty"`
	EncryptedPayload []byte      `json:"encrypted_payload,omitempty"`
}

// SocketPayload is encrypted into WriterRecord.EncryptedPayload.
type SocketPayload struct {
	SocketPath   string `json:"socket_path"`
	SessionNonce []byte `json:"session_nonce"`
	OwnerID      string `json:"owner_id"`
}

// TxOpType identifies an atomic mutation within a TxBatch.
type TxOpType string

const (
	OpPut    TxOpType = "put"
	OpDelete TxOpType = "delete"
	OpAudit  TxOpType = "audit"
)

// TxOp represents one LMDB mutation inside a TxBatch.
type TxOp struct {
	Type        TxOpType       `json:"type"`
	SubDB       string         `json:"sub_db,omitempty"`
	Key         []byte         `json:"key,omitempty"`
	Value       []byte         `json:"value,omitempty"`
	AuditAction string         `json:"audit_action,omitempty"`
	AuditDetail string         `json:"audit_detail,omitempty"`
	AuditMeta   map[string]any `json:"audit_meta,omitempty"`
}

// TxBatch is executed atomically inside a single LMDB write transaction by the active owner,
// optionally followed by flat scalar KV mutations in state.lmdb.
type TxBatch struct {
	Ops          []TxOp            `json:"ops,omitempty"`
	StatePuts    map[string]string `json:"state_puts,omitempty"`
	StateDeletes []string          `json:"state_deletes,omitempty"`
}

type serverHello struct {
	Challenge []byte `json:"challenge"`
}

type clientAuth struct {
	OwnerID         string `json:"owner_id"`
	ClientMAC       []byte `json:"client_mac"`
	ClientChallenge []byte `json:"client_challenge"`
}

type serverAuthResp struct {
	OK        bool   `json:"ok"`
	ServerMAC []byte `json:"server_mac,omitempty"`
	Error     string `json:"error,omitempty"`
}

type commitResp struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

const maxFrameBytes = 32 * 1024 * 1024

func writerAAD(ownerID string) []byte {
	return []byte("ssh-manager:writer:" + ownerID)
}

// EncryptPayload AEAD-encrypts SocketPayload with XChaCha20-Poly1305.
func EncryptPayload(key []byte, p SocketPayload) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("new xchacha20poly1305: %w", err)
	}
	plain, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	ct := aead.Seal(nonce, nonce, plain, writerAAD(p.OwnerID))
	zeroBytes(plain)
	return ct, nil
}

// DecryptPayload AEAD-decrypts WriterRecord.EncryptedPayload.
func DecryptPayload(key []byte, ownerID string, ciphertext []byte) (*SocketPayload, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("new xchacha20poly1305: %w", err)
	}
	ns := aead.NonceSize()
	if len(ciphertext) < ns+aead.Overhead() {
		return nil, errors.New("encrypted writer payload truncated")
	}
	plain, err := aead.Open(nil, ciphertext[:ns], ciphertext[ns:], writerAAD(ownerID))
	if err != nil {
		return nil, fmt.Errorf("decrypt writer payload: %w", err)
	}
	defer zeroBytes(plain)
	var p SocketPayload
	if err := json.Unmarshal(plain, &p); err != nil {
		return nil, fmt.Errorf("unmarshal socket payload: %w", err)
	}
	if p.OwnerID != ownerID {
		return nil, errors.New("writer payload owner_id mismatch")
	}
	return &p, nil
}

func deriveAuthKey(ownerKey, sessionNonce []byte) ([]byte, error) {
	r := hkdf.New(sha256.New, ownerKey, sessionNonce, []byte("ssh-manager-writer-ipc-v1"))
	out := make([]byte, 32)
	if _, err := io.ReadFull(r, out); err != nil {
		return nil, err
	}
	return out, nil
}

func computeMAC(authKey []byte, role string, challenge []byte, ownerID string) []byte {
	mac := hmac.New(sha256.New, authKey)
	mac.Write([]byte(role))
	mac.Write([]byte(":"))
	mac.Write(challenge)
	mac.Write([]byte(":"))
	mac.Write([]byte(ownerID))
	return mac.Sum(nil)
}

func writeFrame(w io.Writer, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(data) > maxFrameBytes {
		return fmt.Errorf("frame too large: %d bytes", len(data))
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(data)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

func readFrame(r io.Reader, dst any) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > maxFrameBytes {
		return fmt.Errorf("invalid frame length: %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return err
	}
	return json.Unmarshal(buf, dst)
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
