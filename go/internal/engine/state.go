package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/ssh-manager/ssh-manager/internal/sshconfig"
	"github.com/ssh-manager/ssh-manager/internal/store"
	"github.com/ssh-manager/ssh-manager/internal/writer"
)

var (
	keyNodesOrder       = []byte("nodes/order")
	keyNodesTrailing    = []byte("nodes/trailing_comments")
	keySnapInitial      = []byte("initial_import")
	keySnapMain         = []byte("last_rendered_main")
	keySnapReview       = []byte("last_rendered_review")
	prefixNode          = []byte("node/")
	prefixHostBinding   = []byte("binding/")
)

// Snapshot records the canonical last-rendered content and SHA-256 of a managed file.
type Snapshot struct {
	Path       string `json:"path"`
	SHA256     string `json:"sha256"`
	Content    string `json:"content"`
	RenderedAt string `json:"rendered_at"`
}

// InitialBaseline stores the immutable first-import copies of ~/.ssh/config and
// every recursively included config file.
type InitialBaseline struct {
	CapturedAt string                   `json:"captured_at"`
	Files      []sshconfig.CapturedFile `json:"files"`
}

// HostBinding summarizes a managed block's connection & credential relationships
// for CLI queries and Phase 4 GUI graph visualization.
type HostBinding struct {
	BlockID       string                `json:"block_id"`
	Kind          sshconfig.BlockKind   `json:"kind"`
	Patterns      []string              `json:"patterns,omitempty"`
	HostName      string                `json:"hostname,omitempty"`
	User          string                `json:"user,omitempty"`
	Port          string                `json:"port,omitempty"`
	IdentityFiles []string              `json:"identity_files,omitempty"`
	IdentityAgent string                `json:"identity_agent,omitempty"`
	ForwardAgent  string                `json:"forward_agent,omitempty"`
	ProxyJump     string                `json:"proxy_jump,omitempty"`
	SourceFile    string                `json:"source_file,omitempty"`
	Status        sshconfig.BlockStatus `json:"status"`
	ErrorMessage  string                `json:"error_message,omitempty"`
	Tags          []string              `json:"tags,omitempty"`
}

// StoredState is the in-memory view loaded from LMDB via MDB_RDONLY.
type StoredState struct {
	Blocks           []*sshconfig.Block
	TrailingComments []string
	Initial          *InitialBaseline
	LastMain         *Snapshot
	LastReview       *Snapshot
}

func (e *Engine) LoadState() (*StoredState, error) {
	st := &StoredState{}
	err := e.Coord.Read(func(tx *store.ReadTx) error {
		// Load block order.
		var order []string
		if raw, err := tx.Get(store.DBConfigNodes, keyNodesOrder); err == nil {
			if uerr := json.Unmarshal(raw, &order); uerr != nil {
				return uerr
			}
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}

		// Load all blocks.
		nodeMap := make(map[string]*sshconfig.Block)
		kvs, err := tx.ListPrefix(store.DBConfigNodes, prefixNode)
		if err != nil {
			return err
		}
		for _, kv := range kvs {
			var b sshconfig.Block
			if uerr := json.Unmarshal(kv.Value, &b); uerr != nil {
				return fmt.Errorf("unmarshal node %s: %w", string(kv.Key), uerr)
			}
			nodeMap[b.ID] = &b
		}

		seen := make(map[string]bool, len(order))
		for _, id := range order {
			if b, ok := nodeMap[id]; ok {
				st.Blocks = append(st.Blocks, b)
				seen[id] = true
			}
		}
		// Append any blocks missing from order slice deterministically.
		for _, kv := range kvs {
			id := strings.TrimPrefix(string(kv.Key), string(prefixNode))
			if !seen[id] {
				if b, ok := nodeMap[id]; ok {
					st.Blocks = append(st.Blocks, b)
				}
			}
		}

		if raw, err := tx.Get(store.DBConfigNodes, keyNodesTrailing); err == nil {
			_ = json.Unmarshal(raw, &st.TrailingComments)
		}
		if raw, err := tx.Get(store.DBConfigSnapshots, keySnapInitial); err == nil {
			var init InitialBaseline
			if json.Unmarshal(raw, &init) == nil {
				st.Initial = &init
			}
		}
		if raw, err := tx.Get(store.DBConfigSnapshots, keySnapMain); err == nil {
			var snap Snapshot
			if json.Unmarshal(raw, &snap) == nil {
				st.LastMain = &snap
			}
		}
		if raw, err := tx.Get(store.DBConfigSnapshots, keySnapReview); err == nil {
			var snap Snapshot
			if json.Unmarshal(raw, &snap) == nil {
				st.LastReview = &snap
			}
		}
		return nil
	})
	return st, err
}

// buildPersistOps produces the atomic TxOp slice replacing config_nodes & host_bindings
// while preserving any existing immutable initial_import snapshot.
func buildPersistOps(prev *StoredState, blocks []*sshconfig.Block, trailing []string, mainSnap, reviewSnap *Snapshot, newInitial *InitialBaseline) ([]writer.TxOp, error) {
	var ops []writer.TxOp

	// Delete removed node & binding keys.
	keep := make(map[string]bool, len(blocks))
	for _, b := range blocks {
		keep[b.ID] = true
	}
	if prev != nil {
		for _, old := range prev.Blocks {
			if !keep[old.ID] {
				ops = append(ops,
					writer.TxOp{Type: writer.OpDelete, SubDB: store.DBConfigNodes, Key: nodeKey(old.ID)},
					writer.TxOp{Type: writer.OpDelete, SubDB: store.DBHostBindings, Key: bindingKey(old.ID)},
				)
			}
		}
	}

	order := make([]string, 0, len(blocks))
	for i, b := range blocks {
		b.Order = i
		order = append(order, b.ID)
		rawNode, err := json.Marshal(b)
		if err != nil {
			return nil, err
		}
		ops = append(ops, writer.TxOp{
			Type:  writer.OpPut,
			SubDB: store.DBConfigNodes,
			Key:   nodeKey(b.ID),
			Value: rawNode,
		})

		binding := extractHostBinding(b)
		rawBind, err := json.Marshal(binding)
		if err != nil {
			return nil, err
		}
		ops = append(ops, writer.TxOp{
			Type:  writer.OpPut,
			SubDB: store.DBHostBindings,
			Key:   bindingKey(b.ID),
			Value: rawBind,
		})
	}

	rawOrder, err := json.Marshal(order)
	if err != nil {
		return nil, err
	}
	ops = append(ops, writer.TxOp{
		Type:  writer.OpPut,
		SubDB: store.DBConfigNodes,
		Key:   keyNodesOrder,
		Value: rawOrder,
	})

	rawTrailing, err := json.Marshal(trailing)
	if err != nil {
		return nil, err
	}
	ops = append(ops, writer.TxOp{
		Type:  writer.OpPut,
		SubDB: store.DBConfigNodes,
		Key:   keyNodesTrailing,
		Value: rawTrailing,
	})

	// Immutable initial baseline: only written if none exists yet!
	if newInitial != nil && (prev == nil || prev.Initial == nil) {
		rawInit, err := json.Marshal(newInitial)
		if err != nil {
			return nil, err
		}
		ops = append(ops, writer.TxOp{
			Type:  writer.OpPut,
			SubDB: store.DBConfigSnapshots,
			Key:   keySnapInitial,
			Value: rawInit,
		})
	}

	if mainSnap != nil {
		rawMain, err := json.Marshal(mainSnap)
		if err != nil {
			return nil, err
		}
		ops = append(ops, writer.TxOp{
			Type:  writer.OpPut,
			SubDB: store.DBConfigSnapshots,
			Key:   keySnapMain,
			Value: rawMain,
		})
	}
	if reviewSnap != nil {
		rawRev, err := json.Marshal(reviewSnap)
		if err != nil {
			return nil, err
		}
		ops = append(ops, writer.TxOp{
			Type:  writer.OpPut,
			SubDB: store.DBConfigSnapshots,
			Key:   keySnapReview,
			Value: rawRev,
		})
	}

	return ops, nil
}

func extractHostBinding(b *sshconfig.Block) HostBinding {
	hb := HostBinding{
		BlockID:       b.ID,
		Kind:          b.Kind,
		Patterns:      append([]string(nil), b.Patterns...),
		IdentityFiles: b.AllValues("identityfile"),
		SourceFile:    b.SourceFile,
		Status:        b.Status,
		ErrorMessage:  b.ErrorMessage,
		Tags:          append([]string(nil), b.Tags...),
	}
	hb.HostName, _ = b.FirstValue("hostname")
	hb.User, _ = b.FirstValue("user")
	hb.Port, _ = b.FirstValue("port")
	hb.IdentityAgent, _ = b.FirstValue("identityagent")
	hb.ForwardAgent, _ = b.FirstValue("forwardagent")
	hb.ProxyJump, _ = b.FirstValue("proxyjump")
	return hb
}

func nodeKey(id string) []byte    { return append(append([]byte(nil), prefixNode...), []byte(id)...) }
func bindingKey(id string) []byte { return append(append([]byte(nil), prefixHostBinding...), []byte(id)...) }
