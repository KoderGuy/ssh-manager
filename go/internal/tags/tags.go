package tags

import (
	"sort"
	"strings"
)

// TagSet is the uniform, non-blocking two-form tagging schema embedded identically
// across all durable domain LMDB records (config_nodes, host_bindings,
// config_snapshots, identities, audit_log), and explicitly excluded from
// state.lmdb and tool_config/_meta.
//
// - Keywords: unordered, deduplicated #-prefixed keywords for search & grouping.
// - Hierarchy: ordered positional segments (alphanumeric, no #) where index
//   [0, 1, 2, ...] provides structured folder/tree organization when desired.
//
// Non-blocking invariant: missing, empty, or arbitrary tags never fail imports,
// renders, or SSH operations, and are never emitted into ~/.ssh/config.
type TagSet struct {
	Keywords  []string `json:"keywords,omitempty"`
	Hierarchy []string `json:"hierarchy,omitempty"`
}

// IsEmpty reports whether neither keywords nor hierarchy segments are present.
func (t TagSet) IsEmpty() bool {
	return len(t.Keywords) == 0 && len(t.Hierarchy) == 0
}

// Clone returns a deep copy of t.
func (t TagSet) Clone() TagSet {
	var cp TagSet
	if len(t.Keywords) > 0 {
		cp.Keywords = append([]string(nil), t.Keywords...)
	}
	if len(t.Hierarchy) > 0 {
		cp.Hierarchy = append([]string(nil), t.Hierarchy...)
	}
	return cp
}

// Normalize gently cleans keywords (#-prefixed, lowercased, deduplicated, sorted)
// and hierarchy segments (trimmed, empty segments dropped, order strictly preserved).
// It never returns an error.
func (t TagSet) Normalize() TagSet {
	var out TagSet

	if len(t.Keywords) > 0 {
		seen := make(map[string]bool, len(t.Keywords))
		for _, raw := range t.Keywords {
			kw := strings.TrimSpace(raw)
			if kw == "" || kw == "#" {
				continue
			}
			if !strings.HasPrefix(kw, "#") {
				kw = "#" + kw
			}
			kw = strings.ToLower(kw)
			if !seen[kw] {
				seen[kw] = true
				out.Keywords = append(out.Keywords, kw)
			}
		}
		sort.Strings(out.Keywords)
	}

	if len(t.Hierarchy) > 0 {
		for _, raw := range t.Hierarchy {
			seg := strings.TrimSpace(raw)
			seg = strings.TrimLeft(seg, "#")
			seg = strings.TrimSpace(seg)
			if seg == "" {
				continue
			}
			out.Hierarchy = append(out.Hierarchy, seg)
		}
	}

	return out
}

// FormatSummary returns a compact human-readable tag summary for diagnostic output.
func (t TagSet) FormatSummary() string {
	n := t.Normalize()
	if n.IsEmpty() {
		return ""
	}
	var parts []string
	if len(n.Hierarchy) > 0 {
		parts = append(parts, "path="+strings.Join(n.Hierarchy, "/"))
	}
	if len(n.Keywords) > 0 {
		parts = append(parts, "kw="+strings.Join(n.Keywords, ","))
	}
	return strings.Join(parts, " ")
}
