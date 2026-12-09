package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ssh-manager/ssh-manager/internal/config"
	"github.com/ssh-manager/ssh-manager/internal/sshconfig"
	"github.com/ssh-manager/ssh-manager/internal/statekv"
	"github.com/ssh-manager/ssh-manager/internal/writer"
)

// RuntimeGuards abstracts environment checks for guarded auto-render (CR-006),
// enabling deterministic testing and clean Phase 3 ssh-agent integration.
type RuntimeGuards interface {
	LoadPct() (int, error)
	AuthAgentActive() bool
	CredentialsInUse(affectedIDs []string) bool
	Now() time.Time
}

// DefaultRuntimeGuards uses real OS load averages and Phase 3 hook defaults.
type DefaultRuntimeGuards struct{}

func (DefaultRuntimeGuards) LoadPct() (int, error)          { return systemLoadPct() }
func (DefaultRuntimeGuards) AuthAgentActive() bool          { return false }
func (DefaultRuntimeGuards) CredentialsInUse([]string) bool { return false }
func (DefaultRuntimeGuards) Now() time.Time                 { return time.Now().UTC() }

// GuardDecision captures why auto-render was permitted or deferred.
type GuardDecision struct {
	Allowed       bool   `json:"allowed"`
	BlockedReason string `json:"blocked_reason,omitempty"`
	LoadPct       int    `json:"load_pct"`
}

// DirtyStatus reports the outcome of a zero-daemon startup dirty-flag check.
type DirtyStatus struct {
	Dirty          bool     `json:"dirty"`
	DirtyAt        string   `json:"dirty_at,omitempty"`
	HasCredChanges bool     `json:"has_credential_changes,omitempty"`
	AffectedIDs    []string `json:"affected_identities,omitempty"`
	LastCheckedAt  string   `json:"last_checked_at,omitempty"`
	Debounced      bool     `json:"debounced,omitempty"`
	Expired        bool     `json:"expired,omitempty"`
	AutoRendered   bool     `json:"auto_rendered,omitempty"`
	BlockedReason  string   `json:"blocked_reason,omitempty"`
	Message        string   `json:"message,omitempty"`
}

// ConfirmResult summarizes a batched or auto-rendered Confirm operation.
type ConfirmResult struct {
	ConfirmedIDs     []string `json:"confirmed_ids"`
	RemainingPending int      `json:"remaining_pending"`
	Rendered         bool     `json:"rendered"`
	DirtyAt          string   `json:"dirty_at,omitempty"`
	HasCredChanges   bool     `json:"has_credential_changes,omitempty"`
	BlockedReason    string   `json:"blocked_reason,omitempty"`
}

func (e *Engine) guards() RuntimeGuards {
	if e.Guards != nil {
		return e.Guards
	}
	return DefaultRuntimeGuards{}
}

func (e *Engine) evaluateAutoRenderGuards(cfg *config.AppConfig, pendingCount int, hasCredChanges bool, affectedIDs []string) GuardDecision {
	if pendingCount > 0 {
		return GuardDecision{Allowed: false, BlockedReason: "pending_reviews_remaining"}
	}
	g := e.guards()
	if g.AuthAgentActive() {
		return GuardDecision{Allowed: false, BlockedReason: "auth_agent_active"}
	}
	if hasCredChanges && g.CredentialsInUse(affectedIDs) {
		return GuardDecision{Allowed: false, BlockedReason: "credentials_in_use"}
	}
	loadPct, err := g.LoadPct()
	if err == nil && cfg != nil && cfg.Render.AutoRenderMaxLoadPct > 0 && loadPct > cfg.Render.AutoRenderMaxLoadPct {
		return GuardDecision{
			Allowed:       false,
			BlockedReason: fmt.Sprintf("system_load_exceeded (%d%% > %d%%)", loadPct, cfg.Render.AutoRenderMaxLoadPct),
			LoadPct:       loadPct,
		}
	}
	return GuardDecision{Allowed: true, LoadPct: loadPct}
}

func blockTouchesCredentials(b *sshconfig.Block) bool {
	if b == nil {
		return false
	}
	credKeys := map[string]bool{
		"identityfile":        true,
		"identityagent":       true,
		"forwardagent":        true,
		"certificatefile":     true,
		"pkcs11provider":      true,
		"securitykeyprovider": true,
	}
	for _, d := range b.Directives {
		if d.IsBlank || d.IsComment {
			continue
		}
		if credKeys[d.CanonicalKey] {
			return true
		}
	}
	return false
}

// CheckDirtyOnStartup inspects state.lmdb's config.dirty_at respecting dirty_check_debounce.
// If dirty and outside the debounce window:
// - Evaluates safety guards (load ceiling, agent/credential hooks, 0 pending reviews).
// - If autoRender is true and guards pass (and not yet expired-only), renders cleanly.
// - If now - dirty_at exceeds dirty_prompt_expiry, marks Expired=true with an advisory prompt message.
func (e *Engine) CheckDirtyOnStartup(ctx context.Context, allowAutoRender bool) (*DirtyStatus, error) {
	dirtyAtStr, err := e.Coord.ReadState(statekv.KeyConfigDirtyAt)
	if err != nil {
		if errors.Is(err, statekv.ErrNotFound) {
			return &DirtyStatus{Dirty: false}, nil
		}
		return nil, err
	}
	if strings.TrimSpace(dirtyAtStr) == "" {
		return &DirtyStatus{Dirty: false}, nil
	}

	st, err := e.LoadState()
	if err != nil {
		return nil, err
	}
	cfg := st.AppConfig
	if cfg == nil {
		cfg = config.Defaults()
	}

	now := e.guards().Now()
	lastCheckedStr, _ := e.Coord.ReadState(statekv.KeyConfigDirtyLastCheckedAt)
	hasCredStr, _ := e.Coord.ReadState(statekv.KeyConfigDirtyHasCredChanges)
	affectedStr, _ := e.Coord.ReadState(statekv.KeyConfigDirtyAffectedIDs)

	hasCred := hasCredStr == "true"
	var affected []string
	if strings.TrimSpace(affectedStr) != "" {
		affected = strings.Split(affectedStr, ",")
	}

	status := &DirtyStatus{
		Dirty:          true,
		DirtyAt:        dirtyAtStr,
		HasCredChanges: hasCred,
		AffectedIDs:    affected,
		LastCheckedAt:  lastCheckedStr,
	}

	// Compute expiry regardless of debounce so expired prompts are never silently hidden.
	expiryDur, derr := config.ParseDuration(cfg.Render.DirtyPromptExpiry)
	if derr != nil || expiryDur <= 0 {
		expiryDur = time.Hour
	}
	if dirtyAt, perr := time.Parse(time.RFC3339Nano, dirtyAtStr); perr == nil {
		if now.Sub(dirtyAt) > expiryDur {
			status.Expired = true
		}
	} else if dirtyAt, perr := time.Parse(time.RFC3339, dirtyAtStr); perr == nil {
		if now.Sub(dirtyAt) > expiryDur {
			status.Expired = true
		}
	}

	// Enforce dirty_check_debounce cooldown to prevent busy-loop overhead.
	debounceDur, berr := config.ParseDuration(cfg.Render.DirtyCheckDebounce)
	if berr != nil {
		debounceDur = 30 * time.Second
	}
	if lastCheckedStr != "" && debounceDur > 0 {
		if lastChecked, perr := time.Parse(time.RFC3339Nano, lastCheckedStr); perr == nil {
			if now.Sub(lastChecked) < debounceDur {
				status.Debounced = true
				if status.Expired {
					status.Message = fmt.Sprintf("unrendered confirmed changes pending since %s (exceeded %s expiry); run 'ssh-manager render' to apply", dirtyAtStr, cfg.Render.DirtyPromptExpiry)
				}
				return status, nil
			}
		}
	}

	// Record this check timestamp in state.lmdb.
	nowStr := now.Format(time.RFC3339Nano)
	status.LastCheckedAt = nowStr

	pendingCount := 0
	for _, b := range st.Blocks {
		if b.Status == sshconfig.StatusPendingConfirmation {
			pendingCount++
		}
	}

	decision := e.evaluateAutoRenderGuards(cfg, pendingCount, hasCred, affected)
	if decision.Allowed && allowAutoRender {
		if rerr := e.renderAndCommit(ctx, st, st.Blocks, st.TrailingComments, nil, "auto_render_dirty", "auto-rendered dirty LMDB changes on startup check"); rerr != nil {
			status.BlockedReason = rerr.Error()
		} else {
			status.Dirty = false
			status.AutoRendered = true
			status.Expired = false
			status.Message = "auto-rendered pending confirmed changes into ~/.ssh/config"
			return status, nil
		}
	} else {
		status.BlockedReason = decision.BlockedReason
	}

	// Persist debounce checkpoint in state.lmdb.
	_ = e.Coord.Commit(ctx, writer.TxBatch{
		StatePuts: map[string]string{
			statekv.KeyConfigDirtyLastCheckedAt: nowStr,
		},
	})

	if status.Expired {
		status.Message = fmt.Sprintf("unrendered confirmed changes pending since %s (exceeded %s expiry; blocked=%s); run 'ssh-manager render' to apply",
			dirtyAtStr, cfg.Render.DirtyPromptExpiry, status.BlockedReason)
	}
	return status, nil
}
