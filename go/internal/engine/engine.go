package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/ssh-manager/ssh-manager/internal/idgen"
	"github.com/ssh-manager/ssh-manager/internal/paths"
	"github.com/ssh-manager/ssh-manager/internal/sshconfig"
	"github.com/ssh-manager/ssh-manager/internal/store"
	"github.com/ssh-manager/ssh-manager/internal/writer"
)

// Engine orchestrates Phase 1 config import, diff/reconciliation, OpenSSH validation,
// staging/quarantine review rendering, confirmation, backups, and rollback.
type Engine struct {
	Layout   *paths.Layout
	Coord    *writer.Coordinator
	Verifier *OpenSSHVerifier
}

// New creates an Engine wired to layout and coordinator.
func New(layout *paths.Layout, coord *writer.Coordinator) *Engine {
	return &Engine{
		Layout:   layout,
		Coord:    coord,
		Verifier: DefaultVerifier(),
	}
}

// ImportSummary summarizes a recursive import operation.
type ImportSummary struct {
	TotalBlocks          int               `json:"total_blocks"`
	ActiveBlocks         int               `json:"active_blocks"`
	QuarantinedBlocks    int               `json:"quarantined_blocks"`
	CapturedBaseline     bool              `json:"captured_initial_baseline"`
	OriginalFilesCount   int               `json:"original_files_count"`
	Warnings             []sshconfig.Issue `json:"warnings,omitempty"`
	Errors               []sshconfig.Issue `json:"errors,omitempty"`
	Rendered             bool              `json:"rendered"`
}

// SyncSummary summarizes external diff reconciliation & staging/quarantine updates.
type SyncSummary struct {
	MainDrifted          bool              `json:"main_drifted"`
	ReviewDrifted        bool              `json:"review_drifted"`
	NewPending           []string          `json:"new_pending,omitempty"`
	NewQuarantined       []string          `json:"new_quarantined,omitempty"`
	PromotedFromQuarant  []string          `json:"promoted_from_quarantine,omitempty"`
	UpdatedQuarantined   []string          `json:"updated_quarantined,omitempty"`
	Warnings             []sshconfig.Issue `json:"warnings,omitempty"`
	Rendered             bool              `json:"rendered"`
}

// DiffReport describes on-disk drift vs. stored LMDB snapshots without modifying files.
type DiffReport struct {
	MainDrifted       bool     `json:"main_drifted"`
	ReviewDrifted     bool     `json:"review_drifted"`
	AddedOrChanged    []string `json:"added_or_changed_in_main,omitempty"`
	RemovedFromMain   []string `json:"removed_from_main,omitempty"`
	EditedReviewIDs   []string `json:"edited_review_ids,omitempty"`
	PendingCount      int      `json:"pending_count"`
	QuarantinedCount  int      `json:"quarantined_count"`
}

// Import recursively imports ~/.ssh/config + all Include files, captures an immutable
// baseline copy if none exists yet, resolves conflicts, validates, and optionally renders.
func (e *Engine) Import(ctx context.Context, strategy sshconfig.ConflictStrategy, prompt sshconfig.ConflictResolutionFunc, renderNow bool) (*ImportSummary, error) {
	if _, err := os.Stat(e.Layout.SSHConfig); os.IsNotExist(err) {
		return nil, fmt.Errorf("SSH config %s does not exist", e.Layout.SSHConfig)
	}

	prevState, err := e.LoadState()
	if err != nil {
		return nil, fmt.Errorf("load existing state: %w", err)
	}

	impRes, err := sshconfig.ImportRecursive(sshconfig.ImportOptions{
		HomeDir:        e.Layout.HomeDir,
		SSHDir:         e.Layout.SSHDir,
		RootConfigPath: e.Layout.SSHConfig,
		SkipPaths:      []string{e.Layout.ReviewConfig},
	})
	if err != nil {
		return nil, fmt.Errorf("recursive import: %w", err)
	}

	// Capture immutable initial baseline if none exists in LMDB yet.
	var newInitial *InitialBaseline
	capturedInitial := false
	if prevState == nil || prevState.Initial == nil {
		newInitial = &InitialBaseline{
			CapturedAt: time.Now().UTC().Format(time.RFC3339),
			Files:      impRes.OriginalFiles,
		}
		if err := e.writeInitialBackupFiles(newInitial); err != nil {
			return nil, fmt.Errorf("write immutable initial backup: %w", err)
		}
		capturedInitial = true
	}

	// Resolve duplicate Host conflicts per strategy.
	blocks, conflictIssues, err := sshconfig.ResolveConflicts(impRes.Blocks, strategy, prompt)
	if err != nil {
		return nil, err
	}

	// Assign permanent, never-recycled UUIDv5 IDs seeded by vault.lmdb's config_nodes namespace.
	assignSeededBlockIDs(prevState, blocks)

	// Validate each active block individually; quarantine invalid blocks rather than failing silently.
	summary := &ImportSummary{
		CapturedBaseline:   capturedInitial,
		OriginalFilesCount: len(impRes.OriginalFiles),
		Warnings:           append(append([]sshconfig.Issue(nil), impRes.Warnings...), conflictIssues...),
	}

	allIssues := sshconfig.ValidateBlocks(blocks, e.Layout.HomeDir, e.Layout.SSHDir)
	blockErrors := make(map[string][]string)
	for _, iss := range allIssues {
		if iss.Severity == "error" {
			summary.Errors = append(summary.Errors, iss)
			if iss.BlockID != "" {
				blockErrors[iss.BlockID] = append(blockErrors[iss.BlockID], iss.Message)
			}
		} else {
			summary.Warnings = append(summary.Warnings, iss)
		}
	}

	for _, b := range blocks {
		if b.Status == sshconfig.StatusQuarantined {
			summary.QuarantinedBlocks++
			continue
		}
		if errs := blockErrors[b.ID]; len(errs) > 0 {
			b.Status = sshconfig.StatusQuarantined
			b.ErrorMessage = strings.Join(errs, "; ")
			summary.QuarantinedBlocks++
			continue
		}
		if verr := e.Verifier.VerifySingleBlock(b); verr != nil {
			b.Status = sshconfig.StatusQuarantined
			b.ErrorMessage = verr.Error()
			summary.Errors = append(summary.Errors, sshconfig.Issue{
				Severity:    "error",
				Code:        "OPENSSH_VERIFY_ERROR",
				BlockID:     b.ID,
				HostPattern: b.DisplayName(),
				Message:     verr.Error(),
			})
			summary.QuarantinedBlocks++
			continue
		}
		b.Status = sshconfig.StatusActive
		summary.ActiveBlocks++
	}
	summary.TotalBlocks = len(blocks)

	if renderNow {
		if err := e.renderAndCommit(ctx, prevState, blocks, impRes.TrailingComments, newInitial, "import_and_render", fmt.Sprintf("imported %d blocks (%d active, %d quarantined)", summary.TotalBlocks, summary.ActiveBlocks, summary.QuarantinedBlocks)); err != nil {
			return nil, err
		}
		summary.Rendered = true
		return summary, nil
	}

	// Persist imported state without modifying ~/.ssh/config yet; snapshot current on-disk config.
	var mainSnap *Snapshot
	if raw, rerr := os.ReadFile(e.Layout.SSHConfig); rerr == nil {
		s := string(raw)
		mainSnap = &Snapshot{
			Path:       e.Layout.SSHConfig,
			SHA256:     sshconfig.ContentHash(s),
			Content:    s,
			RenderedAt: time.Now().UTC().Format(time.RFC3339),
		}
	}

	ops, err := buildPersistOps(prevState, blocks, impRes.TrailingComments, mainSnap, prevState.LastReview, newInitial)
	if err != nil {
		return nil, err
	}
	ops = append(ops, writer.TxOp{
		Type:        writer.OpAudit,
		AuditAction: "import",
		AuditDetail: fmt.Sprintf("imported %d blocks (%d active, %d quarantined)", summary.TotalBlocks, summary.ActiveBlocks, summary.QuarantinedBlocks),
	})
	if err := e.Coord.Commit(ctx, writer.TxBatch{Ops: ops}); err != nil {
		return nil, err
	}
	return summary, nil
}

// Diff compares on-disk ~/.ssh/config and ~/.ssh/ssh-manager-review.conf against LMDB snapshots.
func (e *Engine) Diff() (*DiffReport, error) {
	st, err := e.LoadState()
	if err != nil {
		return nil, err
	}
	rep := &DiffReport{}
	for _, b := range st.Blocks {
		switch b.Status {
		case sshconfig.StatusPendingConfirmation:
			rep.PendingCount++
		case sshconfig.StatusQuarantined:
			rep.QuarantinedCount++
		}
	}

	diskMain, _ := readFileString(e.Layout.SSHConfig)
	if st.LastMain != nil && sshconfig.ContentHash(diskMain) != st.LastMain.SHA256 {
		rep.MainDrifted = true
		activeBySig := make(map[string]*sshconfig.Block)
		for _, b := range st.Blocks {
			if b.Status == sshconfig.StatusActive {
				activeBySig[b.CanonicalSignature()] = b
			}
		}
		doc, perr := sshconfig.Parse(e.Layout.SSHConfig, diskMain)
		if perr == nil {
			seenSigs := make(map[string]bool)
			for _, db := range doc.Blocks {
				if isManagedReviewInclude(db) {
					continue
				}
				stripManagedBanner(db)
				sig := db.CanonicalSignature()
				seenSigs[sig] = true
				if _, ok := activeBySig[sig]; !ok {
					rep.AddedOrChanged = append(rep.AddedOrChanged, db.DisplayName())
				}
			}
			for sig, ab := range activeBySig {
				if !seenSigs[sig] {
					rep.RemovedFromMain = append(rep.RemovedFromMain, ab.DisplayName())
				}
			}
		}
	}

	diskReview, _ := readFileString(e.Layout.ReviewConfig)
	expectedReviewHash := ""
	if st.LastReview != nil {
		expectedReviewHash = st.LastReview.SHA256
	}
	if diskReview != "" && sshconfig.ContentHash(diskReview) != expectedReviewHash {
		rep.ReviewDrifted = true
		entries := ParseReviewFile(diskReview)
		for _, ent := range entries {
			if ent.ID != "" {
				rep.EditedReviewIDs = append(rep.EditedReviewIDs, ent.ID)
			} else if ent.Kind == "freeform" {
				rep.EditedReviewIDs = append(rep.EditedReviewIDs, "(freeform)")
			}
		}
	}

	return rep, nil
}

// Sync reconciles external edits in ~/.ssh/config and user edits inside
// ~/.ssh/ssh-manager-review.conf (including in-place edits to quarantined blocks),
// validates all changes, updates staging/quarantine, and atomically re-renders.
func (e *Engine) Sync(ctx context.Context) (*SyncSummary, error) {
	st, err := e.LoadState()
	if err != nil {
		return nil, err
	}
	if len(st.Blocks) == 0 && st.LastMain == nil {
		return nil, errors.New("no managed configuration in LMDB yet; run 'ssh-manager import' first")
	}

	summary := &SyncSummary{}
	blocks := make([]*sshconfig.Block, 0, len(st.Blocks))
	blockByID := make(map[string]*sshconfig.Block, len(st.Blocks))
	for _, b := range st.Blocks {
		cp := b.Clone()
		blocks = append(blocks, cp)
		blockByID[cp.ID] = cp
	}

	// Step 1: Check for edits inside ~/.ssh/ssh-manager-review.conf (quarantined/pending edits).
	diskReview, reviewExists := readFileString(e.Layout.ReviewConfig)
	expectedReviewHash := ""
	if st.LastReview != nil {
		expectedReviewHash = st.LastReview.SHA256
	}
	if reviewExists && sshconfig.ContentHash(diskReview) != expectedReviewHash {
		summary.ReviewDrifted = true
		entries := ParseReviewFile(diskReview)
		for _, ent := range entries {
			switch ent.Kind {
			case "quarantine":
				existing, ok := blockByID[ent.ID]
				if !ok {
					continue
				}
				parsedDoc, perr := sshconfig.Parse(e.Layout.ReviewConfig, ent.Uncommented)
				if perr != nil || len(parsedDoc.Blocks) == 0 {
					existing.ErrorMessage = "could not parse edited quarantine block; ensure a valid Host/Match header and directives are present"
					summary.UpdatedQuarantined = append(summary.UpdatedQuarantined, existing.ID)
					continue
				}
				candidate := parsedDoc.Blocks[0]
				candidate.ID = existing.ID
				candidate.SourceFile = existing.SourceFile
				candidate.Status = sshconfig.StatusPendingConfirmation

				// Only re-validate if content actually changed or user uncommented it.
				if candidate.CanonicalSignature() == existing.CanonicalSignature() && ent.WasCommented {
					continue
				}

				if errMsg := e.validateCandidate(candidate, blocks, existing.ID); errMsg != "" {
					// Still broken: keep quarantined with updated error description and user's edited lines!
					candidate.Status = sshconfig.StatusQuarantined
					candidate.ErrorMessage = errMsg
					replaceBlockByID(blocks, existing.ID, candidate)
					blockByID[existing.ID] = candidate
					summary.UpdatedQuarantined = append(summary.UpdatedQuarantined, existing.ID)
				} else {
					// Fixed! Promote from quarantined -> pending_confirmation!
					candidate.Status = sshconfig.StatusPendingConfirmation
					candidate.ErrorMessage = ""
					replaceBlockByID(blocks, existing.ID, candidate)
					blockByID[existing.ID] = candidate
					summary.PromotedFromQuarant = append(summary.PromotedFromQuarant, existing.ID)
				}

			case "pending":
				existing, ok := blockByID[ent.ID]
				if !ok {
					continue
				}
				parsedDoc, perr := sshconfig.Parse(e.Layout.ReviewConfig, ent.Uncommented)
				if perr != nil || len(parsedDoc.Blocks) == 0 {
					existing.Status = sshconfig.StatusQuarantined
					existing.ErrorMessage = "edited pending block is empty or unparseable"
					summary.NewQuarantined = append(summary.NewQuarantined, existing.ID)
					continue
				}
				candidate := parsedDoc.Blocks[0]
				candidate.ID = existing.ID
				candidate.SourceFile = existing.SourceFile
				if candidate.CanonicalSignature() == existing.CanonicalSignature() {
					continue
				}
				if errMsg := e.validateCandidate(candidate, blocks, existing.ID); errMsg != "" {
					candidate.Status = sshconfig.StatusQuarantined
					candidate.ErrorMessage = errMsg
					replaceBlockByID(blocks, existing.ID, candidate)
					blockByID[existing.ID] = candidate
					summary.NewQuarantined = append(summary.NewQuarantined, existing.ID)
				} else {
					candidate.Status = sshconfig.StatusPendingConfirmation
					candidate.ErrorMessage = ""
					replaceBlockByID(blocks, existing.ID, candidate)
					blockByID[existing.ID] = candidate
				}

			case "freeform":
				parsedDoc, perr := sshconfig.Parse(e.Layout.ReviewConfig, ent.Uncommented)
				if perr != nil {
					continue
				}
				for _, cand := range parsedDoc.Blocks {
					cand.ID = nextSeededBlockID(st.NodeSeed, cand, blocks, st.RetiredIDs)
					cand.SourceFile = e.Layout.ReviewConfig
					if errMsg := e.validateCandidate(cand, blocks, ""); errMsg != "" {
						cand.Status = sshconfig.StatusQuarantined
						cand.ErrorMessage = errMsg
						blocks = append(blocks, cand)
						summary.NewQuarantined = append(summary.NewQuarantined, cand.ID)
					} else {
						cand.Status = sshconfig.StatusPendingConfirmation
						blocks = append(blocks, cand)
						summary.NewPending = append(summary.NewPending, cand.ID)
					}
				}
			}
		}
	}

	// Step 2: Diff on-disk ~/.ssh/config against last_rendered_main for external edits.
	diskMain, mainExists := readFileString(e.Layout.SSHConfig)
	if mainExists && (st.LastMain == nil || sshconfig.ContentHash(diskMain) != st.LastMain.SHA256) {
		summary.MainDrifted = true
		activeBySig := make(map[string]*sshconfig.Block)
		for _, b := range blocks {
			if b.Status == sshconfig.StatusActive {
				activeBySig[b.CanonicalSignature()] = b
			}
		}

		diskDoc, perr := sshconfig.Parse(e.Layout.SSHConfig, diskMain)
		if perr != nil {
			return nil, fmt.Errorf("parse externally edited %s: %w", e.Layout.SSHConfig, perr)
		}

		for _, db := range diskDoc.Blocks {
			if isManagedReviewInclude(db) {
				continue
			}
			stripManagedBanner(db)
			if _, unchanged := activeBySig[db.CanonicalSignature()]; unchanged {
				continue
			}

			// New or externally edited block detected!
			cand := db.Clone()
			cand.ID = nextSeededBlockID(st.NodeSeed, cand, blocks, st.RetiredIDs)
			cand.SourceFile = e.Layout.SSHConfig

			if errMsg := e.validateCandidate(cand, blocks, ""); errMsg != "" {
				cand.Status = sshconfig.StatusQuarantined
				cand.ErrorMessage = errMsg
				blocks = append(blocks, cand)
				summary.NewQuarantined = append(summary.NewQuarantined, cand.ID)
			} else {
				cand.Status = sshconfig.StatusPendingConfirmation
				blocks = append(blocks, cand)
				summary.NewPending = append(summary.NewPending, cand.ID)
			}
		}
	}

	// Step 3: Re-render ~/.ssh/config + ~/.ssh/ssh-manager-review.conf atomically and commit.
	detail := fmt.Sprintf("sync: main_drifted=%v review_drifted=%v pending=%d quarantined=%d promoted=%d",
		summary.MainDrifted, summary.ReviewDrifted, len(summary.NewPending), len(summary.NewQuarantined), len(summary.PromotedFromQuarant))
	if err := e.renderAndCommit(ctx, st, blocks, st.TrailingComments, nil, "sync_and_render", detail); err != nil {
		return nil, err
	}
	summary.Rendered = true
	return summary, nil
}

// Confirm promotes pending_confirmation blocks to active status so the next render
// writes them into the main ~/.ssh/config. If renderNow is true, it renders immediately.
func (e *Engine) Confirm(ctx context.Context, ids []string, all bool, renderNow bool) ([]string, error) {
	st, err := e.LoadState()
	if err != nil {
		return nil, err
	}

	// Collect all pending block IDs so callers can pass either full UUIDs or unique short prefixes.
	var pendingIDs []string
	for _, b := range st.Blocks {
		if b.Status == sshconfig.StatusPendingConfirmation {
			pendingIDs = append(pendingIDs, b.ID)
		}
	}

	idSet := make(map[string]bool, len(ids))
	for _, rawID := range ids {
		resolved, rerr := idgen.ResolvePrefix(rawID, pendingIDs)
		if rerr != nil {
			return nil, fmt.Errorf("resolve pending block ID %q: %w", rawID, rerr)
		}
		idSet[resolved] = true
	}

	blocks := make([]*sshconfig.Block, 0, len(st.Blocks))
	var toPromote []*sshconfig.Block
	var promotedIDs []string

	for _, b := range st.Blocks {
		cp := b.Clone()
		if cp.Status == sshconfig.StatusPendingConfirmation && (all || idSet[cp.ID]) {
			cp.Status = sshconfig.StatusActive
			cp.ErrorMessage = ""
			toPromote = append(toPromote, cp)
			promotedIDs = append(promotedIDs, cp.ID)
			continue
		}
		blocks = append(blocks, cp)
	}

	if len(promotedIDs) == 0 {
		return nil, errors.New("no matching pending_confirmation blocks found to confirm")
	}

	// Insert promoted blocks cleanly:
	// - If a promoted Host block matches an exact alias already active (external edit), replace it in place.
	// - Otherwise insert before the first catch-all Host * block so precedence stays intact.
	for _, p := range toPromote {
		replaced := false
		if p.Kind == sshconfig.BlockHost && len(p.Patterns) == 1 && sshconfig.IsExactHostAlias(p.Patterns[0]) {
			alias := p.Patterns[0]
			for i, existing := range blocks {
				if existing.Status == sshconfig.StatusActive && existing.Kind == sshconfig.BlockHost &&
					len(existing.Patterns) == 1 && existing.Patterns[0] == alias {
					blocks[i] = p
					replaced = true
					break
				}
			}
		}
		if !replaced {
			insertAt := len(blocks)
			for i, existing := range blocks {
				if existing.Status == sshconfig.StatusActive && isCatchAllHost(existing) {
					insertAt = i
					break
				}
			}
			blocks = append(blocks[:insertAt], append([]*sshconfig.Block{p}, blocks[insertAt:]...)...)
		}
	}

	if renderNow {
		if err := e.renderAndCommit(ctx, st, blocks, st.TrailingComments, nil, "confirm_and_render", fmt.Sprintf("confirmed %d blocks", len(promotedIDs))); err != nil {
			return nil, err
		}
		return promotedIDs, nil
	}

	ops, err := buildPersistOps(st, blocks, st.TrailingComments, st.LastMain, st.LastReview, nil)
	if err != nil {
		return nil, err
	}
	ops = append(ops, writer.TxOp{
		Type:        writer.OpAudit,
		AuditAction: "confirm",
		AuditDetail: fmt.Sprintf("confirmed %d blocks: %s", len(promotedIDs), strings.Join(promotedIDs, ", ")),
	})
	if err := e.Coord.Commit(ctx, writer.TxBatch{Ops: ops}); err != nil {
		return nil, err
	}
	return promotedIDs, nil
}

// Render reconciles any external edits first (so nothing on disk is ever silently lost),
// validates with OpenSSH, creates a timestamped backup, and atomically renders.
func (e *Engine) Render(ctx context.Context) (*SyncSummary, error) {
	return e.Sync(ctx)
}

// Rollback restores either the immutable initial-import baseline (initial=true) or
// a specific/latest timestamped backup from ~/.ssh/ssh-manager/backups/.
func (e *Engine) Rollback(ctx context.Context, backupName string, initial bool) ([]string, error) {
	st, err := e.LoadState()
	if err != nil {
		return nil, err
	}

	var restored []string
	if initial {
		if st.Initial == nil || len(st.Initial.Files) == 0 {
			return nil, errors.New("no immutable initial_import baseline found in LMDB")
		}
		if _, err := e.createTimestampedBackup(); err != nil {
			return nil, fmt.Errorf("backup current config before rollback: %w", err)
		}
		for _, f := range st.Initial.Files {
			if err := os.MkdirAll(filepath.Dir(f.Path), 0o700); err != nil {
				return nil, err
			}
			mode := os.FileMode(f.Mode)
			if mode == 0 {
				mode = 0o600
			}
			if err := atomicWriteFile(f.Path, []byte(f.Content), mode); err != nil {
				return nil, fmt.Errorf("restore %s: %w", f.Path, err)
			}
			restored = append(restored, f.Path)
		}
		// Remove review file if it exists since initial baseline didn't have one.
		_ = os.Remove(e.Layout.ReviewConfig)

		ops := []writer.TxOp{{
			Type:        writer.OpAudit,
			AuditAction: "rollback_initial",
			AuditDetail: fmt.Sprintf("restored %d files from immutable initial baseline", len(restored)),
		}}
		_ = e.Coord.Commit(ctx, writer.TxBatch{Ops: ops})
		return restored, nil
	}

	// Find timestamped backup directory.
	entries, err := os.ReadDir(e.Layout.BackupsDir)
	if err != nil {
		return nil, fmt.Errorf("read backups dir: %w", err)
	}
	var dirs []string
	for _, ent := range entries {
		if ent.IsDir() && ent.Name() != "initial" {
			dirs = append(dirs, ent.Name())
		}
	}
	sort.Strings(dirs)
	if len(dirs) == 0 {
		return nil, errors.New("no timestamped backups available")
	}
	target := backupName
	if target == "" {
		target = dirs[len(dirs)-1]
	}
	bDir := filepath.Join(e.Layout.BackupsDir, target)
	mainBackup := filepath.Join(bDir, "config")
	rawMain, err := os.ReadFile(mainBackup)
	if err != nil {
		return nil, fmt.Errorf("read backup %s: %w", mainBackup, err)
	}
	if err := atomicWriteFile(e.Layout.SSHConfig, rawMain, 0o600); err != nil {
		return nil, err
	}
	restored = append(restored, e.Layout.SSHConfig)

	revBackup := filepath.Join(bDir, "ssh-manager-review.conf")
	if rawRev, rerr := os.ReadFile(revBackup); rerr == nil {
		if err := atomicWriteFile(e.Layout.ReviewConfig, rawRev, 0o600); err != nil {
			return nil, err
		}
		restored = append(restored, e.Layout.ReviewConfig)
	}

	ops := []writer.TxOp{{
		Type:        writer.OpAudit,
		AuditAction: "rollback",
		AuditDetail: fmt.Sprintf("restored backup %s", target),
	}}
	_ = e.Coord.Commit(ctx, writer.TxBatch{Ops: ops})
	return restored, nil
}

func (e *Engine) renderAndCommit(ctx context.Context, prevState *StoredState, blocks []*sshconfig.Block, trailing []string, newInitial *InitialBaseline, auditAction, auditDetail string) error {
	var active, pending, quarantined []*sshconfig.Block
	var probeHosts []string

	for _, b := range blocks {
		switch b.Status {
		case sshconfig.StatusPendingConfirmation:
			pending = append(pending, b)
		case sshconfig.StatusQuarantined:
			quarantined = append(quarantined, b)
		default:
			b.Status = sshconfig.StatusActive
			active = append(active, b)
		}
		if b.Status != sshconfig.StatusQuarantined && b.Kind == sshconfig.BlockHost {
			for _, p := range b.Patterns {
				if sshconfig.IsExactHostAlias(p) {
					probeHosts = append(probeHosts, p)
				}
			}
		}
	}

	hasReview := len(pending) > 0 || len(quarantined) > 0
	reviewContent := RenderReviewFile(pending, quarantined)
	reviewIncludePath := ""
	if hasReview {
		reviewIncludePath = e.Layout.ReviewConfig
	}
	mainContent := RenderMainConfig(active, trailing, reviewIncludePath)

	// Ground-truth OpenSSH validation BEFORE touching ~/.ssh/config!
	if err := e.Verifier.VerifyFiles(mainContent, reviewContent, probeHosts); err != nil {
		return fmt.Errorf("aborting render — OpenSSH rejected generated config: %w", err)
	}

	// Create timestamped backup of current on-disk files.
	if _, err := e.createTimestampedBackup(); err != nil {
		return fmt.Errorf("create backup before render: %w", err)
	}

	if err := paths.EnsureSecureDir(e.Layout.SSHDir); err != nil {
		return err
	}

	now := time.Now().UTC().Format(time.RFC3339)
	var reviewSnap *Snapshot
	if hasReview {
		if err := atomicWriteFile(e.Layout.ReviewConfig, []byte(reviewContent), 0o600); err != nil {
			return fmt.Errorf("write review config: %w", err)
		}
		reviewSnap = &Snapshot{
			Path:       e.Layout.ReviewConfig,
			SHA256:     sshconfig.ContentHash(reviewContent),
			Content:    reviewContent,
			RenderedAt: now,
		}
	} else {
		// No pending/quarantined blocks remain; remove stale review file cleanly.
		_ = os.Remove(e.Layout.ReviewConfig)
		reviewSnap = &Snapshot{
			Path:       e.Layout.ReviewConfig,
			SHA256:     sshconfig.ContentHash(""),
			Content:    "",
			RenderedAt: now,
		}
	}

	if err := atomicWriteFile(e.Layout.SSHConfig, []byte(mainContent), 0o600); err != nil {
		return fmt.Errorf("write main ssh config: %w", err)
	}

	mainSnap := &Snapshot{
		Path:       e.Layout.SSHConfig,
		SHA256:     sshconfig.ContentHash(mainContent),
		Content:    mainContent,
		RenderedAt: now,
	}

	ops, err := buildPersistOps(prevState, blocks, trailing, mainSnap, reviewSnap, newInitial)
	if err != nil {
		return err
	}
	ops = append(ops, writer.TxOp{
		Type:        writer.OpAudit,
		AuditAction: auditAction,
		AuditDetail: auditDetail,
	})
	return e.Coord.Commit(ctx, writer.TxBatch{Ops: ops})
}

func (e *Engine) validateCandidate(cand *sshconfig.Block, existing []*sshconfig.Block, ignoreID string) string {
	var errMsgs []string

	// 1. Go semantic validation.
	issues := sshconfig.ValidateBlocks([]*sshconfig.Block{cand}, e.Layout.HomeDir, e.Layout.SSHDir)
	for _, iss := range issues {
		if iss.Severity == "error" {
			errMsgs = append(errMsgs, iss.Message)
		}
	}

	// 2. Check duplicate exact Host conflict against other pending blocks (allowing edits to
	// override an active block upon confirmation, while flagging conflicting duplicate pending/active definitions
	// if they have contradictory errors or duplicate exact aliases already staged).
	if cand.Kind == sshconfig.BlockHost {
		for _, other := range existing {
			if other.ID == ignoreID || other.Status == sshconfig.StatusQuarantined || other.Kind != sshconfig.BlockHost {
				continue
			}
			// If another pending block already defines the exact same alias, flag conflict!
			if other.Status == sshconfig.StatusPendingConfirmation {
				for _, p1 := range cand.Patterns {
					if !sshconfig.IsExactHostAlias(p1) {
						continue
					}
					for _, p2 := range other.Patterns {
						if p1 == p2 {
							errMsgs = append(errMsgs, fmt.Sprintf("conflicting duplicate Host %q already pending confirmation in %s", p1, other.ID))
						}
					}
				}
			}
		}
	}

	// 3. OpenSSH ground-truth verification.
	if verr := e.Verifier.VerifySingleBlock(cand); verr != nil {
		errMsgs = append(errMsgs, verr.Error())
	}

	return strings.Join(errMsgs, "; ")
}

func (e *Engine) writeInitialBackupFiles(baseline *InitialBaseline) error {
	if err := paths.EnsureSecureDir(e.Layout.BackupsDir); err != nil {
		return err
	}
	// Immutable: never overwrite if initial backup directory already exists!
	if _, err := os.Stat(e.Layout.InitialBackup); err == nil {
		return nil
	}
	if err := paths.EnsureSecureDir(e.Layout.InitialBackup); err != nil {
		return err
	}
	for _, f := range baseline.Files {
		dst := filepath.Join(e.Layout.InitialBackup, f.RelativePath)
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return err
		}
		if err := atomicWriteFile(dst, []byte(f.Content), 0o600); err != nil {
			return err
		}
	}
	manifest, err := json.MarshalIndent(baseline, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(filepath.Join(e.Layout.InitialBackup, "manifest.json"), manifest, 0o600)
}

func (e *Engine) createTimestampedBackup() (string, error) {
	if err := paths.EnsureSecureDir(e.Layout.BackupsDir); err != nil {
		return "", err
	}
	stamp := time.Now().UTC().Format("20060102-150405.000000000")
	dir := filepath.Join(e.Layout.BackupsDir, stamp)
	if err := paths.EnsureSecureDir(dir); err != nil {
		return "", err
	}
	if raw, err := os.ReadFile(e.Layout.SSHConfig); err == nil {
		if err := atomicWriteFile(filepath.Join(dir, "config"), raw, 0o600); err != nil {
			return "", err
		}
	}
	if raw, err := os.ReadFile(e.Layout.ReviewConfig); err == nil {
		if err := atomicWriteFile(filepath.Join(dir, "ssh-manager-review.conf"), raw, 0o600); err != nil {
			return "", err
		}
	}
	return dir, nil
}

func atomicWriteFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".ssh-manager-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func readFileString(path string) (string, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	return string(b), true
}

func isManagedReviewInclude(b *sshconfig.Block) bool {
	if b.Kind != sshconfig.BlockInclude {
		return false
	}
	for _, p := range b.Patterns {
		if strings.Contains(p, "ssh-manager-review.conf") {
			return true
		}
	}
	return false
}

func stripManagedBanner(b *sshconfig.Block) {
	if len(b.LeadingComments) == 0 {
		return
	}
	var kept []string
	for _, c := range b.LeadingComments {
		trimmed := strings.TrimSpace(c)
		if strings.HasPrefix(trimmed, "# Managed by ssh-manager") {
			continue
		}
		if len(kept) == 0 && trimmed == "" {
			continue
		}
		kept = append(kept, c)
	}
	b.LeadingComments = kept
}

// EstimateInitialVaultSize inspects rootConfig and any recursively Included files
// to estimate the initial LMDB mapsize at multiplier (default 3) × expected storage.
func EstimateInitialVaultSize(homeDir, sshDir, rootConfig string, multiplier int, minBytes, maxBytes int64) int64 {
	var totalRaw int64
	if _, err := os.Stat(rootConfig); err == nil {
		if imp, ierr := sshconfig.ImportRecursive(sshconfig.ImportOptions{
			HomeDir:        homeDir,
			SSHDir:         sshDir,
			RootConfigPath: rootConfig,
		}); ierr == nil {
			for _, f := range imp.OriginalFiles {
				totalRaw += int64(len(f.Content))
			}
		} else if fi, serr := os.Stat(rootConfig); serr == nil {
			totalRaw = fi.Size()
		}
	}
	return store.EstimateInitialMapSize(totalRaw, multiplier, minBytes, maxBytes)
}

// CompactVault shuts down any idle writer, compacts vault.lmdb via MDB_CP_COMPACT,
// and atomically swaps the compacted DB into place.
func (e *Engine) CompactVault(ctx context.Context) (beforeBytes, afterBytes int64, err error) {
	if _, rerr := e.Coord.ResetWriter(ctx, true); rerr != nil {
		return 0, 0, fmt.Errorf("stop active writer before compact: %w", rerr)
	}
	return store.CompactInPlace(e.Layout.LMDBDir, e.Coord.Codec)
}

func assignSeededBlockIDs(prev *StoredState, blocks []*sshconfig.Block) {
	var seed uuid.UUID
	retired := make(map[string]bool)
	existingBySig := make(map[string]string)
	if prev != nil {
		seed = prev.NodeSeed
		for id := range prev.RetiredIDs {
			retired[id] = true
		}
		for _, old := range prev.Blocks {
			if idgen.IsUUIDv5(old.ID) {
				existingBySig[old.CanonicalSignature()] = old.ID
			}
		}
	}
	if seed == uuid.Nil {
		seed = idgen.DeriveSubDBSeed(uuid.NameSpaceOID, store.DBConfigNodes)
	}
	used := make(map[string]bool, len(blocks))
	for idx, b := range blocks {
		if prevID, ok := existingBySig[b.CanonicalSignature()]; ok && !used[prevID] && !retired[prevID] {
			b.ID = prevID
			used[prevID] = true
			continue
		}
		canon := fmt.Sprintf("v2:%s:%s:%s:%d:%s", b.Kind, strings.Join(b.Patterns, ","), b.SourceFile, idx, b.CanonicalSignature())
		id := idgen.NewObjectID(seed, canon, used, retired)
		b.ID = id
		used[id] = true
	}
}

func nextSeededBlockID(seed uuid.UUID, cand *sshconfig.Block, existing []*sshconfig.Block, retired map[string]bool) string {
	if seed == uuid.Nil {
		seed = idgen.DeriveSubDBSeed(uuid.NameSpaceOID, store.DBConfigNodes)
	}
	used := make(map[string]bool, len(existing))
	for _, b := range existing {
		used[b.ID] = true
	}
	canon := fmt.Sprintf("v2:ext:%s:%s:%s", cand.Kind, strings.Join(cand.Patterns, ","), cand.CanonicalSignature())
	return idgen.NewObjectID(seed, canon, used, retired)
}

func replaceBlockByID(blocks []*sshconfig.Block, id string, replacement *sshconfig.Block) {
	for i, b := range blocks {
		if b.ID == id {
			blocks[i] = replacement
			return
		}
	}
}
