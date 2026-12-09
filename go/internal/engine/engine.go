package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/ssh-manager/ssh-manager/internal/config"
	"github.com/ssh-manager/ssh-manager/internal/idgen"
	"github.com/ssh-manager/ssh-manager/internal/paths"
	"github.com/ssh-manager/ssh-manager/internal/sshconfig"
	"github.com/ssh-manager/ssh-manager/internal/statekv"
	"github.com/ssh-manager/ssh-manager/internal/store"
	"github.com/ssh-manager/ssh-manager/internal/writer"
)

// Engine orchestrates Schema v2 config import, diff/reconciliation, OpenSSH validation,
// per-block conf.pending.d / conf.errors.d staging, batched confirmations, backups, and rollback.
type Engine struct {
	Layout   *paths.Layout
	Coord    *writer.Coordinator
	Verifier *OpenSSHVerifier
	Guards   RuntimeGuards
}

// New creates an Engine wired to layout and coordinator.
func New(layout *paths.Layout, coord *writer.Coordinator) *Engine {
	return &Engine{
		Layout:   layout,
		Coord:    coord,
		Verifier: DefaultVerifier(),
		Guards:   DefaultRuntimeGuards{},
	}
}

// ImportSummary summarizes a recursive import operation.
type ImportSummary struct {
	TotalBlocks        int               `json:"total_blocks"`
	ActiveBlocks       int               `json:"active_blocks"`
	QuarantinedBlocks  int               `json:"quarantined_blocks"`
	CapturedBaseline   bool              `json:"captured_initial_baseline"`
	OriginalFilesCount int               `json:"original_files_count"`
	Warnings           []sshconfig.Issue `json:"warnings,omitempty"`
	Errors             []sshconfig.Issue `json:"errors,omitempty"`
	Rendered           bool              `json:"rendered"`
}

// SyncSummary summarizes external diff reconciliation & staging/quarantine updates.
type SyncSummary struct {
	MainDrifted         bool              `json:"main_drifted"`
	PendingDrifted      bool              `json:"pending_drifted"`
	ErrorsDrifted       bool              `json:"errors_drifted"`
	NewPending          []string          `json:"new_pending,omitempty"`
	NewQuarantined      []string          `json:"new_quarantined,omitempty"`
	PromotedFromQuarant []string          `json:"promoted_from_quarantine,omitempty"`
	UpdatedQuarantined  []string          `json:"updated_quarantined,omitempty"`
	Warnings            []sshconfig.Issue `json:"warnings,omitempty"`
	Rendered            bool              `json:"rendered"`
}

// DiffReport describes on-disk drift vs. stored LMDB snapshots without modifying files.
type DiffReport struct {
	MainDrifted      bool     `json:"main_drifted"`
	PendingDrifted   bool     `json:"pending_drifted"`
	ErrorsDrifted    bool     `json:"errors_drifted"`
	AddedOrChanged   []string `json:"added_or_changed_in_main,omitempty"`
	RemovedFromMain  []string `json:"removed_from_main,omitempty"`
	EditedPendingIDs []string `json:"edited_pending_ids,omitempty"`
	EditedErrorIDs   []string `json:"edited_error_ids,omitempty"`
	PendingCount     int      `json:"pending_count"`
	QuarantinedCount int      `json:"quarantined_count"`
}

// candidateValidation captures structured error metadata when validating a block.
type candidateValidation struct {
	Code          string
	Message       string
	OpenSSHOutput string
	Suggestion    string
}

func (cv candidateValidation) hasError() bool {
	return cv.Message != ""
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

	// Skip any files inside our managed conf.pending.d / conf.errors.d directories so we don't double-import.
	var skipPaths []string
	for _, dir := range []string{e.Layout.PendingDir, e.Layout.ErrorsDir} {
		if ents, rerr := os.ReadDir(dir); rerr == nil {
			for _, ent := range ents {
				if strings.HasSuffix(ent.Name(), ".conf") {
					skipPaths = append(skipPaths, filepath.Join(dir, ent.Name()))
				}
			}
		}
	}

	impRes, err := sshconfig.ImportRecursive(sshconfig.ImportOptions{
		HomeDir:        e.Layout.HomeDir,
		SSHDir:         e.Layout.SSHDir,
		RootConfigPath: e.Layout.SSHConfig,
		SkipPaths:      skipPaths,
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

	summary := &ImportSummary{
		CapturedBaseline:   capturedInitial,
		OriginalFilesCount: len(impRes.OriginalFiles),
		Warnings:           append(append([]sshconfig.Issue(nil), impRes.Warnings...), conflictIssues...),
	}

	var appCfg *config.AppConfig
	if prevState != nil && prevState.AppConfig != nil {
		appCfg = prevState.AppConfig
	} else {
		appCfg = config.Defaults()
	}

	allIssues := FilterIssues(sshconfig.ValidateBlocks(blocks, e.Layout.HomeDir, e.Layout.SSHDir), appCfg)
	blockErrors := make(map[string][]sshconfig.Issue)
	for _, iss := range allIssues {
		if iss.Severity == "error" {
			summary.Errors = append(summary.Errors, iss)
			if iss.BlockID != "" {
				blockErrors[iss.BlockID] = append(blockErrors[iss.BlockID], iss)
			}
		} else {
			summary.Warnings = append(summary.Warnings, iss)
		}
	}

	for _, b := range blocks {
		if b.Status == sshconfig.StatusQuarantined {
			if b.ErrorCode == "" {
				b.ErrorCode = "DUPLICATE_HOST_CONFLICT"
			}
			summary.QuarantinedBlocks++
			continue
		}
		if errs := blockErrors[b.ID]; len(errs) > 0 {
			var msgs []string
			hasPortErr := false
			for _, iss := range errs {
				msgs = append(msgs, iss.Message)
				if b.ErrorCode == "" && iss.Code != "" {
					b.ErrorCode = iss.Code
				}
				if iss.Code == "INVALID_PORT" {
					hasPortErr = true
				}
			}
			b.Status = sshconfig.StatusQuarantined
			b.ErrorMessage = strings.Join(msgs, "; ")
			if verr := e.Verifier.VerifySingleBlock(b); verr != nil {
				b.OpenSSHOutput = verr.Error()
			}
			if hasPortErr && appCfg.Validation.SuggestKnownHostsPorts {
				if sug := sshconfig.SuggestPortFromKnownHosts(b, e.Layout.HomeDir, e.Layout.SSHDir); sug != nil {
					b.Suggestion = sug.Format()
				}
			}
			summary.QuarantinedBlocks++
			continue
		}
		if verr := e.Verifier.VerifySingleBlock(b); verr != nil {
			b.Status = sshconfig.StatusQuarantined
			b.ErrorCode = "OPENSSH_VERIFY_ERROR"
			b.ErrorMessage = verr.Error()
			b.OpenSSHOutput = verr.Error()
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

	ops, err := buildPersistOps(prevState, blocks, impRes.TrailingComments, mainSnap, prevState.LastPending, prevState.LastErrors, newInitial)
	if err != nil {
		return nil, err
	}
	ops = append(ops, writer.TxOp{
		Type:        writer.OpAudit,
		AuditAction: "import",
		AuditDetail: fmt.Sprintf("imported %d blocks (%d active, %d quarantined)", summary.TotalBlocks, summary.ActiveBlocks, summary.QuarantinedBlocks),
	})
	statePuts := map[string]string{
		statekv.KeyStagingPendingCount: "0",
		statekv.KeyStagingErrorCount:   strconv.Itoa(summary.QuarantinedBlocks),
	}
	if err := e.Coord.Commit(ctx, writer.TxBatch{Ops: ops, StatePuts: statePuts}); err != nil {
		return nil, err
	}
	return summary, nil
}

// Diff compares on-disk ~/.ssh/config, conf.pending.d/, and conf.errors.d/ against LMDB snapshots.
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
				if isManagedPendingInclude(db) {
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

	for name, content := range readConfDir(e.Layout.PendingDir) {
		if sshconfig.ContentHash(content) != st.LastPending[name] {
			rep.PendingDrifted = true
			rep.EditedPendingIDs = append(rep.EditedPendingIDs, blockIDFromConfFilename(name))
		}
	}
	sort.Strings(rep.EditedPendingIDs)

	for name, content := range readConfDir(e.Layout.ErrorsDir) {
		if sshconfig.ContentHash(content) != st.LastErrors[name] {
			rep.ErrorsDrifted = true
			rep.EditedErrorIDs = append(rep.EditedErrorIDs, blockIDFromConfFilename(name))
		}
	}
	sort.Strings(rep.EditedErrorIDs)

	return rep, nil
}

// Sync reconciles external edits in ~/.ssh/config and user edits inside
// conf.pending.d/<uuid>.conf and conf.errors.d/<uuid>.conf, validates all changes,
// updates staging/quarantine directories, and atomically re-renders.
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

	// Step 1a: Reconcile edits inside conf.errors.d/*.conf (in-place quarantine fixes).
	errorFiles := readConfDir(e.Layout.ErrorsDir)
	for _, name := range sortedKeys(errorFiles) {
		content := errorFiles[name]
		if sshconfig.ContentHash(content) == st.LastErrors[name] {
			continue
		}
		summary.ErrorsDrifted = true
		id := blockIDFromConfFilename(name)
		uncommented, wasCommented := ParseErrorBlockFile(content)
		filePath := filepath.Join(e.Layout.ErrorsDir, name)

		existing, ok := blockByID[id]
		if !ok {
			// New freeform file dropped into conf.errors.d; parse and assign a seeded UUIDv5.
			parsedDoc, perr := sshconfig.Parse(filePath, uncommented)
			if perr != nil {
				continue
			}
			for _, cand := range parsedDoc.Blocks {
				cand.ID = nextSeededBlockID(st.NodeSeed, cand, blocks, st.RetiredIDs)
				cand.SourceFile = filePath
				cv := e.validateCandidate(cand, blocks, "")
				if cv.hasError() {
					applyValidationError(cand, cv)
					blocks = append(blocks, cand)
					blockByID[cand.ID] = cand
					summary.NewQuarantined = append(summary.NewQuarantined, cand.ID)
				} else {
					clearValidationError(cand)
					cand.Status = sshconfig.StatusPendingConfirmation
					blocks = append(blocks, cand)
					blockByID[cand.ID] = cand
					summary.NewPending = append(summary.NewPending, cand.ID)
				}
			}
			continue
		}

		parsedDoc, perr := sshconfig.Parse(filePath, uncommented)
		if perr != nil || len(parsedDoc.Blocks) == 0 {
			existing.ErrorCode = "PARSE_ERROR"
			existing.ErrorMessage = "could not parse edited error block; ensure a valid Host/Match header and directives are present"
			summary.UpdatedQuarantined = append(summary.UpdatedQuarantined, existing.ID)
			continue
		}
		candidate := parsedDoc.Blocks[0]
		candidate.ID = existing.ID
		candidate.SourceFile = existing.SourceFile
		candidate.Tags = existing.Tags.Clone()

		if candidate.CanonicalSignature() == existing.CanonicalSignature() && wasCommented {
			continue
		}
		cv := e.validateCandidate(candidate, blocks, existing.ID)
		if cv.hasError() {
			applyValidationError(candidate, cv)
			replaceBlockByID(blocks, existing.ID, candidate)
			blockByID[existing.ID] = candidate
			summary.UpdatedQuarantined = append(summary.UpdatedQuarantined, existing.ID)
		} else {
			clearValidationError(candidate)
			candidate.Status = sshconfig.StatusPendingConfirmation
			replaceBlockByID(blocks, existing.ID, candidate)
			blockByID[existing.ID] = candidate
			summary.PromotedFromQuarant = append(summary.PromotedFromQuarant, existing.ID)
		}
	}

	// Step 1b: Reconcile edits inside conf.pending.d/*.conf.
	pendingFiles := readConfDir(e.Layout.PendingDir)
	for _, name := range sortedKeys(pendingFiles) {
		content := pendingFiles[name]
		if sshconfig.ContentHash(content) == st.LastPending[name] {
			continue
		}
		summary.PendingDrifted = true
		id := blockIDFromConfFilename(name)
		rawBody := ParsePendingBlockFile(content)
		filePath := filepath.Join(e.Layout.PendingDir, name)

		existing, ok := blockByID[id]
		if !ok {
			parsedDoc, perr := sshconfig.Parse(filePath, rawBody)
			if perr != nil {
				continue
			}
			for _, cand := range parsedDoc.Blocks {
				cand.ID = nextSeededBlockID(st.NodeSeed, cand, blocks, st.RetiredIDs)
				cand.SourceFile = filePath
				cv := e.validateCandidate(cand, blocks, "")
				if cv.hasError() {
					applyValidationError(cand, cv)
					blocks = append(blocks, cand)
					blockByID[cand.ID] = cand
					summary.NewQuarantined = append(summary.NewQuarantined, cand.ID)
				} else {
					clearValidationError(cand)
					cand.Status = sshconfig.StatusPendingConfirmation
					blocks = append(blocks, cand)
					blockByID[cand.ID] = cand
					summary.NewPending = append(summary.NewPending, cand.ID)
				}
			}
			continue
		}

		parsedDoc, perr := sshconfig.Parse(filePath, rawBody)
		if perr != nil || len(parsedDoc.Blocks) == 0 {
			existing.Status = sshconfig.StatusQuarantined
			existing.ErrorCode = "PARSE_ERROR"
			existing.ErrorMessage = "edited pending block is empty or unparseable"
			summary.NewQuarantined = append(summary.NewQuarantined, existing.ID)
			continue
		}
		candidate := parsedDoc.Blocks[0]
		candidate.ID = existing.ID
		candidate.SourceFile = existing.SourceFile
		candidate.Tags = existing.Tags.Clone()
		if candidate.CanonicalSignature() == existing.CanonicalSignature() {
			continue
		}
		cv := e.validateCandidate(candidate, blocks, existing.ID)
		if cv.hasError() {
			applyValidationError(candidate, cv)
			replaceBlockByID(blocks, existing.ID, candidate)
			blockByID[existing.ID] = candidate
			summary.NewQuarantined = append(summary.NewQuarantined, existing.ID)
		} else {
			clearValidationError(candidate)
			candidate.Status = sshconfig.StatusPendingConfirmation
			replaceBlockByID(blocks, existing.ID, candidate)
			blockByID[existing.ID] = candidate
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
			if isManagedPendingInclude(db) {
				continue
			}
			stripManagedBanner(db)
			if _, unchanged := activeBySig[db.CanonicalSignature()]; unchanged {
				continue
			}

			cand := db.Clone()
			cand.ID = nextSeededBlockID(st.NodeSeed, cand, blocks, st.RetiredIDs)
			cand.SourceFile = e.Layout.SSHConfig

			cv := e.validateCandidate(cand, blocks, "")
			if cv.hasError() {
				applyValidationError(cand, cv)
				blocks = append(blocks, cand)
				blockByID[cand.ID] = cand
				summary.NewQuarantined = append(summary.NewQuarantined, cand.ID)
			} else {
				clearValidationError(cand)
				cand.Status = sshconfig.StatusPendingConfirmation
				blocks = append(blocks, cand)
				blockByID[cand.ID] = cand
				summary.NewPending = append(summary.NewPending, cand.ID)
			}
		}
	}

	// Step 3: Re-render ~/.ssh/config + conf.pending.d/ + conf.errors.d/ atomically and commit.
	detail := fmt.Sprintf("sync: main_drifted=%v pending_drifted=%v errors_drifted=%v pending=%d quarantined=%d promoted=%d",
		summary.MainDrifted, summary.PendingDrifted, summary.ErrorsDrifted, len(summary.NewPending), len(summary.NewQuarantined), len(summary.PromotedFromQuarant))
	if err := e.renderAndCommit(ctx, st, blocks, st.TrailingComments, nil, "sync_and_render", detail); err != nil {
		return nil, err
	}
	summary.Rendered = true
	return summary, nil
}

// Confirm promotes explicitly named pending_confirmation blocks (by full UUID or
// unique short prefix) to active status in LMDB and sets config.dirty_at in state.lmdb.
//
// CR-006 batching rules:
// - While other pending_confirmation blocks remain, Confirm batches in LMDB without
//   re-rendering ~/.ssh/config (caller may still run `render` manually anytime).
// - Once 0 pending blocks remain (and renderIfClear is true), Confirm runs full organic
//   cross-block validation + safety guards (load ceiling, agent/credential hooks) and
//   auto-renders ~/.ssh/config if all guards pass.
// - Bulk --all confirmation is intentionally disabled (CR-007).
func (e *Engine) Confirm(ctx context.Context, ids []string, renderIfClear bool) (*ConfirmResult, error) {
	if len(ids) == 0 {
		return nil, errors.New("confirm requires at least one pending block UUID (or unique short prefix)")
	}
	st, err := e.LoadState()
	if err != nil {
		return nil, err
	}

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
	var remainingPending int
	hasCredChanges := false
	var affectedCredIDs []string

	for _, b := range st.Blocks {
		cp := b.Clone()
		if cp.Status == sshconfig.StatusPendingConfirmation && idSet[cp.ID] {
			clearValidationError(cp)
			cp.Status = sshconfig.StatusActive
			if blockTouchesCredentials(cp) {
				hasCredChanges = true
				affectedCredIDs = append(affectedCredIDs, cp.ID)
			}
			toPromote = append(toPromote, cp)
			promotedIDs = append(promotedIDs, cp.ID)
			continue
		}
		if cp.Status == sshconfig.StatusPendingConfirmation {
			remainingPending++
		}
		blocks = append(blocks, cp)
	}

	if len(promotedIDs) == 0 {
		return nil, errors.New("no matching pending_confirmation blocks found to confirm")
	}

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

	// Preserve earliest dirty_at timestamp and merge credential-change tracking across batched confirms.
	existingDirtyAt, _ := e.Coord.ReadState(statekv.KeyConfigDirtyAt)
	dirtyAt := strings.TrimSpace(existingDirtyAt)
	if dirtyAt == "" {
		dirtyAt = e.guards().Now().Format(time.RFC3339Nano)
	}
	if prevCred, _ := e.Coord.ReadState(statekv.KeyConfigDirtyHasCredChanges); prevCred == "true" {
		hasCredChanges = true
	}
	if prevAff, _ := e.Coord.ReadState(statekv.KeyConfigDirtyAffectedIDs); strings.TrimSpace(prevAff) != "" {
		seen := make(map[string]bool)
		for _, id := range affectedCredIDs {
			seen[id] = true
		}
		for _, id := range strings.Split(prevAff, ",") {
			if id != "" && !seen[id] {
				affectedCredIDs = append(affectedCredIDs, id)
				seen[id] = true
			}
		}
	}

	res := &ConfirmResult{
		ConfirmedIDs:     promotedIDs,
		RemainingPending: remainingPending,
		HasCredChanges:   hasCredChanges,
	}

	// Auto-render ONLY when 0 pending blocks remain AND caller allows render AND all safety guards pass.
	if renderIfClear && remainingPending == 0 {
		// Full organic cross-block validation across the entire merged config before rendering.
		allIssues := sshconfig.ValidateBlocks(blocks, e.Layout.HomeDir, e.Layout.SSHDir)
		var crossErrs []string
		for _, iss := range allIssues {
			if iss.Severity == "error" {
				crossErrs = append(crossErrs, iss.Message)
			}
		}
		if len(crossErrs) > 0 {
			return nil, fmt.Errorf("cross-block validation failed after confirm: %s", strings.Join(crossErrs, "; "))
		}

		decision := e.evaluateAutoRenderGuards(st.AppConfig, remainingPending, hasCredChanges, affectedCredIDs)
		if decision.Allowed {
			if err := e.renderAndCommit(ctx, st, blocks, st.TrailingComments, nil, "confirm_and_render", fmt.Sprintf("confirmed %d blocks (0 pending remaining; auto-rendered)", len(promotedIDs))); err != nil {
				return nil, err
			}
			res.Rendered = true
			return res, nil
		}
		res.BlockedReason = decision.BlockedReason
	} else if remainingPending > 0 {
		res.BlockedReason = "pending_reviews_remaining"
	}

	// Persist batched confirmation in vault.lmdb and mark config.dirty_at in state.lmdb
	// WITHOUT modifying ~/.ssh/config!
	res.DirtyAt = dirtyAt
	ops, err := buildPersistOps(st, blocks, st.TrailingComments, st.LastMain, st.LastPending, st.LastErrors, nil)
	if err != nil {
		return nil, err
	}
	ops = append(ops, writer.TxOp{
		Type:        writer.OpAudit,
		AuditAction: "confirm",
		AuditDetail: fmt.Sprintf("confirmed %d blocks (remaining_pending=%d, dirty_at=%s): %s", len(promotedIDs), remainingPending, dirtyAt, strings.Join(promotedIDs, ", ")),
	})
	statePuts := map[string]string{
		statekv.KeyConfigDirtyAt:             dirtyAt,
		statekv.KeyConfigDirtyHasCredChanges: strconv.FormatBool(hasCredChanges),
		statekv.KeyConfigDirtyAffectedIDs:    strings.Join(affectedCredIDs, ","),
		statekv.KeyStagingPendingCount:       strconv.Itoa(remainingPending),
	}
	if err := e.Coord.Commit(ctx, writer.TxBatch{Ops: ops, StatePuts: statePuts}); err != nil {
		return nil, err
	}
	return res, nil
}

// Render reconciles any external edits first, validates with OpenSSH, creates a
// timestamped backup, and atomically renders ~/.ssh/config + staging/error directories.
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
		// Clean up managed pending/error staging files since initial baseline predates ssh-manager.
		clearConfDir(e.Layout.PendingDir)
		clearConfDir(e.Layout.ErrorsDir)

		ops := []writer.TxOp{{
			Type:        writer.OpAudit,
			AuditAction: "rollback_initial",
			AuditDetail: fmt.Sprintf("restored %d files from immutable initial baseline", len(restored)),
		}}
		statePuts := map[string]string{
			statekv.KeyStagingPendingCount: "0",
			statekv.KeyStagingErrorCount:   "0",
		}
		_ = e.Coord.Commit(ctx, writer.TxBatch{Ops: ops, StatePuts: statePuts})
		return restored, nil
	}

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

	// Restore any backed-up pending/error files if present.
	for _, pair := range []struct{ src, dst string }{
		{filepath.Join(bDir, "conf.pending.d"), e.Layout.PendingDir},
		{filepath.Join(bDir, "conf.errors.d"), e.Layout.ErrorsDir},
	} {
		files := readConfDir(pair.src)
		if len(files) > 0 {
			if err := syncConfDir(pair.dst, files); err != nil {
				return nil, err
			}
			for name := range files {
				restored = append(restored, filepath.Join(pair.dst, name))
			}
		}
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

	pendingFiles := make(map[string]string, len(pending))
	pendingHashes := make(map[string]string, len(pending))
	for _, b := range pending {
		name := pendingBlockFilename(b.ID)
		content := RenderPendingBlockFile(b)
		pendingFiles[name] = content
		pendingHashes[name] = sshconfig.ContentHash(content)
	}

	errorFiles := make(map[string]string, len(quarantined))
	errorHashes := make(map[string]string, len(quarantined))
	for _, b := range quarantined {
		name := errorBlockFilename(b.ID)
		content := RenderErrorBlockFile(b)
		errorFiles[name] = content
		errorHashes[name] = sshconfig.ContentHash(content)
	}

	// Only emit `Include <abs>/conf.pending.d/*.conf` when pending blocks exist!
	// conf.errors.d/ is NEVER included in ~/.ssh/config.
	pendingIncludeGlob := ""
	if len(pending) > 0 {
		pendingIncludeGlob = filepath.Join(e.Layout.PendingDir, "*.conf")
	}
	mainContent := RenderMainConfig(active, trailing, pendingIncludeGlob)

	// Ground-truth OpenSSH validation BEFORE touching ~/.ssh/config or conf.pending.d/!
	if err := e.Verifier.VerifyConfig(mainContent, pendingFiles, probeHosts); err != nil {
		return fmt.Errorf("aborting render — OpenSSH rejected generated config: %w", err)
	}

	if _, err := e.createTimestampedBackup(); err != nil {
		return fmt.Errorf("create backup before render: %w", err)
	}

	if err := paths.EnsureSecureDir(e.Layout.SSHDir); err != nil {
		return err
	}
	if err := syncConfDir(e.Layout.PendingDir, pendingFiles); err != nil {
		return fmt.Errorf("sync conf.pending.d: %w", err)
	}
	if err := syncConfDir(e.Layout.ErrorsDir, errorFiles); err != nil {
		return fmt.Errorf("sync conf.errors.d: %w", err)
	}
	if err := atomicWriteFile(e.Layout.SSHConfig, []byte(mainContent), 0o600); err != nil {
		return fmt.Errorf("write main ssh config: %w", err)
	}

	now := time.Now().UTC().Format(time.RFC3339)
	mainSnap := &Snapshot{
		Path:       e.Layout.SSHConfig,
		SHA256:     sshconfig.ContentHash(mainContent),
		Content:    mainContent,
		RenderedAt: now,
	}

	ops, err := buildPersistOps(prevState, blocks, trailing, mainSnap, pendingHashes, errorHashes, newInitial)
	if err != nil {
		return err
	}
	ops = append(ops, writer.TxOp{
		Type:        writer.OpAudit,
		AuditAction: auditAction,
		AuditDetail: auditDetail,
	})
	statePuts := map[string]string{
		statekv.KeyConfigLastRenderedAt: now,
		statekv.KeyStagingPendingCount:  strconv.Itoa(len(pending)),
		statekv.KeyStagingErrorCount:    strconv.Itoa(len(quarantined)),
	}
	stateDels := []string{
		statekv.KeyConfigDirtyAt,
		statekv.KeyConfigDirtyHasCredChanges,
		statekv.KeyConfigDirtyAffectedIDs,
	}
	return e.Coord.Commit(ctx, writer.TxBatch{
		Ops:          ops,
		StatePuts:    statePuts,
		StateDeletes: stateDels,
	})
}

func (e *Engine) validateCandidate(cand *sshconfig.Block, existing []*sshconfig.Block, ignoreID string) candidateValidation {
	var (
		errMsgs []string
		code    string
	)

	// 1. Go semantic validation.
	issues := sshconfig.ValidateBlocks([]*sshconfig.Block{cand}, e.Layout.HomeDir, e.Layout.SSHDir)
	hasPortErr := false
	for _, iss := range issues {
		if iss.Severity == "error" {
			errMsgs = append(errMsgs, iss.Message)
			if code == "" && iss.Code != "" {
				code = iss.Code
			}
			if iss.Code == "INVALID_PORT" {
				hasPortErr = true
			}
		}
	}

	// 2. Check duplicate exact Host conflict against other pending blocks.
	if cand.Kind == sshconfig.BlockHost {
		for _, other := range existing {
			if other.ID == ignoreID || other.Status == sshconfig.StatusQuarantined || other.Kind != sshconfig.BlockHost {
				continue
			}
			if other.Status == sshconfig.StatusPendingConfirmation {
				for _, p1 := range cand.Patterns {
					if !sshconfig.IsExactHostAlias(p1) {
						continue
					}
					for _, p2 := range other.Patterns {
						if p1 == p2 {
							errMsgs = append(errMsgs, fmt.Sprintf("conflicting duplicate Host %q already pending confirmation in %s", p1, other.ID))
							if code == "" {
								code = "DUPLICATE_PENDING_HOST"
							}
						}
					}
				}
			}
		}
	}

	// 3. OpenSSH ground-truth verification.
	var openSSHOut string
	if verr := e.Verifier.VerifySingleBlock(cand); verr != nil {
		openSSHOut = verr.Error()
		errMsgs = append(errMsgs, openSSHOut)
		if code == "" {
			code = "OPENSSH_VERIFY_ERROR"
		}
	}

	var suggestion string
	if hasPortErr {
		suggestEnabled := true
		if cfg, cerr := e.LoadConfig(); cerr == nil && cfg != nil {
			suggestEnabled = cfg.Validation.SuggestKnownHostsPorts
		}
		if suggestEnabled {
			if sug := sshconfig.SuggestPortFromKnownHosts(cand, e.Layout.HomeDir, e.Layout.SSHDir); sug != nil {
				suggestion = sug.Format()
			}
		}
	}

	return candidateValidation{
		Code:          code,
		Message:       strings.Join(errMsgs, "; "),
		OpenSSHOutput: openSSHOut,
		Suggestion:    suggestion,
	}
}

// FilterIssues applies durable domain/validation settings (warn_wildcard_shadowing toggle
// and per-block suppressed_warnings) while never suppressing hard errors.
func FilterIssues(issues []sshconfig.Issue, cfg *config.AppConfig) []sshconfig.Issue {
	if cfg == nil {
		return issues
	}
	out := make([]sshconfig.Issue, 0, len(issues))
	for _, iss := range issues {
		if iss.Severity != "error" {
			if iss.Code == "WILDCARD_SHADOWED_DIRECTIVE" && !cfg.Validation.WarnWildcardShadowing {
				continue
			}
			if iss.BlockID != "" && cfg.IsWarningSuppressed(iss.BlockID, iss.Code) {
				continue
			}
		}
		out = append(out, iss)
	}
	return out
}

func applyValidationError(b *sshconfig.Block, cv candidateValidation) {
	b.Status = sshconfig.StatusQuarantined
	b.ErrorCode = cv.Code
	b.ErrorMessage = cv.Message
	b.OpenSSHOutput = cv.OpenSSHOutput
	b.Suggestion = cv.Suggestion
}

func clearValidationError(b *sshconfig.Block) {
	b.ErrorCode = ""
	b.ErrorMessage = ""
	b.OpenSSHOutput = ""
	b.Suggestion = ""
}

func (e *Engine) writeInitialBackupFiles(baseline *InitialBaseline) error {
	if err := paths.EnsureSecureDir(e.Layout.BackupsDir); err != nil {
		return err
	}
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
	for _, pair := range []struct{ src, name string }{
		{e.Layout.PendingDir, "conf.pending.d"},
		{e.Layout.ErrorsDir, "conf.errors.d"},
	} {
		files := readConfDir(pair.src)
		if len(files) > 0 {
			if err := syncConfDir(filepath.Join(dir, pair.name), files); err != nil {
				return "", err
			}
		}
	}

	// Prune oldest timestamped backups exceeding domain/audit.backup_max_count,
	// STRICTLY preserving backups/initial/ forever (CR-012).
	maxBackups := config.Defaults().Audit.BackupMaxCount
	if cfg, cerr := e.LoadConfig(); cerr == nil && cfg != nil && cfg.Audit.BackupMaxCount > 0 {
		maxBackups = cfg.Audit.BackupMaxCount
	}
	_ = e.pruneTimestampedBackups(maxBackups)

	return dir, nil
}

func (e *Engine) pruneTimestampedBackups(maxCount int) error {
	if maxCount <= 0 {
		return nil
	}
	entries, err := os.ReadDir(e.Layout.BackupsDir)
	if err != nil {
		return err
	}
	var dirs []string
	for _, ent := range entries {
		if !ent.IsDir() || ent.Name() == "initial" {
			continue
		}
		dirs = append(dirs, ent.Name())
	}
	if len(dirs) <= maxCount {
		return nil
	}
	sort.Strings(dirs)
	toRemove := len(dirs) - maxCount
	for i := 0; i < toRemove; i++ {
		_ = os.RemoveAll(filepath.Join(e.Layout.BackupsDir, dirs[i]))
	}
	return nil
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

func syncConfDir(dir string, files map[string]string) error {
	if err := paths.EnsureSecureDir(dir); err != nil {
		return err
	}
	// Write/update current files atomically with mode 0600.
	for name, content := range files {
		if err := atomicWriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			return err
		}
	}
	// Remove stale *.conf files no longer in the set.
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".conf") {
			continue
		}
		if _, keep := files[ent.Name()]; !keep {
			_ = os.Remove(filepath.Join(dir, ent.Name()))
		}
	}
	return nil
}

func readConfDir(dir string) map[string]string {
	out := make(map[string]string)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".conf") {
			continue
		}
		if raw, rerr := os.ReadFile(filepath.Join(dir, ent.Name())); rerr == nil {
			out[ent.Name()] = string(raw)
		}
	}
	return out
}

func clearConfDir(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, ent := range entries {
		if !ent.IsDir() && strings.HasSuffix(ent.Name(), ".conf") {
			_ = os.Remove(filepath.Join(dir, ent.Name()))
		}
	}
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func readFileString(path string) (string, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	return string(b), true
}

func isManagedPendingInclude(b *sshconfig.Block) bool {
	if b.Kind != sshconfig.BlockInclude {
		return false
	}
	for _, p := range b.Patterns {
		if strings.Contains(p, "conf.pending.d") || strings.Contains(p, "ssh-manager-review.conf") {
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
