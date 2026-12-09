package config

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Domain key names stored in vault.lmdb sub-DB `tool_config`.
const (
	DomainStorage    = "domain/storage"
	DomainRender     = "domain/render"
	DomainAudit      = "domain/audit"
	DomainValidation = "domain/validation"
	DomainUI         = "domain/ui"
	DomainTags       = "domain/tags"
)

// AllDomains returns all durable config domain keys in deterministic order.
var AllDomains = []string{
	DomainStorage,
	DomainRender,
	DomainAudit,
	DomainValidation,
	DomainUI,
	DomainTags,
}

// StorageConfig governs LMDB sizing, auto-growth, and compaction thresholds.
type StorageConfig struct {
	InitialSizeMultiplier int   `json:"initial_size_multiplier"`
	MinVaultMapSizeBytes  int64 `json:"min_vault_mapsize_bytes"`
	MinStateMapSizeBytes  int64 `json:"min_state_mapsize_bytes"`
	MaxMapSizeBytes       int64 `json:"max_mapsize_bytes"`
	ResizeThresholdPct    int   `json:"resize_threshold_pct"`
	GrowthFactor          int   `json:"growth_factor"`
	VaultMapSizeBytes     int64 `json:"vault_mapsize_bytes"`
	StateMapSizeBytes     int64 `json:"state_mapsize_bytes"`
}

// RenderConfig governs batched confirmations, dirty-flag expiry, and safety guards.
type RenderConfig struct {
	AutoRenderMaxLoadPct int    `json:"auto_render_max_load_pct"`
	DirtyPromptExpiry    string `json:"dirty_prompt_expiry"`
	DirtyCheckDebounce   string `json:"dirty_check_debounce"`
}

// AuditConfig governs bounded FIFO retention for audit_log and render backups.
type AuditConfig struct {
	MaxEntries     int    `json:"max_entries"`
	MaxAge         string `json:"max_age"`
	MaxBytes       int64  `json:"max_bytes"`
	BackupMaxCount int    `json:"backup_max_count"`
}

// ValidationConfig governs cross-block lint checks and per-block warning suppressions.
type ValidationConfig struct {
	WarnWildcardShadowing  bool                `json:"warn_wildcard_shadowing"`
	SuggestKnownHostsPorts bool                `json:"suggest_known_hosts_ports"`
	SuppressedWarnings     map[string][]string `json:"suppressed_warnings,omitempty"`
}

// UIConfig governs terminal visual accessibility defaults.
type UIConfig struct {
	ColorMode string `json:"color_mode"` // auto | always | never
}

// TagsConfig governs optional tagging behavior (for future index/seeding use).
type TagsConfig struct {
	AutoSeedFromIncludes bool `json:"auto_seed_from_includes"`
}

// AppConfig is the complete durable configuration aggregated across all logical domains.
type AppConfig struct {
	Storage    StorageConfig    `json:"storage"`
	Render     RenderConfig     `json:"render"`
	Audit      AuditConfig      `json:"audit"`
	Validation ValidationConfig `json:"validation"`
	UI         UIConfig         `json:"ui"`
	Tags       TagsConfig       `json:"tags"`
}

// Defaults returns the Schema v2 default AppConfig.
func Defaults() *AppConfig {
	return &AppConfig{
		Storage: StorageConfig{
			InitialSizeMultiplier: 3,
			MinVaultMapSizeBytes:  4 << 20,   // 4 MiB
			MinStateMapSizeBytes:  1 << 20,   // 1 MiB
			MaxMapSizeBytes:       512 << 20, // 512 MiB
			ResizeThresholdPct:    75,
			GrowthFactor:          2,
			VaultMapSizeBytes:     4 << 20,
			StateMapSizeBytes:     2 << 20,
		},
		Render: RenderConfig{
			AutoRenderMaxLoadPct: 50,
			DirtyPromptExpiry:    "1h",
			DirtyCheckDebounce:   "30s",
		},
		Audit: AuditConfig{
			MaxEntries:     5000,
			MaxAge:         "90d",
			MaxBytes:       10 << 20, // 10 MiB
			BackupMaxCount: 25,
		},
		Validation: ValidationConfig{
			WarnWildcardShadowing:  true,
			SuggestKnownHostsPorts: true,
			SuppressedWarnings:     map[string][]string{},
		},
		UI: UIConfig{
			ColorMode: "auto",
		},
		Tags: TagsConfig{
			AutoSeedFromIncludes: true,
		},
	}
}

// ParseDuration parses standard Go durations plus day ("d") suffixes such as "90d".
func ParseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("empty duration")
	}
	if strings.HasSuffix(s, "d") {
		n, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
		if err != nil || n < 0 {
			return 0, fmt.Errorf("invalid day duration %q", s)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("invalid duration %q", s)
	}
	return d, nil
}

// Validate checks every logical domain for valid ranges and values.
func (c *AppConfig) Validate() error {
	if c.Storage.InitialSizeMultiplier < 1 || c.Storage.InitialSizeMultiplier > 100 {
		return fmt.Errorf("storage.initial_size_multiplier must be 1..100 (got %d)", c.Storage.InitialSizeMultiplier)
	}
	if c.Storage.MinVaultMapSizeBytes < 64<<10 {
		return fmt.Errorf("storage.min_vault_mapsize_bytes must be >= 65536")
	}
	if c.Storage.MinStateMapSizeBytes < 64<<10 {
		return fmt.Errorf("storage.min_state_mapsize_bytes must be >= 65536")
	}
	if c.Storage.MaxMapSizeBytes < c.Storage.MinVaultMapSizeBytes {
		return fmt.Errorf("storage.max_mapsize_bytes must be >= min_vault_mapsize_bytes")
	}
	if c.Storage.ResizeThresholdPct < 10 || c.Storage.ResizeThresholdPct > 99 {
		return fmt.Errorf("storage.resize_threshold_pct must be 10..99 (got %d)", c.Storage.ResizeThresholdPct)
	}
	if c.Storage.GrowthFactor < 2 || c.Storage.GrowthFactor > 8 {
		return fmt.Errorf("storage.growth_factor must be 2..8 (got %d)", c.Storage.GrowthFactor)
	}
	if c.Render.AutoRenderMaxLoadPct < 1 || c.Render.AutoRenderMaxLoadPct > 100 {
		return fmt.Errorf("render.auto_render_max_load_pct must be 1..100 (got %d)", c.Render.AutoRenderMaxLoadPct)
	}
	if _, err := ParseDuration(c.Render.DirtyPromptExpiry); err != nil {
		return fmt.Errorf("render.dirty_prompt_expiry: %w", err)
	}
	if _, err := ParseDuration(c.Render.DirtyCheckDebounce); err != nil {
		return fmt.Errorf("render.dirty_check_debounce: %w", err)
	}
	if c.Audit.MaxEntries < 10 {
		return fmt.Errorf("audit.max_entries must be >= 10 (got %d)", c.Audit.MaxEntries)
	}
	if _, err := ParseDuration(c.Audit.MaxAge); err != nil {
		return fmt.Errorf("audit.max_age: %w", err)
	}
	if c.Audit.MaxBytes < 4096 {
		return fmt.Errorf("audit.max_bytes must be >= 4096 (got %d)", c.Audit.MaxBytes)
	}
	if c.Audit.BackupMaxCount < 1 {
		return fmt.Errorf("audit.backup_max_count must be >= 1 (got %d)", c.Audit.BackupMaxCount)
	}
	switch strings.ToLower(c.UI.ColorMode) {
	case "auto", "always", "never":
		c.UI.ColorMode = strings.ToLower(c.UI.ColorMode)
	default:
		return fmt.Errorf("ui.color_mode must be auto|always|never (got %q)", c.UI.ColorMode)
	}
	if c.Validation.SuppressedWarnings == nil {
		c.Validation.SuppressedWarnings = map[string][]string{}
	}
	return nil
}

// MarshalDomains serializes each logical domain into its dedicated tool_config LMDB value.
func (c *AppConfig) MarshalDomains() (map[string][]byte, error) {
	out := make(map[string][]byte, len(AllDomains))
	pairs := []struct {
		key string
		val any
	}{
		{DomainStorage, c.Storage},
		{DomainRender, c.Render},
		{DomainAudit, c.Audit},
		{DomainValidation, c.Validation},
		{DomainUI, c.UI},
		{DomainTags, c.Tags},
	}
	for _, p := range pairs {
		b, err := json.Marshal(p.val)
		if err != nil {
			return nil, fmt.Errorf("marshal %s: %w", p.key, err)
		}
		out[p.key] = b
	}
	return out, nil
}

// UnmarshalDomain overlays a single domain JSON blob onto c.
func (c *AppConfig) UnmarshalDomain(domainKey string, raw []byte) error {
	switch domainKey {
	case DomainStorage:
		return json.Unmarshal(raw, &c.Storage)
	case DomainRender:
		return json.Unmarshal(raw, &c.Render)
	case DomainAudit:
		return json.Unmarshal(raw, &c.Audit)
	case DomainValidation:
		if err := json.Unmarshal(raw, &c.Validation); err != nil {
			return err
		}
		if c.Validation.SuppressedWarnings == nil {
			c.Validation.SuppressedWarnings = map[string][]string{}
		}
		return nil
	case DomainUI:
		return json.Unmarshal(raw, &c.UI)
	case DomainTags:
		return json.Unmarshal(raw, &c.Tags)
	default:
		return fmt.Errorf("unknown config domain %q", domainKey)
	}
}

// Get returns either the entire config (""), one domain ("render"), or a single field ("render.auto_render_max_load_pct").
func (c *AppConfig) Get(path string) (any, error) {
	p := strings.TrimSpace(strings.ToLower(path))
	if p == "" {
		return c, nil
	}
	switch p {
	case "storage":
		return c.Storage, nil
	case "render":
		return c.Render, nil
	case "audit":
		return c.Audit, nil
	case "validation":
		return c.Validation, nil
	case "ui":
		return c.UI, nil
	case "tags":
		return c.Tags, nil
	case "storage.initial_size_multiplier":
		return c.Storage.InitialSizeMultiplier, nil
	case "storage.min_vault_mapsize_bytes":
		return c.Storage.MinVaultMapSizeBytes, nil
	case "storage.min_state_mapsize_bytes":
		return c.Storage.MinStateMapSizeBytes, nil
	case "storage.max_mapsize_bytes":
		return c.Storage.MaxMapSizeBytes, nil
	case "storage.resize_threshold_pct":
		return c.Storage.ResizeThresholdPct, nil
	case "storage.growth_factor":
		return c.Storage.GrowthFactor, nil
	case "storage.vault_mapsize_bytes":
		return c.Storage.VaultMapSizeBytes, nil
	case "storage.state_mapsize_bytes":
		return c.Storage.StateMapSizeBytes, nil
	case "render.auto_render_max_load_pct":
		return c.Render.AutoRenderMaxLoadPct, nil
	case "render.dirty_prompt_expiry":
		return c.Render.DirtyPromptExpiry, nil
	case "render.dirty_check_debounce":
		return c.Render.DirtyCheckDebounce, nil
	case "audit.max_entries":
		return c.Audit.MaxEntries, nil
	case "audit.max_age":
		return c.Audit.MaxAge, nil
	case "audit.max_bytes":
		return c.Audit.MaxBytes, nil
	case "audit.backup_max_count":
		return c.Audit.BackupMaxCount, nil
	case "validation.warn_wildcard_shadowing":
		return c.Validation.WarnWildcardShadowing, nil
	case "validation.suggest_known_hosts_ports":
		return c.Validation.SuggestKnownHostsPorts, nil
	case "validation.suppressed_warnings":
		return c.Validation.SuppressedWarnings, nil
	case "ui.color_mode":
		return c.UI.ColorMode, nil
	case "tags.auto_seed_from_includes":
		return c.Tags.AutoSeedFromIncludes, nil
	default:
		return nil, fmt.Errorf("unknown config key %q", path)
	}
}

// Set updates a single dotted domain.key scalar value and validates the resulting config.
func (c *AppConfig) Set(path, raw string) error {
	cp := *c
	if c.Validation.SuppressedWarnings != nil {
		cp.Validation.SuppressedWarnings = make(map[string][]string, len(c.Validation.SuppressedWarnings))
		for k, v := range c.Validation.SuppressedWarnings {
			cp.Validation.SuppressedWarnings[k] = append([]string(nil), v...)
		}
	}

	p := strings.TrimSpace(strings.ToLower(path))
	v := strings.TrimSpace(raw)
	switch p {
	case "storage.initial_size_multiplier":
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid integer for %s: %w", path, err)
		}
		cp.Storage.InitialSizeMultiplier = n
	case "storage.min_vault_mapsize_bytes":
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return fmt.Errorf("invalid int64 for %s: %w", path, err)
		}
		cp.Storage.MinVaultMapSizeBytes = n
	case "storage.min_state_mapsize_bytes":
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return fmt.Errorf("invalid int64 for %s: %w", path, err)
		}
		cp.Storage.MinStateMapSizeBytes = n
	case "storage.max_mapsize_bytes":
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return fmt.Errorf("invalid int64 for %s: %w", path, err)
		}
		cp.Storage.MaxMapSizeBytes = n
	case "storage.resize_threshold_pct":
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid integer for %s: %w", path, err)
		}
		cp.Storage.ResizeThresholdPct = n
	case "storage.growth_factor":
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid integer for %s: %w", path, err)
		}
		cp.Storage.GrowthFactor = n
	case "storage.vault_mapsize_bytes":
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return fmt.Errorf("invalid int64 for %s: %w", path, err)
		}
		cp.Storage.VaultMapSizeBytes = n
	case "storage.state_mapsize_bytes":
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return fmt.Errorf("invalid int64 for %s: %w", path, err)
		}
		cp.Storage.StateMapSizeBytes = n
	case "render.auto_render_max_load_pct":
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid integer for %s: %w", path, err)
		}
		cp.Render.AutoRenderMaxLoadPct = n
	case "render.dirty_prompt_expiry":
		cp.Render.DirtyPromptExpiry = v
	case "render.dirty_check_debounce":
		cp.Render.DirtyCheckDebounce = v
	case "audit.max_entries":
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid integer for %s: %w", path, err)
		}
		cp.Audit.MaxEntries = n
	case "audit.max_age":
		cp.Audit.MaxAge = v
	case "audit.max_bytes":
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return fmt.Errorf("invalid int64 for %s: %w", path, err)
		}
		cp.Audit.MaxBytes = n
	case "audit.backup_max_count":
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid integer for %s: %w", path, err)
		}
		cp.Audit.BackupMaxCount = n
	case "validation.warn_wildcard_shadowing":
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("invalid bool for %s: %w", path, err)
		}
		cp.Validation.WarnWildcardShadowing = b
	case "validation.suggest_known_hosts_ports":
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("invalid bool for %s: %w", path, err)
		}
		cp.Validation.SuggestKnownHostsPorts = b
	case "ui.color_mode":
		cp.UI.ColorMode = v
	case "tags.auto_seed_from_includes":
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("invalid bool for %s: %w", path, err)
		}
		cp.Tags.AutoSeedFromIncludes = b
	default:
		return fmt.Errorf("unknown or non-scalar config key %q", path)
	}

	if err := cp.Validate(); err != nil {
		return err
	}
	*c = cp
	return nil
}

// SuppressWarning adds a warning code to blockID's suppression list (deduplicated).
func (c *AppConfig) SuppressWarning(blockID, code string) {
	if c.Validation.SuppressedWarnings == nil {
		c.Validation.SuppressedWarnings = map[string][]string{}
	}
	code = strings.ToUpper(strings.TrimSpace(code))
	for _, existing := range c.Validation.SuppressedWarnings[blockID] {
		if existing == code {
			return
		}
	}
	c.Validation.SuppressedWarnings[blockID] = append(c.Validation.SuppressedWarnings[blockID], code)
	sort.Strings(c.Validation.SuppressedWarnings[blockID])
}

// IsWarningSuppressed reports whether code is suppressed for blockID.
func (c *AppConfig) IsWarningSuppressed(blockID, code string) bool {
	if c == nil || c.Validation.SuppressedWarnings == nil {
		return false
	}
	code = strings.ToUpper(strings.TrimSpace(code))
	for _, existing := range c.Validation.SuppressedWarnings[blockID] {
		if existing == code || existing == "*" {
			return true
		}
	}
	return false
}

// MarshalYAML emits clean, human-readable YAML for on-demand config export (zero external deps).
func (c *AppConfig) MarshalYAML() string {
	var sb strings.Builder
	sb.WriteString("# ssh-manager durable configuration export (stored in vault.lmdb/tool_config)\n")
	sb.WriteString("storage:\n")
	sb.WriteString(fmt.Sprintf("  initial_size_multiplier: %d\n", c.Storage.InitialSizeMultiplier))
	sb.WriteString(fmt.Sprintf("  min_vault_mapsize_bytes: %d\n", c.Storage.MinVaultMapSizeBytes))
	sb.WriteString(fmt.Sprintf("  min_state_mapsize_bytes: %d\n", c.Storage.MinStateMapSizeBytes))
	sb.WriteString(fmt.Sprintf("  max_mapsize_bytes: %d\n", c.Storage.MaxMapSizeBytes))
	sb.WriteString(fmt.Sprintf("  resize_threshold_pct: %d\n", c.Storage.ResizeThresholdPct))
	sb.WriteString(fmt.Sprintf("  growth_factor: %d\n", c.Storage.GrowthFactor))
	sb.WriteString(fmt.Sprintf("  vault_mapsize_bytes: %d\n", c.Storage.VaultMapSizeBytes))
	sb.WriteString(fmt.Sprintf("  state_mapsize_bytes: %d\n", c.Storage.StateMapSizeBytes))

	sb.WriteString("render:\n")
	sb.WriteString(fmt.Sprintf("  auto_render_max_load_pct: %d\n", c.Render.AutoRenderMaxLoadPct))
	sb.WriteString(fmt.Sprintf("  dirty_prompt_expiry: %q\n", c.Render.DirtyPromptExpiry))
	sb.WriteString(fmt.Sprintf("  dirty_check_debounce: %q\n", c.Render.DirtyCheckDebounce))

	sb.WriteString("audit:\n")
	sb.WriteString(fmt.Sprintf("  max_entries: %d\n", c.Audit.MaxEntries))
	sb.WriteString(fmt.Sprintf("  max_age: %q\n", c.Audit.MaxAge))
	sb.WriteString(fmt.Sprintf("  max_bytes: %d\n", c.Audit.MaxBytes))
	sb.WriteString(fmt.Sprintf("  backup_max_count: %d\n", c.Audit.BackupMaxCount))

	sb.WriteString("validation:\n")
	sb.WriteString(fmt.Sprintf("  warn_wildcard_shadowing: %t\n", c.Validation.WarnWildcardShadowing))
	sb.WriteString(fmt.Sprintf("  suggest_known_hosts_ports: %t\n", c.Validation.SuggestKnownHostsPorts))
	if len(c.Validation.SuppressedWarnings) > 0 {
		sb.WriteString("  suppressed_warnings:\n")
		ids := make([]string, 0, len(c.Validation.SuppressedWarnings))
		for id := range c.Validation.SuppressedWarnings {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			sb.WriteString(fmt.Sprintf("    %s:\n", id))
			for _, code := range c.Validation.SuppressedWarnings[id] {
				sb.WriteString(fmt.Sprintf("      - %s\n", code))
			}
		}
	}

	sb.WriteString("ui:\n")
	sb.WriteString(fmt.Sprintf("  color_mode: %q\n", c.UI.ColorMode))

	sb.WriteString("tags:\n")
	sb.WriteString(fmt.Sprintf("  auto_seed_from_includes: %t\n", c.Tags.AutoSeedFromIncludes))
	return sb.String()
}

// ParseImport parses either JSON or YAML exported config text onto a Defaults()-seeded AppConfig.
func ParseImport(raw []byte) (*AppConfig, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil, fmt.Errorf("empty config input")
	}
	cfg := Defaults()
	if strings.HasPrefix(trimmed, "{") {
		if err := json.Unmarshal(raw, cfg); err != nil {
			return nil, fmt.Errorf("parse JSON config: %w", err)
		}
		if err := cfg.Validate(); err != nil {
			return nil, err
		}
		return cfg, nil
	}
	if err := unmarshalYAML(trimmed, cfg); err != nil {
		return nil, fmt.Errorf("parse YAML config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func unmarshalYAML(text string, cfg *AppConfig) error {
	var section, subSection, currentSuppressedID string
	lines := strings.Split(text, "\n")
	for lineNum, rawLine := range lines {
		line := strings.TrimRight(rawLine, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if indent == 0 {
			if !strings.HasSuffix(trimmed, ":") {
				return fmt.Errorf("line %d: expected top-level domain section", lineNum+1)
			}
			section = strings.TrimSuffix(trimmed, ":")
			subSection = ""
			currentSuppressedID = ""
			continue
		}
		if indent == 2 {
			subSection = ""
			currentSuppressedID = ""
			if strings.HasSuffix(trimmed, ":") {
				subSection = strings.TrimSuffix(trimmed, ":")
				continue
			}
			k, v, ok := splitYAMLKV(trimmed)
			if !ok {
				return fmt.Errorf("line %d: invalid key/value %q", lineNum+1, trimmed)
			}
			if err := cfg.Set(section+"."+k, unquoteYAML(v)); err != nil {
				return fmt.Errorf("line %d: %w", lineNum+1, err)
			}
			continue
		}
		if section == "validation" && subSection == "suppressed_warnings" {
			if indent == 4 && strings.HasSuffix(trimmed, ":") {
				currentSuppressedID = unquoteYAML(strings.TrimSuffix(trimmed, ":"))
				continue
			}
			if indent >= 6 && strings.HasPrefix(trimmed, "- ") && currentSuppressedID != "" {
				code := unquoteYAML(strings.TrimSpace(strings.TrimPrefix(trimmed, "- ")))
				cfg.SuppressWarning(currentSuppressedID, code)
				continue
			}
		}
		return fmt.Errorf("line %d: unsupported YAML nesting %q", lineNum+1, trimmed)
	}
	return nil
}

func splitYAMLKV(s string) (string, string, bool) {
	idx := strings.IndexByte(s, ':')
	if idx <= 0 {
		return "", "", false
	}
	k := strings.TrimSpace(s[:idx])
	v := strings.TrimSpace(s[idx+1:])
	// Strip trailing inline comments outside quotes.
	if !strings.HasPrefix(v, "\"") && !strings.HasPrefix(v, "'") {
		if cidx := strings.Index(v, " #"); cidx >= 0 {
			v = strings.TrimSpace(v[:cidx])
		}
	}
	return k, v, true
}

func unquoteYAML(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		if uq, err := strconv.Unquote(s); err == nil {
			return uq
		}
		return s[1 : len(s)-1]
	}
	return s
}
