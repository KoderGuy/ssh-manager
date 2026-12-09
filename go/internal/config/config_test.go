package config

import (
	"encoding/json"
	"testing"
)

func TestDefaultsGetSetAndRoundTripJSONYAML(t *testing.T) {
	cfg := Defaults()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Defaults invalid: %v", err)
	}

	if err := cfg.Set("render.auto_render_max_load_pct", "35"); err != nil {
		t.Fatalf("Set load pct: %v", err)
	}
	if err := cfg.Set("audit.max_entries", "2500"); err != nil {
		t.Fatalf("Set audit max_entries: %v", err)
	}
	if err := cfg.Set("ui.color_mode", "always"); err != nil {
		t.Fatalf("Set color_mode: %v", err)
	}
	cfg.SuppressWarning("7f3a9c12-1111-5000-8000-000000000001", "SHADOWED_DIRECTIVE")

	// Reject out-of-range value without mutating cfg.
	if err := cfg.Set("render.auto_render_max_load_pct", "200"); err == nil {
		t.Fatal("expected error for load pct > 100")
	}
	if got, _ := cfg.Get("render.auto_render_max_load_pct"); got != 35 {
		t.Fatalf("config mutated after failed Set: got %v", got)
	}

	// JSON round-trip.
	jBytes, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	fromJSON, err := ParseImport(jBytes)
	if err != nil {
		t.Fatalf("ParseImport(JSON): %v", err)
	}
	if fromJSON.Render.AutoRenderMaxLoadPct != 35 || fromJSON.Audit.MaxEntries != 2500 || !fromJSON.IsWarningSuppressed("7f3a9c12-1111-5000-8000-000000000001", "SHADOWED_DIRECTIVE") {
		t.Fatalf("JSON round-trip mismatch: %+v", fromJSON)
	}

	// YAML round-trip.
	yStr := cfg.MarshalYAML()
	fromYAML, err := ParseImport([]byte(yStr))
	if err != nil {
		t.Fatalf("ParseImport(YAML): %v\nYAML:\n%s", err, yStr)
	}
	if fromYAML.Render.AutoRenderMaxLoadPct != 35 || fromYAML.Audit.MaxEntries != 2500 || fromYAML.UI.ColorMode != "always" || !fromYAML.IsWarningSuppressed("7f3a9c12-1111-5000-8000-000000000001", "SHADOWED_DIRECTIVE") {
		t.Fatalf("YAML round-trip mismatch: %+v", fromYAML)
	}
}

func TestMarshalAndUnmarshalDomains(t *testing.T) {
	cfg := Defaults()
	cfg.Storage.InitialSizeMultiplier = 5
	cfg.Audit.BackupMaxCount = 12

	doms, err := cfg.MarshalDomains()
	if err != nil {
		t.Fatalf("MarshalDomains: %v", err)
	}
	if len(doms) != len(AllDomains) {
		t.Fatalf("expected %d domains, got %d", len(AllDomains), len(doms))
	}

	restored := Defaults()
	for k, raw := range doms {
		if err := restored.UnmarshalDomain(k, raw); err != nil {
			t.Fatalf("UnmarshalDomain(%s): %v", k, err)
		}
	}
	if restored.Storage.InitialSizeMultiplier != 5 || restored.Audit.BackupMaxCount != 12 {
		t.Fatalf("restored mismatch: %+v", restored)
	}
}
