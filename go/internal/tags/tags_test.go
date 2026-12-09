package tags

import (
	"encoding/json"
	"testing"
)

func TestTagSetNormalizeAndNonBlocking(t *testing.T) {
	// Empty TagSet marshals cleanly and stays empty.
	var empty TagSet
	if !empty.IsEmpty() || empty.FormatSummary() != "" {
		t.Fatalf("expected empty TagSet, got %+v", empty)
	}

	raw := TagSet{
		Keywords:  []string{"#Prod", "1password", " #prod ", "", "#", "  #Needs-Rotation"},
		Hierarchy: []string{" business ", "client-acme", "", "#linode"},
	}
	norm := raw.Normalize()
	if len(norm.Keywords) != 3 {
		t.Fatalf("expected 3 deduplicated keywords, got %v", norm.Keywords)
	}
	wantKW := []string{"#1password", "#needs-rotation", "#prod"}
	for i, w := range wantKW {
		if norm.Keywords[i] != w {
			t.Fatalf("keyword[%d] = %q, want %q", i, norm.Keywords[i], w)
		}
	}
	// Hierarchy order MUST be strictly preserved.
	wantHier := []string{"business", "client-acme", "linode"}
	if len(norm.Hierarchy) != len(wantHier) {
		t.Fatalf("expected %d hierarchy segments, got %v", len(wantHier), norm.Hierarchy)
	}
	for i, w := range wantHier {
		if norm.Hierarchy[i] != w {
			t.Fatalf("hierarchy[%d] = %q, want %q", i, norm.Hierarchy[i], w)
		}
	}

	b, err := json.Marshal(norm)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	var decoded TagSet
	if err := json.Unmarshal(b, &decoded); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if decoded.FormatSummary() != "path=business/client-acme/linode kw=#1password,#needs-rotation,#prod" {
		t.Fatalf("unexpected FormatSummary: %q", decoded.FormatSummary())
	}
}
