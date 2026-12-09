package version

import "testing"

func TestFullAndCurrent(t *testing.T) {
	origSemVer, origBuild := SemVer, Build
	t.Cleanup(func() {
		SemVer, Build = origSemVer, origBuild
	})

	SemVer = "v0.0.1"
	Build = "7"
	if got := Full(); got != "v0.0.1+7" {
		t.Fatalf("Full() = %q, want %q", got, "v0.0.1+7")
	}
	info := Current()
	if info.SemVer != "v0.0.1" || info.Build != "7" || info.Full != "v0.0.1+7" {
		t.Fatalf("Current() = %+v, unexpected", info)
	}
}
