package detection

import (
	"slices"
	"strings"
	"testing"
)

func TestMechanismMenusArePlatformSpecificAndSingleSourced(t *testing.T) {
	windows := mechanismsForPlatform(platformWindows)
	if !slices.Contains(windows, "self-load") || !slices.Contains(windows, "static-hygiene") {
		t.Fatalf("Windows menu = %v", windows)
	}
	if slices.Contains(windows, "stager") || slices.Contains(windows, "agent") {
		t.Fatalf("Windows menu leaked Linux mechanisms: %v", windows)
	}
	linux := mechanismsForPlatform(platformLinux)
	if !slices.Contains(linux, "stager") || !slices.Contains(linux, "agent") || !slices.Contains(linux, "static-hygiene") {
		t.Fatalf("Linux menu = %v", linux)
	}
	if slices.Contains(linux, "self-load") || slices.Contains(linux, "remote-thread") {
		t.Fatalf("Linux menu leaked Windows mechanisms: %v", linux)
	}
	promptList := mechanismPromptList(platformWindows)
	if strings.Contains(promptList, "baseline") || !strings.Contains(promptList, "static-hygiene") {
		t.Fatalf("planner mechanism list = %q", promptList)
	}
	if strings.Contains(mechanismCatalogBriefFor(platformWindows), "baseline") {
		t.Fatal("catalog offered baseline as a hypothesis")
	}
}
