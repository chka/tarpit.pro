package cli

import (
	"slices"
	"strings"
	"testing"

	"github.com/tarpit-pro/tarpit-agent/internal/webguard"
)

func TestWebCommandsExist(t *testing.T) {
	for _, sub := range []string{"enable", "disable", "status", "arm", "learn", "off", "snippet", "allow", "exceptions", "unallow", "deny", "denies", "undeny"} {
		c, rest, err := rootCmd.Find([]string{"web", sub})
		if err != nil || len(rest) != 0 || c.Name() != sub {
			t.Errorf("web %s: %v %v %v", sub, c.Name(), rest, err)
		}
	}
}

func TestWebTargets(t *testing.T) {
	all, _ := webTargets("all", false)
	if slices.Contains(all, webguard.FamilyMaze) || len(all) != 8 {
		t.Fatalf("arm/learn all: %v", all)
	}
	if off, _ := webTargets("all", true); !slices.Contains(off, webguard.FamilyMaze) {
		t.Fatalf("off all: %v", off)
	}
	if one, err := webTargets("maze", false); err != nil || one[0] != "maze" {
		t.Fatalf("%v %v", one, err)
	}
	if _, err := webTargets("sql", false); err == nil || !strings.Contains(err.Error(), "secret_files") {
		t.Fatalf("%v", err)
	}
	got := without([]string{"burst", "traps"}, []webguard.Refusal{{Family: "traps"}})
	if len(got) != 1 || got[0] != "burst" {
		t.Fatal(got)
	}
}
