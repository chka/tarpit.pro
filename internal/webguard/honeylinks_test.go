package webguard

import (
	"strings"
	"testing"
)

func TestGenerateTrapPaths(t *testing.T) {
	ps := GenerateTrapPaths(8)
	seen := map[string]bool{}
	for _, p := range ps {
		if !strings.HasPrefix(p, "/") || !strings.HasSuffix(p, "/") || seen[p] {
			t.Fatalf("bad or duplicate %q", p)
		}
		seen[p] = true
	}
	if len(ps) != 8 {
		t.Fatal(len(ps))
	}
}

func TestSnippetSplitsAndRulesAgree(t *testing.T) {
	ps := []string{"/a-archive/", "/old-b/admin/", "/c-backup/", "/legacy/d/"}
	robots, html := Snippet(ps)
	if !strings.Contains(robots, "Disallow: /a-archive/") || !strings.Contains(robots, "Disallow: /c-backup/") ||
		strings.Contains(robots, "/old-b/") {
		t.Fatalf("robots:\n%s", robots)
	}
	for _, want := range []string{`href="/old-b/admin/"`, `href="/legacy/d/"`, `aria-hidden="true"`, `tabindex="-1"`, `rel="nofollow"`, "left:-10000px"} {
		if !strings.Contains(html, want) {
			t.Fatalf("html missing %s:\n%s", want, html)
		}
	}
	if strings.Contains(html, "/a-archive/") || strings.Contains(html, "display:none") {
		t.Fatalf("html:\n%s", html)
	}
	traps := trapsFor(ps)
	if matchInstant(entry("/a-archive/", 404, browserUA), traps) != RuleRobotsTrap ||
		matchInstant(entry("/old-b/admin/x", 200, browserUA), traps) != RuleHoneylink {
		t.Fatal("rule kinds disagree with snippet")
	}
}
