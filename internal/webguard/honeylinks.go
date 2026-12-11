package webguard

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"strings"
)

var trapWords = []string{
	"invoices", "clients", "staging", "intranet", "portal", "billing", "reports", "partners",
	"payroll", "accounts", "customers", "contracts", "finance", "vendors", "orders", "hr",
	"members", "support", "legacy", "internal", "uploads", "exports", "media", "documents",
	"crm", "erp", "webmail", "dashboard", "inventory", "projects", "tenders", "quotes",
}

var trapShapes = []string{
	"/%s-archive/",
	"/old-%s/admin/",
	"/%s-backup/",
	"/legacy/%s/",
	"/%s/staff-login/",
	"/private-%s/",
	"/%s-%d/",
	"/old-%s-%d/",
}

func randInt(n int) int {
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		panic(err) // crypto/rand failing means the OS is broken
	}
	return int(v.Int64())
}

// GenerateTrapPaths returns n distinct trap paths that look like forgotten
// parts of a real site. The year component keeps them from colliding with
// pages the customer actually has.
func GenerateTrapPaths(n int) []string {
	seen := map[string]bool{}
	out := make([]string, 0, n)
	for len(out) < n {
		shape := trapShapes[randInt(len(trapShapes))]
		word := trapWords[randInt(len(trapWords))]
		var p string
		if strings.Count(shape, "%") == 2 {
			p = fmt.Sprintf(shape, word, 2014+randInt(9))
		} else {
			p = fmt.Sprintf(shape, word)
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// Even-indexed traps go to robots.txt and odd-indexed ones into hidden page
// links; Snippet and trapsFor must agree so a hit reports the right rule.
func trapRule(i int) string {
	if i%2 == 0 {
		return RuleRobotsTrap
	}
	return RuleHoneylink
}

type trap struct {
	prefix string // always ends in "/"
	rule   string
}

func (t trap) matches(p string) bool {
	return strings.HasPrefix(p, t.prefix) || p+"/" == t.prefix
}

func trapsFor(paths []string) []trap {
	out := make([]trap, 0, len(paths))
	for i, p := range paths {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" || p == "/" {
			continue
		}
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		if !strings.HasSuffix(p, "/") {
			p += "/"
		}
		out = append(out, trap{prefix: p, rule: trapRule(i)})
	}
	return out
}

// Snippet returns robots.txt Disallow lines for half the traps and an HTML
// block of links for the other half. The links are hidden from people
// (off-screen, aria-hidden, out of the tab order) but not with display:none
// alone, which careful scrapers skip.
func Snippet(trapPaths []string) (robots string, html string) {
	var r, h strings.Builder
	for i, p := range trapPaths {
		if trapRule(i) == RuleRobotsTrap {
			if r.Len() == 0 {
				r.WriteString("User-agent: *\n")
			}
			fmt.Fprintf(&r, "Disallow: %s\n", p)
			continue
		}
		if h.Len() == 0 {
			h.WriteString(`<div aria-hidden="true" style="position:absolute;left:-10000px;top:auto;width:1px;height:1px;overflow:hidden">` + "\n")
		}
		fmt.Fprintf(&h, "  <a href=%q rel=\"nofollow\" tabindex=\"-1\">%s</a>\n", p, linkText(p))
	}
	if h.Len() > 0 {
		h.WriteString("</div>\n")
	}
	return r.String(), h.String()
}

func linkText(p string) string {
	words := strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '-' })
	for i, w := range words {
		if w != "" {
			words[i] = strings.ToUpper(w[:1]) + w[1:]
		}
	}
	return strings.Join(words, " ")
}
