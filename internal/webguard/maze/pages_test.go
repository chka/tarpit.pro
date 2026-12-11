package maze

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func testSite(t *testing.T) *site {
	t.Helper()
	st, err := newSite()
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestListingDeterministicAndDeeper(t *testing.T) {
	st := testSite(t)
	a := st.renderListing("/backup/old/", 80)
	if !bytes.Equal(a, st.renderListing("/backup/old", 80)) {
		t.Fatal("same directory rendered differently")
	}
	if bytes.Equal(a, st.renderListing("/backup/new/", 80)) {
		t.Fatal("different directories rendered the same")
	}
	links := regexp.MustCompile(`href="([^"?]+)"`).FindAllSubmatch(a, -1)
	var dirs int
	for _, l := range links {
		h := string(l[1])
		if h != "../" && strings.HasSuffix(h, "/") {
			dirs++
		}
		if strings.Contains(h, "://") || strings.HasPrefix(h, "/") && !strings.HasPrefix(h, "/icons/") {
			t.Errorf("link %q leaves the current tree", h)
		}
	}
	if dirs < 3 {
		t.Fatalf("only %d deeper links:\n%s", dirs, a)
	}
	if !bytes.Contains(a, []byte("Parent Directory")) || !bytes.Contains(a, []byte("Index of /backup/old")) {
		t.Fatalf("not an autoindex page:\n%s", a)
	}
}

func TestClassify(t *testing.T) {
	for p, want := range map[string]baitKind{
		"/.env":                    baitEnv,
		"/app/.env.production":     baitEnv,
		"/.git/config":             baitGitConfig,
		"/x/.git/HEAD":             baitGitHead,
		"/.aws/credentials":        baitAWS,
		"/config.php.bak":          baitPHPBackup,
		"/wp-config.php.old":       baitPHPBackup,
		"/index.php~":              baitPHPBackup,
		"/backup.sql":              baitSQL,
		"/a/b/../users.sql":        baitSQL,
		"/":                        notBait,
		"/admin/":                  notBait,
		"/notes.txt":               notBait,
		"/environment/":            notBait,
		"/.git/config/../objects/": notBait,
	} {
		if got := classify(p); got != want {
			t.Errorf("classify(%q) = %d, want %d", p, got, want)
		}
	}
}

func TestBaitFilesCarryCreds(t *testing.T) {
	c := Creds{DBName: "shop", DBUser: "web_rw", DBPass: "DbPass123456xx", AWSKeyID: "AKIAABCDEFGHIJKLMNOP",
		AWSSecret: strings.Repeat("a", 40), SMTPPass: "SmtpPass12345x", AdminUser: "admin", AdminPass: "AdminPass1234", GitToken: "glpat-abcdefghij0123456789"}
	st := testSite(t)
	want := map[baitKind][]string{
		baitEnv:       {c.DBPass, c.AWSKeyID, c.AWSSecret, c.SMTPPass, st.Domain, st.Host},
		baitGitConfig: {c.GitToken},
		baitAWS:       {c.AWSKeyID, c.AWSSecret},
		baitPHPBackup: {c.DBPass, c.SMTPPass, "db01." + st.Domain},
		baitSQL:       {c.DBPass, c.AdminPass, c.AWSKeyID, c.AWSSecret},
	}
	for kind, needles := range want {
		_, body := st.renderBait(kind, c)
		for _, n := range needles {
			if !bytes.Contains(body, []byte(n)) {
				t.Errorf("kind %d lacks %q:\n%s", kind, n, body)
			}
		}
		if bytes.Contains(body, []byte("%!")) {
			t.Errorf("kind %d has a format error:\n%s", kind, body)
		}
	}
}

func TestRenderTextStable(t *testing.T) {
	st := testSite(t)
	if !bytes.Equal(st.renderText("/logs/error.log"), st.renderText("/logs/error.log")) {
		t.Fatal("log leaf not deterministic")
	}
	if len(st.renderText("/notes.txt")) == 0 {
		t.Fatal("empty text leaf")
	}
}

var fictionalTLDs = []string{".internal", ".lan", ".corp", ".home.arpa"}

func TestSiteFictionalAndPersisted(t *testing.T) {
	dir := t.TempDir()
	st, err := loadOrCreateSite(dir)
	if err != nil {
		t.Fatal(err)
	}
	var tldOK bool
	for _, tld := range fictionalTLDs {
		tldOK = tldOK || strings.HasSuffix(st.Domain, tld)
	}
	if !tldOK {
		t.Fatalf("domain %q is not under a name that is never delegated", st.Domain)
	}
	if !strings.HasSuffix(st.Host, "."+st.Domain) {
		t.Fatalf("host %q not under %q", st.Host, st.Domain)
	}
	if real, _ := os.Hostname(); real != "" && (strings.Contains(st.Host, real) || strings.Contains(st.Domain, real)) {
		t.Fatalf("site %q/%q carries the real hostname %q", st.Host, st.Domain, real)
	}

	info, err := os.Stat(filepath.Join(dir, siteFile))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("site file mode %v", info.Mode().Perm())
	}
	again, err := loadOrCreateSite(dir)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(st)
	b, _ := json.Marshal(again)
	if !bytes.Equal(a, b) || !bytes.Equal(st.renderListing("/x/", 80), again.renderListing("/x/", 80)) {
		t.Fatal("site identity changed on reload")
	}

	if err := os.WriteFile(filepath.Join(dir, siteFile), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateSite(dir); err != nil {
		t.Fatalf("corrupt site file not replaced: %v", err)
	}
}

func TestSiteVariesPerInstall(t *testing.T) {
	domains, servers, pages := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for i := 0; i < 40; i++ {
		st := testSite(t)
		domains[st.Domain] = true
		servers[st.Server] = true
		pages[string(st.renderListing("/", 80))] = true
	}
	if len(domains) < 35 || len(servers) < 3 || len(pages) < 35 {
		t.Fatalf("installs look alike: %d domains, %d banners, %d root pages of 40", len(domains), len(servers), len(pages))
	}
}

func TestListingFooterUsesFictionalHost(t *testing.T) {
	st := testSite(t)
	st.Signature = true
	page := st.renderListing("/", 443)
	if !bytes.Contains(page, []byte(st.Server+" Server at "+st.Host+" Port 443")) {
		t.Fatalf("footer:\n%s", page)
	}
	st.Signature = false
	if bytes.Contains(st.renderListing("/", 443), []byte("<address>")) {
		t.Fatal("signature shown with it switched off")
	}
}
