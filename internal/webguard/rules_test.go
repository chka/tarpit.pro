package webguard

import "testing"

func entry(path string, status int, ua string) Entry {
	return Entry{RemoteIP: "203.0.113.5", Method: "GET", Path: path, Request: "GET " + path + " HTTP/1.1", Status: status, UserAgent: ua}
}

const browserUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"

func TestInstantRules(t *testing.T) {
	traps := trapsFor([]string{"/invoices-archive/", "/old-crm/admin/"})
	cases := []struct {
		path   string
		status int
		ua     string
		want   string
	}{
		{"/.env", 404, browserUA, RuleSensitiveFile},
		{"/.env.production", 200, browserUA, RuleSensitiveFile},
		{"/api/.git/config", 403, browserUA, RuleSensitiveFile},
		{"/.aws/credentials", 404, browserUA, RuleSensitiveFile},
		{"/wp-config.php.bak", 404, browserUA, RuleSensitiveFile},
		{"/config.php~", 404, browserUA, RuleSensitiveFile},
		{"/backup.zip", 200, browserUA, RuleSensitiveFile},
		{"/dump.sql", 404, browserUA, RuleSensitiveFile},
		{"/.DS_Store", 404, browserUA, RuleSensitiveFile},
		{"/static/../../etc/hosts", 400, browserUA, RuleTraversal},
		{"/cgi-bin/.%2e/.%2e/bin/sh", 400, browserUA, RuleTraversal},
		{"/x/%252e%252e/%252e%252e/y", 404, browserUA, RuleTraversal},
		{"/..%5cwindows", 404, browserUA, RuleTraversal},
		{"/HNAP1/", 404, browserUA, RuleExploitProbe},
		{"/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", 404, browserUA, RuleExploitProbe},
		{"/GponForm/diag_Form?images/", 404, browserUA, RuleExploitProbe},
		{"/autodiscover/autodiscover.json?@zdi/Powershell", 404, browserUA, RuleExploitProbe},
		{"/actuator/env", 404, browserUA, RuleExploitProbe},
		{"/manager/html", 404, browserUA, RuleExploitProbe},
		{"/search?q=${jndi:ldap://x/a}", 200, browserUA, RulePayload},
		{"/p?id=1+UNION+SELECT+NULL,2", 200, browserUA, RulePayload},
		{"/p?id=1%20union%20all%20select%20concat(user()),2", 200, browserUA, RulePayload},
		{"/p?id=1/**/union/**/select/**/1,2/**/from/**/users", 200, browserUA, RulePayload},
		{"/x?c=id|sh", 200, browserUA, RulePayload},
		{"/x?c=curl+x+|+bash+-s", 200, browserUA, RulePayload},
		{"/x?f=/etc/passwd", 200, browserUA, RulePayload},
		{"/", 200, "() { :; }; /bin/bash -c id", RulePayload},
		{"/wso.php", 404, browserUA, RuleWebshell},
		{"/wp-content/uploads/2024/01/x.php", 404, browserUA, RuleWebshell},
		{"/wp-login.php", 404, browserUA, RuleAdminProbe},
		{"/blog/wp-login.php", 404, browserUA, RuleAdminProbe},
		{"/phpmyadmin/index.php", 404, browserUA, RuleAdminProbe},
		{"/", 200, "Mozilla/5.0 (compatible; Nuclei - Open-source project)", RuleScannerUA},
		{"/", 200, "sqlmap/1.7", RuleScannerUA},
		{"/invoices-archive/", 404, browserUA, RuleRobotsTrap},
		{"/invoices-archive", 404, browserUA, RuleRobotsTrap},
		{"/old-crm/admin/login", 200, browserUA, RuleHoneylink},
	}
	for _, c := range cases {
		if got := matchInstant(entry(c.path, c.status, c.ua), traps); got != c.want {
			t.Errorf("%s %d %q: got %q want %q", c.path, c.status, c.ua, got, c.want)
		}
	}
}

func TestInstantRulesNegative(t *testing.T) {
	cases := []struct {
		path   string
		status int
		ua     string
	}{
		{"/wp-login.php", 200, browserUA},       // a real WordPress
		{"/wp-admin/", 302, browserUA},          // a real WordPress redirecting to login
		{"/phpmyadmin/", 200, browserUA},        // a real phpMyAdmin
		{"/manager/html", 401, browserUA},       // real Tomcat asking its admin to log in
		{"/config.json", 200, browserUA},        // an app's public config
		{"/downloads/data.zip", 200, browserUA}, // a real download below the root
		{"/blog/post-1", 404, browserUA},        // a dead link
		{"/", 200, browserUA},                   // normal browsing
		{"/search?q=old+wordpress", 200, browserUA},
		{"/", 200, "python-requests/2.31"}, // library alone is only a burst weight
		{"/console/", 200, browserUA},      // a real app's console
		{"/environment/", 200, browserUA},  // not a dotfile
		{"/assets/app.js?v=3", 200, browserUA},
		{"/search?q=union+select", 200, browserUA},   // someone searching for SQL words
		{"/list?filter=a|shape", 200, browserUA},     // a pipe in a filter value
		{"/wp-admin/admin-ajax.php", 403, browserUA}, // stale nonce on a cached page
	}
	for _, c := range cases {
		if got := matchInstant(entry(c.path, c.status, c.ua), nil); got != "" {
			t.Errorf("%s %d %q: got %q want none", c.path, c.status, c.ua, got)
		}
	}
}

func TestLibraryUA(t *testing.T) {
	for _, ua := range []string{"", "python-requests/2.31", "Go-http-client/1.1", "curl/8.4.0", "Wget/1.21", "okhttp/4.9"} {
		if !isLibraryUA(ua) {
			t.Errorf("%q not library", ua)
		}
	}
	if isLibraryUA(browserUA) {
		t.Error("browser is library")
	}
}

func TestNormalisePath(t *testing.T) {
	cases := map[string]string{
		"/order/1234?x=1": "/order/{n}",
		"/u/550e8400-e29b-41d4-a716-446655440000/edit": "/u/{uuid}/edit",
		"/c/0123456789abcdef0123":                      "/c/{hex}",
		"/t/aGVsbG8gd29ybGQgdGhpczEyMw==":              "/t/{b64}",
		"/blog/hello-world":                            "/blog/hello-world",
	}
	for in, want := range cases {
		if got := normalisePath(in); got != want {
			t.Errorf("%s: %s want %s", in, got, want)
		}
	}
}

type fakeSite struct {
	paths   map[string]bool
	present map[string]bool
}

func (f fakeSite) served(p string) bool { return f.paths[stripQuery(p)] }
func (f fakeSite) panelPresent(k string) bool {
	return f.present[k]
}

// A path the site serves is its content: only secrets still fire there.
func TestServedPathsNeverFirePathRules(t *testing.T) {
	k := fakeSite{paths: map[string]bool{
		"/api/jsonws/invoke": true, "/jenkins/script": true, "/docker-compose.yml": true,
		"/kb/.htaccess": true, "/backup.sql": true, "/search": true, "/.env": true,
	}}
	for _, p := range []string{"/api/jsonws/invoke", "/jenkins/script", "/docker-compose.yml", "/kb/.htaccess", "/backup.sql"} {
		if r := matchRules(entry(p, 200, browserUA), nil, k); len(r) != 0 {
			t.Errorf("%s served: %v", p, r)
		}
		if r := matchRules(entry(p, 200, browserUA), nil, nil); len(r) == 0 {
			t.Errorf("%s unknown site: no rule", p)
		}
	}
	if r := matchRules(entry("/search?q=<script>x</script>", 200, browserUA), nil, k); len(r) != 0 {
		t.Errorf("search page echoing <script: %v", r)
	}
	if r := matchRules(entry("/search?q=<script>x</script>", 404, browserUA), nil, k); len(r) == 0 {
		t.Error("<script on a 404 not caught")
	}
	if r := matchRules(entry("/.env", 200, browserUA), nil, k); len(r) == 0 || r[0] != RuleSensitiveFile {
		t.Errorf(".env must fire even when served: %v", r)
	}
}

func TestPresentPanelNeverProbe(t *testing.T) {
	k := fakeSite{present: map[string]bool{"wordpress": true}}
	if r := matchRules(entry("/wp-login.php", 403, browserUA), nil, k); len(r) != 0 {
		t.Errorf("present wordpress: %v", r)
	}
	if r := matchRules(entry("/phpmyadmin/", 404, browserUA), nil, k); len(r) == 0 {
		t.Error("absent phpmyadmin not caught")
	}
}
