package webguard

import (
	"net/url"
	"path"
	"regexp"
	"strings"
)

// Rule names, reported in AttackType as web:<rule> or web-learn:<rule>.
const (
	RuleSensitiveFile = "sensitive-file"
	RuleTraversal     = "traversal"
	RuleExploitProbe  = "exploit-probe"
	RulePayload       = "payload"
	RuleWebshell      = "webshell"
	RuleAdminProbe    = "admin-probe"
	RuleScannerUA     = "scanner-ua"
	// RuleAuthorizedScanner is a commercial vulnerability scanner a customer
	// usually runs on purpose: reported, banned only when configured.
	RuleAuthorizedScanner = "authorized-scanner"
	RuleHoneylink         = "honeylink"
	RuleRobotsTrap        = "robots-trap"
	RuleBurst             = "burst"
)

// secretSegments are never published by a real site, whatever it serves:
// a request for one fires even on a path the site answers.
var secretSegments = map[string]bool{
	".git": true, ".svn": true, ".hg": true, ".bzr": true, ".aws": true, ".ssh": true,
	".htpasswd": true, ".docker": true, ".kube": true, ".npmrc": true, ".pypirc": true,
	".bash_history": true, ".zsh_history": true, ".mysql_history": true, ".pgpass": true,
	".netrc": true, ".git-credentials": true, ".dockercfg": true,
	"id_rsa": true, "id_dsa": true, "id_ecdsa": true, "id_ed25519": true,
}

// sensitiveSegments are usually leaks, but some sites do serve them on
// purpose (a published docker-compose.yml, a knowledge base page about
// .htaccess), so they only count where the site has never served them.
var sensitiveSegments = map[string]bool{
	".ds_store": true, ".htaccess": true, ".idea": true, ".vscode": true,
	"wp-config.php": true, "sftp-config.json": true, "docker-compose.yml": true, "docker-compose.yaml": true,
}

var backupSuffixes = []string{".bak", ".old", ".orig", ".swp", ".swo", ".save", ".backup", ".tmp", ".copy", "~"}

var archiveExts = []string{".zip", ".tar", ".tar.gz", ".tgz", ".gz", ".bz2", ".rar", ".7z", ".sql", ".sql.gz", ".sql.zip"}

var archiveStems = map[string]bool{
	"backup": true, "backups": true, "db": true, "database": true, "dump": true, "site": true,
	"www": true, "wwwroot": true, "web": true, "html": true, "public_html": true, "htdocs": true,
	"data": true, "old": true, "archive": true, "home": true, "root": true, "sql": true,
	"mysql": true, "test": true, "website": true, "src": true, "app": true, "files": true,
}

// Exploit and device probe URLs: nobody browsing a real site asks for these.
var exploitProbes = []string{
	"/cgi-bin/luci", "/hnap1", "/boaform", "/gponform", "eval-stdin.php", "/solr/admin",
	"/actuator/env", "/actuator/heapdump", "/actuator/gateway", "/console/login/loginform.jsp",
	"/owa/auth/x.js", "/setup.cgi", "/tmui/login.jsp", "/remote/fgt_lang", "/vpns/",
	"/dana-na/", "/wls-wsat/", "/_async/asyncresponseservice", "/_ignition/execute-solution",
	"invokefunction", "/developmentserver/metadatauploader", "/shell?cd", "/cgi-bin/.%2e",
	"/goform/set", "/mgmt/tm/util/bash", "/api/jsonws/invoke", "/ecp/default.flt",
	"/webtools/control/", "/struts2-showcase", "/nacos/v1/auth/users", "/jenkins/script",
	"/druid/index.html", "/hudson/script", "/vendor/phpunit/",
}

// Probes that only count on a 4xx miss (see adminMiss): a real deployment of
// that product returns 2xx/3xx and must never be hurt.
var exploitProbes4xx = []string{"/console/", "/manager/html", "/cgi-bin/", "/config.json", "/server-status", "/phpinfo.php", "/info.php"}

// adminPanels are checked only for sites that have never served them; see
// panelKey for how a served one is remembered.
var adminPanels = []string{
	"/wp-login.php", "/wp-admin", "/xmlrpc.php", "/phpmyadmin", "/pma/", "/myadmin", "/adminer.php",
	"/adminer/", "/administrator/", "/user/login", "/admin/login", "/admin.php", "/login.php",
	"/typo3/", "/bitrix/admin", "/umbraco", "/joomla/administrator", "/wp/wp-login.php",
	"/blog/wp-login.php", "/sqladmin", "/dbadmin", "/mysqladmin", "/phppgadmin",
}

var webshellNames = map[string]bool{
	"shell.php": true, "wso.php": true, "c99.php": true, "r57.php": true, "alfa.php": true,
	"xmrlpc.php": true, "alfa-rex.php": true, "b374k.php": true, "indoxploit.php": true,
	"marijuana.php": true, "xleet.php": true, "wso112233.php": true, "leaf.php": true,
	"cmd.php": true, "c100.php": true, "priv8.php": true, "fox.php": true, "0x.php": true,
	"bypass.php": true, "webshell.php": true, "symlink.php": true, "uploader.php": true,
}

// strongPayloadMarkers have no innocent reading in a URL: they fire on any
// response, even a page the site serves.
var strongPayloadMarkers = []string{
	"${jndi:", "${${", "allow_url_include", "auto_prepend_file", "php://input", "php://filter",
	"xp_cmdshell", "/proc/self/environ",
}

// payloadMarkers turn up in real searches, docs and filter values too, so
// in a URL they only count on an error or on a path the site never served.
var payloadMarkers = []string{
	"/etc/passwd", "/etc/shadow", ";wget ", ";curl ", "wget http", "curl http", "$(", "`id`",
	"cmd.exe", "/bin/sh", "/bin/bash", "base64_decode(", "phpinfo()", "<?php", "${ifs}",
	"' or '1'='1", "\" or \"1\"=\"1", " or 1=1", "() {", "sleep(5)", "benchmark(", "waitfor delay",
	"information_schema", "win.ini", "boot.ini", "{{7*7}}", "#{7*7}", "<%=", "<script",
}

// The words alone turn up in real searches and filter values; these need the
// shape of an actual injection.
var payloadPatterns = []*regexp.Regexp{
	regexp.MustCompile(`union(\s|/\*.*?\*/)+(all(\s|/\*.*?\*/)+|distinct\s+)?select\b.*\b(from|null|concat)\b`),
	regexp.MustCompile(`\|\s*(ba)?sh(\s|;|$)`),
}

var traversalMarkers = []string{"../", "..\\", "..%2f", "%2e%2e", "..%5c", "%252e%252e", "..%252f", "%c0%ae", "..;/"}

var scannerUAs = []string{
	"sqlmap", "nuclei", "nikto", "zgrab", "masscan", "nmap", "gobuster", "dirbuster", "dirb/",
	"ffuf", "wfuzz", "feroxbuster", "projectdiscovery", "wpscan", "acunetix",
	"jaeles", "xray", "netsparker", "burpcollaborator", "commix", "whatweb", "joomscan",
	"arachni", "w3af", "skipfish", "fuzz faster u fool", "censysinspect", "l9explore",
	"l9tcpid", "zmeu", "morfeus", "interactsh",
}

// authorizedScannerUAs are commercial scanners companies point at their own
// sites under contract; banning them breaks the customer's compliance scans.
var authorizedScannerUAs = []string{
	"qualys", "nessus", "tenable", "openvas", "rapid7", "insightvm", "nexpose", "expanse",
}

// seoAuditorUAs crawl every link they find, hidden ones included, for SEO
// reports the site owner often ordered.
var seoAuditorUAs = []string{"screaming frog", "ahrefsbot", "semrushbot", "mj12bot", "dotbot"}

func isSEOAuditor(ua string) bool {
	l := strings.ToLower(ua)
	for _, m := range seoAuditorUAs {
		if strings.Contains(l, m) {
			return true
		}
	}
	return false
}

var libraryUAs = []string{
	"python-requests", "go-http-client", "curl/", "wget/", "libwww", "okhttp", "aiohttp",
	"python-urllib", "python-httpx", "java/", "apache-httpclient", "node-fetch", "axios/",
	"undici", "httpie", "lwp::", "ruby", "php/", "scrapy",
}

// views of the path to match against: raw, decoded once, decoded twice, all
// lowercase. Scanners double-encode to slip past filters that decode once.
func pathViews(rawPath string) []string {
	p := strings.ToLower(rawPath)
	views := []string{p}
	cur := p
	for i := 0; i < 2; i++ {
		d, err := url.PathUnescape(cur)
		if err != nil || d == cur {
			break
		}
		views = append(views, d)
		cur = d
	}
	return views
}

func stripQuery(p string) string {
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		return p[:i]
	}
	return p
}

func isLibraryUA(ua string) bool {
	if ua == "" {
		return true
	}
	l := strings.ToLower(ua)
	for _, m := range libraryUAs {
		if strings.HasPrefix(l, m) || strings.Contains(l, " "+m) {
			return true
		}
	}
	return false
}

func is4xx(status int) bool { return status >= 400 && status < 500 }

// adminMiss: 401 means the panel exists and is asking its own admin to log
// in, and 429 is the site rate limiting; neither proves a stranger probed.
func adminMiss(status int) bool { return is4xx(status) && status != 401 && status != 429 }

// matchInstant returns the first instant rule an entry trips, or "".
func matchInstant(e Entry, traps []trap) string {
	if r := matchRules(e, traps, nil); len(r) > 0 {
		return r[0]
	}
	return ""
}

// matchRules returns every kind of instant rule an entry trips, strongest
// evidence first, so a request still counts when the family of its first
// rule is switched off.
func matchRules(e Entry, traps []trap, k site) []string {
	var out []string
	for _, r := range []string{trapHit(e, traps, k), traversalRule(e), payloadRule(e, k), pathRule(e, k), scannerRule(e)} {
		if r != "" {
			out = append(out, r)
		}
	}
	return out
}

// trapHit ignores a trap path the site turns out to serve: the operator
// published a real page there, and its visitors are not crawlers.
func trapHit(e Entry, traps []trap, k site) string {
	if known(k, e.Path) {
		return ""
	}
	for _, t := range traps {
		for _, v := range pathViews(e.Path) {
			if t.matches(stripQuery(v)) {
				return t.rule
			}
		}
	}
	return ""
}

func traversalRule(e Entry) string {
	for _, v := range pathViews(e.Path) {
		for _, m := range traversalMarkers {
			if strings.Contains(v, m) {
				return RuleTraversal
			}
		}
	}
	if strings.Contains(strings.ToLower(e.Request), "../") {
		return RuleTraversal
	}
	return ""
}

// site is what the guard has learned about the customer's site. Rule tests
// pass nil: nothing known.
type site interface {
	served(p string) bool         // on the learned allowlist
	panelPresent(key string) bool // the site really runs this admin panel
}

func known(k site, p string) bool { return k != nil && k.served(p) }

func payloadRule(e Entry, k site) string {
	header := []string{strings.ToLower(e.UserAgent), strings.ToLower(e.Referer)}
	var url []string
	for _, v := range pathViews(e.Path) {
		url = append(url, v, strings.ReplaceAll(v, "+", " "))
	}
	all := append(append([]string(nil), header...), url...)
	for _, s := range all {
		for _, m := range strongPayloadMarkers {
			if strings.Contains(s, m) {
				return RulePayload
			}
		}
		for _, re := range payloadPatterns {
			if re.MatchString(s) {
				return RulePayload
			}
		}
	}
	// A served page answering normally is the site's own search or filter
	// echoing words; headers have no such excuse.
	weak := header
	if e.Status >= 400 || !known(k, e.Path) {
		weak = all
	}
	for _, s := range weak {
		for _, m := range payloadMarkers {
			if strings.Contains(s, m) {
				return RulePayload
			}
		}
	}
	return ""
}

func pathRule(e Entry, k site) string {
	isKnown := known(k, e.Path)
	for _, v := range pathViews(e.Path) {
		if strings.Contains(v, "/autodiscover/autodiscover.json") && strings.Contains(v, "@") && !isKnown {
			return RuleExploitProbe
		}
		if r := matchPath(stripQuery(v), e.Status, isKnown, k); r != "" {
			return r
		}
	}
	return ""
}

func scannerRule(e Entry) string {
	ua := strings.ToLower(e.UserAgent)
	for _, m := range scannerUAs {
		if strings.Contains(ua, m) {
			return RuleScannerUA
		}
	}
	for _, m := range authorizedScannerUAs {
		if strings.Contains(ua, m) {
			return RuleAuthorizedScanner
		}
	}
	return ""
}

// matchPath checks the path rules. Secrets fire everywhere; every other rule
// stays quiet on a path the site serves, because
// there it is the site's own content, not a probe.
func matchPath(p string, status int, isKnown bool, k site) string {
	segs := strings.Split(strings.Trim(p, "/"), "/")
	for _, s := range segs {
		if secretSegments[s] || strings.HasPrefix(s, ".env") {
			return RuleSensitiveFile
		}
	}
	if isKnown {
		return ""
	}
	for _, s := range segs {
		if sensitiveSegments[s] {
			return RuleSensitiveFile
		}
	}
	base := path.Base(p)
	if isBackupOfConfig(base) {
		return RuleSensitiveFile
	}
	if isDumpArchive(base, len(segs) == 1, status) {
		return RuleSensitiveFile
	}

	if webshellNames[base] {
		return RuleWebshell
	}
	if strings.Contains(p, "/wp-content/uploads/") && strings.HasSuffix(base, ".php") {
		return RuleWebshell
	}

	for _, m := range exploitProbes {
		if strings.Contains(p, m) {
			return RuleExploitProbe
		}
	}
	if adminMiss(status) {
		for _, m := range exploitProbes4xx {
			if strings.HasPrefix(p, m) || p+"/" == m {
				return RuleExploitProbe
			}
		}
	}
	if adminMiss(status) {
		if key := panelKey(p); key != "" && (k == nil || !k.panelPresent(key)) {
			return RuleAdminProbe
		}
	}
	return ""
}

// panelKey names the admin panel a path belongs to, or "". Paths of one
// product share a key, so a WordPress site that serves /wp-admin/ is never
// probed for /wp-login.php either. admin-ajax.php is the public front end's
// AJAX endpoint and answers 403 to any cached page with a stale nonce.
func panelKey(p string) string {
	p = strings.ToLower(stripQuery(p))
	if path.Base(p) == "admin-ajax.php" {
		return ""
	}
	for _, m := range adminPanels {
		if strings.HasPrefix(p, m) || p+"/" == m || strings.HasSuffix(p, m) {
			switch {
			case strings.Contains(m, "wp-") || m == "/xmlrpc.php":
				return "wordpress"
			case strings.Contains(m, "myadmin") || m == "/pma/":
				return "phpmyadmin"
			case strings.Contains(m, "administrator"):
				return "joomla"
			}
			return m
		}
	}
	return ""
}

func isBackupOfConfig(base string) bool {
	for _, suf := range backupSuffixes {
		if !strings.HasSuffix(base, suf) {
			continue
		}
		stem := strings.TrimSuffix(base, suf)
		if strings.HasSuffix(stem, ".php") || strings.Contains(stem, "config") ||
			strings.Contains(stem, "settings") || strings.Contains(stem, "database") ||
			strings.HasPrefix(stem, ".env") || strings.HasSuffix(stem, ".sql") {
			return true
		}
	}
	return false
}

// isDumpArchive: a .sql file is never something a site publishes. A
// backup-named archive is, rarely, a real download, so below the web root it
// needs a 4xx to count.
func isDumpArchive(base string, atRoot bool, status int) bool {
	if strings.HasSuffix(base, ".sql") || strings.HasSuffix(base, ".sql.gz") || strings.HasSuffix(base, ".sql.zip") {
		return true
	}
	for _, ext := range archiveExts {
		if strings.HasSuffix(base, ext) && archiveStems[strings.TrimSuffix(base, ext)] {
			return atRoot || is4xx(status)
		}
	}
	return false
}
