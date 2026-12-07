// Attack classification.
//
// The connection to a decoy already proves hostility (see the package
// documentation), so nothing here decides whether to ban. These functions
// only describe the attack for the operator: a type label, named exploits,
// credentials, shell commands and CVE matches.
//
// All matching is substring or regular expression matching against the raw
// captured bytes, deliberately simple: payloads are attacker controlled, so
// no parser here may allocate in proportion to a length field or recurse on
// attacker input. Go's regexp package runs in linear time, so a hostile
// payload cannot trigger catastrophic backtracking even against the CVE
// patterns, which come from the platform rather than this file.
//
// Most lists are matched against a lowercased copy of the payload. A pattern
// that contains capital letters therefore never matches in those lists; see
// the notes beside the affected entries.

package honeypot

import (
	"bytes"
	"regexp"
	"strings"
	"sync"
)

// Attack patterns for detection
var (
	// SQL Injection patterns
	sqliPatterns = []string{
		"union select",
		"union all select",
		"' or '1'='1",
		"' or 1=1",
		"'; drop table",
		"'; delete from",
		"sleep(",
		"benchmark(",
		"waitfor delay",
		"pg_sleep",
	}

	// Command injection patterns
	cmdPatterns = []string{
		"; cat /etc/passwd",
		"| cat /etc/passwd",
		"`cat /etc/passwd`",
		"$(cat /etc/passwd)",
		"; wget ",
		"| wget ",
		"; curl ",
		"| curl ",
		"; nc ",
		"| nc ",
		"; bash -",
		"; /bin/sh",
		"; /bin/bash",
		"$IFS",
		"&&wget",
		"&&curl",
		"&&chmod",
		"; rm -rf",
		"| bash",
		"| sh",
		"`id`",
		"$(id)",
		"; id",
		"; uname",
		"; whoami",
		"; ls ",
		"; pwd",
		"; cat ",
		"| cat ",
		"; echo ",
		"| echo ",
		"exec(",
		"system(",
		"passthru(",
		"popen(",
	}

	// Path traversal patterns. "C:\\Windows\\" is mixed case and is compared
	// against the lowercased payload, so it never matches as written.
	pathTraversalPatterns = []string{
		"../",
		"..\\",
		"%2e%2e/",
		"%2e%2e\\",
		"....//",
		"/etc/passwd",
		"/etc/shadow",
		"/proc/self",
		"C:\\Windows\\",
	}

	// Web shell patterns. exec(, system( and passthru( also appear in
	// cmdPatterns, which is checked first, so here they never decide the
	// type. "Runtime.getRuntime()" is mixed case and never matches the
	// lowercased payload.
	webshellPatterns = []string{
		"<?php",
		"<%@ ",
		"eval(",
		"exec(",
		"system(",
		"passthru(",
		"shell_exec(",
		"base64_decode(",
		"assert(",
		"Runtime.getRuntime()",
	}

	// Known exploit patterns: requests aimed at a specific, named
	// vulnerability or exposed management interface. They are regular
	// expressions matched against the lowercased payload, so the two
	// ProxyShell entries, which contain capitals, never match as written.
	exploitPatterns = []struct {
		pattern string
		name    string
	}{
		{`\$\{jndi:(ldap|rmi|dns)://`, "Log4Shell"},
		{`/_ignition/execute-solution`, "Laravel Ignition RCE"},
		{`/vendor/phpunit`, "PHPUnit RCE"},
		{`/solr/admin/cores`, "Apache Solr RCE"},
		{`/manager/html`, "Tomcat Manager"},
		{`/actuator`, "Spring Boot Actuator"},
		{`/jenkins/`, "Jenkins"},
		{`class\.module\.classLoader`, "Spring4Shell"},
		{`/cgi-bin/luci`, "OpenWRT LuCI"},
		{`/Autodiscover/Autodiscover.xml`, "ProxyShell"},
		{`/ecp/Current/exporttool`, "ProxyShell"},
		{`/api/v1/pods`, "Kubernetes API"},
		{`/druid/`, "Alibaba Druid"},
		{`/geoserver/`, "GeoServer"},
		{`/api/v2/cmdb`, "FortiGate API"},
		{`/telescope/`, "Laravel Telescope"},
		{`/xmlrpc.php`, "WordPress XMLRPC"},
	}

	// Web scanning and reconnaissance patterns: paths that look for a
	// product or a leaked file rather than exploit a flaw. The broad entries
	// (/admin, /login) sit at the end only for readability; the first match
	// in any position yields the same label. "/\.DS_Store" is mixed case and
	// never matches the lowercased payload.
	scanPatterns = []struct {
		pattern string
		name    string
	}{
		{`/wp-content/plugins`, "WordPress Plugin"},
		{`/wp-login`, "WordPress Login"},
		{`/wp-admin`, "WordPress Admin"},
		{`/wp-includes`, "WordPress"},
		{`/wp-json`, "WordPress API"},
		{`/administrator`, "Joomla Admin"},
		{`/user/login`, "Drupal Login"},
		{`/\.env`, "Environment File"},
		{`/config\.php`, "Config File"},
		{`/web\.config`, "IIS Config"},
		{`/phpmyadmin`, "phpMyAdmin"},
		{`/adminer`, "Adminer"},
		{`/console/`, "Console Access"},
		{`/debug/`, "Debug Endpoint"},
		{`/server-status`, "Apache Server Status"},
		{`/server-info`, "Apache Server Info"},
		{`/cgi-bin/`, "CGI Scan"},
		{`/shell`, "Shell Access"},
		{`/remote/login`, "Fortinet VPN"},
		{`/vpn/`, "VPN Endpoint"},
		{`/owa/`, "Outlook Web Access"},
		{`/exchange/`, "Exchange"},
		{`/graphql`, "GraphQL"},
		{`/_debug/`, "Debug Endpoint"},
		{`/swagger`, "Swagger/API Docs"},
		{`/api-docs`, "API Docs"},
		{`/elmah`, "ELMAH Error Log"},
		{`/trace`, "Trace Endpoint"},
		{`/heapdump`, "Heap Dump"},
		{`/\.git/`, "Git Repository"},
		{`/\.svn/`, "SVN Repository"},
		{`/\.DS_Store`, "DS_Store"},
		{`/backup`, "Backup File"},
		{`/dump`, "Data Dump"},
		{`\.sql\b`, "SQL File"},
		{`\.bak\b`, "Backup File"},
		{`/admin`, "Admin Panel"},
		{`/login`, "Login Page"},
		{`/dashboard`, "Dashboard"},
		{`/portal`, "Portal"},
		{`/cpanel`, "cPanel"},
		{`/webmail`, "Webmail"},
		{`/autodiscover`, "Autodiscover"},
		{`/ecp/`, "Exchange Control Panel"},
		{`/remote/`, "Remote Access"},
		{`/setup`, "Setup Wizard"},
		{`/install`, "Installation"},
	}

	// Malware and botnet patterns: family names that IoT bots print or name
	// their binaries after, and the staging idioms of their loaders (cd into
	// a writable tmpfs, fetch, chmod, run). The architecture suffixes match
	// the per-CPU binary names those loaders fetch (bot.mips, bot.arm).
	// Lowercased once at init, see malwarePatternsLower.
	malwarePatterns = []string{
		"MIRAI",
		"MOZI",
		"GAFGYT",
		"BASHLITE",
		"HAJIME",
		"SATORI",
		"TSUNAMI",
		"MUHSTIK",
		"KINSING",
		"XMRIG",
		"/bin/busybox",
		"cd /tmp",
		"chmod 777",
		"chmod +x",
		"wget -O -",
		"curl -O",
		"tftp -g",
		"cd /var/tmp",
		"cd /dev/shm",
		"/tmp/payload",
		"nohup ",
		".x86_64",
		".mips",
		".mpsl",
		".arm",
		".i686",
		"ftpget ",
	}

	// SSH brute force usernames. Not referenced by the classifier at present;
	// kept as the reference list of default account names bots try first.
	sshBruteforceUsers = []string{
		"root",
		"admin",
		"test",
		"user",
		"guest",
		"oracle",
		"mysql",
		"postgres",
		"ftp",
		"ubuntu",
		"pi",
		"deploy",
	}
)

// Compiled regex patterns. log4shellRegex runs on the original payload, not
// the lowercased one, as a second check behind the exploit list; it also
// accepts ldaps. hexPayloadRegex is not referenced by the classifier at
// present.
var (
	log4shellRegex  = regexp.MustCompile(`\$\{jndi:(ldap|rmi|dns|ldaps|rmi)://[^}]+\}`)
	hexPayloadRegex = regexp.MustCompile(`\\x[0-9a-fA-F]{2}`)
)

// Pre-compiled exploit pattern regexes (compiled once at init, used on every payload)
var compiledExploitPatterns []struct {
	regex *regexp.Regexp
	name  string
}

// Pre-compiled scan pattern regexes
var compiledScanPatterns []struct {
	regex *regexp.Regexp
	name  string
}

// Pre-lowered malware patterns (avoid lowering on every call)
var malwarePatternsLower []string

// Pre-compiled CVE signature regexes. The slice is replaced wholesale by
// SetCVESignatures under cveMu, never modified in place, so a reader holding
// the read lock sees one consistent set.
var compiledCVESignatures []struct {
	regex *regexp.Regexp
	sig   CVESignature
}
var cveMu sync.RWMutex

// init compiles the static pattern lists once. MustCompile panics on a bad
// pattern, which is the right failure for a constant in this file: it fails
// every test run rather than a production agent later.
func init() {
	// Compile exploit patterns
	compiledExploitPatterns = make([]struct {
		regex *regexp.Regexp
		name  string
	}, len(exploitPatterns))
	for i, exp := range exploitPatterns {
		compiledExploitPatterns[i] = struct {
			regex *regexp.Regexp
			name  string
		}{
			regex: regexp.MustCompile(exp.pattern),
			name:  exp.name,
		}
	}

	// Compile scan patterns
	compiledScanPatterns = make([]struct {
		regex *regexp.Regexp
		name  string
	}, len(scanPatterns))
	for i, sp := range scanPatterns {
		compiledScanPatterns[i] = struct {
			regex *regexp.Regexp
			name  string
		}{
			regex: regexp.MustCompile(sp.pattern),
			name:  sp.name,
		}
	}

	// Pre-lowercase malware patterns
	malwarePatternsLower = make([]string, len(malwarePatterns))
	for i, p := range malwarePatterns {
		malwarePatternsLower[i] = strings.ToLower(p)
	}

	// Compile CVE signatures (empty by default - loaded from platform)
	compiledCVESignatures = make([]struct {
		regex *regexp.Regexp
		sig   CVESignature
	}, len(cveSignatures))
	for i, sig := range cveSignatures {
		compiledCVESignatures[i] = struct {
			regex *regexp.Regexp
			sig   CVESignature
		}{
			regex: regexp.MustCompile("(?i)" + sig.Pattern),
			sig:   sig,
		}
	}
}

// SetCVESignatures replaces the CVE signatures used for detection. It is
// called by CVEUpdater after loading or fetching signatures.
//
// Patterns are compiled case-insensitively because exploit strings vary in
// case between tools. An empty or invalid pattern is skipped, not fatal: one
// bad signature from the platform must not disable all the others. The new
// set is built before the swap, so DetectCVE never sees a half-built list.
func SetCVESignatures(sigs []CVESignature) {
	cveMu.Lock()
	defer cveMu.Unlock()

	compiled := make([]struct {
		regex *regexp.Regexp
		sig   CVESignature
	}, 0, len(sigs))

	for _, sig := range sigs {
		if sig.Pattern == "" {
			continue
		}
		re, err := regexp.Compile("(?i)" + sig.Pattern)
		if err != nil {
			continue // Skip invalid patterns
		}
		compiled = append(compiled, struct {
			regex *regexp.Regexp
			sig   CVESignature
		}{
			regex: re,
			sig:   sig,
		})
	}

	compiledCVESignatures = compiled
}

// CVESignatureCount returns the number of loaded CVE signatures
func CVESignatureCount() int {
	cveMu.RLock()
	defer cveMu.RUnlock()
	return len(compiledCVESignatures)
}

// DetectAttackType assigns a single type label to a payload.
//
// The stages run from most to least specific because a payload often fits
// several labels and the record keeps one. A Mirai loader on the Telnet port
// is malware, not merely a Telnet login; an HTTP request carrying Log4Shell
// is an exploit, not a scan. Only when no content pattern matches does the
// target port decide, and only when the port says nothing do generic
// heuristics apply.
func DetectAttackType(payload []byte, port int) string {
	payloadLower := strings.ToLower(string(payload))

	// Stage 1: Known malicious patterns (most specific)
	if t := detectByPatterns(payloadLower); t != "" {
		return t
	}
	// Stage 2: Port-specific heuristics
	if t := detectByPort(payloadLower, payload, port); t != "" {
		return t
	}
	// Stage 3: General payload heuristics (HTTP, SSH, auth keywords, binary probes)
	if t := detectByPayloadHeuristics(payloadLower, payload); t != "" {
		return t
	}

	// Nothing recognised. A few bytes are typical of a scanner's generic
	// probe (a CRLF, a NUL); anything longer is an unrecognised protocol.
	if len(payload) < 10 {
		return AttackTypeScan
	}
	return AttackTypeProbe
}

// detectByPatterns checks payload against all known attack pattern lists.
// The list order is the priority order: exploit, malware, SQL injection,
// command injection, path traversal, web shell, web scan.
func detectByPatterns(payloadLower string) string {
	for _, exp := range compiledExploitPatterns {
		if exp.regex.MatchString(payloadLower) {
			return AttackTypeExploit
		}
	}
	for _, pattern := range malwarePatternsLower {
		if strings.Contains(payloadLower, pattern) {
			return AttackTypeMalware
		}
	}
	for _, pattern := range sqliPatterns {
		if strings.Contains(payloadLower, pattern) {
			return AttackTypeSQLi
		}
	}
	for _, pattern := range cmdPatterns {
		if strings.Contains(payloadLower, pattern) {
			return AttackTypeRCE
		}
	}
	for _, pattern := range pathTraversalPatterns {
		if strings.Contains(payloadLower, pattern) {
			return AttackTypePathTraversal
		}
	}
	for _, pattern := range webshellPatterns {
		if strings.Contains(payloadLower, pattern) {
			return AttackTypeWebShell
		}
	}
	for _, sp := range compiledScanPatterns {
		if sp.regex.MatchString(payloadLower) {
			return AttackTypeScan
		}
	}
	return ""
}

// detectByPort applies port-specific heuristics when pattern matching doesn't
// identify the attack.
//
// The rule behind most cases: on an authenticated service (SSH, Telnet,
// databases, RDP, VNC) any client data after connecting is a login attempt,
// because there is nothing else an unauthenticated client can do there. On
// services where reading is possible without credentials (HTTP, SMTP
// greetings, Memcached, SMB negotiation) the default is a scan unless a login
// verb appears. Redis is the exception that warrants RCE: CONFIG SET,
// SLAVEOF/REPLICAOF, EVAL and MODULE LOAD are the standard steps for turning
// an open Redis into code execution.
func detectByPort(payloadLower string, payload []byte, port int) string {
	switch port {
	// SSH: any client data is a key exchange toward a login.
	case 22, 2222:
		if len(payload) > 0 {
			return AttackTypeBruteforce
		}
	// FTP
	case 21:
		if strings.Contains(payloadLower, "user ") || strings.Contains(payloadLower, "pass ") {
			return AttackTypeBruteforce
		}
		if len(payload) > 0 {
			return AttackTypeScan
		}
	// Telnet
	case 23:
		if len(payload) > 0 {
			return AttackTypeBruteforce
		}
	// Database ports: client data is a login handshake.
	case 3306, 5432, 1433, 1521, 27017:
		return AttackTypeBruteforce
	// Redis
	case 6379:
		if strings.Contains(payloadLower, "config set") ||
			strings.Contains(payloadLower, "slaveof") ||
			strings.Contains(payloadLower, "replicaof") ||
			strings.Contains(payloadLower, "eval") ||
			strings.Contains(payloadLower, "module load") {
			return AttackTypeRCE
		}
		if strings.Contains(payloadLower, "auth ") {
			return AttackTypeBruteforce
		}
		return AttackTypeScan
	// Memcached
	case 11211:
		return AttackTypeScan
	// Elasticsearch
	case 9200:
		if strings.Contains(payloadLower, "_search") ||
			strings.Contains(payloadLower, "_cat") ||
			strings.Contains(payloadLower, "_cluster") {
			return AttackTypeScan
		}
		if len(payload) > 0 {
			return AttackTypeScan
		}
	// HTTP/HTTPS
	case 80, 8080, 443, 8443, 8000, 8008, 8081, 8888, 4443:
		if bytes.HasPrefix(payload, []byte("GET ")) ||
			bytes.HasPrefix(payload, []byte("POST ")) ||
			bytes.HasPrefix(payload, []byte("HEAD ")) ||
			bytes.HasPrefix(payload, []byte("PUT ")) ||
			bytes.HasPrefix(payload, []byte("DELETE ")) ||
			bytes.HasPrefix(payload, []byte("OPTIONS ")) ||
			bytes.HasPrefix(payload, []byte("CONNECT ")) ||
			bytes.HasPrefix(payload, []byte("PROPFIND ")) {
			return AttackTypeScan
		}
	// RDP: client data is a connection request toward a login.
	case 3389:
		return AttackTypeBruteforce
	// VNC
	case 5900:
		return AttackTypeBruteforce
	// SMTP
	case 25, 465, 587:
		if strings.Contains(payloadLower, "ehlo") || strings.Contains(payloadLower, "helo") ||
			strings.Contains(payloadLower, "mail from") || strings.Contains(payloadLower, "rcpt to") {
			return AttackTypeScan
		}
		if strings.Contains(payloadLower, "auth login") || strings.Contains(payloadLower, "auth plain") {
			return AttackTypeBruteforce
		}
		if len(payload) > 0 {
			return AttackTypeScan
		}
	// POP3
	case 110, 995:
		if strings.Contains(payloadLower, "user ") || strings.Contains(payloadLower, "pass ") {
			return AttackTypeBruteforce
		}
		return AttackTypeScan
	// IMAP
	case 143, 993:
		if strings.Contains(payloadLower, "login") {
			return AttackTypeBruteforce
		}
		return AttackTypeScan
	// SMB
	case 445:
		return AttackTypeScan
	// IRC
	case 6666, 6667:
		return AttackTypeScan
	}
	return ""
}

// detectByPayloadHeuristics applies general heuristics based on payload
// content, for ports without a rule in detectByPort. The point is to label a
// protocol spoken on a port it does not belong to, for example SSH or HTTP
// aimed at a decoy on an arbitrary high port.
func detectByPayloadHeuristics(payloadLower string, payload []byte) string {
	// HTTP request to any port = scan
	if bytes.HasPrefix(payload, []byte("GET ")) ||
		bytes.HasPrefix(payload, []byte("POST ")) ||
		bytes.HasPrefix(payload, []byte("HEAD ")) ||
		bytes.HasPrefix(payload, []byte("PUT ")) ||
		bytes.HasPrefix(payload, []byte("CONNECT ")) {
		return AttackTypeScan
	}

	// SSH client banner on non-standard port
	if bytes.HasPrefix(payload, []byte("SSH-")) {
		return AttackTypeBruteforce
	}

	// Common auth-related keywords
	if strings.Contains(payloadLower, "password") ||
		strings.Contains(payloadLower, "passwd") ||
		strings.Contains(payloadLower, "login") ||
		strings.Contains(payloadLower, "auth ") ||
		strings.Contains(payloadLower, "user ") {
		return AttackTypeBruteforce
	}

	// Binary protocol probes (for example SMB, RDP and VNC handshakes).
	if len(payload) > 0 && !isPrintableASCII(payload) {
		return AttackTypeProbe
	}

	return ""
}

// ExtractCredentials attempts to extract a username and password from the
// payload of a plaintext protocol. It returns nil when nothing was found or
// the protocol does not carry credentials in the clear (SSH and the binary
// database handshakes, which are not parsed here). Full credential capture
// for these protocols is the job of the emulators in internal/service, which
// complete the handshake; this function only sees what the banner path
// collected.
func ExtractCredentials(payload []byte, port int) *Credentials {
	payloadStr := string(payload)

	switch port {
	case 21:
		// FTP
		return extractFTPCredentials(payloadStr)
	case 22, 2222:
		// SSH - credentials usually not in plaintext
		return nil
	case 23:
		// Telnet
		return extractTelnetCredentials(payloadStr)
	case 3306:
		// MySQL
		return extractMySQLCredentials(payload)
	case 5432:
		// PostgreSQL
		return extractPostgresCredentials(payloadStr)
	case 6379:
		// Redis AUTH
		return extractRedisCredentials(payloadStr)
	}

	return nil
}

// extractFTPCredentials reads USER and PASS commands. The verb is matched
// case-insensitively, as FTP servers do, but only the all-upper and all-lower
// prefixes are stripped from the value.
func extractFTPCredentials(payload string) *Credentials {
	creds := &Credentials{}
	lines := strings.Split(payload, "\r\n")

	for _, line := range lines {
		lineLower := strings.ToLower(line)
		if strings.HasPrefix(lineLower, "user ") {
			creds.Username = strings.TrimPrefix(line, "USER ")
			creds.Username = strings.TrimPrefix(creds.Username, "user ")
		} else if strings.HasPrefix(lineLower, "pass ") {
			creds.Password = strings.TrimPrefix(line, "PASS ")
			creds.Password = strings.TrimPrefix(creds.Password, "pass ")
		}
	}

	if creds.Username != "" || creds.Password != "" {
		return creds
	}
	return nil
}

func extractTelnetCredentials(payload string) *Credentials {
	// Telnet has no command framing: the client types the username at the
	// login prompt and the password after it. The first two whitespace
	// separated words are taken as that pair. This is a guess and misreads
	// sessions that send option negotiation or a single word.
	parts := strings.Fields(payload)
	if len(parts) >= 2 {
		return &Credentials{
			Username: parts[0],
			Password: parts[1],
		}
	}
	return nil
}

func extractMySQLCredentials(payload []byte) *Credentials {
	// The MySQL handshake response is binary and only follows a valid server
	// greeting; the banner path does not send one, so there is nothing to
	// parse here.
	return nil
}

func extractPostgresCredentials(payload string) *Credentials {
	// The startup message carries "user" as a key in a binary parameter
	// list. It is not parsed; both branches return nil.
	if strings.Contains(payload, "user") {
		return nil
	}
	return nil
}

// extractRedisCredentials reads an inline AUTH command at the start of the
// payload. A RESP-framed AUTH (the array form most clients send) does not
// start with "auth " and is not extracted.
func extractRedisCredentials(payload string) *Credentials {
	payloadLower := strings.ToLower(payload)
	if strings.HasPrefix(payloadLower, "auth ") {
		password := strings.TrimPrefix(payload, "AUTH ")
		password = strings.TrimPrefix(password, "auth ")
		password = strings.TrimSpace(password)
		return &Credentials{Password: password}
	}
	return nil
}

// ExtractCommands extracts likely shell commands from the payload, in the
// order found and without duplicates. The payload is split on each separator
// in turn and every fragment is tested with isLikelyCommand; the same command
// can surface from several splits, which is why the result is deduplicated.
func ExtractCommands(payload []byte) []string {
	payloadStr := string(payload)
	var commands []string

	// Split by common command separators
	separators := []string{";", "&&", "||", "|", "\n", "\r\n"}

	for _, sep := range separators {
		if strings.Contains(payloadStr, sep) {
			parts := strings.Split(payloadStr, sep)
			for _, part := range parts {
				cmd := strings.TrimSpace(part)
				if isLikelyCommand(cmd) {
					commands = append(commands, cmd)
				}
			}
		}
	}

	// Deduplicate
	seen := make(map[string]bool)
	unique := make([]string, 0)
	for _, cmd := range commands {
		if !seen[cmd] {
			seen[cmd] = true
			unique = append(unique, cmd)
		}
	}

	return unique
}

// isLikelyCommand reports whether s starts with a common shell command or an
// absolute path into a binary or staging directory. The length bounds keep
// out single characters and whole unsplit blobs. Bare prefixes such as "id"
// also match longer words that start with them; the list favours recall.
func isLikelyCommand(s string) bool {
	if len(s) < 2 || len(s) > 200 {
		return false
	}

	commandPrefixes := []string{
		"cat ", "ls ", "cd ", "wget ", "curl ", "chmod ",
		"echo ", "rm ", "mv ", "cp ", "mkdir ", "touch ",
		"bash ", "sh ", "python ", "perl ", "ruby ", "php ",
		"nc ", "ncat ", "netcat ", "telnet ", "ssh ",
		"id", "whoami", "uname", "pwd", "ps ", "kill ",
		"/bin/", "/usr/bin/", "/tmp/",
	}

	sLower := strings.ToLower(s)
	for _, prefix := range commandPrefixes {
		if strings.HasPrefix(sLower, prefix) {
			return true
		}
	}

	return false
}

// DetectExploits returns the names of every known exploit pattern found in
// the payload. Unlike DetectAttackType it reports all matches, not the first.
func DetectExploits(payload []byte) []string {
	payloadLower := strings.ToLower(string(payload))
	var exploits []string

	for _, exp := range compiledExploitPatterns {
		if exp.regex.MatchString(payloadLower) {
			exploits = append(exploits, exp.name)
		}
	}

	// Check for Log4Shell specifically
	if log4shellRegex.Match(payload) {
		if !contains(exploits, "Log4Shell") {
			exploits = append(exploits, "Log4Shell")
		}
	}

	return exploits
}

func contains(slice []string, item string) bool {
	for _, s := range slice {
		if s == item {
			return true
		}
	}
	return false
}

// isPrintableASCII reports whether more than 70% of payload bytes are
// printable ASCII or line whitespace. The threshold tolerates a text protocol
// with a few binary bytes (Telnet option negotiation) while still flagging
// binary handshakes, which are mostly non-printable.
func isPrintableASCII(payload []byte) bool {
	if len(payload) == 0 {
		return true
	}
	printable := 0
	for _, b := range payload {
		if (b >= 0x20 && b <= 0x7e) || b == '\n' || b == '\r' || b == '\t' {
			printable++
		}
	}
	return float64(printable)/float64(len(payload)) > 0.7
}

// CVESignature is one CVE detection signature as served by the platform.
type CVESignature struct {
	CVEID     string  `json:"cve_id"`
	Name      string  `json:"name"`
	Pattern   string  `json:"pattern"`  // Regex pattern
	Severity  string  `json:"severity"` // CRITICAL, HIGH, MEDIUM, LOW
	CVSSScore float64 `json:"cvss_score"`
}

// cveSignatures is empty: all CVE signatures are fetched from the platform.
// Use `tarpit-pro cve update` to fetch the latest signatures. They are cached
// in cve_signatures.json in the agent's configuration directory (for example
// ~/.tarpit-pro on Linux and macOS).
var cveSignatures = []CVESignature{}

// GetCVESignatures returns the built-in CVE signatures, which is an empty
// list. Use CVEUpdater.GetAllSignatures for the signatures fetched from the
// platform via `tarpit-pro cve update`.
func GetCVESignatures() []CVESignature {
	return cveSignatures
}

// DetectCVE returns every loaded CVE signature that matches the payload. The
// payload is matched as captured, because the patterns are compiled
// case-insensitively already.
func DetectCVE(payload []byte) []CVESignature {
	cveMu.RLock()
	defer cveMu.RUnlock()

	payloadStr := string(payload)
	var matches []CVESignature

	for _, compiled := range compiledCVESignatures {
		if compiled.regex.MatchString(payloadStr) {
			matches = append(matches, compiled.sig)
		}
	}

	return matches
}

// GetCVEByID returns a CVE signature by its ID from the compiled signatures,
// or nil if not found. Signatures must be loaded via SetCVESignatures first.
// The returned pointer is a copy, safe to keep after the set is replaced.
func GetCVEByID(cveID string) *CVESignature {
	cveMu.RLock()
	defer cveMu.RUnlock()

	for _, compiled := range compiledCVESignatures {
		if compiled.sig.CVEID == cveID {
			return &compiled.sig
		}
	}
	return nil
}
