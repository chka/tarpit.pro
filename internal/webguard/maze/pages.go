package maze

import (
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io/fs"
	"log"
	"math/rand/v2"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const siteFile = "maze_site.json"

// site is the fictional server one install pretends to be. It is generated
// once and stored, so bait handed out earlier keeps naming the same hosts and
// the certificate does not change between visits; varying it per install
// keeps every TarPit.pro maze from sharing one fingerprint. Nothing in it
// comes from the real machine, so bait never points at the customer.
type site struct {
	Version     int    `json:"version"`
	Seed        string `json:"seed"`
	Domain      string `json:"domain"`
	Host        string `json:"host"`
	Server      string `json:"server"`
	AppName     string `json:"app_name"`
	DateFormat  string `json:"date_format"`
	EpochYear   int    `json:"epoch_year"`
	Signature   bool   `json:"signature"`
	Description bool   `json:"description"`
	Readme      string `json:"readme"`

	seed []byte
}

var (
	// Apache only, because the listings are mod_autoindex markup.
	siteServers = []string{
		"Apache/2.4.58 (Ubuntu)", "Apache/2.4.52 (Ubuntu)", "Apache/2.4.41 (Ubuntu)",
		"Apache/2.4.62 (Debian)", "Apache/2.4.57 (Debian)", "Apache/2.4.38 (Debian)",
		"Apache/2.4.37 (Rocky Linux)", "Apache/2.4.6 (CentOS)",
	}
	siteWords = []string{
		"harbor", "summit", "ridgeline", "lakeside", "meridian", "bluefield", "westgate",
		"oakline", "granite", "northfield", "riverbend", "clearwater", "stonebridge", "fairview", "kestrel",
	}
	siteHosts   = []string{"web", "www", "app", "portal", "intranet", "srv", "files"}
	siteApps    = []string{"Portal", "Intranet", "Backoffice", "CustomerPortal", "Shop", "Laravel"}
	siteDates   = []string{"2006-01-02 15:04", "02-Jan-2006 15:04"}
	siteReadmes = []string{"", "", "Authorized personnel only.", "Internal file share. Report problems to it@%s"}
)

// loadOrCreateSite reads the stored identity or makes a new one. The domains
// sit under names that are never delegated publicly (.internal, .lan, .corp,
// .home.arpa), so no real organisation can own what the bait points at.
func loadOrCreateSite(dataDir string) (*site, error) {
	p := filepath.Join(dataDir, siteFile)
	raw, err := os.ReadFile(p)
	switch {
	case err == nil:
		var st site
		if jerr := json.Unmarshal(raw, &st); jerr == nil && st.valid() {
			return &st, nil
		}
		log.Printf("Maze: site identity %s unreadable, replacing it", p)
	case !errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("maze: site identity: %w", err)
	}
	st, err := newSite()
	if err != nil {
		return nil, err
	}
	out, err := json.Marshal(st)
	if err != nil {
		return nil, err
	}
	if err := writeFileAtomic(p, out); err != nil {
		return nil, fmt.Errorf("maze: site identity: %w", err)
	}
	return st, nil
}

func (st *site) valid() bool {
	seed, err := hex.DecodeString(st.Seed)
	if err != nil || len(seed) != 32 || st.Domain == "" || st.Server == "" ||
		!strings.HasSuffix(st.Host, "."+st.Domain) || st.DateFormat == "" || st.AppName == "" {
		return false
	}
	st.seed = seed
	return true
}

func newSite() (*site, error) {
	seed := make([]byte, 32)
	if _, err := crand.Read(seed); err != nil {
		return nil, err
	}
	r := rand.New(rand.NewChaCha8([32]byte(seed)))
	pick := func(xs []string) string { return xs[r.IntN(len(xs))] }
	tag := func(n int) string {
		const first, rest = "abcdefghjkmnpqrstuvwxyz", "abcdefghjkmnpqrstuvwxyz23456789"
		b := []byte{first[r.IntN(len(first))]}
		for len(b) < n {
			b = append(b, rest[r.IntN(len(rest))])
		}
		return string(b)
	}
	var domain string
	switch r.IntN(5) {
	case 0:
		domain = "corp-" + tag(4+r.IntN(3)) + ".internal"
	case 1:
		domain = pick(siteWords) + "-" + tag(3+r.IntN(2)) + ".lan"
	case 2:
		domain = fmt.Sprintf("%s%02d.corp", pick(siteWords), 1+r.IntN(98))
	case 3:
		domain = "int." + pick(siteWords) + "-" + tag(3+r.IntN(2)) + ".internal"
	default:
		domain = pick(siteWords) + "-" + tag(4) + ".home.arpa"
	}
	st := &site{
		Version:     1,
		Seed:        hex.EncodeToString(seed),
		Domain:      domain,
		Host:        fmt.Sprintf("%s%02d.%s", pick(siteHosts), 1+r.IntN(12), domain),
		Server:      pick(siteServers),
		AppName:     pick(siteApps),
		DateFormat:  pick(siteDates),
		EpochYear:   2016 + r.IntN(5),
		Signature:   r.IntN(4) != 0,
		Description: r.IntN(2) == 0,
		seed:        seed,
	}
	if rm := pick(siteReadmes); rm != "" {
		if strings.Contains(rm, "%s") {
			rm = fmt.Sprintf(rm, domain)
		}
		st.Readme = rm
	}
	return st, nil
}

type baitKind int

const (
	notBait baitKind = iota
	baitEnv
	baitGitConfig
	baitGitHead
	baitAWS
	baitPHPBackup
	baitSQL
)

// classify picks bait by file name in any directory, because scanners probe
// the same names under every directory the listing shows them.
func classify(p string) baitKind {
	clean := strings.ToLower(path.Clean("/" + p))
	base := path.Base(clean)
	switch {
	case base == ".env" || strings.HasPrefix(base, ".env."):
		return baitEnv
	case strings.HasSuffix(clean, "/.git/config"):
		return baitGitConfig
	case strings.HasSuffix(clean, "/.git/head"):
		return baitGitHead
	case strings.HasSuffix(clean, "/.aws/credentials"):
		return baitAWS
	case strings.Contains(base, ".php.") || strings.HasSuffix(base, ".php~"):
		return baitPHPBackup
	case strings.HasSuffix(base, ".sql"):
		return baitSQL
	}
	return notBait
}

func isAWSConfig(p string) bool {
	return strings.HasSuffix(strings.ToLower(path.Clean("/"+p)), "/.aws/config")
}

// seeded keys every page off the install and its path alone, so a revisit or
// a second crawler sees the same tree and nothing marks it as generated,
// while another install shows a different one.
func (st *site) seeded(p string) *rand.Rand {
	h := sha256.New()
	h.Write(st.seed)
	h.Write([]byte{0})
	h.Write([]byte(path.Clean("/" + p)))
	sum := h.Sum(nil)
	return rand.New(rand.NewPCG(binary.BigEndian.Uint64(sum[:8]), binary.BigEndian.Uint64(sum[8:16])))
}

var (
	dirWords = []string{
		"admin", "archive", "assets", "backup", "backups", "cache", "config", "data", "db",
		"deploy", "dev", "docs", "exports", "files", "includes", "internal", "legacy", "logs",
		"old", "private", "reports", "scripts", "sql", "staging", "storage", "test", "tmp",
		"uploads", "users", "vendor", "2019", "2020", "2021", "2022", "2023", "2024",
	}
	fileNames = []string{
		".env", ".env.production", ".env.local", "backup.sql", "db_dump.sql", "users.sql",
		"config.php.bak", "wp-config.php.bak", "settings.php.old", "index.php~",
		"README.txt", "notes.txt", "error.log", "access.log", "TODO.txt",
	}
	hiddenDirs = []string{".git", ".aws"}
)

type entry struct {
	name  string
	dir   bool
	mtime time.Time
	size  int
}

// renderListing returns an Apache autoindex page for directory p. The sizes
// are those of the files c's address would download.
func (st *site) renderListing(p string, port int, c Creds) []byte {
	r := st.seeded(p)
	dir := path.Clean("/" + p)
	if dir != "/" {
		dir += "/"
	}
	epoch := time.Date(st.EpochYear, 1, 1, 0, 0, 0, 0, time.UTC)
	when := func() time.Time {
		return epoch.Add(time.Duration(r.IntN(6*365*24*60)) * time.Minute)
	}

	seen := map[string]bool{}
	var entries []entry
	add := func(name string, isDir bool) {
		if seen[name] {
			return
		}
		seen[name] = true
		size := 0
		if !isDir {
			_, body := st.renderFile(dir+name, c)
			size = len(body)
		}
		entries = append(entries, entry{name: name, dir: isDir, mtime: when(), size: size})
	}
	for i, n := 0, 3+r.IntN(5); i < n; i++ {
		add(dirWords[r.IntN(len(dirWords))], true)
	}
	if r.IntN(3) == 0 {
		add(hiddenDirs[r.IntN(len(hiddenDirs))], true)
	}
	for i, n := 0, 1+r.IntN(4); i < n; i++ {
		name := fileNames[r.IntN(len(fileNames))]
		// Sizes used to be drawn here. The draw stays so that upgrading an
		// install does not reshuffle a tree crawlers have already seen.
		r.IntN(4 << 20)
		add(name, false)
	}
	if strings.HasSuffix(dir, "/.git/") {
		entries = nil
		add("HEAD", false)
		r.IntN(80)
		add("config", false)
		add("objects", true)
		add("refs", true)
	} else if strings.HasSuffix(dir, "/.aws/") {
		entries = nil
		add("credentials", false)
		add("config", false)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].name < entries[j].name })

	var b strings.Builder
	title := "Index of " + html.EscapeString(strings.TrimSuffix(dir, "/"))
	if dir == "/" {
		title = "Index of /"
	}
	cols, descTH, descTD := 4, "", ""
	if st.Description {
		cols, descTH, descTD = 5, "<th><a href=\"?C=D;O=A\">Description</a></th>", "<td>&nbsp;</td>"
	}
	fmt.Fprintf(&b, "<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 3.2 Final//EN\">\n<html>\n <head>\n  <title>%s</title>\n </head>\n <body>\n<h1>%s</h1>\n", title, title)
	if st.Readme != "" {
		fmt.Fprintf(&b, "<pre>%s</pre>\n", html.EscapeString(st.Readme))
	}
	fmt.Fprintf(&b, "  <table>\n   <tr><th valign=\"top\"><img src=\"/icons/blank.gif\" alt=\"[ICO]\"></th><th><a href=\"?C=N;O=D\">Name</a></th><th><a href=\"?C=M;O=A\">Last modified</a></th><th><a href=\"?C=S;O=A\">Size</a></th>%s</tr>\n   <tr><th colspan=\"%d\"><hr></th></tr>\n", descTH, cols)
	if dir != "/" {
		fmt.Fprintf(&b, "<tr><td valign=\"top\"><img src=\"/icons/back.gif\" alt=\"[PARENTDIR]\"></td><td><a href=\"../\">Parent Directory</a></td><td>&nbsp;</td><td align=\"right\">  - </td>%s</tr>\n", descTD)
	}
	for _, e := range entries {
		icon, alt, href, size := "/icons/text.gif", "[TXT]", e.name, humanSize(e.size)
		if e.dir {
			icon, alt, href, size = "/icons/folder.gif", "[DIR]", e.name+"/", "  - "
		}
		fmt.Fprintf(&b, "<tr><td valign=\"top\"><img src=\"%s\" alt=\"%s\"></td><td><a href=\"%s\">%s</a></td><td align=\"right\">%s  </td><td align=\"right\">%s</td>%s</tr>\n",
			icon, alt, html.EscapeString(href), html.EscapeString(href), e.mtime.Format(st.DateFormat), size, descTD)
	}
	fmt.Fprintf(&b, "   <tr><th colspan=\"%d\"><hr></th></tr>\n</table>\n", cols)
	if st.Signature {
		fmt.Fprintf(&b, "<address>%s Server at %s Port %d</address>\n", st.Server, html.EscapeString(st.Host), port)
	}
	b.WriteString("</body></html>\n")
	return []byte(b.String())
}

// humanSize formats n as Apache's apr_strfsize does, padding included.
func humanSize(n int) string {
	if n < 973 {
		return fmt.Sprintf("%3d ", n)
	}
	for _, unit := range "KMGTPE" {
		rem := n & 1023
		n >>= 10
		if n >= 973 {
			continue
		}
		if n < 9 || n == 9 && rem < 973 {
			tenths := (rem*5 + 256) / 512
			if tenths >= 10 {
				n, tenths = n+1, 0
			}
			return fmt.Sprintf("%d.%d%c", n, tenths, unit)
		}
		if rem >= 512 {
			n++
		}
		return fmt.Sprintf("%3d%c", n, unit)
	}
	return "****"
}

var logPaths = []string{"/", "/index.php", "/login", "/api/v1/orders", "/admin/", "/wp-cron.php", "/cart", "/assets/app.js"}

// renderFile returns the content type and body of a bait or text file.
func (st *site) renderFile(p string, c Creds) (string, []byte) {
	if kind := classify(p); kind != notBait {
		return st.renderBait(kind, c)
	}
	return "text/plain", st.renderText(p)
}

// renderText fills a .txt or .log leaf with plausible filler. It carries no
// bait: only the files a scanner hunts for should hold credentials.
func (st *site) renderText(p string) []byte {
	if isAWSConfig(p) {
		return []byte("[default]\nregion = eu-west-1\noutput = json\n")
	}
	r := st.seeded(p)
	var b strings.Builder
	if strings.HasSuffix(strings.ToLower(p), ".log") {
		t := time.Date(2023, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(r.IntN(500*24)) * time.Hour)
		for i, n := 0, 40+r.IntN(60); i < n; i++ {
			t = t.Add(time.Duration(1+r.IntN(90)) * time.Second)
			fmt.Fprintf(&b, "10.%d.%d.%d - - [%s] \"GET %s HTTP/1.1\" 200 %d\n",
				r.IntN(256), r.IntN(256), 1+r.IntN(254), t.Format("02/Jan/2006:15:04:05 -0700"),
				logPaths[r.IntN(len(logPaths))], 200+r.IntN(40000))
		}
		return []byte(b.String())
	}
	notes := []string{
		"- rotate db password after migration",
		"- move backups off the web root",
		"- staging still points at the old bucket",
		"- remove test accounts before launch",
		"- check cron on the second box",
		"- update deploy key in CI",
		"- ask hosting about the SSL renewal",
	}
	b.WriteString("TODO\n====\n\n")
	for i, n := 0, 3+r.IntN(4); i < n; i++ {
		b.WriteString(notes[r.IntN(len(notes))] + "\n")
	}
	return []byte(b.String())
}

// renderBait returns the content type and body of a bait file for c.
func (st *site) renderBait(kind baitKind, c Creds) (string, []byte) {
	domain := st.Domain
	var s string
	switch kind {
	case baitEnv:
		s = fmt.Sprintf(`APP_NAME=%[9]s
APP_ENV=production
APP_DEBUG=false
APP_URL=https://%[10]s

DB_CONNECTION=mysql
DB_HOST=db01.%[1]s
DB_PORT=3306
DB_DATABASE=%[2]s
DB_USERNAME=%[3]s
DB_PASSWORD=%[4]s

MAIL_MAILER=smtp
MAIL_HOST=smtp.%[1]s
MAIL_PORT=587
MAIL_USERNAME=noreply@%[1]s
MAIL_PASSWORD=%[5]s
MAIL_ENCRYPTION=tls

AWS_ACCESS_KEY_ID=%[6]s
AWS_SECRET_ACCESS_KEY=%[7]s
AWS_DEFAULT_REGION=eu-west-1
AWS_BUCKET=%[8]s-uploads
`, domain, c.DBName, c.DBUser, c.DBPass, c.SMTPPass, c.AWSKeyID, c.AWSSecret, strings.ReplaceAll(domain, ".", "-"), st.AppName, st.Host)
		return "text/plain", []byte(s)
	case baitGitConfig:
		s = fmt.Sprintf(`[core]
	repositoryformatversion = 0
	filemode = true
	bare = false
	logallrefupdates = true
[remote "origin"]
	url = https://deploy:%s@git.%s/web/site.git
	fetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
	remote = origin
	merge = refs/heads/main
`, c.GitToken, domain)
		return "text/plain", []byte(s)
	case baitGitHead:
		return "text/plain", []byte("ref: refs/heads/main\n")
	case baitAWS:
		s = fmt.Sprintf("[default]\naws_access_key_id = %s\naws_secret_access_key = %s\n", c.AWSKeyID, c.AWSSecret)
		return "text/plain", []byte(s)
	case baitPHPBackup:
		s = fmt.Sprintf(`<?php
/** Database settings */
define( 'DB_NAME', '%s' );
define( 'DB_USER', '%s' );
define( 'DB_PASSWORD', '%s' );
define( 'DB_HOST', 'db01.%s' );
define( 'DB_CHARSET', 'utf8mb4' );
define( 'DB_COLLATE', '' );

define( 'SMTP_USER', 'noreply@%s' );
define( 'SMTP_PASS', '%s' );

$table_prefix = 'wp_';

define( 'WP_DEBUG', false );

if ( ! defined( 'ABSPATH' ) ) {
	define( 'ABSPATH', __DIR__ . '/' );
}

require_once ABSPATH . 'wp-settings.php';
`, c.DBName, c.DBUser, c.DBPass, domain, domain, c.SMTPPass)
		return "application/octet-stream", []byte(s)
	case baitSQL:
		s = fmt.Sprintf(`-- MySQL dump 10.13  Distrib 8.0.36, for Linux (x86_64)
--
-- Host: db01.%[5]s    Database: %[1]s
-- ------------------------------------------------------
-- Server version	8.0.36-0ubuntu0.22.04.1

/*!40101 SET NAMES utf8mb4 */;

CREATE USER IF NOT EXISTS '%[2]s'@'%%' IDENTIFIED BY '%[3]s';
GRANT ALL PRIVILEGES ON %[1]s.* TO '%[2]s'@'%%';

DROP TABLE IF EXISTS `+"`users`"+`;
CREATE TABLE `+"`users`"+` (
  `+"`id`"+` int unsigned NOT NULL AUTO_INCREMENT,
  `+"`login`"+` varchar(60) NOT NULL,
  `+"`email`"+` varchar(100) NOT NULL,
  `+"`password`"+` varchar(255) NOT NULL,
  PRIMARY KEY (`+"`id`"+`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

LOCK TABLES `+"`users`"+` WRITE;
-- plaintext kept for the legacy SSO bridge, see ticket
INSERT INTO `+"`users`"+` VALUES (1,'%[4]s','admin@%[5]s','%[6]s');
UNLOCK TABLES;

DROP TABLE IF EXISTS `+"`settings`"+`;
CREATE TABLE `+"`settings`"+` (
  `+"`name`"+` varchar(64) NOT NULL,
  `+"`value`"+` text,
  PRIMARY KEY (`+"`name`"+`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

LOCK TABLES `+"`settings`"+` WRITE;
INSERT INTO `+"`settings`"+` VALUES ('aws_access_key_id','%[7]s'),('aws_secret_access_key','%[8]s'),('smtp_password','%[9]s');
UNLOCK TABLES;
-- Dump completed
`, c.DBName, c.DBUser, c.DBPass, c.AdminUser, domain, c.AdminPass, c.AWSKeyID, c.AWSSecret, c.SMTPPass)
		return "application/sql", []byte(s)
	}
	return "text/plain", nil
}
