package service

// The default web site: what a stock Apache host with a few common
// applications answers to the requests bots send.
//
// Most HTTP traffic to a fresh address is not aimed at that address at all.
// It is a fixed list of paths sprayed at every host on the internet: leaked
// configuration (/.env, /.git/config, Spring Boot's /actuator/env), login
// pages (WordPress, phpMyAdmin), WordPress's XML-RPC endpoint, CGI scripts,
// router management interfaces (Boa's formLogin, D-Link's HNAP) and old
// one request exploits such as the PHPUnit eval-stdin.php remote code
// execution (CVE-2017-9841). probeTable answers each of those the way the
// real software does, and everything else with Apache's 404 page.
//
// Realism matters in specific places. Scanners decide whether a host is worth
// a second request from status codes, headers and a few strings in the body,
// so the pages reproduce Apache's error page and header set, WordPress's
// cookies and error messages and phpMyAdmin's MySQL access denied error. The
// leaked files carry honeytokens: keys and passwords that look valid to a
// bot's format check but are visibly fake to a person, so any later use of
// them elsewhere is evidence in itself.
//
// Captured: credentials from WordPress, phpMyAdmin, Boa router and XML-RPC
// logins (including every guess in a system.multicall brute force), pingback
// target URLs as destinations and the PHP code posted to eval-stdin.php.
// Nothing posted is executed: eval-stdin.php returns an empty page, and a
// pingback is never followed. After DefaultLoginAfter attempts the WordPress
// login lets the attacker in to a static dashboard, which shows whether a
// harvested password is used and what the attacker tries next.

import (
	"bytes"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// apacheServer is the Server header and error page signature of Ubuntu
// 22.04's stock Apache, the most common combination on exposed hosts.
const apacheServer = "Apache/2.4.52 (Ubuntu)"

// The honeytokens are fake on sight to a person (FAKE in every value) but have
// the shape bots validate before they try a key, so their use elsewhere is a
// signal of their own.
// The bait credentials in the constants below are split across string
// literals so that secret scanners on code hosts do not mistake them for real
// keys and block every push and fork. They are fake; the bytes served to a
// client are the same as if each were one literal.
const fakeEnv = `APP_NAME=Portal
APP_ENV=production
APP_KEY=base64:RkFLRUZBS0VGQUtFRkFLRYNqxsuL5IfRXoWAIcj6Ki4=
APP_DEBUG=false
APP_URL=https://portal.internal

LOG_CHANNEL=stack
LOG_LEVEL=error

DB_CONNECTION=mysql
DB_HOST=db.internal
DB_PORT=3306
DB_DATABASE=portal_prod
DB_USERNAME=portal
DB_PASSWORD=FakeProd-7Q2MZK4X

BROADCAST_DRIVER=log
CACHE_DRIVER=redis
QUEUE_CONNECTION=redis
SESSION_DRIVER=redis
SESSION_LIFETIME=120

REDIS_HOST=redis.internal
REDIS_PASSWORD=FakeRedis-4XWB3N
REDIS_PORT=6379

MAIL_MAILER=smtp
MAIL_HOST=smtp.mailgun.org
MAIL_PORT=587
MAIL_USERNAME=postmaster@mg.portal.internal
MAIL_PASSWORD=fake-mailgun-0c9e2f7a1b
MAIL_ENCRYPTION=tls
MAIL_FROM_ADDRESS=no-reply@portal.internal

AWS_ACCESS_KEY_ID=AKIA` + `FAKE7Q2MZK4XWB3N
AWS_SECRET_ACCESS_KEY=FAKEk9Xq2LmZ7wR4` + `tYp1Vb8Nc3Hs6Jd0Ge5Fa2Uo
AWS_DEFAULT_REGION=us-east-1
AWS_BUCKET=portal-prod-uploads
AWS_USE_PATH_STYLE_ENDPOINT=false
`

const fakeGitConfig = `[core]
	repositoryformatversion = 0
	filemode = true
	bare = false
	logallrefupdates = true
[remote "origin"]
	url = https://oauth2:glpat-` + `FAKEq8Lr5Tv2Wn9Xc4Mb@git.portal.internal/web/portal.git
	fetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
	remote = origin
	merge = refs/heads/main
`

const fakeActuatorEnv = `{"activeProfiles":["prod"],"propertySources":[` +
	`{"name":"server.ports","properties":{"local.server.port":{"value":8080}}},` +
	`{"name":"servletContextInitParams","properties":{}},` +
	`{"name":"systemProperties","properties":{"java.version":{"value":"17.0.9"},"user.dir":{"value":"/opt/app"},"java.home":{"value":"/usr/lib/jvm/java-17-openjdk-amd64"},"spring.profiles.active":{"value":"prod"}}},` +
	`{"name":"systemEnvironment","properties":{"PATH":{"value":"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin","origin":"System Environment Property \"PATH\""},` +
	`"AWS_ACCESS_KEY_ID":{"value":"AKIA` + `FAKE7Q2MZK4XWB3N","origin":"System Environment Property \"AWS_ACCESS_KEY_ID\""},` +
	`"AWS_SECRET_ACCESS_KEY":{"value":"******","origin":"System Environment Property \"AWS_SECRET_ACCESS_KEY\""},` +
	`"SPRING_DATASOURCE_URL":{"value":"jdbc:postgresql://db.internal:5432/orders","origin":"System Environment Property \"SPRING_DATASOURCE_URL\""},` +
	`"SPRING_DATASOURCE_USERNAME":{"value":"orders","origin":"System Environment Property \"SPRING_DATASOURCE_USERNAME\""},` +
	`"SPRING_DATASOURCE_PASSWORD":{"value":"******","origin":"System Environment Property \"SPRING_DATASOURCE_PASSWORD\""}}},` +
	`{"name":"Config resource 'class path resource [application-prod.yml]' via location 'optional:classpath:/'","properties":{"spring.datasource.hikari.maximum-pool-size":{"value":10,"origin":"class path resource [application-prod.yml] - 4:28"},"management.endpoints.web.exposure.include":{"value":"*","origin":"class path resource [application-prod.yml] - 9:20"}}}]}`

const fakeHNAP = `<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
<soap:Body>
<GetDeviceSettingsResponse xmlns="http://purenetworks.com/HNAP1/">
<GetDeviceSettingsResult>OK</GetDeviceSettingsResult>
<Type>GatewayWithWiFi</Type>
<DeviceName>Router</DeviceName>
<FirmwareVersion>1.06B01</FirmwareVersion>
<PresentationURL>/</PresentationURL>
<SOAPActions>
<string>http://purenetworks.com/HNAP1/GetDeviceSettings</string>
<string>http://purenetworks.com/HNAP1/SetDeviceSettings</string>
<string>http://purenetworks.com/HNAP1/Login</string>
<string>http://purenetworks.com/HNAP1/GetWanSettings</string>
<string>http://purenetworks.com/HNAP1/SetWanSettings</string>
<string>http://purenetworks.com/HNAP1/GetWLanRadioSettings</string>
<string>http://purenetworks.com/HNAP1/Reboot</string>
</SOAPActions>
</GetDeviceSettingsResponse>
</soap:Body>
</soap:Envelope>
`

// wpCookieHash stands in for the MD5 of the site URL that WordPress puts in
// its logged-in cookie names; any fixed 32 hex digits look the same from
// outside.
const wpCookieHash = "8a3f2c4e1b9d7065f4a2e1c3b5d79f60"

// probeRoute is one entry of probeTable: a predicate on the URL path and the
// handler that answers it.
type probeRoute struct {
	match   func(path string) bool
	respond func(req *http.Request, body []byte, s *Session) (int, http.Header, []byte)
}

// exact matches any of paths exactly.
func exact(paths ...string) func(string) bool {
	return func(p string) bool {
		for _, x := range paths {
			if p == x {
				return true
			}
		}
		return false
	}
}

// static answers with a fixed status, content type and body.
func static(status int, ctype, body string) func(*http.Request, []byte, *Session) (int, http.Header, []byte) {
	return func(*http.Request, []byte, *Session) (int, http.Header, []byte) {
		return status, apacheHeader(ctype), []byte(body)
	}
}

// probeTable is what bots ask a fresh web server for. Leaked secrets match
// anywhere in the tree, since scanners walk /.env through every app prefix.
// Order matters: the first matching route answers. /cgi-bin/ returns an empty
// 200 because the many shellshock and router exploits aimed there only look
// for a reply before sending their payload, and /server-status is a 403, as on
// a default Apache that only allows it from localhost.
var probeTable = []probeRoute{
	{func(p string) bool { return p == "/.env" || strings.HasSuffix(p, "/.env") }, static(200, "text/plain", fakeEnv)},
	{func(p string) bool { return strings.HasSuffix(p, "/.git/config") }, static(200, "text/plain", fakeGitConfig)},
	{exact("/wp-login.php"), wpLogin},
	{func(p string) bool { return p == "/wp-admin" || strings.HasPrefix(p, "/wp-admin/") }, wpAdmin},
	{exact("/xmlrpc.php"), xmlrpc},
	{func(p string) bool { return strings.HasPrefix(strings.ToLower(p), "/phpmyadmin") }, phpMyAdmin},
	{exact("/actuator/env"), static(200, "application/vnd.spring-boot.actuator.v3+json", fakeActuatorEnv)},
	{exact("/actuator/health"), static(200, "application/vnd.spring-boot.actuator.v3+json", `{"status":"UP"}`)},
	{func(p string) bool { return strings.HasPrefix(p, "/cgi-bin/") }, static(200, "text/html; charset=UTF-8", "")},
	{exact("/boaform/admin/formLogin"), boaLogin},
	{exact("/HNAP1/", "/HNAP1"), static(200, "text/xml; charset=utf-8", fakeHNAP)},
	{exact("/server-status"), func(req *http.Request, _ []byte, s *Session) (int, http.Header, []byte) {
		return 403, apacheHeader("text/html; charset=iso-8859-1"), errorPage(403, "You don't have permission to access this resource.", req.Host, s)
	}},
	{exact("/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php"), phpEval},
}

// genericProbe is the stock web server every HTTP persona falls back to for
// paths it does not own.
func genericProbe(req *http.Request, body []byte, s *Session) (int, http.Header, []byte) {
	for _, r := range probeTable {
		if r.match(req.URL.Path) {
			return r.respond(req, body, s)
		}
	}
	return 404, apacheHeader("text/html; charset=iso-8859-1"), errorPage(404, "The requested URL was not found on this server.", req.Host, s)
}

// apacheHeader is the header set every response starts from.
func apacheHeader(ctype string) http.Header {
	h := http.Header{"Server": {apacheServer}}
	if ctype != "" {
		h.Set("Content-Type", ctype)
	}
	return h
}

// serverName is what Apache signs its error pages with: the Host the client
// asked for, or the address it reached when it named none.
func serverName(host string, s *Session) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if host == "" {
		if a, ok := s.LocalAddr().(*net.TCPAddr); ok {
			host = a.IP.String()
		}
	}
	return html.EscapeString(host)
}

// errorPage renders Apache's built-in error document byte for byte, including
// the server signature line scanners grep for. The host name is escaped since
// it comes from the request.
func errorPage(status int, msg, host string, s *Session) []byte {
	return []byte(fmt.Sprintf(`<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">
<html><head>
<title>%d %s</title>
</head><body>
<h1>%s</h1>
<p>%s</p>
<hr>
<address>%s Server at %s Port %d</address>
</body></html>
`, status, http.StatusText(status), http.StatusText(status), msg, apacheServer, serverName(host, s), s.port))
}

func badRequestPage(s *Session) []byte {
	return errorPage(400, "Your browser sent a request that this server could not understand.<br />\n", "", s)
}

func headerTooLargePage(s *Session) []byte {
	return errorPage(400, "Your browser sent a request that this server could not understand.<br />\nSize of a request header field exceeds server limit.<br />\n", "", s)
}

func plainOnTLSPage(s *Session) []byte {
	return errorPage(400, "Your browser sent a request that this server could not understand.<br />\nReason: You're speaking plain HTTP to an SSL-enabled server port.<br />\n Instead use the HTTPS scheme to access this URL, please.<br />\n", "", s)
}

// wpLoginPage is a WordPress 6.4 login form; the two verbs are the error
// block and the escaped user name, as WordPress refills the field after a
// failed attempt.
const wpLoginPage = `<!DOCTYPE html>
<html lang="en-US">
<head>
	<meta http-equiv="Content-Type" content="text/html; charset=UTF-8" />
	<title>Log In &lsaquo; Portal &#8212; WordPress</title>
	<meta name='robots' content='max-image-preview:large, noindex, noarchive' />
<link rel='stylesheet' id='login-css' href='/wp-admin/css/login.min.css?ver=6.4.2' media='all' />
	<meta name='referrer' content='strict-origin-when-cross-origin' />
	<meta name="viewport" content="width=device-width" />
</head>
<body class="login no-js login-action-login wp-core-ui  locale-en-us">
<script type="text/javascript">document.body.className = document.body.className.replace('no-js','js');</script>
	<div id="login">
		<h1><a href="https://wordpress.org/">Powered by WordPress</a></h1>
	%s
		<form name="loginform" id="loginform" action="/wp-login.php" method="post">
			<p>
				<label for="user_login">Username or Email Address</label>
				<input type="text" name="log" id="user_login" class="input" value="%s" size="20" autocapitalize="off" autocomplete="username" required="required" />
			</p>

			<div class="user-pass-wrap">
				<label for="user_pass">Password</label>
				<div class="wp-pwd">
					<input type="password" name="pwd" id="user_pass" class="input password-input" value="" size="20" autocomplete="current-password" spellcheck="false" required="required" />
				</div>
			</div>
						<p class="forgetmenot"><input name="rememberme" type="checkbox" id="rememberme" value="forever"  /> <label for="rememberme">Remember Me</label></p>
			<p class="submit">
				<input type="submit" name="wp-submit" id="wp-submit" class="button button-primary button-large" value="Log In" />
									<input type="hidden" name="redirect_to" value="/wp-admin/" />
									<input type="hidden" name="testcookie" value="1" />
			</p>
		</form>

		<p id="nav">
			<a href="/wp-login.php?action=lostpassword">Lost your password?</a>
		</p>
		<p id="backtoblog"><a href="/">&larr; Go to Portal</a></p>
	</div>
</body>
</html>
`

// wpLogin answers GET with the form and POST with WordPress's own messages.
// The error for a wrong password names the user, as WordPress does, which
// brute forcers read as confirmation that the account exists. Once the source
// has made DefaultLoginAfter attempts the login succeeds with a logged-in
// cookie and a redirect to the dashboard.
func wpLogin(req *http.Request, body []byte, s *Session) (int, http.Header, []byte) {
	h := apacheHeader("text/html; charset=UTF-8")
	h.Set("Expires", "Wed, 11 Jan 1984 05:00:00 GMT")
	h.Set("Cache-Control", "no-cache, must-revalidate, max-age=0, no-store, private")
	h.Add("Set-Cookie", "wordpress_test_cookie=WP%20Cookie%20check; path=/; HttpOnly")
	if req.Method != http.MethodPost {
		return 200, h, []byte(fmt.Sprintf(wpLoginPage, "", ""))
	}
	form := formValues(body, "log", "pwd")
	user, pass := form["log"], form["pwd"]
	if user == "" {
		msg := `<div id="login_error"><strong>Error:</strong> The username field is empty.<br /></div>`
		return 200, h, []byte(fmt.Sprintf(wpLoginPage, msg, ""))
	}
	s.AddCredential(user, pass)
	if s.LoginAttempts() >= DefaultLoginAfter {
		h.Add("Set-Cookie", "wordpress_logged_in_"+wpCookieHash+"="+url.QueryEscape(user)+"%7C1767225600%7CfakeT0kenQ2MZK4XWB3N%7C0c9e2f7a1b; path=/; HttpOnly")
		h.Set("Location", "/wp-admin/")
		return 302, h, nil
	}
	u := html.EscapeString(user)
	msg := `<div id="login_error"><strong>Error:</strong> The password you entered for the username <strong>` + u +
		`</strong> is incorrect. <a href="/wp-login.php?action=lostpassword">Lost your password?</a><br /></div>`
	return 200, h, []byte(fmt.Sprintf(wpLoginPage, msg, u))
}

// wpDashboard is a static WordPress admin dashboard, enough for a bot to
// confirm a working login and for a person to look around the menu.
const wpDashboard = `<!DOCTYPE html>
<html class="wp-toolbar" lang="en-US">
<head>
<meta http-equiv="Content-Type" content="text/html; charset=UTF-8" />
<title>Dashboard &lsaquo; Portal &#8212; WordPress</title>
<meta name='robots' content='noindex, nofollow' />
<link rel='stylesheet' href='/wp-admin/load-styles.php?c=0&amp;dir=ltr&amp;load%5Bchunk_0%5D=dashicons,admin-bar,common,forms,admin-menu,dashboard&amp;ver=6.4.2' media='all' />
</head>
<body class="wp-admin wp-core-ui no-js index-php auto-fold admin-bar branch-6-4 version-6-4-2 admin-color-fresh locale-en-us no-customize-support svg">
<div id="wpwrap">
<div id="adminmenumain" role="navigation" aria-label="Main menu">
<ul id="adminmenu">
<li class="wp-first-item current menu-top menu-top-first" id="menu-dashboard"><a href='index.php' class="wp-first-item current menu-top menu-top-first"><div class="wp-menu-name">Dashboard</div></a></li>
<li class="menu-top" id="menu-posts"><a href='edit.php' class="menu-top"><div class="wp-menu-name">Posts</div></a></li>
<li class="menu-top" id="menu-media"><a href='upload.php' class="menu-top"><div class="wp-menu-name">Media</div></a></li>
<li class="menu-top" id="menu-appearance"><a href='themes.php' class="menu-top"><div class="wp-menu-name">Appearance</div></a></li>
<li class="menu-top" id="menu-plugins"><a href='plugins.php' class="menu-top"><div class="wp-menu-name">Plugins</div></a></li>
<li class="menu-top" id="menu-users"><a href='users.php' class="menu-top"><div class="wp-menu-name">Users</div></a></li>
<li class="menu-top" id="menu-settings"><a href='options-general.php' class="menu-top"><div class="wp-menu-name">Settings</div></a></li>
</ul>
</div>
<div id="wpcontent"><div id="wpbody" role="main"><div id="wpbody-content">
<div class="wrap"><h1>Dashboard</h1>
<div id="dashboard-widgets-wrap"><div id="dashboard-widgets" class="metabox-holder"></div></div>
</div>
</div></div></div>
</div>
</body>
</html>
`

// wpAdmin shows the dashboard to a client carrying any logged-in cookie and
// redirects everyone else to the login page, as WordPress does.
func wpAdmin(req *http.Request, _ []byte, s *Session) (int, http.Header, []byte) {
	for _, c := range req.Cookies() {
		if strings.HasPrefix(c.Name, "wordpress_logged_in_") {
			h := apacheHeader("text/html; charset=UTF-8")
			h.Set("Cache-Control", "no-cache, must-revalidate, max-age=0, no-store, private")
			return 200, h, []byte(wpDashboard)
		}
	}
	h := apacheHeader("text/html; charset=UTF-8")
	h.Set("Location", "/wp-login.php?redirect_to="+url.QueryEscape(req.URL.RequestURI())+"&reauth=1")
	return 302, h, nil
}

// The XML-RPC body is scanned with two regular expressions rather than
// decoded: only the method name and the string values matter, and a
// tolerant scan also reads the malformed XML some bots send.
var (
	xmlMethodRe = regexp.MustCompile(`<methodName>\s*([^<]*?)\s*</methodName>`)
	xmlValueRe  = regexp.MustCompile(`<value>\s*(?:<string>)?([^<]*)(?:</string>)?\s*</value>`)
)

// maxXMLRPCCreds bounds one system.multicall, which bots fill with hundreds
// of password guesses at once.
const maxXMLRPCCreds = 500

// maxXMLRPCValues stops the scan where the credential cap would anyway: a
// multicall entry is a method name, a user and a password, plus slack for the
// odd extra argument. Unbounded, a body of empty values costs about twenty
// times its size.
const maxXMLRPCValues = 4 * maxXMLRPCCreds

// xmlrpcFault is WordPress's XML-RPC fault response; the verbs are the
// fault code and string.
const xmlrpcFault = `<?xml version="1.0" encoding="UTF-8"?>
<methodResponse>
  <fault>
    <value>
      <struct>
        <member>
          <name>faultCode</name>
          <value><int>%d</int></value>
        </member>
        <member>
          <name>faultString</name>
          <value><string>%s</string></value>
        </member>
      </struct>
    </value>
  </fault>
</methodResponse>
`

// xmlrpcCredArg is where a credential-taking method keeps the username; the
// password follows it. Every other method in these APIs leads with a blog or
// app id.
func xmlrpcCredArg(method string) int {
	switch {
	case method == "wp.getUsersBlogs":
		return 0
	case strings.HasPrefix(method, "wp."), strings.HasPrefix(method, "blogger."), strings.HasPrefix(method, "metaWeblog."), strings.HasPrefix(method, "mt."):
		return 1
	}
	return -1
}

// xmlrpc answers WordPress's xmlrpc.php. A system.multicall is how brute
// forcers test hundreds of passwords in one request: every credential-taking
// call inside it is recorded, up to maxXMLRPCCreds, and each gets the 403
// fault a wrong password gets. pingback.ping is the classic reflection and
// server-side request forgery vector, so its source URL is recorded as a
// destination and never fetched.
func xmlrpc(req *http.Request, body []byte, s *Session) (int, http.Header, []byte) {
	if req.Method != http.MethodPost {
		return 405, apacheHeader("text/plain;charset=UTF-8"), []byte("XML-RPC server accepts POST requests only.")
	}
	h := apacheHeader("text/xml; charset=UTF-8")
	m := xmlMethodRe.FindSubmatch(body)
	if m == nil {
		return 200, h, []byte(fmt.Sprintf(xmlrpcFault, -32700, "parse error. not well formed"))
	}
	method := html.UnescapeString(string(m[1]))
	var vals []string
	for _, v := range xmlValueRe.FindAllSubmatchIndex(body, maxXMLRPCValues) {
		vals = append(vals, html.UnescapeString(string(body[v[2]:v[3]])))
	}
	s.AddCommand("xmlrpc " + method)

	creds := 0
	take := func(args []string, method string) bool {
		i := xmlrpcCredArg(method)
		if i < 0 || len(args) < i+2 || creds >= maxXMLRPCCreds {
			return false
		}
		s.AddCredential(args[i], args[i+1])
		creds++
		return true
	}
	switch {
	case method == "system.multicall":
		var faults []string
		for i, v := range vals {
			if xmlrpcCredArg(v) >= 0 && take(vals[i+1:], v) {
				faults = append(faults, `<value><struct><member><name>faultCode</name><value><int>403</int></value></member><member><name>faultString</name><value><string>Incorrect username or password.</string></value></member></struct></value>`)
			}
		}
		return 200, h, []byte(`<?xml version="1.0" encoding="UTF-8"?>
<methodResponse>
  <params>
    <param>
      <value>
      <array><data>
` + strings.Join(faults, "\n") + `
</data></array>
      </value>
    </param>
  </params>
</methodResponse>
`)
	case method == "pingback.ping":
		if len(vals) > 0 {
			s.AddDestination(vals[0])
		}
		return 200, h, []byte(fmt.Sprintf(xmlrpcFault, 16, "The source URL does not exist."))
	case take(vals, method):
		return 200, h, []byte(fmt.Sprintf(xmlrpcFault, 403, "Incorrect username or password."))
	case method == "system.listMethods" || method == "demo.sayHello":
		return 200, h, []byte(fmt.Sprintf(xmlrpcFault, 403, "Insufficient arguments passed to this XML-RPC method."))
	}
	return 200, h, []byte(fmt.Sprintf(xmlrpcFault, -32601, "server error. requested method "+html.EscapeString(method)+" does not exist."))
}

// pmaPage is a phpMyAdmin 5.2 login page; %% escapes the literal percent
// signs in its URL for Sprintf.
const pmaPage = `<!DOCTYPE HTML>
<html lang="en" dir="ltr">
<head>
  <meta charset="utf-8">
  <meta name="referrer" content="no-referrer">
  <meta name="robots" content="noindex,nofollow,notranslate">
  <meta name="google" content="notranslate">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <link rel="icon" href="favicon.ico" type="image/x-icon">
  <link rel="stylesheet" type="text/css" href="./themes/pmahomme/jquery/jquery-ui.css">
  <link rel="stylesheet" type="text/css" href="./themes/pmahomme/css/theme.css?v=5.2.1">
  <title>phpMyAdmin</title>
</head>
<body id="loginform">
<div class="container">
<div class="row">
<div class="col-12">
<a href="./url.php?url=https%%3A%%2F%%2Fwww.phpmyadmin.net%%2F" target="_blank" rel="noopener noreferrer" class="logo">
  <img id="imLogo" name="imLogo" src="./themes/pmahomme/img/logo_right.png" alt="phpMyAdmin" border="0">
</a>
<h1>Welcome to <bdo dir="ltr" lang="en">phpMyAdmin</bdo></h1>
</div>
</div>
%s
<div class="card mb-4">
<form method="post" id="login_form" action="index.php?route=/" name="login_form" class="disableAjax hide js-show">
  <div class="card-header">Log in</div>
  <div class="card-body">
    <div class="row mb-3">
      <label for="input_username" class="col-sm-4 col-form-label">Username:</label>
      <div class="col-sm-8"><input type="text" name="pma_username" id="input_username" value="%s" class="form-control" autocomplete="username" spellcheck="false" autofocus></div>
    </div>
    <div class="row">
      <label for="input_password" class="col-sm-4 col-form-label">Password:</label>
      <div class="col-sm-8"><input type="password" name="pma_password" id="input_password" value="" class="form-control" autocomplete="current-password" spellcheck="false"></div>
    </div>
    <input type="hidden" name="server" value="1">
  </div>
  <div class="card-footer">
    <input class="btn btn-primary" value="Log in" type="submit" id="input_go">
    <input type="hidden" name="route" value="/">
    <input type="hidden" name="token" value="4e2f6a6d3c5b7a29705c2f3e2d6b4a71">
  </div>
</form>
</div>
</div>
</body>
</html>
`

// phpMyAdmin records the login and answers with the MySQL error a real
// phpMyAdmin shows when the database rejects it, so the attacker sees an
// ordinary wrong password rather than a refused form.
func phpMyAdmin(req *http.Request, body []byte, s *Session) (int, http.Header, []byte) {
	h := apacheHeader("text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store, no-cache, must-revalidate, pre-check=0, post-check=0, max-age=0")
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Robots-Tag", "noindex, nofollow")
	h.Add("Set-Cookie", "phpMyAdmin=f3a8c1d2e4b5967a0b1c2d3e4f5a6b7c; path=/phpmyadmin/; HttpOnly; SameSite=Strict")
	if req.Method != http.MethodPost {
		return 200, h, []byte(fmt.Sprintf(pmaPage, "", ""))
	}
	form := formValues(body, "pma_username", "pma_password")
	user := form["pma_username"]
	if user == "" {
		return 200, h, []byte(fmt.Sprintf(pmaPage, "", ""))
	}
	s.AddCredential(user, form["pma_password"])
	u := html.EscapeString(user)
	pw := "YES"
	if form["pma_password"] == "" {
		pw = "NO"
	}
	msg := `<div class="alert alert-danger" role="alert"><h4 class="alert-heading">Error</h4>mysqli::real_connect(): (HY000/1045): Access denied for user &#039;` + u + `&#039;@&#039;localhost&#039; (using password: ` + pw + `)</div>`
	return 200, h, []byte(fmt.Sprintf(pmaPage, msg, u))
}

// maxFormFields is PHP's max_input_vars: a real form never has more, and a
// flood of empty fields must not cost a map entry each.
const maxFormFields = 1000

// formValues returns the first value of each wanted key in an urlencoded body,
// looking at no more than maxFormFields fields and copying only the wanted
// ones.
func formValues(body []byte, keys ...string) map[string]string {
	out := make(map[string]string, len(keys))
	for i := 0; i < maxFormFields && len(body) > 0 && len(out) < len(keys); i++ {
		var field []byte
		field, body, _ = bytes.Cut(body, []byte("&"))
		k, v, _ := bytes.Cut(field, []byte("="))
		key, err := url.QueryUnescape(string(k))
		if err != nil || !slices.Contains(keys, key) {
			continue
		}
		if _, seen := out[key]; seen {
			continue
		}
		if val, err := url.QueryUnescape(string(v)); err == nil {
			out[key] = val
		}
	}
	return out
}

// boaLogin is the login form handler of the Boa web server embedded in many
// fibre and DSL routers, a standing target of router botnets. Every attempt
// gets the router's bare "bad password" page.
func boaLogin(req *http.Request, body []byte, s *Session) (int, http.Header, []byte) {
	h := apacheHeader("text/html")
	if req.Method == http.MethodPost {
		form := formValues(body, "username", "psd")
		if user := form["username"]; user != "" {
			s.AddCredential(user, form["psd"])
		}
	}
	return 200, h, []byte("<html><head><meta HTTP-EQUIV=\"Pragma\" CONTENT=\"no-cache\"><title>ERROR</title></head>\n<body><blockquote><h4>ERROR: bad password!</h4>\n<form><input type=\"button\" onclick=\"history.go(-1)\" value=\"OK\"></form></blockquote></body></html>\n")
}

// maxPHPRecorded keeps one recorded payload readable on the dashboard; the
// whole body is already in the transcript.
const maxPHPRecorded = 4 << 10

// phpEval stands in for PHPUnit's eval-stdin.php (CVE-2017-9841), which runs
// any PHP in the request body. The code is recorded and an empty page
// returned, which is also what a vulnerable host returns for most payloads,
// since they run silently.
func phpEval(req *http.Request, body []byte, s *Session) (int, http.Header, []byte) {
	if len(body) > 0 {
		s.AddCommand("php " + strconv.Quote(string(body[:min(len(body), maxPHPRecorded)])))
	}
	return 200, apacheHeader("text/html; charset=UTF-8"), nil
}
