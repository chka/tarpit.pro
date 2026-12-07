package service

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// startHTTP serves every connection to a fresh listener with the persona and
// hands each finished session to the returned channel.
func startHTTP(t *testing.T, persona string, port int) (string, <-chan *Session) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	done := make(chan *Session, 64)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { done <- Serve(context.Background(), persona, c, port) }()
		}
	}()
	return l.Addr().String(), done
}

func waitSession(t *testing.T, done <-chan *Session) *Session {
	t.Helper()
	select {
	case s := <-done:
		if s == nil {
			t.Fatal("no session (persona missing?)")
		}
		return s
	case <-time.After(5 * time.Second):
		t.Fatal("http session still running")
	}
	return nil
}

func httpClient() (*http.Client, *http.Transport) {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		// Proxies from the environment must not swallow the test traffic.
		Proxy: nil,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, tr
}

func readAll(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func hasCommand(s *Session, want string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.commands {
		if c == want {
			return true
		}
	}
	return false
}

func TestHTTPProbeEnvServed(t *testing.T) {
	addr, done := startHTTP(t, "http", 80)
	c, tr := httpClient()
	resp, err := c.Get("http://" + addr + "/.env")
	if err != nil {
		t.Fatal(err)
	}
	body := readAll(t, resp)
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") {
		t.Fatalf("content type %q", resp.Header.Get("Content-Type"))
	}
	if !strings.Contains(body, "AWS_ACCESS_KEY_ID=AKIAFAKE") || !strings.Contains(body, "DB_PASSWORD=") {
		t.Fatalf("env body %q", body)
	}
	if !strings.HasPrefix(resp.Header.Get("Server"), "Apache/") {
		t.Fatalf("server %q", resp.Header.Get("Server"))
	}
	tr.CloseIdleConnections()
	s := waitSession(t, done)
	if !hasCommand(s, "GET /.env") {
		t.Fatalf("commands %q", s.commands)
	}
	if s.attackType == "" {
		t.Fatal("attack type not set")
	}
}

func TestHTTPWPLoginCapturesCredentials(t *testing.T) {
	addr, done := startHTTP(t, "http", 80)
	c, tr := httpClient()

	resp, err := c.Get("http://" + addr + "/wp-login.php")
	if err != nil {
		t.Fatal(err)
	}
	if page := readAll(t, resp); resp.StatusCode != 200 || !strings.Contains(page, `name="log"`) || !strings.Contains(page, `name="pwd"`) {
		t.Fatalf("login form %d %q", resp.StatusCode, page)
	}

	resp, err = c.PostForm("http://"+addr+"/wp-login.php", url.Values{"log": {"admin"}, "pwd": {"x"}})
	if err != nil {
		t.Fatal(err)
	}
	if page := readAll(t, resp); resp.StatusCode != 200 || !strings.Contains(page, "incorrect") {
		t.Fatalf("first attempt %d %q", resp.StatusCode, page)
	}
	tr.CloseIdleConnections()
	s := waitSession(t, done)
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.creds) != 1 || s.creds[0].Username != "admin" || s.creds[0].Password != "x" {
		t.Fatalf("creds %+v", s.creds)
	}
}

func TestHTTPWPLoginSucceedsOnDefaultAttempt(t *testing.T) {
	addr, done := startHTTP(t, "http", 80)
	c, tr := httpClient()
	var last *http.Response
	for i := 0; i < DefaultLoginAfter; i++ {
		resp, err := c.PostForm("http://"+addr+"/wp-login.php", url.Values{"log": {"admin"}, "pwd": {"p" + string(rune('a'+i))}})
		if err != nil {
			t.Fatal(err)
		}
		readAll(t, resp)
		last = resp
	}
	if last.StatusCode != http.StatusFound || !strings.HasSuffix(last.Header.Get("Location"), "/wp-admin/") {
		t.Fatalf("attempt %d: %d %q", DefaultLoginAfter, last.StatusCode, last.Header.Get("Location"))
	}
	tr.CloseIdleConnections()
	waitSession(t, done)
}

func TestHTTPKeepAliveThreeRequests(t *testing.T) {
	addr, done := startHTTP(t, "http", 8080)
	c, tr := httpClient()
	// An empty 200, a page and a 404: each must be framed so the client can
	// reuse the connection without waiting for it to close.
	for _, p := range []string{"/cgi-bin/test.cgi", "/wp-login.php", "/nothing-here"} {
		resp, err := c.Get("http://" + addr + p)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		readAll(t, resp)
	}
	tr.CloseIdleConnections()
	s := waitSession(t, done)
	for _, p := range []string{"/cgi-bin/test.cgi", "/wp-login.php", "/nothing-here"} {
		if !hasCommand(s, "GET "+p) {
			t.Fatalf("missing %s in %q", p, s.commands)
		}
	}
	select {
	case extra := <-done:
		t.Fatalf("second connection opened: %q", extra.commands)
	case <-time.After(200 * time.Millisecond):
	}
}

func TestHTTPPipelinedRequests(t *testing.T) {
	addr, done := startHTTP(t, "http", 80)
	conn, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	conn.Write([]byte("GET /.env HTTP/1.1\r\nHost: a\r\n\r\nHEAD /actuator/health HTTP/1.1\r\nHost: a\r\n\r\nGET /x HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"))
	br := bufio.NewReader(conn)
	want := []int{200, 200, 404}
	for i, m := range []string{"GET", "HEAD", "GET"} {
		resp, err := http.ReadResponse(br, &http.Request{Method: m})
		if err != nil {
			t.Fatalf("response %d: %v", i, err)
		}
		io.Copy(io.Discard, resp.Body)
		if resp.StatusCode != want[i] {
			t.Fatalf("response %d status %d", i, resp.StatusCode)
		}
	}
	if _, err := br.ReadByte(); err != io.EOF {
		t.Fatalf("connection not closed after Connection: close: %v", err)
	}
	waitSession(t, done)
}

func TestHTTPBadRequestGetsApache400(t *testing.T) {
	addr, done := startHTTP(t, "http", 80)
	conn, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	conn.Write([]byte("\x16\x03\x01\x00\xa5garbage\r\n\r\n"))
	out, _ := io.ReadAll(conn)
	if !bytes.HasPrefix(out, []byte("HTTP/1.1 400 Bad Request\r\n")) || !bytes.Contains(out, []byte("Your browser sent a request that this server could not understand.")) {
		t.Fatalf("reply %q", out)
	}
	waitSession(t, done)
}

func TestHTTPSHandshakeAndRequest(t *testing.T) {
	addr, done := startHTTP(t, "https", 443)
	c, tr := httpClient()
	resp, err := c.Get("https://" + addr + "/nope")
	if err != nil {
		t.Fatal(err)
	}
	body := readAll(t, resp)
	if resp.StatusCode != 404 || !strings.Contains(body, "<title>404 Not Found</title>") {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	if v := resp.TLS.Version; v != tls.VersionTLS13 && v != tls.VersionTLS12 {
		t.Fatalf("tls version %x", v)
	}
	if cn := resp.TLS.PeerCertificates[0].Subject.CommonName; cn != Hostname() {
		t.Fatalf("cert CN %q", cn)
	}
	if k := resp.TLS.PeerCertificates[0].PublicKeyAlgorithm; k != x509.RSA {
		t.Fatalf("key algorithm %v", k)
	}
	tr.CloseIdleConnections()
	s := waitSession(t, done)
	if !hasCommand(s, "GET /nope") {
		t.Fatalf("commands %q", s.commands)
	}
	// The wire carries ciphertext, so the decrypted requests are kept as a file.
	found := false
	for _, f := range s.files {
		if bytes.Contains(f.data, []byte("GET /nope HTTP/1.1")) {
			found = true
		}
	}
	if !found {
		t.Fatal("decrypted request not captured")
	}

	info, err := os.Stat(tlsCertPath())
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("cert file mode %v", info.Mode().Perm())
	}
	first := resp.TLS.PeerCertificates[0].Raw

	// A second connection must present the same certificate.
	c2, tr2 := httpClient()
	resp, err = c2.Get("https://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	readAll(t, resp)
	if !bytes.Equal(resp.TLS.PeerCertificates[0].Raw, first) {
		t.Fatal("certificate changed between connections")
	}
	tr2.CloseIdleConnections()
	waitSession(t, done)
}

func TestHTTPSRejectsOldTLS(t *testing.T) {
	addr, done := startHTTP(t, "https", 8443)
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second, Deadline: time.Now().Add(5 * time.Second)}, "tcp4", addr, &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS11, MinVersion: tls.VersionTLS10})
	if err == nil {
		conn.Close()
		t.Fatal("TLS 1.1 handshake accepted")
	}
	waitSession(t, done)
}

func TestHTTPSPlainRequestGetsApacheReply(t *testing.T) {
	addr, done := startHTTP(t, "https", 443)
	c, _ := httpClient()
	resp, err := c.Get("http://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	body := readAll(t, resp)
	if resp.StatusCode != 400 || !strings.Contains(body, "speaking plain HTTP to an SSL-enabled server port") {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	waitSession(t, done)
}

func TestHTTPMultipartUploadCaptured(t *testing.T) {
	addr, done := startHTTP(t, "http", 80)
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	mw.WriteField("action", "upload-plugin")
	fw, _ := mw.CreateFormFile("pluginzip", "shell.php")
	shell := []byte("<?php system($_GET['c']); ?>")
	fw.Write(shell)
	mw.Close()

	c, tr := httpClient()
	resp, err := c.Post("http://"+addr+"/wp-admin/update.php", mw.FormDataContentType(), &buf)
	if err != nil {
		t.Fatal(err)
	}
	readAll(t, resp)
	tr.CloseIdleConnections()
	s := waitSession(t, done)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, f := range s.files {
		if f.name == "shell.php" && bytes.Equal(f.data, shell) {
			return
		}
	}
	t.Fatalf("upload not captured: %d files", len(s.files))
}

func TestHTTPXMLRPCMulticallCredentials(t *testing.T) {
	addr, done := startHTTP(t, "http", 80)
	call := `<?xml version="1.0"?><methodCall><methodName>system.multicall</methodName><params><param><value><array><data>` +
		`<value><struct><member><name>methodName</name><value><string>wp.getUsersBlogs</string></value></member><member><name>params</name><value><array><data><value><array><data><value><string>admin</string></value><value><string>123456</string></value></data></array></value></data></array></value></member></struct></value>` +
		`<value><struct><member><name>methodName</name><value><string>wp.getUsersBlogs</string></value></member><member><name>params</name><value><array><data><value><array><data><value><string>admin</string></value><value><string>letmein</string></value></data></array></value></data></array></value></member></struct></value>` +
		`</data></array></value></param></params></methodCall>`
	c, tr := httpClient()
	resp, err := c.Post("http://"+addr+"/xmlrpc.php", "text/xml", strings.NewReader(call))
	if err != nil {
		t.Fatal(err)
	}
	if body := readAll(t, resp); !strings.Contains(body, "faultCode") {
		t.Fatalf("xmlrpc reply %q", body)
	}
	tr.CloseIdleConnections()
	s := waitSession(t, done)
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.creds) != 2 || s.creds[1].Password != "letmein" {
		t.Fatalf("creds %+v", s.creds)
	}
}

func TestHTTPHostHeaderEscapedIn404(t *testing.T) {
	addr, done := startHTTP(t, "http", 80)
	req, _ := http.NewRequest("GET", "http://"+addr+"/missing", nil)
	req.Host = `<script>x</script>`
	c, tr := httpClient()
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if body := readAll(t, resp); strings.Contains(body, "<script>") {
		t.Fatalf("host not escaped: %q", body)
	}
	tr.CloseIdleConnections()
	waitSession(t, done)
}

func TestHTTPNoTarpitStringAnywhere(t *testing.T) {
	addr, done := startHTTP(t, "http", 80)
	saddr, sdone := startHTTP(t, "https", 443)
	type probe struct{ method, path, ctype, body string }
	probes := []probe{
		{"GET", "/", "", ""},
		{"GET", "/.env", "", ""},
		{"GET", "/api/.env", "", ""},
		{"GET", "/.git/config", "", ""},
		{"GET", "/wp-login.php", "", ""},
		{"POST", "/wp-login.php", "application/x-www-form-urlencoded", "log=admin&pwd=a"},
		{"POST", "/wp-login.php", "application/x-www-form-urlencoded", "log=admin&pwd=b"},
		{"POST", "/wp-login.php", "application/x-www-form-urlencoded", "log=admin&pwd=c"},
		{"GET", "/wp-admin/", "", ""},
		{"GET", "/xmlrpc.php", "", ""},
		{"POST", "/xmlrpc.php", "text/xml", "<methodCall><methodName>wp.getUsersBlogs</methodName><params><param><value><string>a</string></value></param><param><value><string>b</string></value></param></params></methodCall>"},
		{"GET", "/phpmyadmin/", "", ""},
		{"POST", "/phpmyadmin/index.php", "application/x-www-form-urlencoded", "pma_username=root&pma_password=root"},
		{"GET", "/actuator/env", "", ""},
		{"GET", "/actuator/health", "", ""},
		{"GET", "/cgi-bin/luci", "", ""},
		{"POST", "/boaform/admin/formLogin", "application/x-www-form-urlencoded", "username=admin&psd=admin"},
		{"GET", "/HNAP1/", "", ""},
		{"GET", "/server-status", "", ""},
		{"POST", "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "text/plain", "<?php echo md5('x'); ?>"},
		{"HEAD", "/nothing", "", ""},
		{"OPTIONS", "*", "", ""},
	}
	for _, base := range []string{"http://" + addr, "https://" + saddr} {
		c, tr := httpClient()
		for _, p := range probes {
			target := base + p.path
			if p.path == "*" {
				target = base + "/"
			}
			req, err := http.NewRequest(p.method, target, strings.NewReader(p.body))
			if err != nil {
				t.Fatal(err)
			}
			if p.path == "*" {
				req.URL.Opaque = "*"
			}
			if p.ctype != "" {
				req.Header.Set("Content-Type", p.ctype)
			}
			resp, err := c.Do(req)
			if err != nil {
				t.Fatalf("%s %s: %v", p.method, p.path, err)
			}
			dump, err := httputil.DumpResponse(resp, true)
			resp.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(strings.ToLower(string(dump)), "tarpit") {
				t.Fatalf("%s %s leaks the name:\n%s", p.method, p.path, dump)
			}
			if resp.TLS != nil {
				for _, cert := range resp.TLS.PeerCertificates {
					pemText := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
					if strings.Contains(strings.ToLower(string(cert.Raw)+string(pemText)+cert.Subject.String()+cert.Issuer.String()), "tarpit") {
						t.Fatal("certificate leaks the name")
					}
				}
			}
		}
		tr.CloseIdleConnections()
	}
	waitSession(t, done)
	waitSession(t, sdone)
}

func TestHTTPKeepAliveIdleCloses(t *testing.T) {
	addr, done := startHTTP(t, "http", 80)
	conn, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(keepAliveIdle + 3*time.Second))
	conn.Write([]byte("GET /actuator/health HTTP/1.1\r\nHost: a\r\n\r\n"))
	start := time.Now()
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	if _, err := br.ReadByte(); err != io.EOF {
		t.Fatalf("idle keep-alive connection not closed: %v", err)
	}
	if d := time.Since(start); d < keepAliveIdle-time.Second {
		t.Fatalf("closed after %v", d)
	}
	waitSession(t, done)
}

type panicPersona struct{}

func (panicPersona) Respond(*http.Request, []byte, *Session) (int, http.Header, []byte) {
	panic("boom")
}

var registerPanicPersona sync.Once

func TestHTTPPersonaPanicGets500(t *testing.T) {
	registerPanicPersona.Do(func() { RegisterHTTPPersona("test_http_panic", nil, panicPersona{}) })
	addr, done := startHTTP(t, "test_http_panic", 8080)
	c, tr := httpClient()
	resp, err := c.Get("http://" + addr + "/x")
	if err != nil {
		t.Fatal(err)
	}
	if body := readAll(t, resp); resp.StatusCode != 500 || !strings.Contains(body, "Internal Server Error") {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	tr.CloseIdleConnections()
	if s := waitSession(t, done); !hasCommand(s, "GET /x") {
		t.Fatalf("commands %q", s.commands)
	}
}

// allocDuring reports the bytes allocated while f runs.
func allocDuring(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

func pipeSession(t *testing.T) *Session {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	return NewSession(a, "http", 80, DefaultLimits)
}

// floodLimit is what one 8 MiB request may allocate inside a handler: a few
// copies of the body, never a multiple of it per match.
const floodLimit = 4 * maxHTTPBody

func TestHTTPXMLRPCValueFloodBounded(t *testing.T) {
	var b bytes.Buffer
	b.WriteString("<methodCall><methodName>system.multicall</methodName><params>")
	for b.Len() < maxHTTPBody-64 {
		b.WriteString("<value></value>")
	}
	body := b.Bytes()
	s := pipeSession(t)
	req := httptest.NewRequest("POST", "/xmlrpc.php", nil)
	var status int
	if n := allocDuring(func() { status, _, _ = genericProbe(req, body, s) }); n > floodLimit {
		t.Fatalf("value flood allocated %d MiB", n>>20)
	}
	if status != 200 {
		t.Fatalf("status %d", status)
	}

	b.Reset()
	b.WriteString("<methodCall><methodName>system.multicall</methodName><params>")
	for b.Len() < maxHTTPBody-256 {
		b.WriteString("<value><string>wp.getUsersBlogs</string></value><value><string>admin</string></value><value><string>pw</string></value>")
	}
	s = pipeSession(t)
	if n := allocDuring(func() { genericProbe(req, b.Bytes(), s) }); n > floodLimit {
		t.Fatalf("credential flood allocated %d MiB", n>>20)
	}
	if n := s.LoginAttempts(); n == 0 || n > maxXMLRPCCreds {
		t.Fatalf("credentials recorded %d", n)
	}
}

func TestHTTPFormFloodBounded(t *testing.T) {
	flood := bytes.Repeat([]byte("a&"), maxHTTPBody/2-32)
	for _, p := range []string{"/wp-login.php", "/phpmyadmin/index.php", "/boaform/admin/formLogin"} {
		s := pipeSession(t)
		req := httptest.NewRequest("POST", p, nil)
		body := append([]byte("log=admin&pwd=x&pma_username=root&pma_password=y&username=admin&psd=z&"), flood...)
		if n := allocDuring(func() { genericProbe(req, body, s) }); n > floodLimit {
			t.Fatalf("%s: form flood allocated %d MiB", p, n>>20)
		}
		if s.LoginAttempts() != 1 {
			t.Fatalf("%s: credentials %d", p, s.LoginAttempts())
		}
	}
}

func TestHTTPHeaderOverLimitGets400(t *testing.T) {
	addr, done := startHTTP(t, "http", 80)
	conn, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	go func() {
		conn.Write([]byte("GET / HTTP/1.1\r\nHost: a\r\nCookie: "))
		conn.Write(bytes.Repeat([]byte("a=b;"), 256<<10))
		conn.Write([]byte("\r\n\r\n"))
	}()
	out, _ := io.ReadAll(conn)
	if !bytes.HasPrefix(out, []byte("HTTP/1.1 400 Bad Request\r\n")) || !bytes.Contains(out, []byte("Size of a request header field exceeds server limit.")) {
		t.Fatalf("reply %.300q", out)
	}
	s := waitSession(t, done)
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.inbound) > 1<<20 {
		t.Fatalf("read %d bytes past the header limit", len(s.inbound))
	}
}

func TestValidHostname(t *testing.T) {
	for in, want := range map[string]string{
		"web-02.example.net":    "web-02.example.net",
		"FS01":                  "fs01",
		"localhost":             "",
		"localhost.localdomain": "",
		"tarpit-eu-1":           "",
		"honeypot01":            "",
		"canary3":               "",
		"my_box":                "",
		"averyveryverylonghost": "",
		"":                      "",
	} {
		if got := validHostname(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}
