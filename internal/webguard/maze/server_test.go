package maze

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tarpit-pro/tarpit-agent/internal/honeypot"
)

type sink struct {
	mu      sync.Mutex
	attacks []*honeypot.Attack
}

func (s *sink) emit(a *honeypot.Attack) {
	s.mu.Lock()
	s.attacks = append(s.attacks, a)
	s.mu.Unlock()
}

func (s *sink) all() []*honeypot.Attack {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*honeypot.Attack(nil), s.attacks...)
}

func everyoneBanned(string) bool { return true }

// start runs the maze on ephemeral loopback ports with fast pacing.
func start(t *testing.T, tune func(*Server)) (*Server, *sink, string, string) {
	t.Helper()
	dir := t.TempDir()
	b, err := OpenBait(dir)
	if err != nil {
		t.Fatal(err)
	}
	k := &sink{}
	s, err := New(Config{HTTPPort: 48080, HTTPSPort: 48443, DataDir: dir, Banned: everyoneBanned}, b, k.emit)
	if err != nil {
		t.Fatal(err)
	}
	s.dripBytes = 4096
	s.dripEvery = time.Millisecond
	s.baitDelayMin, s.baitDelayMax = 0, time.Millisecond
	s.recordEvery = 0
	s.connRate, s.connBurst = 1e6, 1e6
	if tune != nil {
		tune(s)
	}
	h, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hs, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.httpLn, s.httpsLn = h, hs
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	})
	return s, k, h.Addr().String(), hs.Addr().String()
}

func get(t *testing.T, url string) (*http.Response, []byte) {
	t.Helper()
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, Timeout: 10 * time.Second}
	resp, err := c.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, body
}

func TestServeBaitAndRecord(t *testing.T) {
	s, k, httpAddr, httpsAddr := start(t, nil)

	resp, body := get(t, "http://"+httpAddr+"/.env")
	if resp.StatusCode != 200 || resp.Header.Get("Server") != s.site.Server {
		t.Fatalf("status %d server %q", resp.StatusCode, resp.Header.Get("Server"))
	}
	c := s.bait.derive("127.0.0.1")
	if !bytes.Contains(body, []byte(c.DBPass)) || !bytes.Contains(body, []byte(c.AWSKeyID)) {
		t.Fatalf(".env lacks this address's bait:\n%s", body)
	}
	if ip, ok := s.bait.LookupText(string(body)); !ok || ip != "127.0.0.1" {
		t.Fatalf("served bait not indexed: %q %v", ip, ok)
	}

	_, body2 := get(t, "https://"+httpsAddr+"/backup/.aws/credentials")
	if !bytes.Contains(body2, []byte(c.AWSSecret)) {
		t.Fatalf("aws credentials lack bait:\n%s", body2)
	}

	_, page := get(t, "https://"+httpsAddr+"/old/")
	if !bytes.Contains(page, []byte("Index of /old")) || s.site.Signature && !bytes.Contains(page, []byte("Port 443")) {
		t.Fatalf("listing:\n%s", page)
	}
	if real, _ := os.Hostname(); real != "" && (bytes.Contains(body, []byte(real)) || bytes.Contains(page, []byte(real))) {
		t.Fatalf("real hostname %q served", real)
	}

	got := k.all()
	if len(got) != 3 {
		t.Fatalf("recorded %d attacks, want 3", len(got))
	}
	a := got[0]
	if a.Service != Service || a.AttackType != AttackTypeBait || a.SourceIP != "127.0.0.1" ||
		a.TargetPort != 80 || a.WasBanned || a.ID == "" || a.SourcePort == 0 {
		t.Fatalf("bait attack: %+v", a)
	}
	if !strings.HasPrefix(a.PayloadASCII, "GET /.env HTTP/1.1\r\n") || a.PayloadSize != len(a.PayloadASCII) {
		t.Fatalf("payload %q", a.PayloadASCII)
	}
	if got[1].TargetPort != 443 || got[2].AttackType != AttackTypePage {
		t.Fatalf("second/third: %+v %+v", got[1], got[2])
	}
}

func TestCapturesReplayedCredentials(t *testing.T) {
	s, k, httpAddr, _ := start(t, nil)
	c := s.bait.For("198.51.100.9")

	req, _ := http.NewRequest("GET", "http://"+httpAddr+"/admin/", nil)
	req.SetBasicAuth(c.AdminUser, c.AdminPass)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	resp, err = http.Post("http://"+httpAddr+"/wp-login.php", "application/x-www-form-urlencoded",
		strings.NewReader("log=admin&pwd="+c.DBPass+"&wp-submit=Log+In"))
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	got := k.all()
	if len(got) != 2 {
		t.Fatalf("recorded %d", len(got))
	}
	for i, a := range got {
		if a.Credentials == nil {
			t.Fatalf("attack %d has no credentials", i)
		}
		if ip, ok := s.bait.Lookup(a.Credentials.Username, a.Credentials.Password); !ok || ip != "198.51.100.9" {
			t.Fatalf("attack %d credentials %+v not linked: %q %v", i, a.Credentials, ip, ok)
		}
	}
	if !strings.Contains(got[1].PayloadASCII, "pwd="+c.DBPass) {
		t.Fatalf("body missing from payload: %q", got[1].PayloadASCII)
	}
}

func TestDripPacing(t *testing.T) {
	const chunk, every = 64, 20 * time.Millisecond
	_, _, httpAddr, _ := start(t, func(s *Server) {
		s.dripBytes = chunk
		s.dripEvery = every
	})
	begin := time.Now()
	_, body := get(t, "http://"+httpAddr+"/archive/")
	elapsed := time.Since(begin)
	chunks := (len(body) + chunk - 1) / chunk
	if min := time.Duration(chunks-1) * every; elapsed < min {
		t.Fatalf("%d bytes in %v, want at least %v at %d bytes per %v", len(body), elapsed, min, chunk, every)
	}
	if len(body) < 500 {
		t.Fatalf("page only %d bytes", len(body))
	}
}

func TestConnectionTimeCap(t *testing.T) {
	_, _, httpAddr, _ := start(t, func(s *Server) {
		s.dripBytes = 1
		s.dripEvery = 50 * time.Millisecond
		s.maxConnTime = 300 * time.Millisecond
	})
	c, err := net.Dial("tcp", httpAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	begin := time.Now()
	n, _ := io.Copy(io.Discard, c)
	if elapsed := time.Since(begin); elapsed > 3*time.Second {
		t.Fatalf("connection lasted %v past a 300ms cap", elapsed)
	}
	if n > 400 {
		t.Fatalf("read %d bytes, the cap should have cut the page short", n)
	}
}

func TestPerIPCap(t *testing.T) {
	_, _, httpAddr, _ := start(t, func(s *Server) {
		s.dripBytes = 1
		s.dripEvery = time.Second
		s.maxPerIP = 2
	})
	var held []net.Conn
	for i := 0; i < 2; i++ {
		c, err := net.Dial("tcp", httpAddr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := bufio.NewReader(c).ReadString('\n'); err != nil {
			t.Fatalf("held conn %d: %v", i, err)
		}
		held = append(held, c)
	}

	third, err := net.Dial("tcp", httpAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer third.Close()
	io.WriteString(third, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	third.SetReadDeadline(time.Now().Add(3 * time.Second))
	if n, err := third.Read(make([]byte, 16)); err == nil || n > 0 {
		t.Fatalf("third connection was served (n=%d err=%v)", n, err)
	}

	held[0].Close()
	deadline := time.Now().Add(3 * time.Second)
	for {
		c, err := net.Dial("tcp", httpAddr)
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
		c.SetReadDeadline(time.Now().Add(time.Second))
		_, err = bufio.NewReader(c).ReadString('\n')
		c.Close()
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("slot not released after a held connection closed")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestAcquireGlobalCap(t *testing.T) {
	s := &Server{maxConns: 3, maxPerIP: 2, perIP: map[string]int{}}
	if s.Active() != 0 {
		t.Fatal("active before any connection")
	}
	if !s.acquire("a") || !s.acquire("a") || s.acquire("a") {
		t.Fatal("per-address cap of 2 not enforced")
	}
	if !s.acquire("b") || s.acquire("c") {
		t.Fatal("global cap of 3 not enforced")
	}
	if s.Active() != 3 {
		t.Fatalf("Active() = %d, want 3", s.Active())
	}
	s.release("a")
	if !s.acquire("c") {
		t.Fatal("released slot not reusable")
	}
	s.release("a")
	s.release("b")
	s.release("c")
	if s.active != 0 || len(s.perIP) != 0 {
		t.Fatalf("leaked: active %d perIP %v", s.active, s.perIP)
	}
}

func TestNewValidates(t *testing.T) {
	b, err := OpenBait(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	emit := func(*honeypot.Attack) {}
	for _, cfg := range []Config{
		{HTTPPort: 0, HTTPSPort: 48443, DataDir: t.TempDir()},
		{HTTPPort: 48080, HTTPSPort: 48080, DataDir: t.TempDir()},
		{HTTPPort: 48080, HTTPSPort: 48443},
	} {
		if _, err := New(cfg, b, emit); err == nil {
			t.Errorf("config %+v accepted", cfg)
		}
	}
	if _, err := New(Config{HTTPPort: 1, HTTPSPort: 2, DataDir: t.TempDir(), Banned: everyoneBanned}, nil, emit); err == nil {
		t.Error("nil bait accepted")
	}
}

func TestCertReuse(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, certFile)
	c1, err := loadOrCreateCert(p, "web01.corp-abcd.internal")
	if err != nil {
		t.Fatal(err)
	}
	if c1.Leaf.Subject.CommonName != "web01.corp-abcd.internal" {
		t.Fatalf("CN %q", c1.Leaf.Subject.CommonName)
	}
	if k, ok := c1.Leaf.PublicKey.(*ecdsa.PublicKey); !ok || k.Curve != elliptic.P256() {
		t.Fatalf("key %T, want ECDSA P-256", c1.Leaf.PublicKey)
	}
	info, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("cert mode %v", info.Mode().Perm())
	}
	c2, err := loadOrCreateCert(p, "web01.corp-abcd.internal")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(c1.Certificate[0], c2.Certificate[0]) {
		t.Fatal("certificate regenerated instead of reused")
	}
	c3, err := loadOrCreateCert(p, "web02.corp-abcd.internal")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(c1.Certificate[0], c3.Certificate[0]) || c3.Leaf.Subject.CommonName != "web02.corp-abcd.internal" {
		t.Fatal("hostname change did not produce a new certificate")
	}
}

func TestCertReplacesRSA(t *testing.T) {
	p := filepath.Join(t.TempDir(), certFile)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "h.lan"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	old := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})...)
	if err := os.WriteFile(p, old, 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := loadOrCreateCert(p, "h.lan")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := c.Leaf.PublicKey.(*ecdsa.PublicKey); !ok {
		t.Fatalf("stored RSA certificate kept: %T", c.Leaf.PublicKey)
	}
}

func TestNewUsesFictionalHostForCert(t *testing.T) {
	dir := t.TempDir()
	b, err := OpenBait(dir)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{HTTPPort: 48080, HTTPSPort: 48443, DataDir: dir, Banned: everyoneBanned}, b, func(*honeypot.Attack) {})
	if err != nil {
		t.Fatal(err)
	}
	leaf := s.tls.Certificates[0].Leaf
	if leaf.Subject.CommonName != s.site.Host || len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != s.site.Host {
		t.Fatalf("cert CN %q SAN %v, want %q", leaf.Subject.CommonName, leaf.DNSNames, s.site.Host)
	}
	if real, _ := os.Hostname(); real != "" && strings.Contains(leaf.Subject.CommonName, real) {
		t.Fatalf("cert names the real host %q", real)
	}
	s2, err := New(Config{HTTPPort: 48080, HTTPSPort: 48443, DataDir: dir, Banned: everyoneBanned}, b, func(*honeypot.Attack) {})
	if err != nil {
		t.Fatal(err)
	}
	if s2.site.Host != s.site.Host || !bytes.Equal(s2.tls.Certificates[0].Certificate[0], s.tls.Certificates[0].Certificate[0]) {
		t.Fatal("identity or certificate changed across restarts")
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestRecordRateLimitAggregates(t *testing.T) {
	s, k, httpAddr, _ := start(t, func(s *Server) {
		s.recordEvery = 400 * time.Millisecond
		s.sweepEvery = time.Hour
	})
	get(t, "http://"+httpAddr+"/.env")

	// Forget the address so the next bait proves it is indexed even though
	// its request is not recorded on its own.
	s.bait.mu.Lock()
	delete(s.bait.issued, "127.0.0.1")
	s.bait.tokens = map[string]string{}
	s.bait.mu.Unlock()

	for _, p := range []string{"/a/", "/b/c/.env", "/d/"} {
		get(t, "http://"+httpAddr+p)
	}
	if n := len(k.all()); n != 1 {
		t.Fatalf("recorded %d attacks inside one window, want 1", n)
	}
	c := s.bait.derive("127.0.0.1")
	if ip, ok := s.bait.Lookup("", c.DBPass); !ok || ip != "127.0.0.1" {
		t.Fatal("bait served during the quiet window was not indexed")
	}

	time.Sleep(450 * time.Millisecond)
	get(t, "http://"+httpAddr+"/e/")
	got := k.all()
	if len(got) != 2 {
		t.Fatalf("recorded %d attacks, want 2", len(got))
	}
	p := got[1].PayloadASCII
	if !strings.HasPrefix(p, "GET /e/ HTTP/1.1\r\n") || !strings.Contains(p, "3 more requests") ||
		!strings.Contains(p, "GET /a/\r\n") || !strings.Contains(p, "GET /b/c/.env\r\n") {
		t.Fatalf("aggregate payload:\n%s", p)
	}
	if got[1].AttackType != AttackTypeBait || got[1].PayloadSize != len(p) || len(p) > payloadMax {
		t.Fatalf("aggregate attack: %+v", got[1])
	}
}

func TestRecordSweepFlushesPending(t *testing.T) {
	s, k, httpAddr, _ := start(t, func(s *Server) {
		s.recordEvery = 150 * time.Millisecond
		s.sweepEvery = 50 * time.Millisecond
	})
	c := s.bait.For("127.0.0.1")
	get(t, "http://"+httpAddr+"/x/")
	resp, err := http.Post("http://"+httpAddr+"/login", "application/x-www-form-urlencoded",
		strings.NewReader("user=admin&pass="+c.AdminPass))
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	get(t, "http://"+httpAddr+"/y/")

	waitFor(t, "the sweep to record pending requests", func() bool { return len(k.all()) >= 2 })
	a := k.all()[1]
	if !strings.Contains(a.PayloadASCII, "2 more requests") || !strings.Contains(a.PayloadASCII, "POST /login") {
		t.Fatalf("swept payload:\n%s", a.PayloadASCII)
	}
	if a.Credentials == nil || a.Credentials.Password != c.AdminPass {
		t.Fatalf("replayed credentials lost in aggregation: %+v", a.Credentials)
	}
	waitFor(t, "idle address to be forgotten", func() bool {
		s.recMu.Lock()
		defer s.recMu.Unlock()
		return len(s.recs) == 0
	})
	if n := len(k.all()); n != 2 {
		t.Fatalf("recorded %d attacks, want 2", n)
	}
}

func TestRecordTableBounded(t *testing.T) {
	k := &sink{}
	s := &Server{emit: k.emit, recordEvery: time.Hour, maxTracked: 3, recs: map[string]*recState{}}
	req := httptest.NewRequest("GET", "/z/", nil)
	for _, ip := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"} {
		s.record(req, ip, 1, 80, nil, false)
	}
	s.record(req, "192.0.2.1", 1, 80, nil, false)
	s.record(req, "192.0.2.4", 1, 80, nil, false)
	if len(s.recs) != 3 {
		t.Fatalf("table holds %d addresses, cap 3", len(s.recs))
	}
	if _, ok := s.recs["192.0.2.1"]; ok {
		t.Fatal("oldest address kept")
	}
	got := k.all()
	if len(got) != 5 || got[3].SourceIP != "192.0.2.1" || !strings.Contains(got[3].PayloadASCII, "1 more requests") {
		t.Fatalf("evicted address's pending request not recorded: %d attacks", len(got))
	}
}

func TestConnRateBucket(t *testing.T) {
	s := &Server{connRate: 1, connBurst: 2, maxTracked: 2, buckets: map[string]*bucket{}}
	t0 := time.Now()
	if !s.allowConn("a", t0) || !s.allowConn("a", t0) || s.allowConn("a", t0) {
		t.Fatal("burst of 2 not enforced")
	}
	if !s.allowConn("a", t0.Add(time.Second)) || s.allowConn("a", t0.Add(time.Second)) {
		t.Fatal("refill of 1 per second wrong")
	}
	t1 := t0.Add(time.Second)
	if !s.allowConn("b", t1) || !s.allowConn("b", t1) || s.allowConn("c", t1) {
		t.Fatal("table bound of 2 not enforced")
	}
	if !s.allowConn("c", t0.Add(10*time.Second)) || len(s.buckets) > 2 {
		t.Fatalf("refilled buckets not swept: %d", len(s.buckets))
	}
	s.mu.Lock()
	s.sweepBucketsLocked(t0.Add(time.Minute))
	s.mu.Unlock()
	if len(s.buckets) != 0 {
		t.Fatalf("%d idle buckets left after sweep", len(s.buckets))
	}
}

func TestConnRateLimitInListener(t *testing.T) {
	_, _, httpAddr, _ := start(t, func(s *Server) {
		s.connRate, s.connBurst = 0.01, 2
	})
	served := 0
	for i := 0; i < 3; i++ {
		c, err := net.Dial("tcp", httpAddr)
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := bufio.NewReader(c).ReadString('\n'); err == nil {
			served++
		}
		c.Close()
	}
	if served != 2 {
		t.Fatalf("served %d of 3 rapid connections, want 2", served)
	}
}

func TestHeadDrips(t *testing.T) {
	const chunk, every = 64, 20 * time.Millisecond
	_, _, httpAddr, _ := start(t, func(s *Server) {
		s.dripBytes = chunk
		s.dripEvery = every
	})
	begin := time.Now()
	resp, err := http.Head("http://" + httpAddr + "/archive/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	elapsed := time.Since(begin)
	n := int(resp.ContentLength)
	if n < 500 {
		t.Fatalf("HEAD declared %d bytes", n)
	}
	if want := time.Duration((n+chunk-1)/chunk-1) * every; elapsed < want {
		t.Fatalf("HEAD answered in %v, a GET of %d bytes takes %v", elapsed, n, want)
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func TestListenThenServe(t *testing.T) {
	dir := t.TempDir()
	b, err := OpenBait(dir)
	if err != nil {
		t.Fatal(err)
	}
	k := &sink{}
	hp, hsp := freePort(t), freePort(t)
	s, err := New(Config{HTTPPort: hp, HTTPSPort: hsp, DataDir: dir, Banned: everyoneBanned}, b, k.emit)
	if err != nil {
		t.Fatal(err)
	}
	s.dripBytes, s.dripEvery = 4096, time.Millisecond
	if err := s.Serve(context.Background()); err == nil {
		t.Fatal("Serve without Listen accepted")
	}
	if err := s.Listen(); err != nil {
		t.Fatal(err)
	}
	if err := s.Listen(); err == nil {
		t.Fatal("second Listen accepted")
	}

	// The port is bound before Serve runs, so a second server must fail to
	// bind rather than both appearing to start.
	other, err := New(Config{HTTPPort: hp, HTTPSPort: freePort(t), DataDir: t.TempDir(), Banned: everyoneBanned}, b, k.emit)
	if err != nil {
		t.Fatal(err)
	}
	if err := other.Listen(); err == nil {
		t.Fatal("bind conflict not reported by Listen")
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	_, body := get(t, "http://127.0.0.1:"+strconv.Itoa(hp)+"/")
	if !bytes.Contains(body, []byte("Index of /")) {
		t.Fatalf("listing:\n%s", body)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Serve: %v", err)
	}
	for _, p := range []int{hp, hsp} {
		l, err := net.Listen("tcp", ":"+strconv.Itoa(p))
		if err != nil {
			t.Fatalf("port %d still held after Serve returned: %v", p, err)
		}
		l.Close()
	}

	ctx2, cancel2 := context.WithCancel(context.Background())
	cancel2()
	if err := s.Run(ctx2); err != nil {
		t.Fatalf("Run after a clean stop: %v", err)
	}
}

// Bait arrives whole after the short pause; listings still drip.
func TestBaitFastListingSlow(t *testing.T) {
	_, _, httpAddr, _ := start(t, func(s *Server) {
		s.dripBytes, s.dripEvery = 8, 5*time.Millisecond
		s.baitDelayMin, s.baitDelayMax = 50*time.Millisecond, 60*time.Millisecond
	})
	t0 := time.Now()
	_, body := get(t, "http://"+httpAddr+"/.env")
	took := time.Since(t0)
	if took < 50*time.Millisecond || took > time.Second || len(body) < 100 {
		t.Fatalf(".env (%d bytes) took %v", len(body), took)
	}
	t0 = time.Now()
	_, page := get(t, "http://"+httpAddr+"/old/")
	if want := time.Duration(len(page)/8-1) * 5 * time.Millisecond; time.Since(t0) < want/2 {
		t.Fatalf("listing of %d bytes not dripped: %v", len(page), time.Since(t0))
	}
}

func TestOnlyBannedAddressesServed(t *testing.T) {
	var banned atomic.Bool
	_, k, httpAddr, _ := start(t, func(s *Server) {
		s.cfg.Banned = func(string) bool { return banned.Load() }
	})
	c := &http.Client{Timeout: 5 * time.Second}
	if resp, err := c.Get("http://" + httpAddr + "/.env"); err == nil {
		resp.Body.Close()
		t.Fatalf("unbanned address got status %d", resp.StatusCode)
	}

	banned.Store(true)
	resp, err := c.Get("http://" + httpAddr + "/.env")
	if err != nil {
		t.Fatalf("banned address refused: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	// Same keep-alive connection, ban lifted in between.
	banned.Store(false)
	if resp, err := c.Get("http://" + httpAddr + "/.env"); err == nil {
		resp.Body.Close()
		t.Fatal("still served after the ban was lifted")
	}
	if n := len(k.all()); n != 1 {
		t.Fatalf("%d requests recorded, want only the banned one", n)
	}
}

func TestNewNeedsBanCheck(t *testing.T) {
	if _, err := New(Config{HTTPPort: 48080, HTTPSPort: 48443, DataDir: t.TempDir()}, nil, nil); err == nil {
		t.Fatal("maze started without a ban check")
	}
}
