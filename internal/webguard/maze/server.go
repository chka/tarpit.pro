package maze

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	mrand "math/rand/v2"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/tarpit-pro/tarpit-agent/internal/honeypot"
)

const (
	Service = "web-maze"

	AttackTypePage = "maze"
	AttackTypeBait = "maze-bait"

	payloadMax  = 4 << 10
	bodyMax     = 4 << 10
	headerBytes = 16 << 10
	flushEvery  = 5 * time.Minute

	aggPathsMax = 64
	aggPathMax  = 256
	aggBytesMax = 2 << 10
)

type Config struct {
	HTTPPort, HTTPSPort int
	DataDir             string
	// Banned reports whether ip is banned now. The firewall already keeps
	// everyone else out; this holds if its rules are missing or changed.
	Banned func(ip string) bool
}

type Server struct {
	cfg  Config
	site *site
	bait *Bait
	emit func(*honeypot.Attack)
	tls  *tls.Config

	dripBytes int
	dripEvery time.Duration
	// Bait files come at normal speed after a short pause: a scanner gives
	// up long before a dripped .env reaches its password, and the bait is
	// only worth anything once someone holds it.
	baitDelayMin, baitDelayMax time.Duration
	maxConnTime                time.Duration
	maxConns                   int
	maxPerIP                   int
	recordEvery                time.Duration
	connRate                   float64
	connBurst                  float64
	maxTracked                 int
	sweepEvery                 time.Duration

	mu      sync.Mutex
	active  int
	perIP   map[string]int
	buckets map[string]*bucket

	recMu sync.Mutex
	recs  map[string]*recState

	lnMu            sync.Mutex
	httpLn, httpsLn net.Listener
}

func New(cfg Config, bait *Bait, emit func(*honeypot.Attack)) (*Server, error) {
	if bait == nil || emit == nil {
		return nil, errors.New("maze: bait and emit are required")
	}
	if cfg.Banned == nil {
		return nil, errors.New("maze: no ban check")
	}
	for _, p := range []int{cfg.HTTPPort, cfg.HTTPSPort} {
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("maze: port %d out of range", p)
		}
	}
	if cfg.HTTPPort == cfg.HTTPSPort {
		return nil, fmt.Errorf("maze: HTTP and HTTPS both on port %d", cfg.HTTPPort)
	}
	if cfg.DataDir == "" {
		return nil, errors.New("maze: data dir is required")
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("maze: data dir: %w", err)
	}
	st, err := loadOrCreateSite(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	cert, err := loadOrCreateCert(filepath.Join(cfg.DataDir, certFile), st.Host)
	if err != nil {
		return nil, err
	}
	return &Server{
		cfg:  cfg,
		site: st,
		bait: bait,
		emit: emit,
		tls: &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
			NextProtos:   []string{"http/1.1"},
		},
		// About 3 KiB of listing at 8 bytes a second keeps a crawler on one
		// page for several minutes, close to the per-connection cap.
		dripBytes:    8,
		dripEvery:    time.Second,
		baitDelayMin: time.Second,
		baitDelayMax: 3 * time.Second,
		maxConnTime:  10 * time.Minute,
		maxConns:     256,
		maxPerIP:     8,
		// One record a minute per address is plenty to follow a crawler and
		// keeps a fast one from flooding the attack pipeline.
		recordEvery: time.Minute,
		connRate:    2,
		connBurst:   5,
		maxTracked:  4096,
		sweepEvery:  15 * time.Second,
		perIP:       make(map[string]int),
		buckets:     make(map[string]*bucket),
		recs:        make(map[string]*recState),
	}, nil
}

// Run is Listen followed by Serve.
func (s *Server) Run(ctx context.Context) error {
	if err := s.Listen(); err != nil {
		return err
	}
	return s.Serve(ctx)
}

// Listen binds both ports so the caller learns of a bind failure before it
// points the firewall here. It listens on all interfaces because REDIRECT
// delivers to the address the packet arrived on.
func (s *Server) Listen() error {
	s.lnMu.Lock()
	defer s.lnMu.Unlock()
	if s.httpLn != nil {
		return errors.New("maze: already listening")
	}
	httpLn, err := net.Listen("tcp", ":"+strconv.Itoa(s.cfg.HTTPPort))
	if err != nil {
		return fmt.Errorf("maze: listen HTTP: %w", err)
	}
	httpsLn, err := net.Listen("tcp", ":"+strconv.Itoa(s.cfg.HTTPSPort))
	if err != nil {
		httpLn.Close()
		return fmt.Errorf("maze: listen HTTPS: %w", err)
	}
	s.httpLn, s.httpsLn = httpLn, httpsLn
	return nil
}

// Serve serves the listeners bound by Listen until ctx ends, then closes them.
func (s *Server) Serve(ctx context.Context) error {
	s.lnMu.Lock()
	httpLn, httpsLn := s.httpLn, s.httpsLn
	s.httpLn, s.httpsLn = nil, nil
	s.lnMu.Unlock()
	if httpLn == nil {
		return errors.New("maze: Serve called before Listen")
	}
	log.Printf("Maze: serving banned addresses on %d (HTTP) and %d (HTTPS)", s.cfg.HTTPPort, s.cfg.HTTPSPort)
	return s.serve(ctx, httpLn, httpsLn)
}

// Active reports the connections open now.
func (s *Server) Active() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active
}

func (s *Server) serve(ctx context.Context, httpLn, httpsLn net.Listener) error {
	defer httpLn.Close()
	defer httpsLn.Close()
	newSrv := func(tlsCfg *tls.Config) *http.Server {
		return &http.Server{
			Handler:           s,
			TLSConfig:         tlsCfg,
			ReadHeaderTimeout: 20 * time.Second,
			MaxHeaderBytes:    headerBytes,
			// Handshake failures and garbage requests are the normal traffic
			// here; logging each would flood the agent log.
			ErrorLog:     log.New(io.Discard, "", 0),
			TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
		}
	}
	plain, secure := newSrv(nil), newSrv(s.tls)

	errc := make(chan error, 2)
	go func() { errc <- plain.Serve(&capListener{Listener: httpLn, s: s}) }()
	go func() { errc <- secure.Serve(tls.NewListener(&capListener{Listener: httpsLn, s: s}, s.tls)) }()

	flush := time.NewTicker(flushEvery)
	defer flush.Stop()
	sweep := time.NewTicker(s.sweepEvery)
	defer sweep.Stop()
	var runErr error
	running := 2
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case err := <-errc:
			running--
			if !errors.Is(err, http.ErrServerClosed) {
				runErr = fmt.Errorf("maze: %w", err)
			}
			break loop
		case <-flush.C:
			if err := s.bait.Flush(); err != nil {
				log.Printf("Maze: saving bait index: %v", err)
			}
		case now := <-sweep.C:
			s.sweep(now)
		}
	}
	plain.Close()
	secure.Close()
	for ; running > 0; running-- {
		<-errc
	}
	s.flushRecords()
	if err := s.bait.Flush(); err != nil {
		log.Printf("Maze: saving bait index: %v", err)
	}
	return runErr
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ip, srcPort := splitAddr(r.RemoteAddr)
	// Asked again per request: a ban can be lifted on an open connection.
	if !s.cfg.Banned(ip) {
		panic(http.ErrAbortHandler)
	}
	port := 80
	if r.TLS != nil {
		port = 443
	}
	// Read a little of any body for the record; nothing a client sends is
	// ever acted on.
	body, _ := io.ReadAll(io.LimitReader(r.Body, bodyMax))

	p := r.URL.Path
	if img, ok := icon(p); ok {
		s.record(r, ip, srcPort, port, body, false)
		s.serveIcon(w, r, img)
		return
	}
	kind := classify(p)
	var ctype string
	var page []byte
	switch {
	case kind != notBait:
		ctype, page = s.site.renderFile(p, s.bait.For(ip))
	case isTextLeaf(p):
		ctype, page = s.site.renderFile(p, Creds{})
	default:
		ctype, page = "text/html;charset=UTF-8", s.site.renderListing(p, port, s.bait.derive(canonIP(ip)))
	}

	s.record(r, ip, srcPort, port, body, kind != notBait)

	h := w.Header()
	h.Set("Server", s.site.Server)
	h.Set("Content-Type", ctype)
	// A declared length keeps the client waiting for every dripped byte.
	h.Set("Content-Length", strconv.Itoa(len(page)))
	if kind != notBait {
		if !s.pause(r.Context()) {
			return
		}
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			w.Write(page)
		}
		return
	}
	if r.Method == http.MethodHead {
		// HEAD costs what GET would, or a scanner would map the tree through
		// it at full speed.
		if s.stall(r.Context(), len(page)) {
			w.WriteHeader(http.StatusOK)
		}
		return
	}
	w.WriteHeader(http.StatusOK)
	s.drip(r.Context(), w, page)
}

// pause waits a random baitDelayMin..baitDelayMax, like a slow disk, and
// reports whether the client is still there.
func (s *Server) pause(ctx context.Context) bool {
	d := s.baitDelayMin
	if span := s.baitDelayMax - s.baitDelayMin; span > 0 {
		d += time.Duration(mrand.Int64N(int64(span)))
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// stall waits as long as dripping n bytes would and reports whether the
// client is still there.
func (s *Server) stall(ctx context.Context, n int) bool {
	waits := (n+s.dripBytes-1)/s.dripBytes - 1
	if waits <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(time.Duration(waits) * s.dripEvery)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func (s *Server) drip(ctx context.Context, w http.ResponseWriter, page []byte) {
	rc := http.NewResponseController(w)
	t := time.NewTicker(s.dripEvery)
	defer t.Stop()
	for off := 0; off < len(page); {
		end := min(off+s.dripBytes, len(page))
		if _, err := w.Write(page[off:end]); err != nil {
			return
		}
		if err := rc.Flush(); err != nil {
			return
		}
		off = end
		if off == len(page) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// recState holds what an address did since its last record, so a crawler
// costs one attack a minute rather than one per page.
type recState struct {
	last    time.Time
	count   int
	paths   []string
	bytes   int
	dropped int
	bait    bool
	creds   *honeypot.Credentials
	port    int
	srcPort int
}

func (st *recState) add(line string, bait bool, creds *honeypot.Credentials, port, srcPort int) {
	st.count++
	st.bait = st.bait || bait
	if st.creds == nil {
		st.creds = creds
	}
	st.port, st.srcPort = port, srcPort
	if len(line) > aggPathMax {
		line = line[:aggPathMax]
	}
	if len(st.paths) >= aggPathsMax || st.bytes+len(line) > aggBytesMax {
		st.dropped++
		return
	}
	st.paths = append(st.paths, line)
	st.bytes += len(line) + 2
}

// take returns the aggregate since the last record and resets it.
func (st *recState) take() (summary string, bait bool, creds *honeypot.Credentials) {
	if st.count == 0 {
		return "", false, nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "-- %d more requests from this address since %s:\r\n", st.count, st.last.UTC().Format(time.RFC3339))
	for _, l := range st.paths {
		b.WriteString(l)
		b.WriteString("\r\n")
	}
	if st.dropped > 0 {
		fmt.Fprintf(&b, "-- and %d more not listed\r\n", st.dropped)
	}
	summary, bait, creds = b.String(), st.bait, st.creds
	*st = recState{last: st.last, port: st.port, srcPort: st.srcPort}
	return summary, bait, creds
}

func (s *Server) record(r *http.Request, ip string, srcPort, port int, body []byte, bait bool) {
	creds := credentials(r, body)
	now := time.Now()
	var pending []*honeypot.Attack

	s.recMu.Lock()
	st := s.recs[ip]
	if st != nil && now.Sub(st.last) < s.recordEvery {
		st.add(r.Method+" "+r.RequestURI, bait, creds, port, srcPort)
		s.recMu.Unlock()
		return
	}
	if st == nil {
		if len(s.recs) >= s.maxTracked {
			pending = s.evictOldestRecLocked(now)
		}
		st = &recState{}
		s.recs[ip] = st
	}
	summary, aggBait, aggCreds := st.take()
	st.last = now
	s.recMu.Unlock()

	for _, a := range pending {
		s.emit(a)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%s %s %s\r\n", r.Method, r.RequestURI, r.Proto)
	if r.Host != "" {
		fmt.Fprintf(&b, "Host: %s\r\n", r.Host)
	}
	names := make([]string, 0, len(r.Header))
	for k := range r.Header {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		for _, v := range r.Header[k] {
			fmt.Fprintf(&b, "%s: %s\r\n", k, v)
		}
	}
	if len(body) > 0 {
		b.WriteString("\r\n")
		b.Write(body)
	}
	payload := b.String()
	if room := payloadMax - len(summary); len(payload) > room {
		payload = payload[:room]
	}
	if summary != "" {
		payload += "\r\n\r\n" + summary
	}
	if creds == nil {
		creds = aggCreds
	}
	s.emit(s.attack(ip, srcPort, port, payload, bait || aggBait, creds, now))
}

func (s *Server) attack(ip string, srcPort, port int, payload string, bait bool, creds *honeypot.Credentials, now time.Time) *honeypot.Attack {
	at := AttackTypePage
	if bait {
		at = AttackTypeBait
	}
	return &honeypot.Attack{
		ID:           uuid.New().String(),
		Timestamp:    now.UTC(),
		SourceIP:     ip,
		SourcePort:   srcPort,
		TargetPort:   port,
		Service:      Service,
		AttackType:   at,
		PayloadASCII: payload,
		PayloadSize:  len(payload),
		Credentials:  creds,
		WasBanned:    false,
	}
}

// aggregateLocked turns what st gathered into an attack of its own, for an
// address that stopped sending requests before its next record was due.
func (s *Server) aggregateLocked(ip string, st *recState, now time.Time) *honeypot.Attack {
	port, srcPort := st.port, st.srcPort
	summary, bait, creds := st.take()
	if summary == "" {
		return nil
	}
	st.last = now
	return s.attack(ip, srcPort, port, summary, bait, creds, now)
}

func (s *Server) evictOldestRecLocked(now time.Time) []*honeypot.Attack {
	var oldest string
	var at time.Time
	for ip, st := range s.recs {
		if oldest == "" || st.last.Before(at) {
			oldest, at = ip, st.last
		}
	}
	var out []*honeypot.Attack
	if a := s.aggregateLocked(oldest, s.recs[oldest], now); a != nil {
		out = append(out, a)
	}
	delete(s.recs, oldest)
	return out
}

// sweep records what quiet addresses left pending once their window passed,
// and forgets addresses and connection budgets nobody is using.
func (s *Server) sweep(now time.Time) {
	var out []*honeypot.Attack
	s.recMu.Lock()
	for ip, st := range s.recs {
		if now.Sub(st.last) < s.recordEvery {
			continue
		}
		if a := s.aggregateLocked(ip, st, now); a != nil {
			out = append(out, a)
			continue
		}
		delete(s.recs, ip)
	}
	s.recMu.Unlock()
	for _, a := range out {
		s.emit(a)
	}

	s.mu.Lock()
	s.sweepBucketsLocked(now)
	s.mu.Unlock()
}

// flushRecords records everything still pending, so nothing a crawler did is
// lost when the maze stops.
func (s *Server) flushRecords() {
	now := time.Now()
	var out []*honeypot.Attack
	s.recMu.Lock()
	for ip, st := range s.recs {
		if a := s.aggregateLocked(ip, st, now); a != nil {
			out = append(out, a)
		}
	}
	s.recs = make(map[string]*recState)
	s.recMu.Unlock()
	for _, a := range out {
		s.emit(a)
	}
}

type bucket struct {
	tokens float64
	last   time.Time
}

// allowConn spends one of ip's new-connection tokens. With the table full of
// addresses still connecting, new ones are refused: everyone reaching the
// maze is already banned, and failing closed keeps the table bounded.
func (s *Server) allowConn(ip string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.buckets[ip]
	if b == nil {
		if len(s.buckets) >= s.maxTracked {
			s.sweepBucketsLocked(now)
			if len(s.buckets) >= s.maxTracked {
				return false
			}
		}
		b = &bucket{tokens: s.connBurst, last: now}
		s.buckets[ip] = b
	}
	// The two accept loops read the clock before taking the lock, so now can
	// trail b.last by a hair.
	if now.After(b.last) {
		b.tokens = min(s.connBurst, b.tokens+now.Sub(b.last).Seconds()*s.connRate)
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// sweepBucketsLocked drops buckets that have refilled, since a fresh one is
// identical.
func (s *Server) sweepBucketsLocked(now time.Time) {
	for ip, b := range s.buckets {
		if b.tokens+now.Sub(b.last).Seconds()*s.connRate >= s.connBurst {
			delete(s.buckets, ip)
		}
	}
}

var (
	userFields = []string{"username", "user", "login", "log", "email", "user_login", "uname"}
	passFields = []string{"password", "pass", "pwd", "passwd", "user_pass", "secret"}
)

// credentials pulls a login from Basic auth or a submitted form, which is
// where a scanner replays bait it took from an earlier visit.
func credentials(r *http.Request, body []byte) *honeypot.Credentials {
	if u, p, ok := r.BasicAuth(); ok {
		return &honeypot.Credentials{Username: u, Password: p}
	}
	if len(body) == 0 {
		return nil
	}
	mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mt != "application/x-www-form-urlencoded" {
		return nil
	}
	form, err := url.ParseQuery(string(body))
	if err != nil {
		return nil
	}
	first := func(keys []string) string {
		for _, k := range keys {
			if v := form.Get(k); v != "" {
				return v
			}
		}
		return ""
	}
	c := &honeypot.Credentials{Username: first(userFields), Password: first(passFields)}
	if c.Username == "" && c.Password == "" {
		return nil
	}
	return c
}

func isTextLeaf(p string) bool {
	if isAWSConfig(p) {
		return true
	}
	switch strings.ToLower(path.Ext(p)) {
	case ".txt", ".log":
		return true
	}
	return false
}

func splitAddr(addr string) (string, int) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return canonIP(addr), 0
	}
	n, _ := strconv.Atoi(port)
	return canonIP(host), n
}

func (s *Server) acquire(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active >= s.maxConns || s.perIP[ip] >= s.maxPerIP {
		return false
	}
	s.active++
	s.perIP[ip]++
	return true
}

func (s *Server) release(ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.active--
	if s.perIP[ip]--; s.perIP[ip] <= 0 {
		delete(s.perIP, ip)
	}
}

// capListener drops connections over the new-connection rate or the global
// or per-address cap before any byte is read, so a flood costs a file
// descriptor for an instant.
type capListener struct {
	net.Listener
	s *Server
}

func (l *capListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		ip, _ := splitAddr(c.RemoteAddr().String())
		if !l.s.cfg.Banned(ip) || !l.s.allowConn(ip, time.Now()) || !l.s.acquire(ip) {
			c.Close()
			continue
		}
		cc := &cappedConn{Conn: c, s: l.s, ip: ip, hard: time.Now().Add(l.s.maxConnTime)}
		cc.Conn.SetDeadline(cc.hard)
		return cc, nil
	}
}

// cappedConn holds every deadline to the connection's hard limit, because
// net/http clears the read deadline between requests and a keep-alive
// connection would otherwise outlive the cap.
type cappedConn struct {
	net.Conn
	s    *Server
	ip   string
	hard time.Time
	once sync.Once
}

func (c *cappedConn) clamp(t time.Time) time.Time {
	if t.IsZero() || t.After(c.hard) {
		return c.hard
	}
	return t
}

func (c *cappedConn) SetDeadline(t time.Time) error { return c.Conn.SetDeadline(c.clamp(t)) }
func (c *cappedConn) SetReadDeadline(t time.Time) error {
	return c.Conn.SetReadDeadline(c.clamp(t))
}
func (c *cappedConn) SetWriteDeadline(t time.Time) error {
	return c.Conn.SetWriteDeadline(c.clamp(t))
}

func (c *cappedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { c.s.release(c.ip) })
	return err
}
