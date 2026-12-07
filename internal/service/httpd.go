package service

// HTTP and HTTPS, TCP ports 80, 8080, 8000, 8888, 443 and 8443.
//
// The web is where most automated exploitation happens: credential stuffing
// against admin panels, scans for leaked configuration (.env, .git/config),
// and one request exploits against frameworks, routers and appliances. This
// file is the HTTP engine every web persona runs on; httpd_probes.go is the
// default site it serves.
//
// # Why not net/http's server
//
// ServeHTTP parses HTTP/1.1 (RFC 9112) itself with http.ReadRequest instead
// of running net/http's Server. The Server has its own timeouts, error pages,
// header order, HTTP/2 negotiation and handling of malformed requests, any of
// which fingerprints a Go program to a careful scanner. Reading off the
// session also keeps every byte under the session's idle, total and byte
// limits, and in its transcript. Responses are written by writeHTTP in the
// header order and with the error pages of Apache 2.4 on Ubuntu, the most
// common server an exposed host runs.
//
// # Request handling and its bounds
//
// For each request on a connection, up to maxHTTPRequests with keep-alive:
//
//  1. The request line and headers are read with at most maxHeaderBytes
//     available; a client over that limit gets Apache's "Size of a request
//     header field exceeds server limit" 400 and the connection closes.
//  2. The request line is recorded as a command, cut to Apache's
//     LimitRequestLine.
//  3. Expect: 100-continue is honoured, so clients that wait for it (curl
//     with a large upload) send their body.
//  4. The body is read up to maxHTTPBody; anything beyond is cut and the
//     connection closes after the response.
//  5. Multipart uploads are unpacked by captureUploads and every named file
//     part is stored, so a web shell posted to an upload form is kept as a
//     file with its original name.
//  6. The persona answers through respond, and the response is written with
//     a Content-Length and Apache's Keep-Alive header.
//  7. Between requests the client has keepAliveIdle to start the next one.
//
// Over TLS the transcript only holds ciphertext, so the decrypted requests are
// kept as an extra file (capped at the session byte limit), and a plain HTTP
// request sent to the TLS port gets Apache's "speaking plain HTTP to an
// SSL-enabled server port" page. When the connection ends the attack type is
// classified from the plaintext unless the persona already named one.
//
// # Personas and the extension points
//
// A persona is an HTTPPersona registered under a name and default ports with
// RegisterHTTPPersona or RegisterHTTPSPersona. The open edition registers the
// generic probe responder on the usual web ports; other builds register
// further personas, typically web consoles of specific products, through the
// same calls, and fall back to genericProbe for paths they do not own. A
// persona may also implement jackpotUpgrader to take the raw connection over
// after a request, for a protocol that starts as HTTP and then switches.
//
// Panics are contained per request by respond: the client receives the 500
// page Apache sends when a script fails, the session keeps everything already
// captured and the next request on the connection is still served.
//
// Nothing in a request is executed, fetched or forwarded. Persona code records
// what it parses and returns static or templated content.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/tarpit-pro/tarpit-agent/internal/honeypot"
)

// HTTPPersona answers one request. The engine has already recorded the
// request and any uploaded files; the persona records what only it can parse
// (credentials, commands, destinations) and returns the reply.
type HTTPPersona interface {
	Respond(req *http.Request, body []byte, s *Session) (status int, header http.Header, respBody []byte)
}

// jackpotUpgrader is the optional extension point for a persona that takes the
// raw connection over after a request, for a protocol that starts as HTTP and
// then switches (a WebSocket after its Upgrade handshake, or a vendor
// protocol tunnelled the same way). Upgrade returns true when it has taken the
// connection, in which case the HTTP loop ends and the persona owns conn until
// it returns; false leaves the request to Respond as usual. br still holds
// anything the client pipelined behind the handshake. The open edition ships
// no persona that implements it. Upgrade runs outside respond's recover, so a
// panic in it is contained by the registry's handler-level recovery and ends
// the session rather than the one request.
type jackpotUpgrader interface {
	Upgrade(req *http.Request, br *bufio.Reader, conn net.Conn, s *Session) bool
}

const (
	// maxHTTPRequests is Apache's MaxKeepAliveRequests default; the
	// Keep-Alive header counts down from it as Apache's does.
	maxHTTPRequests = 100
	// maxHTTPBody matches the session's default byte limit: a body larger
	// than the whole session may receive cannot arrive anyway.
	maxHTTPBody = 8 << 20
	// maxHTTPParts bounds the multipart parts unpacked from one body; an
	// upload form has a handful.
	maxHTTPParts = 64
	// keepAliveIdle is Apache's KeepAliveTimeout; waiting longer for a
	// second request would hold a session slot for nothing and stand out.
	keepAliveIdle = 5 * time.Second
	// maxHeaderBytes bounds one request's line and headers, as Apache's
	// LimitRequestFieldSize and LimitRequestFields do; without it a single
	// header could take the whole 8 MiB session budget and expand into a map
	// entry per line or cookie.
	maxHeaderBytes = 64 << 10
	// maxRecordedURI is Apache's LimitRequestLine.
	maxRecordedURI = 8190
)

// httpPersonas maps a registered persona name to its responder. Registration
// happens from init functions, lookups on every connection, hence the RWMutex.
var (
	httpMu       sync.RWMutex
	httpPersonas = map[string]HTTPPersona{}
)

// probePersona is the default web site: genericProbe on every path.
type probePersona struct{}

func (probePersona) Respond(req *http.Request, body []byte, s *Session) (int, http.Header, []byte) {
	return genericProbe(req, body, s)
}

func init() {
	RegisterHTTPPersona("http", []int{80, 8080, 8000, 8888}, probePersona{})
	RegisterHTTPSPersona("https", []int{443, 8443}, probePersona{})
}

// RegisterHTTPPersona adds a plain HTTP persona to the registry.
func RegisterHTTPPersona(name string, ports []int, p HTTPPersona) {
	registerHTTP(name, ports, p, false)
}

// RegisterHTTPSPersona adds a persona served over TLS with the self-signed
// certificate.
func RegisterHTTPSPersona(name string, ports []int, p HTTPPersona) {
	registerHTTP(name, ports, p, true)
}

func registerHTTP(name string, ports []int, p HTTPPersona, useTLS bool) {
	Register(name, ports, func(_ context.Context, s *Session) {
		var conf *tls.Config
		if useTLS {
			var err error
			if conf, err = selfSignedTLS(); err != nil {
				log.Printf("HTTPS collector: certificate: %v", err)
				return
			}
		}
		ServeHTTP(s, conf, name)
	})
	// Only after Register, which panics on a duplicate, so a rejected
	// persona never replaces the one already serving.
	httpMu.Lock()
	httpPersonas[name] = p
	httpMu.Unlock()
}

// cappedBuffer keeps the first max bytes written to it and drops the rest, so
// a tee can never grow past the session's own budget.
type cappedBuffer struct {
	bytes.Buffer
	max int
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if room := b.max - b.Len(); room > 0 {
		b.Buffer.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

// readLimit lets the header parser read at most n more bytes; the body is
// read through it with the limit lifted. It sits under the bufio.Reader, so
// the limit applies to bytes taken from the connection, not to what the
// parser has consumed.
type readLimit struct {
	r io.Reader
	n int64
}

func (l *readLimit) Read(p []byte) (int, error) {
	if l.n <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > l.n {
		p = p[:l.n]
	}
	n, err := l.r.Read(p)
	l.n -= int64(n)
	return n, err
}

// ServeHTTP reads HTTP/1.1 requests off the session itself rather than running
// net/http's server, so every read stays under the session's deadlines and
// nothing (Go's own error pages, h2, its Server quirks) can identify us.
// tlsConf is nil for plain HTTP. An unknown persona name falls back to the
// generic probe responder rather than dropping the connection.
func ServeHTTP(s *Session, tlsConf *tls.Config, persona string) {
	httpMu.RLock()
	p, ok := httpPersonas[persona]
	httpMu.RUnlock()
	if !ok {
		p = probePersona{}
	}

	var conn net.Conn = s
	var plain *cappedBuffer
	if tlsConf != nil {
		tc := tls.Server(s, tlsConf)
		if err := tc.Handshake(); err != nil {
			var rhe tls.RecordHeaderError
			// A plain HTTP request on the TLS port fails the handshake
			// with its first five bytes as the "record header"; Apache
			// answers that case with a readable 400, so we do too.
			if errors.As(err, &rhe) && rhe.Conn != nil && looksLikeHTTP(rhe.RecordHeader[:]) {
				writeHTTP(bufio.NewWriter(s), nil, http.StatusBadRequest, apacheHeader("text/html; charset=iso-8859-1"), plainOnTLSPage(s), true, 0)
			}
			detectHTTPType(s, nil)
			return
		}
		defer tc.Close()
		conn = tc
		// The transcript only holds ciphertext, so the requests as the
		// attacker sent them are kept beside it.
		plain = &cappedBuffer{max: int(s.lim.MaxBytes)}
	}
	defer func() {
		var seen []byte
		if plain != nil && plain.Len() > 0 {
			seen = plain.Bytes()
			s.AddFile("decrypted-requests.http", seen)
		}
		detectHTTPType(s, seen)
	}()

	var r io.Reader = conn
	if plain != nil {
		r = io.TeeReader(conn, plain)
	}
	lim := &readLimit{r: r}
	br := bufio.NewReader(lim)
	bw := bufio.NewWriter(conn)
	for n := 1; n <= maxHTTPRequests; n++ {
		// What bufio already holds past the limit came in before this
		// request started, so counting from a fresh limit is enough.
		lim.n = maxHeaderBytes
		req, err := http.ReadRequest(br)
		if err != nil {
			// Only an exhausted limit and plain garbage get a 400; a
			// client that simply went away or idled out gets nothing,
			// as from Apache.
			if lim.n <= 0 {
				writeHTTP(bw, nil, http.StatusBadRequest, apacheHeader("text/html; charset=iso-8859-1"), headerTooLargePage(s), true, 0)
			} else if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) && !isTimeout(err) {
				writeHTTP(bw, nil, http.StatusBadRequest, apacheHeader("text/html; charset=iso-8859-1"), badRequestPage(s), true, 0)
			}
			return
		}
		// Apache's keep-alive wait covers only the gap before a request.
		s.SetReadDeadline(time.Time{})
		lim.n = 1<<63 - 1
		s.AddCommand(req.Method + " " + req.RequestURI[:min(len(req.RequestURI), maxRecordedURI)])
		if req.Header.Get("Expect") == "100-continue" && req.ContentLength != 0 {
			bw.WriteString("HTTP/1.1 100 Continue\r\n\r\n")
			bw.Flush()
		}
		body, err := io.ReadAll(io.LimitReader(req.Body, maxHTTPBody+1))
		closeAfter := req.Close || n == maxHTTPRequests || err != nil
		if len(body) > maxHTTPBody {
			body = body[:maxHTTPBody]
			closeAfter = true
		}
		captureUploads(req, body, s)

		if u, ok := p.(jackpotUpgrader); ok && u.Upgrade(req, br, conn, s) {
			return
		}
		status, header, resp := respond(p, req, body, s)
		if err := writeHTTP(bw, req, status, header, resp, closeAfter, maxHTTPRequests-n); err != nil || closeAfter {
			return
		}
		s.SetReadDeadline(time.Now().Add(keepAliveIdle))
	}
}

// respond contains a persona panic to the one request, so the client still
// gets the 500 a crashing PHP page would give and the session keeps what it
// captured.
func respond(p HTTPPersona, req *http.Request, body []byte, s *Session) (status int, header http.Header, out []byte) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("HTTP persona panicked on %s %s: %v", req.Method, req.RequestURI, r)
			status, header, out = http.StatusInternalServerError, apacheHeader("text/html; charset=iso-8859-1"), errorPage(http.StatusInternalServerError, "The server encountered an internal error or misconfiguration and was unable to complete your request.", req.Host, s)
		}
	}()
	return p.Respond(req, body, s)
}

// isTimeout reports a deadline expiry, which ends the connection silently.
func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// looksLikeHTTP tells a plain HTTP request from TLS by its first bytes; the
// prefixes are four characters because a TLS record header is only five.
func looksLikeHTTP(b []byte) bool {
	for _, m := range []string{"GET ", "POST", "HEAD", "PUT ", "OPTI", "DELE", "PATC", "CONN", "TRAC"} {
		if bytes.HasPrefix(b, []byte(m)) {
			return true
		}
	}
	return false
}

// captureUploads stores every named file part of a multipart body. The body is
// already bounded by maxHTTPBody, so no part can be larger, and parts without
// a file name (ordinary form fields) are left to the persona.
func captureUploads(req *http.Request, body []byte, s *Session) {
	mt, params, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
	if err != nil || !strings.HasPrefix(mt, "multipart/") || params["boundary"] == "" {
		return
	}
	mr := multipart.NewReader(bytes.NewReader(body), params["boundary"])
	for i := 0; i < maxHTTPParts; i++ {
		part, err := mr.NextPart()
		if err != nil {
			return
		}
		name := part.FileName()
		data, err := io.ReadAll(part)
		if name != "" && len(data) > 0 {
			s.AddFile(name, data)
		}
		if err != nil {
			return
		}
	}
}

// detectHTTPType sets the attack type from what the attacker sent unless the
// persona already named something more specific. seen is the decrypted stream
// on TLS; plain HTTP reads the transcript itself.
func detectHTTPType(s *Session, seen []byte) {
	s.mu.Lock()
	set := s.attackType != ""
	if seen == nil {
		seen = s.inbound
	}
	s.mu.Unlock()
	if set || len(seen) == 0 {
		return
	}
	s.SetAttackType(honeypot.DetectAttackType(seen[:min(len(seen), transcriptInline)], s.port))
}

// headerValueClean strips CR and LF from header names and values, so nothing a
// persona echoes from a request can split the response.
var headerValueClean = strings.NewReplacer("\r", "", "\n", "")

// writeHTTP writes the response in Apache's header order: status, Date,
// Server, the persona's other headers sorted, Content-Length, the connection
// headers and Content-Type last. Content-Length is always set where a body is
// allowed: without it a keep-alive client waits for a close that never comes.
// 1xx, 204 and 304 responses carry no body (RFC 9110), and HEAD gets the
// headers of the GET without the body. left is the number of requests still
// allowed on the connection, advertised as Keep-Alive max.
func writeHTTP(w *bufio.Writer, req *http.Request, status int, h http.Header, body []byte, closeConn bool, left int) error {
	fmt.Fprintf(w, "HTTP/1.1 %d %s\r\n", status, http.StatusText(status))
	date := h.Get("Date")
	if date == "" {
		date = time.Now().UTC().Format(http.TimeFormat)
	}
	fmt.Fprintf(w, "Date: %s\r\n", headerValueClean.Replace(date))
	if v := h.Get("Server"); v != "" {
		fmt.Fprintf(w, "Server: %s\r\n", headerValueClean.Replace(v))
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		switch http.CanonicalHeaderKey(k) {
		case "Date", "Server", "Content-Type", "Content-Length", "Connection", "Keep-Alive", "Transfer-Encoding":
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range h[k] {
			fmt.Fprintf(w, "%s: %s\r\n", headerValueClean.Replace(k), headerValueClean.Replace(v))
		}
	}
	noBody := status == http.StatusNoContent || status == http.StatusNotModified || status < 200
	if !noBody {
		fmt.Fprintf(w, "Content-Length: %d\r\n", len(body))
	}
	if closeConn {
		w.WriteString("Connection: close\r\n")
	} else {
		fmt.Fprintf(w, "Keep-Alive: timeout=%d, max=%d\r\n", int(keepAliveIdle/time.Second), left)
		w.WriteString("Connection: Keep-Alive\r\n")
	}
	if ct := h.Get("Content-Type"); ct != "" && !noBody {
		fmt.Fprintf(w, "Content-Type: %s\r\n", headerValueClean.Replace(ct))
	}
	w.WriteString("\r\n")
	if !noBody && (req == nil || req.Method != http.MethodHead) {
		w.Write(body)
	}
	return w.Flush()
}
