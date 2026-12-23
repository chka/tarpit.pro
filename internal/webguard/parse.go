package webguard

import (
	"net"
	"strconv"
	"strings"
	"time"
)

// Entry is one access log line: nginx/apache "combined" or "common" format, or
// Traefik JSON.
type Entry struct {
	RemoteIP  string
	Time      time.Time
	Request   string // the raw request line, kept whole for malformed requests
	Method    string
	Path      string // includes the query string
	Proto     string
	Status    int
	Bytes     int64
	Referer   string
	UserAgent string
	Raw       string

	// What a proxy in front said about the visitor; only realClient may
	// decide whether to believe it.
	forwarded string
	cfClient  string
}

const logTimeLayout = "02/Jan/2006:15:04:05 -0700"

// ParseLine parses a combined, common or Traefik JSON line. Lines whose remote host
// is not an IP address (HostnameLookups on) are rejected: nothing can be
// banned for them.
func ParseLine(line string) (Entry, bool) {
	line = strings.TrimRight(line, "\r\n")
	if strings.HasPrefix(line, "{") {
		return parseTraefikJSON(line)
	}
	e := Entry{Raw: line}

	host, rest, ok := strings.Cut(line, " ")
	if !ok {
		return e, false
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil {
		return e, false
	}
	e.RemoteIP = ip.String()

	// ident and authuser come before the bracketed time and authuser can
	// hold anything the client sent, a '[' included; the time is the last
	// bracket before the quoted request.
	head := rest
	if q := strings.IndexByte(rest, '"'); q >= 0 {
		head = rest[:q]
	}
	open := strings.LastIndexByte(head, '[')
	if open < 0 {
		return e, false
	}
	closeIdx := strings.IndexByte(rest[open:], ']')
	if closeIdx < 0 {
		return e, false
	}
	t, err := time.Parse(logTimeLayout, rest[open+1:open+closeIdx])
	if err != nil {
		return e, false
	}
	e.Time = t
	rest = strings.TrimLeft(rest[open+closeIdx+1:], " ")

	req, rest, ok := quoted(rest)
	if !ok {
		return e, false
	}
	e.Request = req
	parts := strings.Split(req, " ")
	switch {
	case len(parts) >= 3:
		e.Method = parts[0]
		e.Path = strings.Join(parts[1:len(parts)-1], " ")
		e.Proto = parts[len(parts)-1]
	case len(parts) == 2:
		e.Method, e.Path = parts[0], parts[1]
	default:
		e.Path = req
	}

	fields := strings.Fields(rest)
	if len(fields) < 2 {
		return e, false
	}
	status, err := strconv.Atoi(fields[0])
	if err != nil {
		return e, false
	}
	e.Status = status
	if fields[1] != "-" {
		e.Bytes, _ = strconv.ParseInt(fields[1], 10, 64)
	}

	// Skip status and bytes, then the optional quoted referer and user agent.
	rest = strings.TrimLeft(rest, " ")
	for i := 0; i < 2; i++ {
		if sp := strings.IndexByte(rest, ' '); sp >= 0 {
			rest = strings.TrimLeft(rest[sp+1:], " ")
		} else {
			rest = ""
		}
	}
	if ref, r, ok := quoted(rest); ok {
		e.Referer = dash(ref)
		if ua, _, ok := quoted(strings.TrimLeft(r, " ")); ok {
			e.UserAgent = dash(ua)
		}
	}
	return e, true
}

func dash(s string) string {
	if s == "-" {
		return ""
	}
	return s
}

// quoted reads a double-quoted field, undoing the escapes nginx (\xHH) and
// apache (\" \\ \xHH) write for quotes and control bytes the client sent.
func quoted(s string) (val, rest string, ok bool) {
	if !strings.HasPrefix(s, `"`) {
		return "", s, false
	}
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"':
			return b.String(), s[i+1:], true
		case c == '\\' && i+1 < len(s):
			n := s[i+1]
			switch n {
			case '"', '\\':
				b.WriteByte(n)
				i++
			case 'x':
				if i+3 < len(s) {
					if v, err := strconv.ParseUint(s[i+2:i+4], 16, 8); err == nil {
						b.WriteByte(byte(v))
						i += 3
						continue
					}
				}
				b.WriteByte(c)
			case 'n':
				b.WriteByte('\n')
				i++
			case 't':
				b.WriteByte('\t')
				i++
			default:
				b.WriteByte(c)
			}
		default:
			b.WriteByte(c)
		}
	}
	return "", s, false
}
