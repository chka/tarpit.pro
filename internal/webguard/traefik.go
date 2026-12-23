package webguard

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"
)

// traefikLine is the part of Traefik's JSON access log the tripwire uses.
type traefikLine struct {
	ClientAddr string `json:"ClientAddr"`
	ClientHost string `json:"ClientHost"`
	StartUTC   string `json:"StartUTC"`
	Time       string `json:"time"`
	Method     string `json:"RequestMethod"`
	Path       string `json:"RequestPath"`
	Proto      string `json:"RequestProtocol"`
	Status     int    `json:"DownstreamStatus"`
	Bytes      int64  `json:"DownstreamContentSize"`
	Referer    string `json:"request_Referer"`
	UserAgent  string `json:"request_User-Agent"`
	Forwarded  string `json:"request_X-Forwarded-For"`
	CFClient   string `json:"request_Cf-Connecting-Ip"`
}

func parseTraefikJSON(line string) (Entry, bool) {
	e := Entry{Raw: line}
	var t traefikLine
	if json.Unmarshal([]byte(line), &t) != nil || t.Method == "" || t.Path == "" || t.Status == 0 {
		return e, false
	}
	// ClientHost repeats X-Forwarded-For when there is one, and a visitor can
	// write that header, so the connection's own address comes first.
	ip := hostIP(t.ClientAddr)
	if ip == "" {
		ip = hostIP(t.ClientHost)
	}
	if ip == "" {
		return e, false
	}
	at, err := time.Parse(time.RFC3339Nano, t.StartUTC)
	if err != nil {
		if at, err = time.Parse(time.RFC3339Nano, t.Time); err != nil {
			return e, false
		}
	}
	e.RemoteIP, e.Time = ip, at
	e.Method, e.Path, e.Proto = t.Method, t.Path, t.Proto
	e.Request = strings.TrimSpace(t.Method + " " + t.Path + " " + t.Proto)
	e.Status, e.Bytes = t.Status, t.Bytes
	e.Referer, e.UserAgent = t.Referer, t.UserAgent
	e.forwarded, e.cfClient = t.Forwarded, hostIP(t.CFClient)
	e.Raw = combinedLine(e)
	return e, true
}

// hostIP reads an address with or without a port, or returns "".
func hostIP(s string) string {
	s = strings.TrimSpace(s)
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	if ip := net.ParseIP(strings.Trim(s, "[]")); ip != nil {
		return ip.String()
	}
	return ""
}

var logEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", `\x0d`)

// combinedLine writes e the way nginx would, so everything that shows or
// reads a detection's log line sees one format.
func combinedLine(e Entry) string {
	field := func(s string) string {
		if s == "" {
			return "-"
		}
		return logEscaper.Replace(s)
	}
	return fmt.Sprintf(`%s - - [%s] "%s" %d %d "%s" "%s"`, e.RemoteIP, e.Time.Format(logTimeLayout),
		logEscaper.Replace(e.Request), e.Status, e.Bytes, field(e.Referer), field(e.UserAgent))
}

// realClient replaces a proxy's address with the visitor's when the log line
// carries it. Only Cloudflare and proxies the operator declared are believed:
// from anyone else the headers are the visitor's own words, and believing
// them would let an attacker get any address banned.
func (ps *proxySet) realClient(e Entry) Entry {
	if e.forwarded == "" && e.cfClient == "" {
		return e
	}
	cloudflare := ps.cdn(e.RemoteIP) == "cloudflare"
	if !cloudflare && !ps.isDeclared(e.RemoteIP) {
		return e
	}
	ip := ""
	if cloudflare {
		ip = e.cfClient
	}
	if ip == "" {
		// Each proxy appends the address it saw, so the first one from the
		// right that is no proxy is the visitor; anything left of it is
		// whatever the visitor sent.
		hops := strings.Split(e.forwarded, ",")
		for i := len(hops) - 1; i >= 0; i-- {
			hop := hostIP(hops[i])
			if hop == "" {
				break
			}
			if !ps.contains(hop) {
				ip = hop
				break
			}
		}
	}
	if ip == "" {
		return e
	}
	e.RemoteIP = ip
	e.Raw = combinedLine(e)
	return e
}
