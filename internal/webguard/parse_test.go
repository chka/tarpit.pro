package webguard

import "testing"

func TestParseCombined(t *testing.T) {
	e, ok := ParseLine(`203.0.113.9 - - [08/Dec/2026:10:11:12 +0000] "GET /a/b?x=1 HTTP/1.1" 404 153 "https://ex.com/" "Mozilla/5.0 (X11)"` + "\n")
	if !ok {
		t.Fatal("not parsed")
	}
	if e.RemoteIP != "203.0.113.9" || e.Method != "GET" || e.Path != "/a/b?x=1" || e.Proto != "HTTP/1.1" ||
		e.Status != 404 || e.Bytes != 153 || e.Referer != "https://ex.com/" || e.UserAgent != "Mozilla/5.0 (X11)" {
		t.Fatalf("%+v", e)
	}
	if e.Time.Day() != 8 || e.Time.Hour() != 10 {
		t.Fatalf("time %v", e.Time)
	}
}

func TestParseCommonAndIPv6(t *testing.T) {
	e, ok := ParseLine(`2001:db8::1 - frank [08/Dec/2026:10:11:12 -0700] "POST /login HTTP/2.0" 200 -`)
	if !ok || e.RemoteIP != "2001:db8::1" || e.Status != 200 || e.Bytes != 0 || e.UserAgent != "" || e.Method != "POST" {
		t.Fatalf("%v %+v", ok, e)
	}
}

func TestParseEscapedQuotes(t *testing.T) {
	// apache escapes with \" and nginx with \x22
	e, ok := ParseLine(`198.51.100.7 - - [08/Dec/2026:10:11:12 +0000] "GET / HTTP/1.1" 200 5 "-" "evil \"agent\" \x22two\x22"`)
	if !ok || e.UserAgent != `evil "agent" "two"` || e.Referer != "" {
		t.Fatalf("%v %q %q", ok, e.UserAgent, e.Referer)
	}
}

func TestParseMalformedRequestAndRejects(t *testing.T) {
	e, ok := ParseLine(`198.51.100.7 - - [08/Dec/2026:10:11:12 +0000] "\x16\x03\x01" 400 0 "-" "-"`)
	if !ok || e.Status != 400 || e.Path != "\x16\x03\x01" {
		t.Fatalf("%v %+v", ok, e)
	}
	for _, l := range []string{"", "garbage", `host.example.com - - [08/Dec/2026:10:11:12 +0000] "GET / HTTP/1.1" 200 1`} {
		if _, ok := ParseLine(l); ok {
			t.Errorf("parsed %q", l)
		}
	}
}
