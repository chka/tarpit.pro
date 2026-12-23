package webguard

import (
	"os"
	"strings"
	"testing"
)

func TestRealTraefikLog(t *testing.T) {
	p := os.Getenv("TARPIT_REAL_TRAEFIK_LOG")
	if p == "" {
		t.Skip("TARPIT_REAL_TRAEFIK_LOG not set")
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		e, ok := ParseLine(l)
		t.Logf("%v forwarded=%q cf=%q %s", ok, e.forwarded, e.cfClient, e.Raw)
		if !ok {
			t.Error(l)
		}
	}
}

func TestRealDetectServer(t *testing.T) {
	want := os.Getenv("TARPIT_REAL_DETECT")
	if want == "" {
		t.Skip("TARPIT_REAL_DETECT not set")
	}
	if got := DetectServer(); got != want {
		t.Fatalf("%q, want %q", got, want)
	}
}
