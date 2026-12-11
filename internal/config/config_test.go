package config

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// Marshals the way Save and Load do without touching ConfigPath, which resolves to
// the system-wide config when one is installed.
func TestConfigModesRoundTrip(t *testing.T) {
	cfg := Default()
	cfg.Ports.Profile = "custom"
	cfg.Ports.Custom = []int{22, 6379}
	cfg.Ports.Modes = map[int]PortMode{22: {Mode: "collector", Persona: "ssh"}}

	data, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var got Config
	if err := yaml.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Ports.Modes, cfg.Ports.Modes) {
		t.Fatalf("modes = %+v, want %+v", got.Ports.Modes, cfg.Ports.Modes)
	}
}

func TestWebConfigDefaultsAndValidation(t *testing.T) {
	w := WebConfig{}.WithDefaults()
	if w.Port != 443 || w.LearnDays != 7 || w.BurstThreshold != 20 || w.BurstWindow != 60*time.Second ||
		w.Maze.HTTPPort != 48080 || w.Maze.HTTPSPort != 48443 || w.Enabled || w.Maze.Enabled {
		t.Fatalf("defaults = %+v", w)
	}
	if err := (WebConfig{}).Validate(); err != nil {
		t.Fatalf("zero config: %v", err)
	}
	bad := []WebConfig{
		{Port: 70000},
		{BurstThreshold: -1},
		{BurstWindow: time.Millisecond},
		{Maze: MazeConfig{HTTPPort: 48000, HTTPSPort: 48000}},
		{LearnDays: -2},
	}
	for _, b := range bad {
		if err := b.Validate(); err == nil {
			t.Errorf("Validate(%+v) = nil", b)
		}
	}
}

func TestWebConfigOmittedFromOldConfigs(t *testing.T) {
	var cfg Config
	if err := yaml.Unmarshal([]byte("hostname: x\n"), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Web.Enabled {
		t.Fatal("web enabled on a config that never mentioned it")
	}
}

func TestWebExceptionValidate(t *testing.T) {
	ok := WebException{ID: "exc_a", Path: "/api/", Match: WebExceptionPrefix, Family: "burst", Status: 404}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []WebException{
		{Path: "api", Match: WebExceptionExact},
		{Path: "/" + strings.Repeat("a", MaxWebExceptionPath), Match: WebExceptionExact},
		{Path: "/a", Match: "regex"},
		{Path: "/a", Match: WebExceptionExact, Family: "sql"},
		{Path: "/a", Match: WebExceptionExact, Status: 99},
		{Path: "/a", Match: WebExceptionExact, Note: strings.Repeat("n", MaxWebExceptionNote+1)},
	} {
		if bad.Validate() == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	w := WebConfig{Exceptions: make([]WebException, MaxWebExceptions+1)}
	if w.Validate() == nil {
		t.Error("over the exception cap accepted")
	}
	if id := NewWebExceptionID(); !strings.HasPrefix(id, "exc_") || len(id) != 14 {
		t.Error(id)
	}
}

func TestWebBurstThresholdCapped(t *testing.T) {
	if (WebConfig{BurstThreshold: MaxWebBurstThreshold + 1}).Validate() == nil {
		t.Fatal("burst threshold above the per-source path cap accepted")
	}
}

func TestWebDenyRuleValidate(t *testing.T) {
	for _, p := range []string{"/", "//", ""} {
		for _, m := range []string{WebExceptionExact, WebExceptionPrefix} {
			if err := (WebDenyRule{ID: "dny_a", Path: p, Match: m}).Validate(); err == nil {
				t.Errorf("deny %q %s accepted", p, m)
			}
		}
	}
	if err := (WebDenyRule{ID: "dny_a", Path: "/backup/", Match: WebExceptionPrefix}).Validate(); err != nil {
		t.Fatal(err)
	}
	w := WebConfig{
		Exceptions: []WebException{{ID: "exc_a", Path: "/x", Match: WebExceptionExact}},
		DenyRules:  []WebDenyRule{{ID: "dny_a", Path: "/x", Match: WebExceptionExact}},
	}.WithDefaults()
	if err := w.Validate(); err == nil {
		t.Fatal("deny rule identical to an exception accepted")
	}
}
