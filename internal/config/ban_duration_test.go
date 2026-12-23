package config

import (
	"testing"
	"time"
)

// The installer's config had no ban section, which used to read as zero.
func TestConfigWithoutBanDurationIsADay(t *testing.T) {
	for body, want := range map[string]time.Duration{
		"ports:\n  profile: standard\n": 24 * time.Hour,
		"ban:\n  duration: 0s\n":        24 * time.Hour,
		"ban:\n  duration: 48h\n":       48 * time.Hour,
	} {
		cfg, err := parse([]byte(body))
		if err != nil || cfg.Ban.Duration != want {
			t.Fatalf("%q: %v %v", body, cfg, err)
		}
	}
}
