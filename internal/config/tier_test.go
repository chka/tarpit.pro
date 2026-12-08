package config

import "testing"

func TestKeepsPayload(t *testing.T) {
	for tier, want := range map[string]bool{
		"free": false, "": false, "starter": true, "basic": true, "pro": true, TierLocal: true,
	} {
		if got := KeepsPayload(tier); got != want {
			t.Errorf("KeepsPayload(%q) = %v, want %v", tier, got, want)
		}
	}
}
