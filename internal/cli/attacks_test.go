package cli

import "testing"

func TestShortServerName(t *testing.T) {
	for in, want := range map[string]string{
		"penTest001":                  "penTest001",
		"receiver-us-east.tarpit.pro": "recei…t.pro",
		"":                            "",
	} {
		if got := shortServerName(in); got != want {
			t.Errorf("shortServerName(%q) = %q, want %q", in, got, want)
		}
	}
}
