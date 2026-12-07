package config

import "testing"

func TestParseSize(t *testing.T) {
	cases := []struct {
		in   string
		want int64
		ok   bool
	}{
		{"13K", 13 << 10, true},
		{"15M", 15 << 20, true},
		{"15mb", 15 << 20, true},
		{"15MiB", 15 << 20, true},
		{"180G", 180 << 30, true},
		{"2T", 2 << 40, true},
		{"1.5M", 3 << 19, true},
		{"1048576", 1 << 20, true},
		{"default", 0, true},
		{"", 0, true},
		{"0", 0, true},
		{"-5M", 0, false},
		{"lots", 0, false},
		{"99999999T", 0, false},
	}
	for _, c := range cases {
		got, err := ParseSize(c.in)
		if (err == nil) != c.ok || got != c.want {
			t.Errorf("ParseSize(%q) = %d, %v; want %d ok=%t", c.in, got, err, c.want, c.ok)
		}
	}
}

func TestFormatSize(t *testing.T) {
	for in, want := range map[int64]string{15 << 20: "15M", 180 << 30: "180G", 13 << 10: "13K", 3 << 19: "1.5M", 500: "500"} {
		if got := FormatSize(in); got != want {
			t.Errorf("FormatSize(%d) = %q, want %q", in, got, want)
		}
	}
}
