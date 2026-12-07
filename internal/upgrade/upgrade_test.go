package upgrade

import "testing"

func TestCheckTargetVersion(t *testing.T) {
	cases := []struct {
		target, current string
		reinstall       bool
		ok              bool
	}{
		{"1.50", "1.49", false, true},
		{"1.49", "1.49", false, false},
		{"1.49", "1.49", true, true},
		{"1.40", "1.49", false, false},
		{"1.40", "1.49", true, false},
		{"2.0", "1.99", false, true},
	}
	for _, c := range cases {
		err := checkTargetVersion(c.target, c.current, c.reinstall)
		if (err == nil) != c.ok {
			t.Errorf("checkTargetVersion(%q, %q, %v) = %v, want ok=%v", c.target, c.current, c.reinstall, err, c.ok)
		}
	}
}
