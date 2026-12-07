package config

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

// ParseSize reads sizes such as 13K, 15M, 180G, 2T or a plain byte count, in
// binary units. An optional trailing B or iB is accepted. "default", "0" and
// "" return 0, which means no operator limit.
func ParseSize(s string) (int64, error) {
	v := strings.ToUpper(strings.TrimSpace(s))
	if v == "" || v == "DEFAULT" {
		return 0, nil
	}
	v = strings.TrimSuffix(strings.TrimSuffix(v, "B"), "I")
	mult := int64(1)
	if n := len(v); n > 0 {
		switch v[n-1] {
		case 'K':
			mult = 1 << 10
		case 'M':
			mult = 1 << 20
		case 'G':
			mult = 1 << 30
		case 'T':
			mult = 1 << 40
		}
		if mult > 1 {
			v = v[:n-1]
		}
	}
	f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
	if err != nil || f < 0 || math.IsInf(f, 0) || math.IsNaN(f) {
		return 0, fmt.Errorf("invalid size %q (use e.g. 13K, 15M, 180G)", s)
	}
	if f*float64(mult) >= math.MaxInt64 {
		return 0, fmt.Errorf("size %q is too large", s)
	}
	return int64(f * float64(mult)), nil
}

// FormatSize renders a byte count the way ParseSize reads it, using the
// largest unit that is at least one: exact multiples print as integers
// ("16K"), others with one decimal ("1.5M").
func FormatSize(n int64) string {
	units := []string{"T", "G", "M", "K"}
	for i, u := range units {
		m := int64(1) << (10 * (4 - i))
		if n >= m && n%m == 0 {
			return strconv.FormatInt(n/m, 10) + u
		}
		if n >= m {
			return strconv.FormatFloat(float64(n)/float64(m), 'f', 1, 64) + u
		}
	}
	return strconv.FormatInt(n, 10)
}
