package agent

import (
	"encoding/json"
	"testing"
)

func TestRemoteCaptureMaxBytes(t *testing.T) {
	cases := []struct {
		json string
		want int
		ok   bool
	}{
		{`{"capture_max_bytes": 1048576}`, 1 << 20, true},
		{`{"capture_max_bytes": 65536}`, 64 << 10, true},
		{`{"capture_max_bytes": 104857600}`, 1 << 20, true}, // clamped down
		{`{"capture_max_bytes": 100}`, 16 << 10, true},      // clamped up to the floor
		{`{"capture_max_bytes": 0}`, 0, false},
		{`{"capture_max_bytes": -5}`, 0, false},
		{`{"capture_max_bytes": 1.5}`, 0, false},
		{`{"capture_max_bytes": "1048576"}`, 0, false},
		{`{"capture_max_bytes": null}`, 0, false},
		{`{"tarpit_delay_seconds": 3}`, 0, false},
	}
	for _, c := range cases {
		var cfg map[string]interface{}
		if err := json.Unmarshal([]byte(c.json), &cfg); err != nil {
			t.Fatal(err)
		}
		got, ok := remoteCaptureMaxBytes(cfg)
		if got != c.want || ok != c.ok {
			t.Errorf("%s: got (%d, %v), want (%d, %v)", c.json, got, ok, c.want, c.ok)
		}
	}
}
