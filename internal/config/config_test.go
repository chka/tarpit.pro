package config

import (
	"reflect"
	"testing"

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
