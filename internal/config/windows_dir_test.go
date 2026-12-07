package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestWindowsConfigDirPrefersMachineWide(t *testing.T) {
	pd, appData := t.TempDir(), t.TempDir()
	t.Setenv("ProgramData", pd)
	t.Setenv("APPDATA", appData)
	machine := filepath.Join(pd, appName)
	legacy := filepath.Join(appData, appName)

	if got := windowsConfigDir(); got != machine {
		t.Fatalf("fresh machine: %s, want %s", got, machine)
	}

	// An agent initialized by an older release keeps its per-user config...
	if err := os.MkdirAll(legacy, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacy, "config.yaml"), []byte("ports: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := windowsConfigDir(); got != legacy {
		t.Fatalf("legacy install: %s, want %s", got, legacy)
	}

	// ...until `install` creates the machine-wide one.
	if err := os.MkdirAll(machine, 0700); err != nil {
		t.Fatal(err)
	}
	if got := windowsConfigDir(); got != machine {
		t.Fatalf("after install: %s, want %s", got, machine)
	}
}

func TestCloudDisabledRoundTrip(t *testing.T) {
	cfg := Default()
	data, _ := yaml.Marshal(cfg)
	if string(data) == "" || strings.Contains(string(data), "disabled:") {
		t.Fatalf("an active config writes the disabled key:\n%s", data)
	}
	cfg.Cloud.Disabled = true
	data, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var got Config
	if err := yaml.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if !got.Cloud.Disabled {
		t.Fatal("cloud.disabled lost in the round trip")
	}
}
