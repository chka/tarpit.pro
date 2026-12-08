package cli

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/tarpit-pro/tarpit-agent/internal/cloud"
	"github.com/tarpit-pro/tarpit-agent/internal/config"
	"github.com/tarpit-pro/tarpit-agent/internal/honeypot"
)

func TestDocumentedCommandsExist(t *testing.T) {
	for _, path := range [][]string{
		{"install"}, {"uninstall"},
		{"service", "start"}, {"service", "stop"}, {"service", "status"}, {"service", "restart"},
		{"activate"}, {"deactivate"},
		{"whitelist", "add"}, {"whitelist", "list"}, {"whitelist", "remove"},
		{"attacks", "show"}, {"attacks", "export"},
		{"fleet", "info"},
		{"ports", "add-defaults"}, {"port", "add-defaults"}, {"port", "list"}, {"port", "add"},
	} {
		c, rest, err := rootCmd.Find(path)
		if err != nil || len(rest) != 0 || c.Name() != path[len(path)-1] && !c.HasAlias(path[len(path)-1]) {
			t.Errorf("tarpit-pro %s: found %q, rest %v, err %v", strings.Join(path, " "), c.Name(), rest, err)
		}
	}
}

func TestRestoreDefaultPorts(t *testing.T) {
	std := config.GetPortsForProfile("standard")

	p := config.PortsConfig{Profile: "standard", Custom: []int{std[0], 31337}, Exclude: []int{std[1], std[2]}}
	restored := restoreDefaultPorts(&p)
	if want := []int{std[1], std[2]}; !reflect.DeepEqual(restored, sortedCopy(want)) {
		t.Errorf("restored %v, want %v", restored, want)
	}
	if p.Profile != "standard" || p.Exclude != nil || !reflect.DeepEqual(p.Custom, []int{31337}) {
		t.Errorf("ports after restore: %+v", p)
	}

	custom := config.PortsConfig{Profile: "custom", Custom: []int{std[0], 31337}}
	restored = restoreDefaultPorts(&custom)
	if custom.Profile != "standard" || len(restored) != len(std)-1 || !reflect.DeepEqual(custom.Custom, []int{31337}) {
		t.Errorf("custom profile restored to %+v (restored %d)", custom, len(restored))
	}

	full := config.PortsConfig{Profile: "full"}
	if r := restoreDefaultPorts(&full); len(r) != 0 || full.Profile != "full" {
		t.Errorf("an intact profile reported %v restored, profile %s", r, full.Profile)
	}
}

func sortedCopy(in []int) []int {
	out := append([]int{}, in...)
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

func TestExportFormatFor(t *testing.T) {
	for _, c := range []struct{ flag, out, want string }{
		{"", "", "json"}, {"", "attacks.csv", "csv"}, {"", "ATTACKS.CSV", "csv"},
		{"", "attacks.json", "json"}, {"", "attacks.txt", "json"}, {"CSV", "x.json", "csv"},
	} {
		if got, err := exportFormatFor(c.flag, c.out); err != nil || got != c.want {
			t.Errorf("exportFormatFor(%q, %q) = %q, %v; want %q", c.flag, c.out, got, err, c.want)
		}
	}
	if _, err := exportFormatFor("xml", ""); err == nil {
		t.Error("xml accepted")
	}
}

func exportFixture() []*honeypot.Attack {
	return []*honeypot.Attack{{
		ID: "0f1e2d3c-aaaa", Timestamp: time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC),
		SourceIP: "203.0.113.9", SourcePort: 51515, TargetPort: 22, Service: "ssh", AttackType: "bruteforce",
		WasBanned: true, Credentials: &honeypot.Credentials{Username: "=cmd|' /C calc'!A0", Password: "-1+1"},
		Commands: []string{"uname -a", "@SUM(1)"}, PayloadSize: 12, PayloadHex: "deadbeef",
		FileData: map[int][]byte{0: []byte("large body that must not be exported")},
	}}
}

func TestWriteAttacksCSVDefusesFormulas(t *testing.T) {
	var buf bytes.Buffer
	if err := writeAttacksCSV(&buf, exportFixture()); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || !reflect.DeepEqual(rows[0], exportCSVHeader) {
		t.Fatalf("rows: %v", rows)
	}
	rec := map[string]string{}
	for i, h := range rows[0] {
		rec[h] = rows[1][i]
	}
	for col, want := range map[string]string{
		"source_ip": "203.0.113.9", "target_port": "22", "was_banned": "true",
		"username": "'=cmd|' /C calc'!A0", "password": "'-1+1", "commands": "uname -a; @SUM(1)",
		"timestamp": "2026-12-07T10:00:00Z", "payload_hex": "deadbeef",
	} {
		if rec[col] != want {
			t.Errorf("%s = %q, want %q", col, rec[col], want)
		}
	}
}

func TestWriteAttacksJSON(t *testing.T) {
	var buf bytes.Buffer
	if err := writeAttacksJSON(&buf, exportFixture()); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "large body") || strings.Contains(buf.String(), "file_data") {
		t.Error("captured file bodies leaked into the export")
	}
	var got []map[string]any
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0]["username"] != "=cmd|' /C calc'!A0" || got[0]["source_ip"] != "203.0.113.9" {
		t.Errorf("json export: %v", got)
	}
	buf.Reset()
	if err := writeAttacksJSON(&buf, nil); err != nil || strings.TrimSpace(buf.String()) != "[]" {
		t.Errorf("empty export = %q, %v", buf.String(), err)
	}
}

func TestFormatAttackDetailGatesPayload(t *testing.T) {
	a := exportFixture()[0]
	a.PayloadASCII = "SSH-2.0-libssh"
	free := formatAttackDetail(a, false)
	if strings.Contains(free, "libssh") || !strings.Contains(free, "requires the Starter or Pro tier") {
		t.Errorf("free detail:\n%s", free)
	}
	if !strings.Contains(free, "203.0.113.9:51515") || !strings.Contains(free, "uname -a") {
		t.Errorf("free detail lacks the attack:\n%s", free)
	}
	if pro := formatAttackDetail(a, true); !strings.Contains(pro, "libssh") || !strings.Contains(pro, "deadbeef") {
		t.Errorf("pro detail:\n%s", pro)
	}
	for tier, want := range map[string]bool{"free": false, "": false, "starter": true, "basic": true, "pro": true} {
		if got := showsPayload(tier); got != want {
			t.Errorf("showsPayload(%q) = %v, want %v", tier, got, want)
		}
	}
}

func TestFindFleetAgent(t *testing.T) {
	agents := []cloud.Agent{
		{ID: "6f0c1a2b-0000-4000-8000-000000000001", Hostname: "web-01"},
		{ID: "6f0c9999-0000-4000-8000-000000000002", Hostname: "db-01"},
		{ID: "a1b2c3d4-0000-4000-8000-000000000003", Hostname: "web-01"},
	}
	for key, want := range map[string]string{
		"6f0c1a2b-0000-4000-8000-000000000001": "6f0c1a2b-0000-4000-8000-000000000001",
		"6F0C1A":                               "6f0c1a2b-0000-4000-8000-000000000001",
		"a1b2":                                 "a1b2c3d4-0000-4000-8000-000000000003",
		"DB-01":                                "6f0c9999-0000-4000-8000-000000000002",
	} {
		if a, err := findFleetAgent(agents, key); err != nil || a.ID != want {
			t.Errorf("findFleetAgent(%q) = %v, %v; want %s", key, a, err, want)
		}
	}
	for _, key := range []string{"6f0c", "web-01", "nope", ""} {
		if a, err := findFleetAgent(agents, key); err == nil {
			t.Errorf("findFleetAgent(%q) = %s, want an error", key, a.ID)
		}
	}
}

func TestDeactivateConfig(t *testing.T) {
	cfg := config.Default()
	cfg.License.Tier = "pro"
	cfg.Cloud.ReceiverURL = "https://receiver-eu02.tarpit.pro"
	deactivateConfig(cfg)
	if !cfg.Cloud.Disabled || cfg.License.Tier != config.TierLocal {
		t.Errorf("after deactivate: %+v %+v", cfg.Cloud, cfg.License)
	}
}
