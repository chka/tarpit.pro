package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tarpit-pro/tarpit-agent/internal/config"
	"github.com/tarpit-pro/tarpit-agent/internal/honeypot"
	"github.com/tarpit-pro/tarpit-agent/internal/storage"
	"github.com/tarpit-pro/tarpit-agent/internal/token"
	"github.com/tarpit-pro/tarpit-agent/internal/whitelist"
)

type fakeBait struct {
	creds map[[2]string]string
	text  map[string]string
}

func (f fakeBait) Lookup(user, pass string) (string, bool) {
	ip, ok := f.creds[[2]string{user, pass}]
	return ip, ok
}

func (f fakeBait) LookupText(s string) (string, bool) {
	for k, ip := range f.text {
		if strings.Contains(s, k) {
			return ip, true
		}
	}
	return "", false
}

func TestLinkBaitMarksReusedCredentialsAndKeys(t *testing.T) {
	a := &Agent{}
	a.setBait(fakeBait{
		creds: map[[2]string]string{{"app_rw", "s3cr3t"}: "203.0.113.5"},
		text:  map[string]string{"AKIAABCDEFGHIJKLMNOP": "203.0.113.9"},
	})

	byCreds := &honeypot.Attack{SourceIP: "198.51.100.1", Credentials: &honeypot.Credentials{Username: "app_rw", Password: "s3cr3t"}}
	a.linkBait(byCreds)
	if byCreds.BaitFrom != "203.0.113.5" {
		t.Fatalf("credentials: BaitFrom = %q", byCreds.BaitFrom)
	}

	byKey := &honeypot.Attack{SourceIP: "198.51.100.2", Credentials: &honeypot.Credentials{Username: "root", Password: "x"},
		PayloadASCII: "GET /?k=AKIAABCDEFGHIJKLMNOP HTTP/1.1"}
	a.linkBait(byKey)
	if byKey.BaitFrom != "203.0.113.9" {
		t.Fatalf("payload: BaitFrom = %q", byKey.BaitFrom)
	}

	clean := &honeypot.Attack{SourceIP: "198.51.100.3", PayloadASCII: "SSH-2.0-Go"}
	a.linkBait(clean)
	if clean.BaitFrom != "" {
		t.Fatalf("clean: BaitFrom = %q", clean.BaitFrom)
	}
}

func TestLinkBaitWithoutIndexIsANoop(t *testing.T) {
	a := &Agent{}
	at := &honeypot.Attack{SourceIP: "198.51.100.1", PayloadASCII: "AKIAABCDEFGHIJKLMNOP"}
	a.linkBait(at)
	if at.BaitFrom != "" {
		t.Fatalf("BaitFrom = %q", at.BaitFrom)
	}
}

// Web detections arrive through handleAttack, so a learning-mode hit
// (WasBanned=false) is stored but never banned: the nil ban manager would
// panic on a ban.
func TestLearningWebAttackIsRecordedNotBanned(t *testing.T) {
	sm, err := storage.NewSyncManager(storage.DefaultSyncConfig(t.TempDir()), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := &Agent{
		cfg:            &config.Config{},
		whitelist:      whitelist.NewChecker(),
		localWhitelist: whitelist.NewChecker(),
		syncManager:    sm,
		payloadQueue:   make(chan string, 4),
	}
	a.setBait(fakeBait{creds: map[[2]string]string{{"admin", "bait"}: "203.0.113.5"}})
	at := &honeypot.Attack{ID: "web1", Timestamp: time.Now(), SourceIP: "198.51.100.7", TargetPort: 443,
		Service: "web", AttackType: "web-learn:secret_files", Credentials: &honeypot.Credentials{Username: "admin", Password: "bait"}}
	a.handleAttack(at)
	if a.totalBans != 0 {
		t.Fatalf("bans = %d", a.totalBans)
	}
	if at.BaitFrom != "203.0.113.5" {
		t.Fatalf("BaitFrom = %q", at.BaitFrom)
	}
}

func TestWebGuardTiers(t *testing.T) {
	for tier, want := range map[string]bool{"pro": true, config.TierLocal: true, "starter": false, "basic": false, "free": false, "": false} {
		if got := config.HasWebGuard(tier); got != want {
			t.Errorf("HasWebGuard(%q) = %v", tier, got)
		}
	}
}

func TestWebTripwireNeedsPro(t *testing.T) {
	a := &Agent{
		cfg:     &config.Config{Web: config.WebConfig{Enabled: true}},
		token:   &token.Token{Tier: "starter"},
		dataDir: t.TempDir(),
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a.startWeb(ctx)
	if a.web.started {
		t.Fatal("tripwire started on the starter tier")
	}
}

// fakeWebConfig stands in for the config file.
func fakeWebConfig(t *testing.T, cfg *config.Config) {
	t.Helper()
	load, save := webConfigLoad, webConfigSave
	t.Cleanup(func() { webConfigLoad, webConfigSave = load, save })
	webConfigLoad = func() (*config.Config, error) { c := *cfg; return &c, nil }
	webConfigSave = func(c *config.Config) error { *cfg = *c; return nil }
}

func webTestAgent(t *testing.T, tier string, cfg *config.Config) *Agent {
	t.Helper()
	fakeWebConfig(t, cfg)
	c := *cfg
	a := &Agent{cfg: &c, token: &token.Token{Tier: tier}, dataDir: t.TempDir()}
	a.web.kick = make(chan struct{}, 1)
	t.Cleanup(a.stopWeb)
	return a
}

func accessLog(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "access.log")
	if err := os.WriteFile(p, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestWebAutoEnablesOnProWithLog(t *testing.T) {
	saved := &config.Config{Web: config.WebConfig{Logs: []string{accessLog(t)}}}
	a := webTestAgent(t, "pro", saved)
	a.startWeb(context.Background())
	if !a.web.started || !saved.Web.Enabled || len(saved.Web.TrapPaths) == 0 {
		t.Fatalf("started=%v saved=%+v", a.web.started, saved.Web)
	}
	st := a.web.guard.Status()
	for _, f := range st.Families {
		if f.State != "learning" {
			t.Fatalf("%+v", f)
		}
	}
}

func TestWebAutoEnableRespectsOptOutAndTier(t *testing.T) {
	logPath := accessLog(t)
	for name, c := range map[string]struct {
		tier      string
		collector bool
		optOut    bool
		want      bool
	}{
		"opted out": {"pro", false, true, false},
		"starter":   {"starter", false, false, false},
		"collector": {"free", true, false, true},
		"local":     {config.TierLocal, false, false, true},
	} {
		saved := &config.Config{HoneyCollector: c.collector, Web: config.WebConfig{Logs: []string{logPath}, DisabledByOperator: c.optOut}}
		a := webTestAgent(t, c.tier, saved)
		a.startWeb(context.Background())
		if a.web.started != c.want || saved.Web.Enabled != c.want {
			t.Errorf("%s: started=%v enabled=%v", name, a.web.started, saved.Web.Enabled)
		}
		a.stopWeb()
	}
}

func TestWebConfigUpdate(t *testing.T) {
	saved := &config.Config{Web: config.WebConfig{Logs: []string{accessLog(t)}}}
	a := webTestAgent(t, "pro", saved)
	a.startWeb(context.Background())

	a.onConfigUpdate(map[string]interface{}{"web": map[string]interface{}{
		"families":   map[string]interface{}{"secret_files": "local", "burst": "off", "maze": "learning", "bogus": "local"},
		"exceptions": []interface{}{map[string]interface{}{"path": "/api/health", "match": "exact"}},
	}})
	le := a.web.lastError
	for _, want := range []string{"secret_files: confidence 0% < 30%", `unknown family "bogus"`, `maze: invalid state "learning"`} {
		if !strings.Contains(le, want) {
			t.Errorf("last_error %q lacks %q", le, want)
		}
	}
	if len(saved.Web.Exceptions) != 1 || !strings.HasPrefix(saved.Web.Exceptions[0].ID, "exc_") || saved.Web.Exceptions[0].CreatedAt.IsZero() {
		t.Fatalf("%+v", saved.Web.Exceptions)
	}
	ws := a.buildWebStatusLocked()
	fam := map[string]string{}
	for _, f := range ws.Families {
		fam[f.Name] = f.State
	}
	if len(ws.Families) != 10 || fam["secret_files"] != "learning" || fam["burst"] != "off" || fam["maze"] != "off" {
		t.Fatalf("%v", fam)
	}

	a.onConfigUpdate(map[string]interface{}{"web": map[string]interface{}{
		"families": map[string]interface{}{"secret_files": "everywhere"}, "force": true,
	}})
	if a.web.lastError != "" {
		t.Fatal(a.web.lastError)
	}
	if f, _ := a.web.guard.Status().Family("secret_files"); f.State != "everywhere" {
		t.Fatalf("force not honoured: %+v", f)
	}

	a.onConfigUpdate(map[string]interface{}{"web": map[string]interface{}{"enabled": false}})
	if a.web.started || saved.Web.Enabled || !saved.Web.DisabledByOperator {
		t.Fatalf("disable: started=%v %+v", a.web.started, saved.Web)
	}
	a.ReloadWeb()
	if a.web.started {
		t.Fatal("auto-enable overrode the operator's opt-out")
	}
}

func TestWebStatusShape(t *testing.T) {
	saved := &config.Config{Web: config.WebConfig{Logs: []string{accessLog(t)}}}
	a := webTestAgent(t, "pro", saved)
	a.version = "1.108"
	a.startWeb(context.Background())
	b, err := json.Marshal(a.buildWebStatusLocked())
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]interface{}
	json.Unmarshal(b, &m)
	for _, k := range []string{"available", "sources", "config_rev", "config_changed_at", "suspected_proxies",
		"trusted_proxies", "ban_commercial_scanners", "enabled", "disabled_by_operator", "logs", "log_errors", "proxy_hits", "proxy_addrs", "proxy_warning",
		"learn_started", "requests_seen", "allowlist_size", "families", "maze", "trap_paths", "exceptions",
		"snippet_robots", "snippet_html", "agent_version"} {
		if _, ok := m[k]; !ok {
			t.Errorf("web_status lacks %q", k)
		}
	}
	fam := m["families"].([]interface{})[0].(map[string]interface{})
	for _, k := range []string{"name", "state", "confidence", "streak_started", "streak_requests", "last_reset_at",
		"last_reset_reason", "last_demotion", "detecting_ips", "false_alarm_ips",
		"detections_24h", "detections_total", "excepted_24h", "armed_at"} {
		if _, ok := fam[k]; !ok {
			t.Errorf("family lacks %q", k)
		}
	}
	for _, k := range []string{"listening", "connections_now", "bait_served", "bait_reused"} {
		if _, ok := m["maze"].(map[string]interface{})[k]; !ok {
			t.Errorf("maze lacks %q", k)
		}
	}
	if len(b) > 64<<10 {
		t.Fatalf("status %d bytes", len(b))
	}
}

func TestWebStopsWhenTierDrops(t *testing.T) {
	saved := &config.Config{Web: config.WebConfig{Logs: []string{accessLog(t)}}}
	a := webTestAgent(t, "pro", saved)
	a.startWeb(context.Background())
	if !a.web.started {
		t.Fatal("not started")
	}
	a.mu.Lock()
	a.token.Tier = "starter"
	a.mu.Unlock()
	a.ReloadWeb()
	if a.web.started {
		t.Fatal("still running on starter")
	}
}

func TestMazeAttackIsMazeFamily(t *testing.T) {
	sm, err := storage.NewSyncManager(storage.DefaultSyncConfig(t.TempDir()), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := &Agent{cfg: &config.Config{}, whitelist: whitelist.NewChecker(), localWhitelist: whitelist.NewChecker(),
		syncManager: sm, payloadQueue: make(chan string, 4)}
	at := &honeypot.Attack{ID: "m1", Timestamp: time.Now(), SourceIP: "198.51.100.9", Service: "web-maze", AttackType: "maze-bait"}
	a.mazeAttack(at)
	if at.AttackType != "web:maze" {
		t.Fatal(at.AttackType)
	}
}

func TestWebConfigUpdateBaseRev(t *testing.T) {
	saved := &config.Config{Web: config.WebConfig{Logs: []string{accessLog(t)}}}
	a := webTestAgent(t, "pro", saved)
	a.startWeb(context.Background())
	rev := saved.Web.ConfigRev
	if rev == 0 || saved.Web.ConfigChangedAt.IsZero() {
		t.Fatalf("auto-enable did not move the revision: %+v", saved.Web)
	}
	a.onConfigUpdate(map[string]interface{}{"web": map[string]interface{}{
		"base_rev": rev, "exceptions": []interface{}{map[string]interface{}{"id": "exc_one", "path": "/a", "match": "exact"}},
	}})
	if a.web.lastError != "" || len(saved.Web.Exceptions) != 1 || saved.Web.ConfigRev != rev+1 {
		t.Fatalf("%q %+v", a.web.lastError, saved.Web)
	}
	// The operator disables locally: the revision moves on.
	saved.Web.Enabled, saved.Web.DisabledByOperator = false, true
	saved.Web.Touch()
	saved.Web.DisabledRev = saved.Web.ConfigRev
	a.ReloadWeb()
	// A push based on what the dashboard saw before: list replace refused,
	// deltas applied, enable refused.
	a.onConfigUpdate(map[string]interface{}{"web": map[string]interface{}{
		"base_rev":       rev + 1,
		"enabled":        true,
		"exceptions":     []interface{}{},
		"exceptions_add": []interface{}{map[string]interface{}{"id": "exc_two", "path": "/b", "match": "exact"}},
	}})
	if saved.Web.Enabled || len(saved.Web.Exceptions) != 2 {
		t.Fatalf("stale push undid a local change: %+v", saved.Web)
	}
	for _, want := range []string{"not enabled", "not replaced"} {
		if !strings.Contains(a.web.lastError, want) {
			t.Errorf("last_error %q lacks %q", a.web.lastError, want)
		}
	}
	a.onConfigUpdate(map[string]interface{}{"web": map[string]interface{}{"base_rev": saved.Web.ConfigRev, "enabled": true}})
	if !saved.Web.Enabled {
		t.Fatalf("current push could not enable: %q", a.web.lastError)
	}
}

func TestWebDenyRulesOverConfigUpdate(t *testing.T) {
	saved := &config.Config{Web: config.WebConfig{Logs: []string{accessLog(t)},
		Exceptions: []config.WebException{{ID: "exc_a", Path: "/same", Match: "exact"}}}}
	a := webTestAgent(t, "pro", saved)
	a.whitelist = whitelist.NewChecker()
	a.startWeb(context.Background())
	a.onConfigUpdate(map[string]interface{}{"web": map[string]interface{}{
		"deny_add": []interface{}{
			map[string]interface{}{"id": "dny_a", "path": "/backup/", "match": "prefix"},
			map[string]interface{}{"id": "dny_b", "path": "/", "match": "prefix"},
			map[string]interface{}{"id": "dny_c", "path": "/same", "match": "exact"},
		},
		"ban_now": []interface{}{map[string]interface{}{"ip": "127.0.0.1", "reason": "devil: /backup/db.sql"}},
	}})
	if len(saved.Web.DenyRules) != 1 || saved.Web.DenyRules[0].ID != "dny_a" {
		t.Fatalf("%+v", saved.Web.DenyRules)
	}
	for _, want := range []string{"ban every visitor", "same as exception exc_a", "ban_now 127.0.0.1"} {
		if !strings.Contains(a.web.lastError, want) {
			t.Errorf("last_error %q lacks %q", a.web.lastError, want)
		}
	}
	ws := a.buildWebStatusLocked()
	var custom bool
	for _, f := range ws.Families {
		custom = custom || (f.Name == "custom" && f.State == "everywhere")
	}
	if !custom || len(ws.DenyRules) != 1 || ws.DenyRules[0].State != "everywhere" {
		t.Fatalf("%+v %+v", ws.Families, ws.DenyRules)
	}
	a.onConfigUpdate(map[string]interface{}{"web": map[string]interface{}{"deny_remove": []interface{}{"dny_a"}}})
	if len(saved.Web.DenyRules) != 0 {
		t.Fatalf("%+v", saved.Web.DenyRules)
	}
}

func TestWebStatusSentWhenDisabled(t *testing.T) {
	saved := &config.Config{Web: config.WebConfig{DisabledByOperator: true}}
	a := webTestAgent(t, "pro", saved)
	a.startWeb(context.Background())
	ws := a.buildWebStatusLocked()
	if ws.Enabled || ws.Sources == nil {
		t.Fatalf("%+v", ws)
	}
}
