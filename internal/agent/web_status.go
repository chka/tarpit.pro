package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"reflect"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/tarpit-pro/tarpit-agent/internal/ban"
	"github.com/tarpit-pro/tarpit-agent/internal/config"
	"github.com/tarpit-pro/tarpit-agent/internal/webguard"
)

// webStatus is the web_status message the platform stores and the
// dashboard's Tripwires page and Web tripwire tab show. It is sent by every
// entitled agent, enabled or not, so the page can offer to switch it on.
type webStatus struct {
	Available             bool                    `json:"available"`
	Sources               []webSource             `json:"sources"`
	WebServer             string                  `json:"web_server"` // what answers on 80/443 without a log we can read, "" for nothing
	Coolify               bool                    `json:"coolify"`
	Enabled               bool                    `json:"enabled"`
	DisabledByOperator    bool                    `json:"disabled_by_operator"`
	ConfigRev             int64                   `json:"config_rev"`
	ConfigChangedAt       *time.Time              `json:"config_changed_at"`
	Logs                  []string                `json:"logs"`
	LogErrors             []string                `json:"log_errors"`
	ProxyHits             int64                   `json:"proxy_hits"`
	ProxyAddrs            []webguard.ProxyAddr    `json:"proxy_addrs"`
	ProxyWarning          string                  `json:"proxy_warning"`
	SuspectedProxies      []string                `json:"suspected_proxies"`
	SuspectedWarning      string                  `json:"suspected_warning,omitempty"`
	TrustedProxies        []string                `json:"trusted_proxies"`
	BanCommercialScanners bool                    `json:"ban_commercial_scanners"`
	LearnStarted          *time.Time              `json:"learn_started"`
	RequestsSeen          int64                   `json:"requests_seen"`
	AllowlistSize         int                     `json:"allowlist_size"`
	ReadyDays             int                     `json:"ready_days"`
	ReadyRequests         int64                   `json:"ready_requests"`
	Families              []webguard.FamilyStatus `json:"families"`
	Maze                  webMazeStatus           `json:"maze"`
	TrapPaths             []string                `json:"trap_paths"`
	Exceptions            []config.WebException   `json:"exceptions"`
	DenyRules             []webDenyStatus         `json:"deny_rules"`
	SnippetRobots         string                  `json:"snippet_robots"`
	SnippetHTML           string                  `json:"snippet_html"`
	AgentVersion          string                  `json:"agent_version"`
	LastError             string                  `json:"last_error,omitempty"`
}

func joinProblems(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	}
	return a + "; " + b
}

// webDenyStatus is a deny rule with what it has done: paused by the
// watchdog after banning visitors, and how many addresses it banned.
type webDenyStatus struct {
	config.WebDenyRule
	State            string     `json:"state"` // everywhere or paused
	PausedAt         *time.Time `json:"paused_at"`
	PausedReason     string     `json:"paused_reason"`
	VisitorIPsBanned int        `json:"visitor_ips_banned"`
	IPsBanned        int        `json:"ips_banned"`
}

type webSource struct {
	Type  string `json:"type"` // nginx or apache
	Path  string `json:"path"`
	Label string `json:"label"`
}

type webMazeStatus struct {
	Listening      bool   `json:"listening"`
	ConnectionsNow int    `json:"connections_now"`
	BaitServed     int    `json:"bait_served"`
	BaitReused     int64  `json:"bait_reused"`
	NotRunning     string `json:"not_running,omitempty"`
}

const webMaxSuspected = 16

// webSources lists the web services this server runs that the tripwire can
// read.
func (a *Agent) webSources() []webSource {
	out := []webSource{}
	for _, p := range webguard.FindLogs() {
		typ := "apache"
		switch {
		case strings.Contains(p, "nginx"):
			typ = "nginx"
		case strings.Contains(p, "traefik"), strings.Contains(p, "coolify"):
			typ = "traefik"
		}
		out = append(out, webSource{Type: typ, Path: p, Label: typ + " access log"})
	}
	return out
}

// buildWebStatusLocked assembles the status from the running guard, or from
// the saved state when it is not running. Called with web.mu held.
func (a *Agent) buildWebStatusLocked() webStatus {
	w := a.web.applied.WithDefaults()
	ws := webStatus{
		Sources:               a.webSources(),
		Enabled:               w.Enabled && a.webAllowed(),
		DisabledByOperator:    w.DisabledByOperator,
		ConfigRev:             w.ConfigRev,
		Logs:                  []string{},
		LogErrors:             []string{},
		SuspectedProxies:      []string{},
		TrustedProxies:        append([]string{}, w.TrustedProxies...),
		BanCommercialScanners: w.BanCommercialScanners,
		ReadyDays:             w.ReadyDays,
		ReadyRequests:         w.ReadyRequests,
		Exceptions:            append([]config.WebException{}, w.Exceptions...),
		TrapPaths:             append([]string{}, w.TrapPaths...),
		AgentVersion:          a.version,
		LastError:             joinProblems(a.web.lastError, a.denyProblem()),
	}
	ws.Available = len(ws.Sources) > 0
	if !ws.Available {
		ws.WebServer, ws.Coolify = webguard.DetectServer(), webguard.CoolifyServer()
	}
	if !w.ConfigChangedAt.IsZero() {
		t := w.ConfigChangedAt
		ws.ConfigChangedAt = &t
	}
	if len(ws.TrapPaths) > webMaxTrapPaths {
		ws.TrapPaths = ws.TrapPaths[:webMaxTrapPaths]
	}
	ws.SnippetRobots, ws.SnippetHTML = webguard.Snippet(ws.TrapPaths)

	var st webguard.Status
	if g := a.web.guard; g != nil {
		st = g.Status()
	} else {
		var err error
		if st, err = webguard.LoadStatus(a.webDataDir()); err != nil {
			ws.LogErrors = append(ws.LogErrors, err.Error())
		}
	}
	if st.Logs != nil {
		ws.Logs = st.Logs
	} else if len(w.Logs) > 0 {
		ws.Logs = append(ws.Logs, w.Logs...)
	}
	for _, p := range ws.Logs {
		if f, err := os.Open(p); err != nil {
			ws.LogErrors = append(ws.LogErrors, err.Error())
		} else {
			f.Close()
		}
	}
	if a.web.startErr != "" {
		ws.LogErrors = append(ws.LogErrors, a.web.startErr)
	}
	ws.ProxyHits, ws.ProxyAddrs = st.ProxyHits, st.ProxyAddrs
	if st.ProxyHits > 0 {
		ws.ProxyWarning = webguard.ProxyWarning(st.ProxyHits, st.ProxyAddrs)
	}
	if n := len(st.SuspectedProxies); n > 0 {
		ws.SuspectedProxies = st.SuspectedProxies[:min(n, webMaxSuspected)]
		ws.SuspectedWarning = "These addresses have behaved like a proxy or load balancer for days, so bans on them are held back. " +
			"Confirm each one as a trusted proxy, or leave it and it is treated as an ordinary visitor again once it stops."
	}
	if !st.NotStarted && !st.LearnStarted.IsZero() {
		t := st.LearnStarted
		ws.LearnStarted = &t
	}
	ws.RequestsSeen = st.Requests
	ws.AllowlistSize = st.Allowlist
	ws.Families = append(ws.Families, st.Families...)

	mazeState := webguard.StateOff
	if w.Maze.Enabled {
		mazeState = webguard.StateOn
	}
	// The maze only meets addresses already banned, so it has nothing to be
	// unsure about.
	ws.Families = append(ws.Families, webguard.FamilyStatus{
		Name: webguard.FamilyMaze, State: mazeState, Confidence: 100,
		Detections24h: st.Maze24h, DetectionsTotal: st.MazeTotal,
	})
	ws.DenyRules = []webDenyStatus{}
	for _, d := range w.DenyRules {
		ds := webDenyStatus{WebDenyRule: d, State: webguard.StateEverywhere}
		if in, ok := st.Denies[d.ID]; ok {
			ds.PausedAt, ds.PausedReason = in.PausedAt, in.PausedReason
			ds.VisitorIPsBanned, ds.IPsBanned = in.VisitorIPsBanned, in.IPsBanned
			if in.PausedAt != nil {
				ds.State = "paused"
			}
		}
		ws.DenyRules = append(ws.DenyRules, ds)
	}
	// Deny rules are the operator's own verdicts: always banning everywhere.
	ws.Families = append(ws.Families, webguard.FamilyStatus{
		Name: webguard.FamilyCustom, State: webguard.StateEverywhere, Confidence: 100,
		Detections24h: st.Custom24h, DetectionsTotal: st.CustomTotal,
	})
	ws.Maze.Listening = a.web.mazeOn && a.web.mazeListening.Load()
	if !ws.Maze.Listening {
		ws.Maze.NotRunning = a.web.mazeReason
	}
	if a.web.maze != nil {
		ws.Maze.ConnectionsNow = a.web.maze.Active()
	}
	if a.web.baitFile != nil {
		ws.Maze.BaitServed = a.web.baitFile.Issued()
	}
	ws.Maze.BaitReused = a.web.baitReused.Load()
	return ws
}

// kickWebStatus asks for a web_status soon; repeated kicks coalesce.
func (a *Agent) kickWebStatus() {
	if a.web.kick == nil {
		return
	}
	select {
	case a.web.kick <- struct{}{}:
	default:
	}
}

// webStatusLoop keeps the maze exemption current and sends web_status when
// kicked and every five minutes, no more often than webStatusMinGap.
func (a *Agent) webStatusLoop(ctx context.Context) {
	t := time.NewTicker(webStatusEvery)
	defer t.Stop()
	var last time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.pickUpNewLog()
		case <-a.web.kick:
		}
		if wait := webStatusMinGap - time.Since(last); wait > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
		}
		last = time.Now()
		a.syncMazeExempt()
		a.sendWebStatus()
	}
}

// pickUpNewLog starts the tripwire when a web server log appears after the
// agent did, such as access logging switched on in Coolify.
func (a *Agent) pickUpNewLog() {
	a.web.mu.Lock()
	w := a.web.applied
	a.web.mu.Unlock()
	if w.Enabled || w.DisabledByOperator || !a.webAllowed() || len(webguard.FindLogs()) == 0 {
		return
	}
	a.ReloadWeb()
}

func (a *Agent) sendWebStatus() {
	if a.offline || a.streamClient == nil || !a.streamClient.IsConnected() || !a.webAllowed() {
		return
	}
	a.web.mu.Lock()
	ws := a.buildWebStatusLocked()
	a.web.mu.Unlock()
	if err := a.streamClient.SendWebStatus(ws); err != nil {
		log.Printf("Web tripwire: status not sent: %v", err)
	}
}

// syncMazeExempt keeps CDN edges, trusted proxies and suspected proxies out
// of the maze: a ban on them is withheld here, but a fleet ban or an old
// cache entry can still put them in the ban sets.
func (a *Agent) syncMazeExempt() {
	a.web.mu.Lock()
	if !a.web.mazeOn || a.banManager == nil {
		a.web.mu.Unlock()
		return
	}
	list := append(webguard.CDNRanges(), a.web.applied.TrustedProxies...)
	if g := a.web.guard; g != nil {
		list = append(list, g.Status().SuspectedProxies...)
	}
	key := strings.Join(list, ",")
	if key == a.web.exemptKey {
		a.web.mu.Unlock()
		return
	}
	a.web.exemptKey = key
	a.web.mu.Unlock()
	if err := a.banManager.SetMazeExempt(list); err != nil {
		log.Printf("Web maze: updating the exemption list failed: %v", err)
	}
}

// webUpdate is the `web` key of a config_update from the dashboard.
type webUpdate struct {
	BaseRev               *int64                 `json:"base_rev"`
	Enabled               *bool                  `json:"enabled"`
	Families              map[string]string      `json:"families"`
	Exceptions            *[]config.WebException `json:"exceptions"`
	ExceptionsAdd         []config.WebException  `json:"exceptions_add"`
	ExceptionsRemove      []string               `json:"exceptions_remove"`
	DenyAdd               []config.WebDenyRule   `json:"deny_add"`
	DenyRemove            []string               `json:"deny_remove"`
	BanNow                []webBanNow            `json:"ban_now"`
	DenyResume            []string               `json:"deny_resume"`
	DenyPreview           *webPreviewRequest     `json:"deny_preview"`
	WebUnbansAck          []int64                `json:"web_unbans_ack"`
	TrustedProxies        *[]string              `json:"trusted_proxies"`
	BanCommercialScanners *bool                  `json:"ban_commercial_scanners"`
	Force                 bool                   `json:"force"`
}

// webBanNow is a "ban this" verdict on one address, applied at once.
type webBanNow struct {
	IP     string `json:"ip"`
	Reason string `json:"reason"`
	RuleID string `json:"rule_id,omitempty"` // the deny rule the verdict created
}

// webPreviewRequest asks who a deny rule would have banned in the last
// seven days; the answer goes back as a web_preview message.
type webPreviewRequest struct {
	RequestID string `json:"request_id"`
	Path      string `json:"path"`
	Match     string `json:"match"`
	Status    int    `json:"status"`
}

type webPreviewAnswer struct {
	RequestID string `json:"request_id"`
	Path      string `json:"path"`
	Match     string `json:"match"`
	Status    int    `json:"status"`
	webguard.Preview
	Error string `json:"error,omitempty"`
}

// webPreview answers a deny preview from the running guard, or from the
// saved state when it is not running. Called with web.mu held.
func (a *Agent) webPreview(r webPreviewRequest) webPreviewAnswer {
	ans := webPreviewAnswer{RequestID: r.RequestID, Path: r.Path, Match: r.Match, Status: r.Status}
	d := config.WebDenyRule{Path: r.Path, Match: r.Match, Status: r.Status}
	if err := d.Validate(); err != nil {
		ans.Error = err.Error()
		return ans
	}
	if g := a.web.guard; g != nil {
		ans.Preview = g.Preview(d)
	} else {
		pv, err := webguard.LoadPreview(a.webDataDir(), d)
		if err != nil {
			ans.Error = err.Error()
		}
		ans.Preview = pv
	}
	return ans
}

// onWebConfigUpdate applies the dashboard's web settings, persists them and
// answers with a fresh web_status. Problems (an unknown family, an arming
// refused for low confidence) go back in last_error.
func (a *Agent) onWebConfigUpdate(raw interface{}) {
	b, err := json.Marshal(raw)
	if err != nil {
		return
	}
	var u webUpdate
	if err := json.Unmarshal(b, &u); err != nil {
		log.Printf("Web tripwire: malformed config update: %v", err)
		return
	}
	a.ackUnbans(u.WebUnbansAck)
	a.web.mu.Lock()
	defer a.web.mu.Unlock()
	defer a.kickWebStatus()
	a.web.lastError = a.applyWebUpdateLocked(u)
	if a.web.lastError != "" {
		log.Printf("Web tripwire: %s", a.web.lastError)
	}
}

// applyWebUpdateLocked merges a platform change. When the change was based
// on the revision the agent holds, it may replace lists wholesale. When a
// local change happened since (the CLI moved the revision on), only what
// the platform explicitly changed is applied, so the push cannot undo a
// change it never saw; above all an operator's local disable.
func (a *Agent) applyWebUpdateLocked(u webUpdate) string {
	var problems []string
	cfg, err := webConfigLoad()
	if err != nil {
		return "config unreadable: " + err.Error()
	}
	w := cfg.Web
	base := w.ConfigRev
	if u.BaseRev != nil {
		base = *u.BaseRev
	}
	current := base >= w.ConfigRev

	if u.Enabled != nil {
		switch {
		case *u.Enabled && w.DisabledByOperator && base < w.DisabledRev:
			problems = append(problems, "not enabled: switched off on the server after this change was made")
		default:
			w.Enabled = *u.Enabled
			w.DisabledByOperator = !*u.Enabled
			if !w.Enabled {
				w.DisabledRev = w.ConfigRev + 1
			}
			if w.Enabled && len(w.TrapPaths) == 0 {
				w.TrapPaths = webguard.GenerateTrapPaths(webTrapCount)
			}
		}
	}
	switch {
	case u.Exceptions != nil && current:
		xs, err := normaliseExceptions(*u.Exceptions)
		if err != nil {
			problems = append(problems, err.Error())
		} else {
			w.Exceptions = xs
		}
	case u.Exceptions != nil:
		problems = append(problems, "exception list not replaced: changed on the server since; send exceptions_add/exceptions_remove")
	}
	if len(u.ExceptionsRemove) > 0 {
		drop := map[string]bool{}
		for _, id := range u.ExceptionsRemove {
			drop[id] = true
		}
		kept := w.Exceptions[:0:0]
		for _, x := range w.Exceptions {
			if !drop[x.ID] {
				kept = append(kept, x)
			}
		}
		w.Exceptions = kept
	}
	if len(u.ExceptionsAdd) > 0 {
		have := map[string]bool{}
		for _, x := range w.Exceptions {
			have[x.ID] = true
		}
		add, err := normaliseExceptions(u.ExceptionsAdd)
		switch {
		case err != nil:
			problems = append(problems, err.Error())
		case len(w.Exceptions)+len(add) > config.MaxWebExceptions:
			problems = append(problems, fmt.Sprintf("exceptions: at most %d", config.MaxWebExceptions))
		default:
			for _, x := range add {
				if p := denyConflict(w, x); p != "" {
					problems = append(problems, p)
					continue
				}
				if !have[x.ID] {
					w.Exceptions = append(w.Exceptions, x)
				}
			}
		}
	}
	if len(u.DenyRemove) > 0 {
		drop := map[string]bool{}
		for _, id := range u.DenyRemove {
			drop[id] = true
		}
		kept := w.DenyRules[:0:0]
		for _, d := range w.DenyRules {
			if !drop[d.ID] {
				kept = append(kept, d)
			}
		}
		w.DenyRules = kept
	}
	for _, d := range u.DenyAdd {
		if p := addDenyRule(&w, d); p != "" {
			problems = append(problems, p)
		}
	}
	for _, id := range u.DenyResume {
		if g := a.web.guard; g == nil || !g.ResumeDeny(id) {
			problems = append(problems, "deny rule "+id+": not paused, or the tripwire is not running")
		}
	}
	if r := u.DenyPreview; r != nil {
		ans := a.webPreview(*r)
		if a.streamClient != nil {
			go func() {
				if err := a.streamClient.SendWebMessage("web_preview", ans); err != nil {
					log.Printf("Web tripwire: preview not sent: %v", err)
				}
			}()
		}
	}
	if u.TrustedProxies != nil {
		probe := w
		probe.TrustedProxies = *u.TrustedProxies
		if err := probe.Validate(); err != nil {
			problems = append(problems, err.Error())
		} else {
			w.TrustedProxies = *u.TrustedProxies
		}
	}
	if u.BanCommercialScanners != nil {
		w.BanCommercialScanners = *u.BanCommercialScanners
	}
	logChanges := map[string]string{}
	for f, st := range u.Families {
		switch {
		case !webguard.IsFamily(f):
			problems = append(problems, fmt.Sprintf("unknown family %q", f))
		case !webguard.ValidState(f, st):
			problems = append(problems, fmt.Sprintf("%s: invalid state %q", f, st))
		case f == webguard.FamilyMaze:
			w.Maze.Enabled = st == webguard.StateOn
		default:
			logChanges[f] = st
		}
	}
	if !a.webAllowed() && w.Enabled {
		problems = append(problems, "the web tripwire is included with the Pro tier")
	}
	if len(logChanges) > 0 {
		var refused []webguard.Refusal
		var err error
		if g := a.web.guard; g != nil {
			refused, err = g.SetFamilies(logChanges, u.Force)
		} else {
			refused, err = webguard.SetFamilies(a.webDataDir(), logChanges, u.Force)
		}
		if err != nil {
			problems = append(problems, err.Error())
		} else if len(refused) > 0 {
			problems = append(problems, webguard.RefusalText(refused))
		}
		if err == nil && len(refused) < len(logChanges) {
			w.Touch()
		}
	}
	if err := w.Validate(); err != nil {
		problems = append(problems, "not saved: "+err.Error())
		sort.Strings(problems)
		return strings.Join(problems, "; ")
	}
	if !reflect.DeepEqual(cfg.Web, w) {
		if w.ConfigRev == cfg.Web.ConfigRev {
			w.Touch()
		}
		cfg.Web = w
		if err := webConfigSave(cfg); err != nil {
			return "config not saved: " + err.Error()
		}
		a.cfg.Web = w
	}
	a.applyWebLocked(w)
	// After the rules reached the guard, so a verdict's ban finds the deny
	// rule the same update created.
	for _, b := range u.BanNow {
		if p := a.banNow(b, w); p != "" {
			problems = append(problems, p)
		}
	}
	sort.Strings(problems)
	return strings.Join(problems, "; ")
}

// addDenyRule adds one deny rule after the same checks the platform makes,
// returning the problem when it is refused.
func addDenyRule(w *config.WebConfig, d config.WebDenyRule) string {
	if d.ID == "" {
		d.ID = config.NewWebDenyID()
	}
	if d.CreatedAt.IsZero() {
		d.CreatedAt = time.Now().UTC().Truncate(time.Second)
	}
	if err := d.Validate(); err != nil {
		return "deny rule " + d.ID + ": " + err.Error()
	}
	for _, have := range w.DenyRules {
		if have.ID == d.ID {
			return ""
		}
	}
	for _, x := range w.Exceptions {
		if d.Same(x) {
			return fmt.Sprintf("deny rule %s: the same as exception %s", d.ID, x.ID)
		}
	}
	if len(w.DenyRules) >= config.MaxWebDenyRules {
		return fmt.Sprintf("deny rules: at most %d", config.MaxWebDenyRules)
	}
	w.DenyRules = append(w.DenyRules, d)
	return ""
}

func denyConflict(w config.WebConfig, x config.WebException) string {
	for _, d := range w.DenyRules {
		if d.Same(x) {
			return fmt.Sprintf("exception %s: the same as deny rule %s", x.ID, d.ID)
		}
	}
	return ""
}

// banNow bans an address the operator judged an attacker, the way an
// everywhere detection does: here, and reported for the fleet. Whitelisted
// and protected addresses are refused, and the refusal reported.
func (a *Agent) banNow(b webBanNow, w config.WebConfig) string {
	ip, err := ban.NormalizeBanIP(b.IP)
	if err != nil {
		return fmt.Sprintf("ban_now %q: not an address", b.IP)
	}
	if a.isWhitelisted(ip) || (a.banManager != nil && a.banManager.IsProtected(ip)) {
		return "ban_now " + ip + ": whitelisted or protected, not banned"
	}
	g := a.web.guard
	proxy := false
	if g != nil {
		proxy = g.ProxyLike(ip)
	} else {
		proxy = webguard.ProxyLikeOffline(a.webDataDir(), w.TrustedProxies, ip)
	}
	if proxy {
		return "ban_now " + ip + ": a CDN, trusted or suspected proxy address, not banned (it would cut off every visitor behind it)"
	}
	reason := "TarPit.pro web tripwire - " + b.Reason
	if len(reason) > 200 {
		reason = reason[:200]
	}
	port := w.WithDefaults().Port
	if b.RuleID != "" {
		// The rule's removal finds and lifts this ban by its reason.
		reason = denyReason(b.RuleID)
		if a.banManager != nil {
			if r, banned := a.banManager.BannedFor(ip); banned {
				if r == reason {
					return ""
				}
				// Not the rule's ban to own or lift, and nothing to add.
				return "ban_now " + ip + ": already banned here (" + r + "), left as it is"
			}
		}
		if g != nil {
			if err := g.CheckDenyBan(b.RuleID, ip); err != nil {
				return "ban_now " + ip + ": " + err.Error()
			}
		} else if err := webguard.RecordDenyBanOffline(a.webDataDir(), b.RuleID, ip); err != nil {
			return "ban_now " + ip + ": " + err.Error()
		}
	}
	if !a.noLocalBans() && a.banManager != nil {
		if err := a.banManager.Ban(ip, reason); err != nil {
			return "ban_now " + ip + ": " + err.Error()
		}
		if b.RuleID != "" && g != nil && !g.RecordDenyBan(b.RuleID, ip, false) {
			a.banManager.UnbanIfReason(ip, reason)
			return "ban_now " + ip + ": " + webguard.ErrDenyGone.Error()
		}
		atomic.AddInt64(&a.totalBans, 1)
	}
	if a.syncManager != nil {
		a.syncManager.ReportBan(ip, reason, a.banManager.Duration().String(), port, "web")
	}
	log.Printf("Web tripwire: banned %s on the operator's verdict (%s)", ip, b.Reason)
	return ""
}

// normaliseExceptions validates exceptions and fills in the id and creation
// time the platform left out.
func normaliseExceptions(in []config.WebException) ([]config.WebException, error) {
	if len(in) > config.MaxWebExceptions {
		return nil, fmt.Errorf("exceptions: at most %d, got %d", config.MaxWebExceptions, len(in))
	}
	out := make([]config.WebException, 0, len(in))
	now := time.Now().UTC().Truncate(time.Second)
	for _, x := range in {
		if x.ID == "" {
			x.ID = config.NewWebExceptionID()
		}
		if x.CreatedAt.IsZero() {
			x.CreatedAt = now
		}
		if err := x.Validate(); err != nil {
			return nil, fmt.Errorf("exception %s: %w", x.ID, err)
		}
		out = append(out, x)
	}
	return out, nil
}
