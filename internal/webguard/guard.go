package webguard

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/tarpit-pro/tarpit-agent/internal/config"
	"github.com/tarpit-pro/tarpit-agent/internal/honeypot"
)

// Config is what the agent passes in from config.WebConfig.
type Config struct {
	Logs           []string
	LearnDays      int // only a reminder threshold: learning ends when the operator arms
	BurstThreshold int
	BurstWindow    time.Duration
	Exceptions     []config.WebException
	DenyRules      []config.WebDenyRule
	// Unban lifts addresses a deny rule banned, when the rule is removed or
	// its watchdog pauses it. Called without the guard's lock held.
	Unban func(Unbans)
	// BanDuration is how long the agent's bans last (0: not known), so the
	// deny rules forget bans that ran out by themselves.
	BanDuration    time.Duration
	TrustedProxies []string
	TrapPaths      []string
	// BanCommercialScanners bans authorised commercial scanners like any
	// other scanner instead of only recording them.
	BanCommercialScanners bool
	// ReadyDays and ReadyRequests define a ready (100%) family.
	ReadyDays     int
	ReadyRequests int64
	DataDir       string
	Port          int // reported as TargetPort, default 443
}

const (
	maxPayload     = 4096
	emitCooldown   = 10 * time.Minute
	cooldownMaxIPs = 50000
	deferMaxIPs    = 2048
	deferMaxPerIP  = 64
	saveInterval   = 5 * time.Minute
	tailPoll       = 500 * time.Millisecond
	lineBuffer     = 4096
	serviceWeb     = "web"
	attackPrefix   = "web:"
	learnPrefix    = "web-learn:"
	// LocalPrefix marks a detection that bans on this server only, for
	// LocalBanFor, and is never reported for fleet propagation.
	LocalPrefix = "web-local:"
)

// Guard watches web server access logs and reports requests no legitimate
// visitor makes. It reads logs only and never sits in the request path.
type Guard struct {
	cfg   Config
	emit  func(*honeypot.Attack)
	logs  []string
	traps []trap
	proxy *proxySet
	edges *edgeTracker
	burst *burstScorer
	ver   *verifier
	verCh chan string
	now   func() time.Time

	mu    sync.Mutex
	st    *state
	dirty bool
	excs  []config.WebException
	// denies are the operator's ban verdicts, matched before every family.
	denies []config.WebDenyRule
	// saved is the state file as our own last write left it.
	saved os.FileInfo

	deferred    map[string][]Entry
	lastEmit    map[string]time.Time
	proxyWarned bool
	// fronting are the CDNs the site's own hostnames resolve to. Another
	// CDN's address is a client on that CDN's network, not a proxy hiding
	// visitors.
	fronting map[string]bool
	res      Resolver
}

// New prepares a guard. With no logs configured it follows whichever of
// DefaultLogs exist, and fails when none do.
func New(cfg Config, emit func(*honeypot.Attack)) (*Guard, error) {
	return newGuard(cfg, emit, net.DefaultResolver, time.Now)
}

func newGuard(cfg Config, emit func(*honeypot.Attack), res Resolver, now func() time.Time) (*Guard, error) {
	if cfg.DataDir == "" {
		return nil, errors.New("webguard: data dir not set")
	}
	if cfg.LearnDays <= 0 {
		cfg.LearnDays = defaultLearnDays
	}
	if cfg.BurstThreshold <= 0 {
		cfg.BurstThreshold = 20
	}
	if cfg.BurstWindow <= 0 {
		cfg.BurstWindow = time.Minute
	}
	if cfg.Port <= 0 {
		cfg.Port = 443
	}
	logs := cfg.Logs
	if len(logs) == 0 {
		logs = FindLogs()
		if len(logs) == 0 {
			return nil, fmt.Errorf("webguard: no access log found at %s; set web.logs", strings.Join(DefaultLogs, ", "))
		}
	}
	proxy, err := newProxySet(cfg.TrustedProxies)
	if err != nil {
		return nil, fmt.Errorf("webguard: %w", err)
	}

	st, err := loadState(cfg.DataDir)
	if errors.Is(err, fs.ErrNotExist) {
		st = newState(now(), cfg.LearnDays)
	} else if err != nil {
		return nil, err
	}
	st.LearnDays = cfg.LearnDays
	st.ReadyDays, st.ReadyRequests = cfg.ReadyDays, cfg.ReadyRequests
	st.recomputeExcepted(cfg.Exceptions, now())
	if err := st.save(cfg.DataDir); err != nil {
		return nil, fmt.Errorf("webguard: save state: %w", err)
	}

	g := &Guard{
		cfg: cfg, emit: emit, logs: logs, traps: trapsFor(cfg.TrapPaths), proxy: proxy, edges: newEdgeTracker(),
		excs:   append([]config.WebException(nil), cfg.Exceptions...),
		denies: append([]config.WebDenyRule(nil), cfg.DenyRules...),
		burst:  newBurstScorer(cfg.BurstWindow, cfg.BurstThreshold),
		verCh:  make(chan string, 256), now: now, st: st,
		deferred: map[string][]Entry{}, lastEmit: map[string]time.Time{},
		fronting: map[string]bool{}, res: res,
	}
	g.ver = newVerifier(res, now, g.verCh)
	return g, nil
}

// Run tails the logs until ctx ends, then saves state.
func (g *Guard) Run(ctx context.Context) {
	lines := make(chan string, lineBuffer)
	var wg sync.WaitGroup
	for _, p := range g.logs {
		wg.Add(1)
		go func(p string) {
			defer wg.Done()
			newTailer(p, tailPoll, lines).run(ctx)
		}(p)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		g.ver.run(ctx)
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		g.watchFronting(ctx)
	}()
	log.Printf("webguard: following %s", strings.Join(g.logs, ", "))
	// Rules removed while the guard was not running still owe their unbans.
	g.mu.Lock()
	orphans := g.orphanUnbans()
	g.mu.Unlock()
	g.liftAll(orphans)

	tick := time.NewTicker(saveInterval)
	defer tick.Stop()
	snap := time.NewTicker(snapshotEvery)
	defer snap.Stop()
	g.writeSnapshot()
	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			g.sync()
			// Gone at once, so the CLI says the tripwire is not running
			// instead of showing a minute-old picture as live.
			os.Remove(snapshotPath(g.cfg.DataDir))
			return
		case <-snap.C:
			g.writeSnapshot()
		case line := <-lines:
			g.handleLine(line)
		case ip := <-g.verCh:
			g.reprocess(ip)
		case <-tick.C:
			g.mu.Lock()
			g.burst.sweep(g.now())
			g.st.sweepPathSeen(g.now())
			g.st.expireDenyBans(g.now(), g.cfg.BanDuration)
			g.mu.Unlock()
			g.sync()
		}
	}
}

// SetBanDuration follows a change of how long the agent's bans last.
func (g *Guard) SetBanDuration(d time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.cfg.BanDuration = d
}

// Status reports the guard's live state.
func (g *Guard) Status() Status {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.st.status(g.now())
	s.Logs = append([]string(nil), g.logs...)
	// Confirmed into trusted_proxies since: no longer a question.
	kept := s.SuspectedProxies[:0]
	for _, ip := range s.SuspectedProxies {
		if !g.proxy.contains(ip) {
			kept = append(kept, ip)
		}
	}
	s.SuspectedProxies = kept
	return s
}

// Sync adopts a family change or relearn the CLI wrote since our last save,
// saves our own progress, and reports whether it adopted anything.
func (g *Guard) Sync() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	adopted := g.adoptLocked()
	g.saveLocked()
	return adopted
}

func (g *Guard) sync() { g.Sync() }

// Adopt picks up an operator change without saving; cheap enough to call
// often because it reads the file only when someone else wrote it.
func (g *Guard) Adopt() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.adoptLocked()
}

func (g *Guard) adoptLocked() bool {
	if fi, err := os.Stat(statePath(g.cfg.DataDir)); err != nil || g.ownFile(fi) {
		return false
	}
	disk, err := loadState(g.cfg.DataDir)
	if err != nil || disk.Generation <= g.st.Generation {
		return false
	}
	if !disk.LearnStarted.Equal(g.st.LearnStarted) {
		disk.LearnDays = g.cfg.LearnDays
		// The running guard's deny bookkeeping is the newest: a relearn
		// resets learning, never the operator's verdicts.
		disk.Denies, disk.Custom, disk.Maze = g.st.Denies, g.st.Custom, g.st.Maze
		disk.ProxyDaily, disk.ProxyAddrs = g.st.ProxyDaily, g.st.ProxyAddrs
		disk.ReadyDays, disk.ReadyRequests = g.st.ReadyDays, g.st.ReadyRequests
		g.st = disk
		log.Printf("webguard: learning restarted by operator")
	} else {
		for _, f := range LogFamilies {
			mine, theirs := g.st.Families[f], disk.Families[f]
			if mine.State != theirs.State {
				log.Printf("webguard: %s now %s", f, theirs.State)
			}
			mine.State, mine.ArmedAt, mine.LastDemotion = theirs.State, theirs.ArmedAt, theirs.LastDemotion
		}
		g.st.Generation = disk.Generation
	}
	g.dirty = true
	return true
}

// saveLocked adopts a newer operator change first, so a periodic save
// never writes over one the CLI just made.
func (g *Guard) saveLocked() {
	g.adoptLocked()
	if !g.dirty {
		return
	}
	if err := g.st.save(g.cfg.DataDir); err != nil {
		log.Printf("webguard: save state: %v", err)
		return
	}
	g.dirty = false
	if fi, err := os.Stat(statePath(g.cfg.DataDir)); err == nil {
		g.saved = fi
	}
}

// ownFile: every save renames a fresh file into place, so the same inode,
// size and mtime mean nobody else has written since.
func (g *Guard) ownFile(fi os.FileInfo) bool {
	return g.saved != nil && os.SameFile(g.saved, fi) && g.saved.Size() == fi.Size() && g.saved.ModTime().Equal(fi.ModTime())
}

// SetFamilies applies an operator's family changes to the running guard and
// saves them at once.
func (g *Guard) SetFamilies(changes map[string]string, force bool) ([]Refusal, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.adoptLocked()
	refused, err := g.st.setFamilies(changes, force, g.now())
	if err != nil {
		return nil, err
	}
	g.dirty = true
	g.saveLocked()
	return refused, nil
}

// RecordMaze counts a maze request, so the maze's detections show next to
// the log families'.
func (g *Guard) RecordMaze(t time.Time) {
	g.mu.Lock()
	g.st.Maze.count(t)
	g.dirty = true
	g.mu.Unlock()
}

func (g *Guard) handleLine(line string) {
	e, ok := ParseLine(line)
	if !ok {
		return
	}
	g.process(g.proxy.realClient(e))
}

func (g *Guard) reprocess(ip string) {
	entries := g.deferred[ip]
	delete(g.deferred, ip)
	for _, e := range entries {
		g.process(e)
	}
}

func (g *Guard) process(e Entry) {
	now := g.now()
	proxied := g.proxy.contains(e.RemoteIP)

	// limited: a client claiming to be a search engine that could not be
	// checked. It is judged, but only on what no crawler ever requests.
	fakeBot, limited := false, false
	if !proxied {
		if op := claimedCrawler(e.UserAgent); op >= 0 {
			st, queued := g.ver.state(e.RemoteIP, op)
			switch {
			case !queued || st == crawlerUndecided:
				limited = true
			case st == crawlerPending:
				if g.deferEntry(e) {
					return
				}
				limited = true
			case st == crawlerVerified:
				g.mu.Lock()
				g.observe(e, now)
				g.mu.Unlock()
				return
			default:
				fakeBot = true
			}
		}
	}

	g.mu.Lock()
	if !proxied {
		g.st.seePath(e, now)
	}
	if d := g.denied(e); d != nil && !proxied {
		a := g.detectDenied(e, d.ID, now)
		g.mu.Unlock()
		if a != nil && g.emit != nil {
			g.emit(a)
		}
		return
	}
	g.notePanel(e)
	rules := g.unexcepted(e, matchRules(e, g.traps, g), now)
	if limited {
		rules = strongOnly(rules)
	}
	if g.realPageOnTrap(e, rules) {
		rules = nil
	}
	if len(rules) == 0 {
		g.observe(e, now)
	}
	rule := g.pickRule(rules)
	if proxied {
		if (len(rules) > 0 || g.missCounts(e)) && g.hidesVisitors(e.RemoteIP) {
			g.st.noteProxyHit(e.RemoteIP, g.proxy.cdn(e.RemoteIP), now)
			g.dirty = true
			if !g.proxyWarned {
				g.proxyWarned = true
				log.Printf("webguard: %s in %s is a CDN or proxy address, so the real client is hidden and nothing from it is banned. "+
					"Log the real visitor IP (nginx: set_real_ip_from + real_ip_header; apache: mod_remoteip; Traefik: forwardedHeaders.trustedIPs, JSON log keeping X-Forwarded-For) or list the proxy in web.trusted_proxies.",
					e.RemoteIP, strings.Join(g.logs, ", "))
			}
		}
		g.mu.Unlock()
		return
	}
	if rule == "" && !limited && g.familyOn(FamilyBurst) && g.missCounts(e) {
		if excepted(g.excs, e.Path, e.Status, FamilyBurst) {
			bump(g.st.Families[FamilyBurst].Excepted, now)
		} else {
			w := weightMiss
			if isLibraryUA(e.UserAgent) {
				w += weightLibraryUA
			}
			if fakeBot {
				w += weightFakeBot
			}
			if g.burst.add(e.RemoteIP, normalisePath(e.Path), w, now) {
				rule = RuleBurst
			}
		}
	}
	var a *honeypot.Attack
	if rule != "" {
		a = g.detect(e, rule, now)
	}
	g.mu.Unlock()
	if a != nil && g.emit != nil {
		g.emit(a)
	}
}

// realPageOnTrap: people who browse normally being served a trap path means
// the operator has a real page there. Their visits teach it, and from then
// on the trap is ignored. Called with mu held.
func (g *Guard) realPageOnTrap(e Entry, rules []string) bool {
	if len(rules) == 0 || !servedStatus(e.Status) {
		return false
	}
	for _, r := range rules {
		if FamilyOf(r) != FamilyTraps {
			return false
		}
	}
	v := g.st.Visitors[e.RemoteIP]
	return v != nil && v.real()
}

func strongOnly(rules []string) []string {
	out := rules[:0]
	for _, r := range rules {
		if taintingFamilies[FamilyOf(r)] {
			out = append(out, r)
		}
	}
	return out
}

// withheld names why a banning detection must not ban, or "". Called with
// mu held.
func (g *Guard) withheld(e Entry, rule string) string {
	switch {
	case g.st.Edges[e.RemoteIP] != (time.Time{}):
		return "suspected proxy"
	case rule == RuleAuthorizedScanner && !g.cfg.BanCommercialScanners:
		return "commercial scanner"
	case FamilyOf(rule) == FamilyTraps && isSEOAuditor(e.UserAgent):
		return "SEO auditor"
	}
	return ""
}

// unexcepted drops matched rules an exception covers, counting each
// suppressed family once. Called with mu held.
func (g *Guard) unexcepted(e Entry, rules []string, now time.Time) []string {
	if len(g.excs) == 0 || len(rules) == 0 {
		return rules
	}
	out := rules[:0]
	counted := map[string]bool{}
	for _, r := range rules {
		f := FamilyOf(r)
		if excepted(g.excs, e.Path, e.Status, f) {
			if !counted[f] {
				counted[f] = true
				bump(g.st.Families[f].Excepted, now)
				g.dirty = true
			}
			continue
		}
		out = append(out, r)
	}
	return out
}

// notePanel remembers an admin panel the site really runs: it served it, or
// refused it to someone who otherwise browses like a person (an office-only
// /wp-admin, a logged-in Drupal user). Called with mu held.
func (g *Guard) notePanel(e Entry) {
	key := panelKey(e.Path)
	if key == "" || g.st.Panels[key] {
		return
	}
	served := servedStatus(e.Status)
	refusedToVisitor := false
	if e.Status == 401 || e.Status == 403 {
		v := g.st.Visitors[e.RemoteIP]
		refusedToVisitor = v != nil && v.real()
	}
	if served || refusedToVisitor {
		g.st.Panels[key] = true
		g.st.resetAll("admin panel "+key+" found on the site", g.now())
		g.dirty = true
		log.Printf("webguard: this site runs %s; requests for it no longer count as admin probes", key)
	}
}

func (g *Guard) served(p string) bool       { return g.st.allowed(p) }
func (g *Guard) panelPresent(k string) bool { return g.st.Panels[k] }

// SetExceptions replaces the exceptions and takes back past detections they
// now cover.
func (g *Guard) SetExceptions(xs []config.WebException) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.excs = append([]config.WebException(nil), xs...)
	g.st.recomputeExcepted(g.excs, g.now())
	g.dirty = true
	g.saveLocked()
}

// pickRule chooses which matched rule to act on: the first whose family is
// on, the strongest level first, so a ban (and a fleet report) is never
// lost to a rule that only reports. Called with mu held.
func (g *Guard) pickRule(rules []string) string {
	rank := map[string]int{StateLearning: 1, StateLocal: 2, StateEverywhere: 3}
	pick, best := "", 0
	for _, r := range rules {
		if n := rank[g.st.Families[FamilyOf(r)].State]; n > best {
			pick, best = r, n
		}
	}
	return pick
}

func (g *Guard) familyOn(f string) bool { return g.st.Families[f].State != StateOff }

// observe tracks the visitor and learns served paths: everything while any
// family learns, and afterwards what people who browse normally are served,
// so a page added later stops looking like a probe. Called with mu held.
func (g *Guard) observe(e Entry, now time.Time) {
	g.dirty = true
	if g.proxy.contains(e.RemoteIP) {
		return
	}
	knownPath := g.st.allowed(e.Path)
	g.st.observeVisitor(e, knownPath, now)
	g.st.countStreakRequest()
	normal := servedStatus(e.Status) && knownPath
	asset := servedStatus(e.Status) && isStatic(e.Path) && g.st.sameSite(e.Referer)
	hourly := normal && g.edges.observe(e.RemoteIP, e.UserAgent, now)
	g.st.observeEdge(e.RemoteIP, e.UserAgent, normal, asset, hourly, now)
	ok := servedStatus(e.Status)
	if g.st.anyLearning() {
		g.st.Requests++
		if ok {
			g.st.learn(e.Path, e.RemoteIP, now)
		}
		return
	}
	if ok && !knownPath {
		if v := g.st.Visitors[e.RemoteIP]; v != nil && v.real() {
			g.st.learn(e.Path, e.RemoteIP, now)
		}
	}
}

// missCounts: a 4xx the burst score should count. Called with mu held.
func (g *Guard) missCounts(e Entry) bool {
	return burstStatus(e.Status) && !g.st.allowed(e.Path)
}

// detect counts a detection and builds its attack, at most one per source
// per cooldown: banning, the first one bans; learning, the rest are noise.
// Called with mu held.
func (g *Guard) detect(e Entry, rule string, now time.Time) *honeypot.Attack {
	fam := FamilyOf(rule)
	var level string
	if fam == FamilyCustom {
		level = StateEverywhere
		g.st.taintEdge(e.RemoteIP)
		g.st.Custom.count(now)
		g.st.visitor(e.RemoteIP, now).Denied = true
	} else {
		level = g.st.Families[fam].State
		if taintingFamilies[fam] {
			g.st.taintEdge(e.RemoteIP)
		}
		g.st.noteDetection(e, fam, now)
	}
	armed := Bans(level)
	why := g.withheld(e, rule)
	g.st.Detections[rule]++
	g.dirty = true
	// Learning reports and armed bans cool down apart, so a report just
	// before never holds back the ban.
	key := e.RemoteIP
	if armed {
		key += "|" + level
	}
	if last, ok := g.lastEmit[key]; ok && now.Sub(last) < emitCooldown {
		return nil
	}
	if len(g.lastEmit) >= cooldownMaxIPs {
		for ip, t := range g.lastEmit {
			if now.Sub(t) >= emitCooldown {
				delete(g.lastEmit, ip)
			}
		}
		if len(g.lastEmit) >= cooldownMaxIPs {
			g.lastEmit = map[string]time.Time{}
		}
	}
	g.lastEmit[key] = now
	g.burst.forget(e.RemoteIP)

	typ := learnPrefix + fam
	switch level {
	case StateLocal:
		typ = LocalPrefix + fam
	case StateEverywhere:
		typ = attackPrefix + fam
	}
	ts := e.Time
	if ts.IsZero() {
		ts = now
	}
	payload := e.Raw
	if len(payload) > maxPayload {
		payload = payload[:maxPayload]
	}
	return &honeypot.Attack{
		ID:                uuid.New().String(),
		Timestamp:         ts,
		SourceIP:          e.RemoteIP,
		TargetPort:        g.cfg.Port,
		Service:           serviceWeb,
		AttackType:        typ,
		PayloadASCII:      payload,
		PayloadSize:       len(e.Raw),
		WasBanned:         armed && why == "",
		AuthorizedScanner: rule == RuleAuthorizedScanner,
	}
}

// deferEntry holds a line until its crawler check ends; false when the
// queue is full, and the caller judges the line now instead of dropping it.
func (g *Guard) deferEntry(e Entry) bool {
	q, ok := g.deferred[e.RemoteIP]
	if !ok && len(g.deferred) >= deferMaxIPs || len(q) >= deferMaxPerIP {
		return false
	}
	g.deferred[e.RemoteIP] = append(q, e)
	return true
}
