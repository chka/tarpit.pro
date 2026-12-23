package agent

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tarpit-pro/tarpit-agent/internal/config"
	"github.com/tarpit-pro/tarpit-agent/internal/honeypot"
	"github.com/tarpit-pro/tarpit-agent/internal/webguard"
	"github.com/tarpit-pro/tarpit-agent/internal/webguard/maze"
)

// baitIndex is the maze's record of which address was handed which bait.
type baitIndex interface {
	Lookup(user, pass string) (ip string, ok bool)
	LookupText(s string) (ip string, ok bool)
}

// webConfigLoad and webConfigSave read and write the saved config; tests
// replace them.
var (
	webConfigLoad = config.Load
	webConfigSave = config.Save
)

const (
	webStatusEvery = 5 * time.Minute
	// The platform accepts six web_status per ten seconds per session;
	// coalescing to one every two seconds stays well inside that.
	webStatusMinGap = 2 * time.Second
	webTrapCount    = 8
	webMaxTrapPaths = 64
	mazeAttackType  = "web:" + webguard.FamilyMaze
)

// webRuntime is the running web tripwire and maze, restarted as a whole when
// the operator changes the web settings.
type webRuntime struct {
	mu          sync.Mutex
	parent      context.Context
	cancel      context.CancelFunc
	wg          sync.WaitGroup
	applied     config.WebConfig
	appliedTier string
	started     bool
	guard       *webguard.Guard
	maze        *maze.Server
	startErr    string
	// Why the maze is switched on but not running, shown on the dashboard.
	mazeReason string
	lastError  string
	mazeOn     bool
	// mazeSwept is set once a redirect left by an earlier run is cleared.
	mazeSwept bool
	// baitFile stays open across restarts so the maze and the linking share
	// one in-memory index.
	baitFile *maze.Bait

	baitMu     sync.RWMutex
	bait       baitIndex
	baitReused atomic.Int64
	// mazeListening drops when the maze server stops on its own.
	mazeListening atomic.Bool
	// liveGuard is guard for the maze's emit path, which must not take mu:
	// stopping holds mu while the maze drains.
	liveGuard atomic.Pointer[webguard.Guard]

	kick chan struct{}
	// exemptKey is the maze exemption list last handed to the firewall.
	exemptKey string

	// unbans is the persisted web_unbans queue. It has its own lock: the
	// guard calls in while web.mu may be held.
	unbans webUnbanQueue
}

func (a *Agent) webDataDir() string {
	if a.dataDir != "" {
		return a.dataDir
	}
	return filepath.Join(config.ConfigDir(), "data")
}

func (a *Agent) currentTier() string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.token == nil {
		return ""
	}
	return a.token.Tier
}

// setTier records a tier change from the platform and re-checks the web
// tripwire, which depends on it. The config is re-read under web.mu so the
// save cannot write back web settings the CLI changed meanwhile.
func (a *Agent) setTier(tier string) {
	a.mu.Lock()
	a.token.Tier = tier
	a.mu.Unlock()
	a.web.mu.Lock()
	cfg, err := webConfigLoad()
	if err != nil {
		cfg = a.cfg
	}
	cfg.License.Tier = tier
	a.cfg.License.Tier = tier
	if err := webConfigSave(cfg); err != nil {
		log.Printf("Failed to save config with new tier: %v", err)
	}
	a.web.mu.Unlock()
	if a.streamClient != nil {
		a.streamClient.SetTier(tier)
	}
	go a.ReloadWeb()
}

// webAllowed: Pro and standalone servers, and honey collectors, which
// exist to watch attackers.
func (a *Agent) webAllowed() bool {
	return config.HasWebGuard(a.currentTier()) || a.cfg.HoneyCollector
}

// autoEnableLocked turns the tripwire on, learning, for an entitled server
// with an access log, unless the operator ever switched it off. It is
// re-checked on every reload, so a web server installed later is picked up.
func (a *Agent) autoEnableLocked(w *config.WebConfig) {
	if w.Enabled || w.DisabledByOperator || !a.webAllowed() || runtime.GOOS == "windows" {
		return
	}
	var logs []string
	if len(w.Logs) == 0 {
		logs = webguard.FindLogs()
	} else {
		for _, p := range w.Logs {
			if _, err := os.Stat(p); err == nil {
				logs = append(logs, p)
			}
		}
	}
	if len(logs) == 0 {
		return
	}
	cfg, err := webConfigLoad()
	if err != nil {
		log.Printf("Web tripwire: not enabled automatically, config unreadable: %v", err)
		return
	}
	cfg.Web.Enabled = true
	if len(cfg.Web.TrapPaths) == 0 {
		cfg.Web.TrapPaths = webguard.GenerateTrapPaths(webTrapCount)
	}
	cfg.Web.Touch()
	if err := webConfigSave(cfg); err != nil {
		log.Printf("Web tripwire: not enabled automatically, config not saved: %v", err)
		return
	}
	*w = cfg.Web
	a.cfg.Web = cfg.Web
	log.Printf("Web tripwire: learning from %v (nothing is banned until you arm it; 'tarpit-pro web disable' to opt out)", logs)
}

// startWeb starts the tripwire with the config the agent started with. Its
// attacks go through handleAttack, so the whitelist, local bans and fleet
// reports apply exactly as they do to decoy-port attacks.
func (a *Agent) startWeb(ctx context.Context) {
	a.web.mu.Lock()
	defer a.web.mu.Unlock()
	a.web.parent = ctx
	w := a.cfg.Web
	a.autoEnableLocked(&w)
	a.runWebLocked(w)
	if a.web.kick != nil {
		go a.webStatusLoop(ctx)
		go a.webUnbanLoop(ctx)
	}
	a.kickWebStatus()
}

// ReloadWeb applies a `tarpit-pro web` change or a tier change. Family
// changes the CLI wrote are adopted by the running guard without a restart.
func (a *Agent) ReloadWeb() {
	a.web.mu.Lock()
	defer a.web.mu.Unlock()
	if a.web.parent == nil {
		return
	}
	want := a.web.applied
	if cfg, err := webConfigLoad(); err != nil {
		log.Printf("Web tripwire: config unreadable, keeping the running settings: %v", err)
	} else {
		want = cfg.Web
		a.cfg.Web = cfg.Web
	}
	a.autoEnableLocked(&want)
	if !a.applyWebLocked(want) && a.web.guard != nil {
		a.web.guard.Adopt()
	}
	a.kickWebStatus()
}

// applyWebLocked moves the runtime to w and reports whether anything
// changed. New exceptions go to the running guard; anything else restarts it.
func (a *Agent) applyWebLocked(w config.WebConfig) bool {
	tier := a.currentTier()
	if reflect.DeepEqual(w, a.web.applied) && tier == a.web.appliedTier {
		return false
	}
	// Exceptions, deny rules and the revision apply to the running guard:
	// restarting it for them would drop its in-memory burst counts.
	live := a.web.applied
	live.Exceptions, live.DenyRules = w.Exceptions, w.DenyRules
	live.ConfigRev, live.ConfigChangedAt, live.DisabledRev = w.ConfigRev, w.ConfigChangedAt, w.DisabledRev
	if a.web.guard != nil && tier == a.web.appliedTier && reflect.DeepEqual(live, w) {
		if !reflect.DeepEqual(a.web.applied.Exceptions, w.Exceptions) {
			a.web.guard.SetExceptions(w.Exceptions)
		}
		a.web.guard.SetDenyRules(w.DenyRules)
		a.web.applied = w
		return true
	}
	a.stopWebLocked()
	a.runWebLocked(w)
	return true
}

// runWebLocked starts the guard and the maze for w. Failures are logged and
// leave the decoy ports running: the web tripwire is an add-on. Whenever the
// maze ends up off, its firewall redirect is removed, including one an
// earlier run left behind: otherwise banned addresses on 80/443 would be
// sent to a port nobody listens on.
func (a *Agent) runWebLocked(w config.WebConfig) {
	a.web.applied = w
	a.web.appliedTier = a.currentTier()
	on := a.launchWebLocked(w)
	if !on && a.mazeSupported() && (a.web.mazeOn || !a.web.mazeSwept) {
		if err := a.banManager.DisableMaze(); err != nil {
			log.Printf("Web maze: removing the firewall redirect failed: %v", err)
		}
	}
	a.web.mazeOn = on
	a.web.mazeListening.Store(on)
	a.web.mazeSwept = true
}

// launchWebLocked starts what w asks for and reports whether the maze
// redirect is in place.
func (a *Agent) launchWebLocked(w config.WebConfig) bool {
	a.web.startErr = ""
	a.web.mazeReason = ""
	if !w.Enabled {
		return false
	}
	if !a.webAllowed() {
		log.Printf("Web tripwire not started: it is included with the Pro tier (this server is on %s)", a.currentTier())
		return false
	}
	if err := w.Validate(); err != nil {
		a.web.startErr = err.Error()
		log.Printf("Web tripwire not started: %v", err)
		return false
	}
	w = w.WithDefaults()
	dataDir := a.webDataDir()
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		a.web.startErr = err.Error()
		log.Printf("Web tripwire not started: %v", err)
		return false
	}

	// Bait handed out before is still worth matching after the maze is
	// switched off, so the index opens whenever the tripwire runs.
	if a.web.baitFile == nil {
		b, err := maze.OpenBait(dataDir)
		if err != nil {
			log.Printf("Web maze: bait index unavailable: %v", err)
		} else {
			a.web.baitFile = b
			a.setBait(b)
		}
	}
	bait := a.web.baitFile

	guard, err := webguard.New(webguard.Config{
		Logs:           w.Logs,
		LearnDays:      w.LearnDays,
		BurstThreshold: w.BurstThreshold,
		BurstWindow:    w.BurstWindow,
		Exceptions:     w.Exceptions,
		DenyRules:      w.DenyRules,
		Unban:          a.liftDenyBans,
		BanDuration:    a.banManager.Duration(),
		TrustedProxies: w.TrustedProxies,
		TrapPaths:      w.TrapPaths,
		DataDir:        dataDir,
		Port:           w.Port,

		BanCommercialScanners: w.BanCommercialScanners,
		ReadyDays:             w.ReadyDays,
		ReadyRequests:         w.ReadyRequests,
	}, a.handleAttack)
	if err != nil {
		a.web.startErr = err.Error()
		log.Printf("Web tripwire not started: %v", err)
		return false
	}

	ctx, cancel := context.WithCancel(a.web.parent)
	a.web.cancel = cancel
	a.web.started = true
	a.web.guard = guard
	a.web.liveGuard.Store(guard)
	a.web.wg.Add(1)
	go func() {
		defer a.web.wg.Done()
		guard.Run(ctx)
	}()
	st := guard.Status()
	log.Printf("Web tripwire started, following %v", st.Logs)

	if !w.Maze.Enabled || bait == nil {
		return false
	}
	if !a.mazeSupported() {
		a.web.mazeReason = a.mazeUnsupportedReason()
		log.Printf("Web maze stays off: %s", a.web.mazeReason)
		return false
	}
	srv, err := maze.New(maze.Config{
		HTTPPort:  w.Maze.HTTPPort,
		HTTPSPort: w.Maze.HTTPSPort,
		DataDir:   dataDir,
		Banned: func(ip string) bool {
			_, ok := a.banManager.BannedFor(ip)
			return ok
		},
	}, bait, a.mazeAttack)
	if err != nil {
		a.web.mazeReason = "the maze could not start: " + err.Error()
		log.Printf("Web maze not started: %v", err)
		return false
	}
	// Bound before the redirect exists, so a banned address is never sent to
	// a port nothing answers on.
	if err := srv.Listen(); err != nil {
		a.web.mazeReason = "the maze could not open its ports: " + err.Error()
		log.Printf("Web maze not started: %v", err)
		return false
	}
	mctx, mcancel := context.WithCancel(ctx)
	a.web.wg.Add(1)
	go func() {
		defer a.web.wg.Done()
		defer mcancel()
		err := srv.Serve(mctx)
		// Cancelled by us (a stop, or the redirect failing to go in): not
		// news, and there is no redirect of ours to take down.
		if mctx.Err() != nil {
			return
		}
		// Stopped on its own: drop the redirect rather than leave banned
		// addresses pointed at a dead port.
		log.Printf("Web maze stopped: %v; removing the firewall redirect", err)
		a.web.mazeListening.Store(false)
		if err := a.banManager.DisableMaze(); err != nil {
			log.Printf("Web maze: removing the firewall redirect failed: %v", err)
		}
	}()
	if err := a.banManager.EnableMaze(w.Maze.HTTPPort, w.Maze.HTTPSPort); err != nil {
		a.web.mazeReason = "the firewall redirect could not be added, so banned addresses stay dropped: " + err.Error()
		log.Printf("Web maze off, banned addresses stay dropped: %v", err)
		mcancel()
		return false
	}
	a.web.maze = srv
	a.web.exemptKey = ""
	log.Printf("Web maze: banned addresses on 80/443 now go to ports %d/%d", w.Maze.HTTPPort, w.Maze.HTTPSPort)
	return true
}

// mazeAttack files a maze request under the maze family and counts it with
// the log families' detections.
func (a *Agent) mazeAttack(at *honeypot.Attack) {
	at.AttackType = mazeAttackType
	if g := a.web.liveGuard.Load(); g != nil {
		g.RecordMaze(at.Timestamp)
	}
	a.handleAttack(at)
}

// stopWebLocked stops the guard and maze and waits, so the guard has saved
// its state before anything else touches it.
func (a *Agent) stopWebLocked() {
	if !a.web.started {
		return
	}
	a.web.cancel()
	a.web.wg.Wait()
	a.web.started = false
	a.web.guard = nil
	a.web.liveGuard.Store(nil)
	a.web.maze = nil
	if a.web.baitFile != nil {
		if err := a.web.baitFile.Flush(); err != nil {
			log.Printf("Web maze: saving the bait index failed: %v", err)
		}
	}
}

// stopWeb shuts the tripwire down with the agent. The redirect goes too:
// with nothing listening on the maze ports, banned addresses are dropped as
// before instead of reset.
func (a *Agent) stopWeb() {
	a.web.mu.Lock()
	defer a.web.mu.Unlock()
	a.stopWebLocked()
	if a.web.mazeOn {
		if err := a.banManager.DisableMaze(); err != nil {
			log.Printf("Web maze: removing the firewall redirect failed: %v", err)
		}
		a.web.mazeOn = false
		a.web.mazeListening.Store(false)
	}
}

// mazeSupported is false where the firewall redirect cannot exist, and on
// servers that must never touch their own firewall.
func (a *Agent) mazeSupported() bool {
	return runtime.GOOS == "linux" && a.banManager != nil && !a.noLocalBans()
}

func (a *Agent) mazeUnsupportedReason() string {
	if runtime.GOOS != "linux" {
		return "the maze needs Linux"
	}
	if a.banManager == nil {
		return "banning is not available on this server"
	}
	return "this server never bans or changes its own firewall (honey collector or observe only). The maze works by redirecting banned addresses in the firewall."
}

func (a *Agent) setBait(b baitIndex) {
	a.web.baitMu.Lock()
	a.web.bait = b
	a.web.baitMu.Unlock()
}

// linkBait marks an attack whose credentials or payload carry bait the maze
// handed to some address, tying rotated addresses to one actor.
func (a *Agent) linkBait(attack *honeypot.Attack) {
	a.web.baitMu.RLock()
	b := a.web.bait
	a.web.baitMu.RUnlock()
	if b == nil {
		return
	}
	from, ok := "", false
	if c := attack.Credentials; c != nil && (c.Username != "" || c.Password != "") {
		from, ok = b.Lookup(c.Username, c.Password)
	}
	if !ok && attack.PayloadASCII != "" {
		from, ok = b.LookupText(attack.PayloadASCII)
	}
	if !ok {
		return
	}
	attack.BaitFrom = from
	a.web.baitReused.Add(1)
	log.Printf("Bait from %s reused by %s (port %d, %s)", from, attack.SourceIP, attack.TargetPort, attack.Service)
}

// setWebBanDuration tells a running tripwire that bans now last d.
func (a *Agent) setWebBanDuration(d time.Duration) {
	a.web.mu.Lock()
	defer a.web.mu.Unlock()
	if a.web.guard != nil {
		a.web.guard.SetBanDuration(d)
	}
}
