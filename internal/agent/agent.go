package agent

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tarpit-pro/tarpit-agent/internal/ban"
	"github.com/tarpit-pro/tarpit-agent/internal/cloud"
	"github.com/tarpit-pro/tarpit-agent/internal/config"
	"github.com/tarpit-pro/tarpit-agent/internal/firewall"
	"github.com/tarpit-pro/tarpit-agent/internal/honeypot"
	"github.com/tarpit-pro/tarpit-agent/internal/network"
	"github.com/tarpit-pro/tarpit-agent/internal/service"
	"github.com/tarpit-pro/tarpit-agent/internal/storage"
	"github.com/tarpit-pro/tarpit-agent/internal/testgen"
	"github.com/tarpit-pro/tarpit-agent/internal/token"
	"github.com/tarpit-pro/tarpit-agent/internal/upgrade"
	"github.com/tarpit-pro/tarpit-agent/internal/webguard"
	"github.com/tarpit-pro/tarpit-agent/internal/whitelist"
)

// Agent manages the TarPit.pro agent lifecycle. See the package documentation
// for the order of start-up, the attack pipeline and shutdown.
type Agent struct {
	cfg   *config.Config
	token *token.Token

	honeypot          *honeypot.Honeypot
	cloudClient       *cloud.Client
	payloadDir        string
	payloadQueue      chan string
	streamClient      *cloud.StreamClient
	syncManager       *storage.SyncManager
	banManager        *ban.Manager
	flood             *floodGuard
	banReports        *banReports
	protectedIPs      *ban.ProtectedIPs
	firewallManager   *firewall.Manager
	whitelist         *whitelist.Checker
	receiverWhitelist *whitelist.ReceiverWhitelist
	// localWhitelist holds `tarpit-pro whitelist add` entries, kept apart
	// from the dashboard's list, which replaces a.whitelist wholesale.
	localWhitelist      *whitelist.Checker
	localWhitelistStamp string
	localWhitelistMu    sync.Mutex // serialises the poll and SIGHUP reloads

	// offline is set after `tarpit-pro deactivate`: no credentials, so the
	// agent traps and bans locally and never calls the platform.
	offline     bool
	restartSelf func()

	mu               sync.RWMutex
	agentID          string
	serverID         string
	startTime        time.Time
	lastActivityTime time.Time // Last attack/ban activity - heartbeats skip if recent
	lastFleetBanSync time.Time // Cursor for incremental fleet ban sync
	unsettledBans    []string  // Bans whose real expiry the first full fleet sync decides
	totalBans        int64
	version          string

	// IP info for heartbeats
	internalIP string
	ipv6       string

	// attacks is allocated but not read or written anywhere in this edition;
	// attacks flow through the honeypot's handler callback instead.
	attacks chan *honeypot.Attack

	// firewallRules replaces the platform fetch in tests.
	firewallRules func(ctx context.Context, serverID string) ([]cloud.FirewallRule, error)

	dataDir string
	web     webRuntime
}

// Config holds agent configuration
type Config struct {
	Version   string
	Token     *token.Token
	AppConfig *config.Config
	DataDir   string
	// Offline runs without the platform (after `tarpit-pro deactivate`).
	Offline bool
	// RestartSelf restarts the agent after a self-upgrade where no service
	// manager command does it (the Windows service).
	RestartSelf func()
}

// New creates a new agent instance
func New(cfg Config) (*Agent, error) {
	a := &Agent{
		cfg:     cfg.AppConfig,
		token:   cfg.Token,
		version: cfg.Version,
		attacks: make(chan *honeypot.Attack, 1000),

		offline:     cfg.Offline,
		restartSelf: cfg.RestartSelf,
		dataDir:     cfg.DataDir,
	}
	a.web.kick = make(chan struct{}, 1)

	// Detect IP addresses for heartbeats (non-fatal if it fails). DetectIPs
	// also asks public echo services for the public address, and returns no
	// addresses at all when that lookup fails.
	if ipInfo, err := network.DetectIPs(); err == nil {
		a.internalIP = ipInfo.InternalIP
		a.ipv6 = ipInfo.IPv6
	}

	// Initialize cloud client (uses token.Secret for Bearer auth)
	a.cloudClient = cloud.NewClient(cfg.Token)
	a.payloadDir = honeypot.SpillDir(filepath.Join(config.ConfigDir(), "data"))
	// Bounded so a flood of captures cannot grow memory; a full queue is not
	// an error because the uploader also sweeps the spill directory.
	a.payloadQueue = make(chan string, 256)

	// Initialize firewall manager for dashboard-pushed rules. The guard refuses
	// any rule that would block the platform's infrastructure, the live stream
	// connection or the host's own management ports (SSH, RDP), so a mistaken
	// rule from the dashboard cannot lock the operator or the agent out.
	a.firewallManager = firewall.NewManager()
	a.firewallManager.SetGuard(&firewall.Guard{
		Infrastructure: func() []string {
			if a.protectedIPs == nil {
				return nil
			}
			return a.protectedIPs.Infrastructure()
		},
		ControlFlows:    a.controlFlows,
		ManagementPorts: firewall.DetectManagementPorts,
	})

	// Initialize stream client for all tiers (same code path, tier-based filtering at data level)
	a.streamClient = cloud.NewStreamClient(cfg.Token)
	// Without a persisted nonce cache a restart would forget which commands
	// were already executed, and a captured command could be replayed for the
	// rest of its freshness window.
	a.streamClient.PersistCommandNonces(config.CommandNoncePath())
	// Share failover manager with stream client for coordinated failover
	a.streamClient.SetFailoverManager(a.cloudClient.GetFailoverManager())
	// When primary receiver recovers, close the current WebSocket so the
	// reconnect loop picks up the new (primary) URL instead of staying on fallback.
	a.cloudClient.GetFailoverManager().SetCallbacks(
		func(state cloud.FailoverState, url string) {
			if state == cloud.StateOnPrimary {
				log.Printf("Primary recovered, closing WebSocket to trigger reconnect to %s", url)
				a.streamClient.Close()
			}
		},
		nil,
		nil,
	)
	a.streamClient.SetCallbacks(
		a.onWhitelistUpdate,
		a.onFleetBan,
		a.onConfigUpdate,
	)
	a.streamClient.SetFirewallStatusCallback(a.getFirewallStatus)
	a.streamClient.SetFleetSyncCallback(a.onFleetSync)
	a.streamClient.SetFirewallRuleCallbacks(
		a.onFirewallRuleAdd,
		a.onFirewallRuleModify,
		a.onFirewallRuleRemove,
	)
	a.streamClient.SetFirewallDeduplicateCallback(a.firewallManager.DeduplicateRules)
	a.streamClient.SetUnbanCallback(a.onUnban)
	a.streamClient.SetClearAllBansCallback(a.onClearAllBans)
	a.streamClient.SetPortsUpdateCallback(a.onPortsUpdate)
	a.streamClient.SetRunTestCallback(a.onRunTest)
	a.streamClient.SetReportPortsCallback(a.onReportPorts)
	a.streamClient.SetBannersUpdateCallback(a.onBannersUpdate)
	a.streamClient.SetReportBannersCallback(a.onReportBanners)
	a.streamClient.SetExitCallback(a.onExit)
	a.streamClient.SetUpgradeCallback(a.onUpgrade)
	a.streamClient.SetTokenRotateCallback(a.onTokenRotate)
	// The attack_ack callback needs the sync manager and is wired below.

	// Initialize sync manager (local SQLite + cloud sync)
	syncCfg := storage.DefaultSyncConfig(cfg.DataDir)
	syncCfg.UseWebSocket = true // All tiers use WebSocket

	syncCloud, syncStream := a.cloudClient, a.streamClient
	if a.offline {
		syncCloud, syncStream = nil, nil
	}
	syncMgr, err := storage.NewSyncManager(syncCfg, syncCloud, syncStream)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize storage: %w", err)
	}
	a.syncManager = syncMgr

	// Wire attack delivery ack: the platform confirms storage, the agent marks
	// the rows synced and stops resending them.
	a.streamClient.SetAttackAckCallback(a.syncManager.MarkSynced)

	// Wire reconnect callback: re-fetch config/whitelist/bans after WebSocket reconnect,
	// since pushes sent while the stream was down were lost. Fleet bans are fetched
	// incrementally from the last cursor. The 30s timeout keeps an unreachable API from
	// pinning the goroutine, which would also block later reconnect callbacks.
	a.streamClient.SetReconnectCallback(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		// Without its server ID the agent refuses every signed command (including upgrade
		// and exit), so retry registration whenever the platform is reachable again.
		if !a.hasIdentity() {
			if err := a.register(ctx); err != nil {
				log.Printf("Re-registration after reconnect failed: %v", err)
			}
		}
		a.fetchWhitelist(ctx)
		a.mu.RLock()
		since := a.lastFleetBanSync
		a.mu.RUnlock()
		a.fetchAndApplyFleetBans(ctx, &since)
		a.fetchAndApplyFirewallRules(ctx)
		if a.token.Tier == "pro" {
			a.fetchAndApplyBanners(ctx)
		}
		a.kickWebStatus()
	})

	// Initialize protected IPs (TarPit.pro infrastructure that should never be banned)
	protectedPath := cfg.DataDir + "/protected_ips.json"
	a.protectedIPs = ban.NewProtectedIPs(protectedPath)

	// Fetch protected IPs from API (uses cache on subsequent starts)
	// This MUST happen before creating the ban manager to ensure protection is in place
	if err := a.protectedIPs.LoadOrFetch(context.Background(), cfg.Token.APIURL); err != nil {
		log.Printf("Warning: Failed to fetch protected infrastructure IPs: %v", err)
		// Continue anyway - localhost is always protected by isLoopback check
	}

	// Initialize ban manager with data directory for persistence
	a.banManager = ban.NewManagerWithDataDir(cfg.AppConfig.Ban.Duration, cfg.AppConfig.Ban.Backend, cfg.DataDir)
	a.banManager.SetProtectedIPs(a.protectedIPs)
	// The whitelists must be in place before cached bans are restored below,
	// so a restore never re-blocks an address the operator has since allowed.
	a.whitelist = whitelist.NewChecker()
	a.localWhitelist = whitelist.NewChecker()
	a.loadLocalWhitelist()
	a.banManager.SetAllowlist(a.isWhitelisted)
	a.flood = newFloodGuard()
	a.banReports = newBanReports()

	if a.noLocalBans() {
		a.banManager.SetBansDisabled(true)
	}
	if a.cfg.Observe && !a.cfg.HoneyCollector {
		log.Printf("Observe mode: this server's firewall is never changed; ban decisions are still reported to the fleet")
	}
	if a.cfg.HoneyCollector && a.cfg.Capture.Limit > 0 {
		// A collector exists to keep whole payloads; its operator's cap also
		// sizes what one collector session may capture.
		n := service.SetMaxBytes(a.cfg.Capture.Limit)
		log.Printf("Honey collector: sessions capture up to %s", config.FormatSize(n))
	}
	if a.cfg.HoneyCollector {
		// Bans from before the switch would keep those attackers out of the collector.
		if n, err := a.banManager.ClearAllButFloods(); err != nil {
			log.Printf("Honey collector: failed to clear existing bans: %v", err)
		} else {
			log.Printf("Honey collector mode: banning disabled, %d existing bans cleared", n)
		}
	}

	// Unbans the CLI queued while the agent was down come out of the cache
	// before it is restored to the firewall.
	a.ApplyUnbanRequests()

	// Restore cached bans to firewall (rules are lost on restart).
	// On Windows, netsh commands are very slow (~2-3s each), so restoring
	// thousands of bans would block startup for hours. Run in background.
	// Elsewhere the restore is synchronous so protection is complete before
	// the decoy ports open.
	if runtime.GOOS == "windows" {
		go func() {
			if restored := a.banManager.RestoreBans(); restored > 0 {
				log.Printf("Restored %d bans from cache (background)", restored)
			}
		}()
	} else {
		if restored := a.banManager.RestoreBans(); restored > 0 {
			log.Printf("Restored %d bans from cache", restored)
		}
	}

	if !a.noLocalBans() {
		a.unsettledBans = a.banManager.ExpireUnexpiring()
	}

	// Lift bans made before an address was whitelisted. Background because on
	// Windows each removal is another slow firewall call.
	go func() {
		if n := a.banManager.UnbanMatching(a.localWhitelist.IsWhitelisted); n > 0 {
			log.Printf("Lifted %d bans on whitelisted addresses", n)
		}
	}()

	// Initialize receiver whitelist manager
	a.receiverWhitelist = whitelist.NewReceiverWhitelist(a.whitelist)

	return a, nil
}

// Start connects to the platform (unless deactivated), starts every background
// loop and then serves the decoy ports. It blocks until ctx is cancelled; the
// caller must then call Stop. Only an authentication failure is returned
// early: every other platform problem is logged and the agent runs locally.
func (a *Agent) Start(ctx context.Context) error {
	a.startTime = time.Now()

	// Debug: log token info on startup
	if cloud.DebugEnabled() {
		log.Printf("[DEBUG] Agent starting version=%s", a.version)
		log.Printf("[DEBUG] Token tier=%s", a.token.Tier)
		log.Printf("[DEBUG] Token API=%s", a.token.APIURL)

		hostname, _ := os.Hostname()
		log.Printf("[DEBUG] Host=%s os=%s arch=%s", hostname, runtime.GOOS, runtime.GOARCH)
	}

	// Whitelist receiver and API IPs before anything else.
	// This ensures we never accidentally block our own infrastructure.
	a.receiverWhitelist.WhitelistReceivers(
		a.token.APIURL,
		a.token.ReceiverURL,
		a.token.FallbackURL,
	)

	if a.offline {
		return a.startOffline(ctx)
	}

	// Register with platform (all tiers, needed for cloud sync).
	if err := a.register(ctx); err != nil {
		// If authentication failed (401), exit immediately
		if err == cloud.ErrAuthFailed {
			return fmt.Errorf("authentication failed: your token is invalid or expired. Please run 'tarpit-pro init' with a new registration token")
		}
		log.Printf("Warning: Failed to register with platform: %v", err)
		// Continue anyway for other errors - we have local storage
	}

	go a.ensureIdentity(ctx)

	// Connect WebSocket (all tiers use same code path)
	if err := a.streamClient.Connect(ctx); err != nil {
		// If authentication failed (401), exit immediately
		if err == cloud.ErrAuthFailed {
			return fmt.Errorf("authentication failed: your token is invalid or expired. Please run 'tarpit-pro init' with a new registration token")
		}
		log.Printf("Warning: Failed to connect WebSocket: %v", err)
	} else if err := a.streamClient.SendVersionReport(a.version); err != nil {
		// Report version once on connect (so platform knows after upgrades)
		log.Printf("Warning: failed to send version report: %v", err)
	}
	// Listen also reconnects, so it runs even when the first connect failed (for example a
	// receiver that failed the platform challenge): the agent fails over instead of going quiet.
	go a.streamClient.Listen(ctx)

	// Fetch initial whitelist (all tiers)
	a.fetchWhitelist(ctx)

	// Fetch custom banners (Pro tier only)
	if a.token.Tier == "pro" {
		a.fetchAndApplyBanners(ctx)
	}

	// Fetch and apply fleet bans (all tiers): a full sync on startup, after
	// which the periodic loop fetches only what is new.
	a.fetchAndApplyFleetBans(ctx, nil)

	// Fetch and apply global threat feed (all tiers)
	a.fetchAndApplyThreatFeed(ctx)

	// Fetch and apply firewall rules (all tiers). This is also what restores
	// dashboard rules after a reboot, since firewall rules are not persistent.
	a.fetchAndApplyFirewallRules(ctx)

	// Fetch full list of receivers for failover (all tiers)
	if err := a.cloudClient.FetchReceivers(ctx); err != nil {
		log.Printf("Warning: failed to fetch receivers: %v", err)
	}
	// Start primary recovery loop (auto-retry primary when on secondary/fallback)
	a.cloudClient.StartPrimaryRecoveryLoop(ctx)

	// Start sync manager
	a.syncManager.Start(ctx)

	// Start honeypot
	a.buildHoneypot()
	go uploadPayloads(ctx, a.payloadDir, a.cloudClient, a.payloadQueue)

	// Start heartbeat loop
	go a.heartbeatLoop(ctx)

	// Start periodic threat feed sync (all tiers)
	go a.threatFeedSyncLoop(ctx)

	// Start periodic fleet ban sync (every 5 minutes, catches any bans missed during disconnects).
	go a.fleetBanSyncLoop(ctx)

	// Start periodic receiver whitelist refresh (hourly)
	go a.receiverWhitelistRefreshLoop(ctx)

	go a.localWhitelistLoop(ctx)

	a.startWeb(ctx)

	// Start honeypot listeners. The decoy ports open last, once bans,
	// whitelists and firewall rules are in place.
	return a.honeypot.Start(ctx)
}

// buildHoneypot sets up the listeners for the configured ports; Start opens them.
func (a *Agent) buildHoneypot() {
	ports := a.getPorts()

	if cloud.DebugEnabled() {
		log.Printf("[DEBUG] Opening %d honeypot ports: %v", len(ports), ports)
		log.Printf("[DEBUG] Tarpit enabled=%t delay=%s max_response=%d",
			a.cfg.Tarpit.Enabled, a.cfg.Tarpit.Delay, a.cfg.Tarpit.MaxResponseBytes)
	}

	service.SetHostname(a.cfg.Service.Hostname)

	a.honeypot = honeypot.New(honeypot.Config{
		Ports:         ports,
		TarpitEnabled: a.cfg.Tarpit.Enabled,
		TarpitDelay:   a.cfg.Tarpit.Delay,
		MaxResponse:   a.cfg.Tarpit.MaxResponseBytes,
		Tier:          a.token.Tier,
		PortModes:     a.cfg.Ports.Modes,
		Collector:     newCollector(a.token.Tier, a.payloadDir),

		CaptureIdle:        a.cfg.Capture.IdleTimeout,
		CaptureMaxBytes:    a.cfg.Capture.MaxBytes,
		CaptureBudgetBytes: a.cfg.Capture.BudgetBytes,
		CaptureLimit:       a.cfg.Capture.Limit,
		CaptureSpillDir:    a.payloadDir,
	})

	a.honeypot.SetPacketCollector(newPacketCollector(a.token.Tier, a.payloadDir))

	// Hook into honeypot attacks
	a.honeypot.SetAttackHandler(a.handleAttack)
}

// Stop gracefully shuts down the agent: stop accepting, close the stream,
// write the ban cache, then let storage make a final delivery attempt and close
// its database. Storage goes last so attacks from the final sessions are
// included.
func (a *Agent) Stop() error {
	a.stopWeb()
	if a.honeypot != nil {
		a.honeypot.Stop()
	}

	if a.streamClient != nil {
		a.streamClient.Close()
	}

	// The cache is otherwise saved once a minute; bans and unbans from the
	// last minute would be lost or undone by the restart.
	if a.banManager != nil {
		if err := a.banManager.Flush(); err != nil {
			log.Printf("Failed to save the ban cache: %v", err)
		}
	}

	if a.syncManager != nil {
		return a.syncManager.Close()
	}

	return nil
}

// register registers the agent with the cloud platform and records the
// identity the platform returns. The server and company IDs go to the stream
// client first, because signed commands are checked against them.
func (a *Agent) register(ctx context.Context) error {
	// Use configured hostname if set, otherwise use system hostname
	hostname := a.cfg.Hostname
	if hostname == "" {
		hostname, _ = os.Hostname()
	}

	req := cloud.AgentRegisterRequest{
		Hostname:        hostname,
		OS:              runtime.GOOS,
		Arch:            runtime.GOARCH,
		OSVersion:       getOSVersion(),
		Version:         a.version,
		FirewallBackend: a.banManager.BackendName(),
	}

	resp, err := a.cloudClient.Register(ctx, req)
	if err != nil {
		return err
	}
	agentID := resp.AgentID
	if resp.ServerID != "" {
		if a.streamClient != nil {
			a.streamClient.SetIdentity(resp.ServerID, resp.CompanyID)
		}
	} else {
		log.Printf("Platform did not report this server's ID; state-changing commands will be refused until it does")
	}

	a.mu.Lock()
	a.agentID = agentID
	if resp.ServerID != "" {
		a.serverID = resp.ServerID
	}
	a.mu.Unlock()

	// Set agent ID on clients
	a.cloudClient.SetAgentID(agentID)
	if a.streamClient != nil {
		a.streamClient.SetAgentID(agentID)
	}

	log.Printf("Registered as agent: %s", agentID)
	return nil
}

func (a *Agent) hasIdentity() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.agentID != "" && a.serverID != ""
}

// ensureIdentity retries registration with backoff until the platform has told the agent
// its server ID. A registration can succeed without one (an older API, or a token not yet
// bound to a server), and a reconnect, the other retry trigger, may never come.
func (a *Agent) ensureIdentity(ctx context.Context) {
	delay := 30 * time.Second
	for !a.hasIdentity() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		regCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		err := a.register(regCtx)
		cancel()
		if err != nil {
			log.Printf("Registration retry failed: %v", err)
		}
		if delay < 30*time.Minute {
			delay *= 2
		}
	}
}

// newCollector serves collector-mode ports with the service emulator (a
// "persona" in package service) that the port profile names, or the port's
// default emulator when the profile names none. With no emulator it returns
// nil before touching the connection, so the tarpit path serves it.
func newCollector(tier, spillDir string) honeypot.Collector {
	return func(ctx context.Context, conn net.Conn, port int, persona string) *honeypot.Attack {
		if persona == "" {
			persona = service.DefaultPersona(port)
		}
		remote, ok := conn.RemoteAddr().(*net.TCPAddr)
		if !ok {
			return nil
		}
		start := time.Now()
		s := service.Serve(ctx, persona, conn, port)
		if s == nil {
			return nil
		}
		return s.Attack(remote, start, tier, spillDir)
	}
}

// newPacketCollector serves collector-mode UDP ports with the emulator's
// datagram handler; each source's session becomes one attack like a TCP
// connection's. A port whose emulator has no UDP handler is left to the
// default UDP path.
func newPacketCollector(tier, spillDir string) honeypot.PacketCollector {
	return honeypot.PacketCollector{
		Persona: func(port int, persona string) string {
			if persona == "" {
				persona = service.DefaultUDPPersona(port)
			}
			if !service.ServesUDP(persona) {
				return ""
			}
			return persona
		},
		Serve: func(ctx context.Context, pc net.PacketConn, src *net.UDPAddr, in <-chan []byte, port int, persona string) *honeypot.Attack {
			start := time.Now()
			s := service.ServePacket(ctx, persona, service.NewPacketSession(pc, src, in), port)
			if s == nil {
				return nil
			}
			return s.Attack(&net.TCPAddr{IP: src.IP, Port: src.Port, Zone: src.Zone}, start, tier, spillDir)
		},
	}
}

// handleAttack processes an attack from the honeypot. It runs on the
// listener's goroutine for that session, so many may run at once; everything
// it calls is safe for concurrent use. The order is: whitelist check, durable
// local save (and immediate send), payload upload queueing, then the ban, so a
// failed ban never costs the record.
func (a *Agent) handleAttack(attack *honeypot.Attack) {
	if cloud.DebugEnabled() {
		log.Printf("[DEBUG] Attack received: src=%s:%d -> port=%d service=%s type=%s payload_size=%d duration=%.2fs",
			attack.SourceIP, attack.SourcePort, attack.TargetPort,
			attack.Service, attack.AttackType, attack.PayloadSize, attack.Duration)
	}

	// Record activity time (resets heartbeat timer).
	a.recordActivity()

	// Whitelisted sources leave no trace: no record, no report and no payload
	// files on disk.
	if a.isWhitelisted(attack.SourceIP) {
		if attack.PayloadFile != "" {
			os.Remove(attack.PayloadFile)
		}
		for _, f := range attack.Files {
			if f.Path != "" {
				os.Remove(f.Path)
			}
		}
		if cloud.DebugEnabled() {
			log.Printf("[DEBUG] Attack from %s skipped (whitelisted)", attack.SourceIP)
		}
		return
	}

	a.linkBait(attack)

	// Producers set WasBanned=false only for a source they cannot prove (a
	// datagram that never answered our challenge): record it, ban nothing.
	bannable := attack.WasBanned
	if a.noLocalBans() {
		attack.WasBanned = false
	}

	// A deny rule's ban is checked before the attack is stored, so the
	// record says whether it really banned.
	if attack.DenyRule != "" && bannable && !a.noLocalBans() && a.denyRefusal(attack) != "" {
		bannable, attack.WasBanned = false, false
	}

	// Save and sync to cloud.
	if err := a.syncManager.SaveAttack(attack); err != nil {
		log.Printf("Failed to save attack: %v", err)
	}
	spilled := make([]string, 0, len(attack.Files)+1)
	if attack.PayloadFile != "" {
		spilled = append(spilled, attack.PayloadFile)
	}
	for _, f := range attack.Files {
		if f.Path != "" {
			spilled = append(spilled, f.Path)
		}
	}
	for _, p := range spilled {
		select {
		case a.payloadQueue <- p:
		default: // the periodic sweep picks it up
		}
	}

	if !bannable {
		return
	}

	if attack.DenyRule != "" {
		a.denyBan(attack)
		return
	}

	// A web family at the local level bans here for a fixed day and tells
	// nobody: probation before the operator lets it ban fleet-wide.
	if strings.HasPrefix(attack.AttackType, webguard.LocalPrefix) {
		if a.noLocalBans() {
			return
		}
		reason := ban.LocalWebReasonPrefix + " - " + strings.TrimPrefix(attack.AttackType, webguard.LocalPrefix)
		if err := a.banManager.BanWithDuration(attack.SourceIP, webguard.LocalBanFor, reason); err != nil {
			log.Printf("Failed to ban %s locally: %v", attack.SourceIP, err)
		} else {
			atomic.AddInt64(&a.totalBans, 1)
		}
		return
	}

	// Build reason with port and service info
	banReason := fmt.Sprintf("TarPit.pro honeypot - %d", attack.TargetPort)
	if attack.Service != "" {
		banReason = fmt.Sprintf("TarPit.pro honeypot - %d - %s", attack.TargetPort, attack.Service)
	}

	// A collector keeps its own firewall open so attackers come back with
	// their full kit, blocking locally only sources that flood it. The rest of
	// the fleet still bans them: one report per ban period, because an
	// attacker the collector never blocks would otherwise be reported again on
	// every session.
	if a.cfg.HoneyCollector {
		if why, first := a.flood.observe(attack, time.Now()); why != "" {
			if err := a.banManager.BanFlood(attack.SourceIP, floodBanFor, ban.FloodReason+": "+why); err != nil {
				log.Printf("Collector flood ban %s: %v", attack.SourceIP, err)
			} else if first {
				log.Printf("Collector flood: banned %s for %s (%s)", attack.SourceIP, floodBanFor, why)
			}
		}
		if a.banReports.due(attack.SourceIP, time.Now(), reportEvery(a.banManager.Duration())) {
			a.syncManager.ReportBan(attack.SourceIP, banReason, a.banManager.Duration().String(), attack.TargetPort, attack.Service)
		}
		return
	}

	// Observe servers leave their own firewall alone but still report, so
	// fleet propagation bans the attacker on the customer's other servers.
	if a.cfg.Observe {
		a.syncManager.ReportBan(attack.SourceIP, banReason, a.banManager.Duration().String(), attack.TargetPort, attack.Service)
		return
	}

	// Ban the attacker and report it for fleet propagation. A ban the firewall
	// rejected is not reported. Whitelisted sources never get here; a protected
	// infrastructure address makes the manager return nil without banning, so it
	// is counted and reported like a real ban.
	if err := a.banManager.Ban(attack.SourceIP, banReason); err != nil {
		log.Printf("Failed to ban %s: %v", attack.SourceIP, err)
	} else {
		atomic.AddInt64(&a.totalBans, 1)

		// Report ban to platform for fleet propagation (all tiers)
		a.syncManager.ReportBan(attack.SourceIP, banReason, a.banManager.Duration().String(), attack.TargetPort, attack.Service)
	}
}

// noLocalBans is true when this server must never change its own firewall
// for a ban (a collector's flood bans aside).
func (a *Agent) noLocalBans() bool {
	return a.cfg.HoneyCollector || a.cfg.Observe
}

// recordActivity updates the last activity timestamp
// This is called when attacks are processed or bans are applied,
// allowing the heartbeat loop to skip sending when the agent is active.
func (a *Agent) recordActivity() {
	a.mu.Lock()
	a.lastActivityTime = time.Now()
	a.mu.Unlock()
}

// heartbeatLoop sends periodic heartbeats to the platform.
// Heartbeats are sent every 30 seconds of idleness. Handled attacks reset the
// heartbeat timer, so active agents don't send unnecessary heartbeats: the attack
// traffic itself shows the platform the agent is alive.
func (a *Agent) heartbeatLoop(ctx context.Context) {
	// Send immediate heartbeat on startup so the platform knows about us right away
	a.sendHeartbeat(ctx)

	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			// Only send heartbeat if no recent activity
			a.mu.RLock()
			lastActivity := a.lastActivityTime
			a.mu.RUnlock()

			// If last activity was within 30 seconds, skip this heartbeat
			if time.Since(lastActivity) < 30*time.Second {
				if cloud.DebugEnabled() {
					log.Printf("[DEBUG] Heartbeat skipped: recent activity %s ago", time.Since(lastActivity).Round(time.Second))
				}
				continue
			}

			a.sendHeartbeat(ctx)
		}
	}
}

// sendHeartbeat sends a heartbeat to the platform, over the stream when it is
// up. The HTTP fallback reports the tier the platform holds for this server, so
// a tier change is persisted here as well as through config_update.
func (a *Agent) sendHeartbeat(ctx context.Context) {
	// All tiers send heartbeats to receive tier updates and config changes
	uptime := int64(time.Since(a.startTime).Seconds())
	stats := a.honeypot.Stats()
	bansActive := a.banManager.BannedCount()
	bansTotal := atomic.LoadInt64(&a.totalBans)
	portsNo := len(a.honeypot.ActivePortList())

	// Try WebSocket first (ports_no for mismatch detection, full ports on-demand via report_ports)
	if a.streamClient != nil && a.streamClient.IsConnected() {
		if err := a.streamClient.SendHeartbeat(uptime, stats.TotalAttacks, bansActive, bansTotal, portsNo, a.internalIP, a.ipv6); err != nil {
			log.Printf("WebSocket heartbeat failed: %v", err)
		}
		return
	}

	// Skip the HTTP heartbeat on a fallback receiver or offline: the stream's
	// reconnect loop is already probing, and extra requests would only add load
	// to receivers that are standing in for a failed one.
	if fm := a.cloudClient.GetFailoverManager(); fm != nil {
		state := fm.GetState()
		if state == cloud.StateOnFallback || state == cloud.StateOffline {
			// Don't spam HTTP heartbeats when we're in failover - wait for WebSocket reconnect
			return
		}
	}

	// Fall back to HTTP (ports_no for mismatch detection, full ports on-demand via report_ports)
	req := cloud.HeartbeatRequest{
		AgentID:      a.agentID,
		Uptime:       uptime,
		TotalAttacks: stats.TotalAttacks,
		BansActive:   bansActive,
		BansTotal:    bansTotal,
		PortsNo:      portsNo,
		InternalIP:   a.internalIP,
		IPv6:         a.ipv6,
	}

	resp, err := a.cloudClient.Heartbeat(ctx, req)
	if err != nil {
		log.Printf("HTTP heartbeat failed: %v", err)
		return
	}

	// Handle force relogin (tier changed on server side)
	if resp != nil && resp.ForceRelogin {
		log.Printf("Server requested config reload (tier may have changed)")
		if err := a.register(ctx); err != nil {
			log.Printf("Failed to re-register after force relogin: %v", err)
		}
	}

	// Update tier if changed
	if resp != nil && resp.Tier != "" && resp.Tier != a.currentTier() {
		log.Printf("Tier changed: %s -> %s", a.currentTier(), resp.Tier)
		a.setTier(resp.Tier)
	}
}

// fetchWhitelist fetches the dashboard whitelist from the platform and replaces
// the in-memory copy. On failure the previous list stays in force.
func (a *Agent) fetchWhitelist(ctx context.Context) {
	entries, err := a.cloudClient.GetWhitelist(ctx)
	if err != nil {
		log.Printf("Failed to fetch whitelist: %v", err)
		return
	}

	whitelistEntries := make([]whitelist.Entry, len(entries))
	for i, entry := range entries {
		whitelistEntries[i] = whitelist.Entry{
			IPNetwork:   entry.IPNetwork,
			Description: entry.Description,
		}
	}
	a.whitelist.Update(whitelistEntries)

	log.Printf("Loaded %d whitelist entries", len(entries))
}

// onWhitelistUpdate handles whitelist updates from WebSocket
func (a *Agent) onWhitelistUpdate(entries []cloud.WhitelistEntry) {
	whitelistEntries := make([]whitelist.Entry, len(entries))
	for i, entry := range entries {
		whitelistEntries[i] = whitelist.Entry{
			IPNetwork:   entry.IPNetwork,
			Description: entry.Description,
		}
	}
	a.whitelist.Update(whitelistEntries)
	log.Printf("Updated whitelist with %d entries", len(entries))
}

// onFleetBan handles fleet ban propagation from WebSocket. It runs only after
// the command's signature was verified. The ban manager still refuses
// protected and whitelisted addresses, so the fleet cannot ban what this
// server's operator allowed.
func (a *Agent) onFleetBan(ban cloud.FleetBanMessage) {
	if a.noLocalBans() {
		return
	}
	// Default to "ban" action if not specified (simplified message format)
	action := ban.Action
	if action == "" {
		action = "ban"
	}

	switch action {
	case "ban":
		duration := a.banManager.Duration()
		if ban.Duration != "" {
			// Agents without a configured duration used to report "0s".
			if d, err := time.ParseDuration(ban.Duration); err == nil && d > 0 {
				duration = d
			}
		}

		reason := "Fleet ban"
		if err := a.banManager.BanWithDuration(ban.IP, duration, reason); err != nil {
			log.Printf("Failed to apply fleet ban for %s: %v", ban.IP, err)
		} else {
			log.Printf("Applied fleet ban for %s", ban.IP)
			atomic.AddInt64(&a.totalBans, 1)
		}

	case "unban":
		if err := a.banManager.Unban(ban.IP); err != nil {
			log.Printf("Failed to apply fleet unban for %s: %v", ban.IP, err)
		} else {
			log.Printf("Applied fleet unban for %s", ban.IP)
		}
	}
}

// onConfigUpdate handles signed config updates from WebSocket. Each recognised
// key is applied to the running honeypot and written to the configuration file,
// so the change survives a restart even though the platform does not resend it.
func (a *Agent) onConfigUpdate(cfg map[string]interface{}) {
	log.Printf("Received config update: %v", cfg)

	// Handle tier update
	if tier, ok := cfg["tier"].(string); ok && tier != "" && tier != a.currentTier() {
		log.Printf("Tier changed: %s -> %s", a.currentTier(), tier)
		a.setTier(tier)
	}

	if web, ok := cfg["web"]; ok {
		a.onWebConfigUpdate(web)
	}

	if d, ok := remoteBanDuration(cfg); ok && d != a.banManager.Duration() {
		log.Printf("Ban duration updated: %v", d)
		a.cfg.Ban.Duration = d
		a.banManager.SetDuration(d)
		a.setWebBanDuration(d)
		if err := config.Save(a.cfg); err != nil {
			log.Printf("Failed to save config with new ban duration: %v", err)
		}
	}

	// Handle tarpit delay update (seconds as float64 from JSON)
	if delayVal, ok := cfg["tarpit_delay_seconds"]; ok {
		var delaySec float64
		switch v := delayVal.(type) {
		case float64:
			delaySec = v
		case int:
			delaySec = float64(v)
		}
		delay := time.Duration(delaySec * float64(time.Second))
		log.Printf("Tarpit delay updated: %v", delay)
		a.cfg.Tarpit.Delay = delay
		a.cfg.Tarpit.Enabled = delay > 0
		if err := config.Save(a.cfg); err != nil {
			log.Printf("Failed to save config with new tarpit delay: %v", err)
		}
		if a.honeypot != nil {
			a.honeypot.SetTarpitDelay(delay)
		}
	}

	// Persisted so a restarted agent keeps the raised cap; the platform only
	// pushes it again when the agent next comes online.
	if n, ok := remoteCaptureMaxBytes(cfg); ok {
		if a.cfg.Capture.Limit > 0 {
			log.Printf("Capture cap from platform: %d bytes (not used: capture.limit %s set on this server)", n, config.FormatSize(a.cfg.Capture.Limit))
		} else {
			log.Printf("Capture cap updated: %d bytes", n)
		}
		a.cfg.Capture.MaxBytes = n
		if err := config.Save(a.cfg); err != nil {
			log.Printf("Failed to save config with new capture cap: %v", err)
		}
		if a.honeypot != nil {
			a.honeypot.SetCaptureMaxBytes(n)
		}
	}
}

// remoteBanDuration reads ban_duration_seconds from a config_update, ignoring
// anything that is not a whole number of seconds up to a permanent ban.
func remoteBanDuration(cfg map[string]interface{}) (time.Duration, bool) {
	v, ok := cfg["ban_duration_seconds"].(float64)
	if !ok || v <= 0 || v != math.Trunc(v) || v > ban.DurationPermanent.Seconds() {
		return 0, false
	}
	return time.Duration(v) * time.Second, true
}

// remoteCaptureMaxBytes reads capture_max_bytes from a config_update. Anything
// that is not a positive whole number is ignored rather than reset to the
// default, so a malformed push cannot silently change capture.
func remoteCaptureMaxBytes(cfg map[string]interface{}) (int, bool) {
	v, ok := cfg["capture_max_bytes"].(float64)
	if !ok || v <= 0 || v != math.Trunc(v) || v > math.MaxInt32 {
		return 0, false
	}
	return honeypot.ClampCaptureMaxBytes(int(v)), true
}

// onFleetSync handles fleet sync messages when this server is added to a fleet.
// Fleet whitelist entries are added to the dashboard list, not substituted for
// it, so joining a fleet cannot remove an existing allowance.
func (a *Agent) onFleetSync(sync cloud.FleetSyncMessage) {
	if a.noLocalBans() {
		sync.Bans = nil // the whitelist still applies
	}
	log.Printf("Syncing fleet settings for fleet: %s", sync.FleetName)

	// Apply fleet bans
	bansApplied := 0
	for _, b := range sync.Bans {
		// Skip if already banned
		if a.banManager.IsBanned(b.IP) {
			continue
		}

		// Determine duration
		duration := a.banManager.Duration()
		if b.Permanent {
			duration = ban.DurationPermanent
		} else if !b.ExpiresAt.IsZero() {
			if duration = time.Until(b.ExpiresAt); duration <= 0 {
				continue
			}
		}

		// Use b.Reason directly - it's already formatted from the database
		reason := b.Reason
		if reason == "" {
			reason = "Fleet sync"
		}

		if err := a.banManager.BanWithDuration(b.IP, duration, reason); err != nil {
			log.Printf("Failed to apply fleet sync ban for %s: %v", b.IP, err)
		} else {
			bansApplied++
			atomic.AddInt64(&a.totalBans, 1)
		}
	}

	// Apply whitelist entries
	whitelistEntries := make([]whitelist.Entry, len(sync.Whitelist))
	for i, entry := range sync.Whitelist {
		whitelistEntries[i] = whitelist.Entry{
			IPNetwork:   entry.IPNetwork,
			Description: entry.Description,
		}
	}
	whitelistAdded := a.whitelist.AddEntries(whitelistEntries)

	log.Printf("Fleet sync complete: %d bans applied, %d whitelist entries added", bansApplied, whitelistAdded)

	// Fleet membership changes which rules apply to this server. Run off the
	// stream's read loop: netsh in particular takes seconds per rule.
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		a.reconcileFirewall(ctx, false)
	}()
}

// onFirewallRuleAdd handles adding a firewall rule from the dashboard
func (a *Agent) onFirewallRuleAdd(msg cloud.FirewallRuleMessage) error {
	return a.applyFirewallPush(msg)
}

// onFirewallRuleModify handles modifying a firewall rule from the dashboard
func (a *Agent) onFirewallRuleModify(msg cloud.FirewallRuleMessage) error {
	return a.applyFirewallPush(msg)
}

func (a *Agent) applyFirewallPush(msg cloud.FirewallRuleMessage) error {
	if msg.IsRemoval() {
		return a.firewallManager.RemoveRule(msg.EffectiveID())
	}
	source := msg.Source
	if source == "" {
		source = "manual"
	}
	rule := &firewall.Rule{
		ID:            msg.EffectiveID(),
		Action:        msg.Action,
		Protocol:      msg.Protocol,
		SourceIP:      msg.SourceIP,
		DestinationIP: msg.DestinationIP,
		RemotePort:    msg.RemotePort,
		LocalPort:     msg.LocalPort,
		Comment:       msg.Comment,
		Source:        source,
	}
	return a.firewallManager.Apply(rule, msg.IsEnabled()).Err()
}

// onFirewallRuleRemove handles removing a firewall rule from the dashboard
func (a *Agent) onFirewallRuleRemove(ruleID string) error {
	return a.firewallManager.RemoveRule(ruleID)
}

// controlFlows describes the live stream connection for the firewall guard.
func (a *Agent) controlFlows() []firewall.Flow {
	if a.streamClient == nil {
		return nil
	}
	local, remote, ok := a.streamClient.ControlAddrs()
	if !ok {
		return nil
	}
	lt, lok := local.(*net.TCPAddr)
	rt, rok := remote.(*net.TCPAddr)
	if !lok || !rok {
		return nil
	}
	return []firewall.Flow{{Protocol: "tcp", Local: lt.IP, LocalPort: lt.Port, Remote: rt.IP, RemotePort: rt.Port}}
}

// onUnban handles unban requests from the dashboard
func (a *Agent) onUnban(ip string) error {
	return a.banManager.Unban(ip)
}

// onClearAllBans handles clear all bans requests from the dashboard
func (a *Agent) onClearAllBans() (int, error) {
	return a.banManager.ClearAll()
}

// onPortsUpdate handles port profile updates from the dashboard
func (a *Agent) onPortsUpdate(ports []int, modes map[int]config.PortMode) {
	log.Printf("Received port profile update: %d ports", len(ports))
	if modes == nil {
		modes = a.cfg.Ports.Modes
	}
	if a.honeypot != nil {
		a.honeypot.UpdatePorts(ports, modes)
	}

	// Save to config so CLI commands reflect the change
	a.cfg.Ports.Profile = "custom"
	a.cfg.Ports.Custom = ports
	a.cfg.Ports.Exclude = nil // Clear excludes when using custom ports
	a.cfg.Ports.Modes = modes
	if err := config.Save(a.cfg); err != nil {
		log.Printf("Failed to save port config: %v", err)
	}
}

// onReportPorts returns current port status for dashboard display
func (a *Agent) onReportPorts() ([]int, map[int]string) {
	if a.honeypot == nil {
		return nil, nil
	}
	return a.honeypot.ActivePortList(), a.honeypot.FailedPortList()
}

// onBannersUpdate handles banner updates from the dashboard
func (a *Agent) onBannersUpdate(banners []cloud.BannerEntry) {
	log.Printf("Received banner update: %d custom banners", len(banners))

	// Convert cloud.BannerEntry to honeypot.CustomBanner
	customBanners := make([]honeypot.CustomBanner, len(banners))
	for i, b := range banners {
		customBanners[i] = honeypot.CustomBanner{
			Port:        b.Port,
			ServiceName: b.ServiceName,
			BannerText:  b.BannerText,
		}
	}

	honeypot.SetCustomBanners(customBanners)
	log.Printf("Applied %d custom banners", len(customBanners))
}

// fetchAndApplyBanners fetches custom banners from the platform and applies them
func (a *Agent) fetchAndApplyBanners(ctx context.Context) {
	banners, err := a.cloudClient.GetBanners(ctx)
	if err != nil {
		log.Printf("Failed to fetch custom banners: %v", err)
		return
	}

	if len(banners) == 0 {
		return
	}

	// Convert cloud.CustomBanner to honeypot.CustomBanner
	customBanners := make([]honeypot.CustomBanner, len(banners))
	for i, b := range banners {
		customBanners[i] = honeypot.CustomBanner{
			Port:        b.Port,
			ServiceName: b.ServiceName,
			BannerText:  b.BannerText,
		}
	}

	honeypot.SetCustomBanners(customBanners)
	log.Printf("Loaded %d custom banners from platform", len(customBanners))
}

// onReportBanners returns the current custom banners loaded on this agent
func (a *Agent) onReportBanners() []cloud.BannerEntry {
	// Get banners from honeypot's banner manager
	banners := honeypot.GetCustomBanners()

	// Convert honeypot.CustomBanner to cloud.BannerEntry
	entries := make([]cloud.BannerEntry, len(banners))
	for i, b := range banners {
		entries[i] = cloud.BannerEntry{
			Port:        b.Port,
			ServiceName: b.ServiceName,
			BannerText:  b.BannerText,
		}
	}

	return entries
}

// onRunTest handles test attack generation requests from the dashboard (Pro tier only).
// Synthetic attacks go straight to the stream and are never stored or banned, so a
// test using real attacker addresses cannot change this host's firewall.
func (a *Agent) onRunTest(req cloud.RunTestRequest) {
	log.Printf("Running test: %d attacks over %d seconds with %d IPs", req.Count, req.DurationSecs, len(req.IPs))

	// Convert cloud.RunTestRequest to testgen.TestRequest
	testReq := testgen.TestRequest{
		IPs:          req.IPs,
		Count:        req.Count,
		DurationSecs: req.DurationSecs,
	}

	// Generate and send test attacks via WebSocket
	testgen.Run(testReq, func(attack *honeypot.Attack) {
		// Send directly via stream client (bypasses local storage and banning)
		if a.streamClient != nil {
			if err := a.streamClient.SendAttack(attack); err != nil {
				log.Printf("Failed to send test attack: %v", err)
			}
		}
	})

	log.Printf("Test complete: sent %d test attacks", req.Count)
}

// getPorts returns the ports to listen on
func (a *Agent) getPorts() []int {
	// Custom profile uses custom ports directly
	if a.cfg.Ports.Profile == "custom" {
		return a.cfg.Ports.Custom
	}

	// Standard profiles: get profile ports, add custom, remove excluded
	ports := config.GetPortsForProfile(a.cfg.Ports.Profile)

	// Add custom ports
	for _, p := range a.cfg.Ports.Custom {
		ports = append(ports, p)
	}

	// Remove excluded ports
	excludeMap := make(map[int]bool)
	for _, p := range a.cfg.Ports.Exclude {
		excludeMap[p] = true
	}

	filtered := make([]int, 0, len(ports))
	for _, p := range ports {
		if !excludeMap[p] {
			filtered = append(filtered, p)
		}
	}

	return filtered
}

// Stats returns agent statistics
func (a *Agent) Stats() AgentStats {
	hpStats := a.honeypot.Stats()
	syncStats := a.syncManager.Stats()

	return AgentStats{
		StartTime:      a.startTime,
		Uptime:         time.Since(a.startTime),
		TotalAttacks:   hpStats.TotalAttacks,
		TotalBans:      atomic.LoadInt64(&a.totalBans),
		ActivePorts:    hpStats.ActivePorts,
		ConnectionsNow: hpStats.ConnectionsNow,
		SyncStats:      syncStats,
	}
}

// AgentStats contains agent statistics
type AgentStats struct {
	StartTime      time.Time
	Uptime         time.Duration
	TotalAttacks   int64
	TotalBans      int64
	ActivePorts    int
	ConnectionsNow int64
	SyncStats      storage.SyncStats
}

// fetchAndApplyFleetBans fetches fleet bans from platform and applies them locally.
// When since is non-nil, only fetches bans created after that time (incremental sync).
// A timed ban is applied for the time it has left, not a fresh full period, so
// every server in the fleet lifts it at about the same moment.
func (a *Agent) fetchAndApplyFleetBans(ctx context.Context, since *time.Time) {
	if a.noLocalBans() {
		return
	}
	if since != nil && since.IsZero() {
		since = nil // nothing synced yet, so this is still the full sync
	}
	bans, err := a.cloudClient.GetFleetBans(ctx, since)
	if err != nil {
		log.Printf("Failed to fetch fleet bans: %v", err)
		return
	}

	if len(bans) == 0 {
		return
	}

	if since == nil {
		a.settleBans(bans)
	}

	applied := 0
	var latestCreatedAt time.Time
	for _, b := range bans {
		// Track latest created_at for next incremental sync
		if b.CreatedAt.After(latestCreatedAt) {
			latestCreatedAt = b.CreatedAt
		}

		// Skip if already banned
		if a.banManager.IsBanned(b.IP) {
			continue
		}

		// Determine duration
		duration := a.banManager.Duration()
		if b.Permanent {
			duration = ban.DurationPermanent
		} else if !b.ExpiresAt.IsZero() {
			remaining := time.Until(b.ExpiresAt)
			if remaining > 0 {
				duration = remaining
			} else {
				continue // Already expired
			}
		}

		reason := "fleet_ban"
		if b.Reason != "" {
			reason = "fleet_ban:" + b.Reason
		}

		if err := a.banManager.BanWithDuration(b.IP, duration, reason); err != nil {
			log.Printf("Failed to apply fleet ban for %s: %v", b.IP, err)
		} else {
			applied++
			atomic.AddInt64(&a.totalBans, 1)
		}
	}

	// Update sync cursor for next incremental fetch
	if !latestCreatedAt.IsZero() {
		a.mu.Lock()
		a.lastFleetBanSync = latestCreatedAt
		a.mu.Unlock()
	}

	if applied > 0 {
		log.Printf("Applied %d fleet bans (incremental=%v)", applied, since != nil)
	}
}

// settleBans gives the bans older agents left without an expiry the one the
// fleet database holds, and lifts those that already ran out there.
func (a *Agent) settleBans(bans []cloud.FleetBan) {
	a.mu.Lock()
	unsettled := a.unsettledBans
	a.unsettledBans = nil
	a.mu.Unlock()
	if len(unsettled) == 0 {
		return
	}
	remaining := make(map[string]time.Duration, len(bans))
	for _, b := range bans {
		switch {
		case b.Permanent:
			remaining[b.IP] = ban.DurationPermanent
		case !b.ExpiresAt.IsZero():
			remaining[b.IP] = time.Until(b.ExpiresAt)
		}
	}
	kept, lifted := a.banManager.SettleUnexpiring(unsettled, remaining)
	log.Printf("Bans without an expiry: %d now follow the fleet's, %d had run out and were lifted", kept, lifted)
}

// fleetBanSyncLoop periodically syncs fleet bans to catch any missed during WebSocket disconnects.
func (a *Agent) fleetBanSyncLoop(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			syncCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			a.mu.RLock()
			since := a.lastFleetBanSync
			a.mu.RUnlock()
			a.fetchAndApplyFleetBans(syncCtx, &since)
			// Catches removals and disables missed while the stream was down
			// and re-sends outcomes the platform never received.
			a.reconcileFirewall(syncCtx, false)
			cancel()
		}
	}
}

// fetchAndApplyFirewallRules reconciles the firewall to the platform's full
// rule set and reports every rule's outcome. It runs at startup, which is
// also what restores the rules after a reboot, and on every reconnect.
func (a *Agent) fetchAndApplyFirewallRules(ctx context.Context) {
	a.reconcileFirewall(ctx, true)
}

// reconcileFirewall applies the platform's desired set: rules it lists as
// enabled are applied, disabled ones and ones it no longer lists are
// removed. Only rules this agent created are ever touched. reportAll sends
// every outcome; otherwise only outcomes the platform has not yet seen.
func (a *Agent) reconcileFirewall(ctx context.Context, reportAll bool) {
	a.mu.RLock()
	serverID := a.serverID
	a.mu.RUnlock()

	// Read before fetching: a push that lands while the fetch is in flight is
	// newer than the fetched set and must not be undone by it.
	seq := a.firewallManager.Seq()
	fetch := a.firewallRules
	if fetch == nil {
		fetch = a.cloudClient.GetFirewallRules
	}
	rules, err := fetch(ctx, serverID)
	if err != nil {
		log.Printf("Failed to fetch firewall rules: %v", err)
		return
	}

	desired := make([]firewall.Desired, 0, len(rules))
	for _, r := range rules {
		rule := &firewall.Rule{
			ID:       r.EffectiveID(),
			Action:   r.Action,
			Protocol: r.Protocol,
			Comment:  derefString(r.Comment),
			Source:   "manual",
		}
		if r.SourceIP != nil {
			rule.SourceIP = *r.SourceIP
		}
		if r.DestinationIP != nil {
			rule.DestinationIP = *r.DestinationIP
		}
		if r.RemotePort != nil {
			rule.RemotePort = *r.RemotePort
		}
		if r.LocalPort != nil {
			rule.LocalPort = *r.LocalPort
		}
		desired = append(desired, firewall.Desired{Rule: rule, Enabled: r.IsEnabled()})
	}

	// Without the server ID the platform only returns fleet-wide rules, so
	// removing everything else would strip this server's own rules.
	results, err := a.firewallManager.Reconcile(desired, serverID != "", seq)
	if err != nil {
		log.Printf("Firewall reconcile: %v", err)
	}

	applied, removed, failed := 0, 0, 0
	for _, res := range results {
		switch res.Status {
		case firewall.StatusApplied:
			applied++
		case firewall.StatusRemoved:
			removed++
		default:
			failed++
			log.Printf("Firewall rule %s not applied: %s", res.RuleID, res.Reason)
		}
		if !reportAll && !res.Changed {
			continue
		}
		ack := cloud.NewFirewallRuleAck(res.RuleID, res.Status, res.Reason, res.Refused, "reconcile")
		if a.streamClient != nil && a.streamClient.SendFirewallRuleAck(ack) {
			a.firewallManager.MarkReported(res)
		}
	}
	if applied+removed+failed > 0 {
		log.Printf("Firewall reconciled: %d applied, %d removed, %d failed", applied, removed, failed)
	}

	// Clean up any duplicate rules left from previous syncs
	if n, err := a.firewallManager.DeduplicateRules(); err == nil && n > 0 {
		log.Printf("Removed %d duplicate firewall rules", n)
	}
}

// derefString safely dereferences a string pointer
func derefString(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// fetchAndApplyThreatFeed fetches global threat feed and applies bans locally
func (a *Agent) fetchAndApplyThreatFeed(ctx context.Context) {
	if a.noLocalBans() {
		return
	}
	entries, err := a.cloudClient.GetThreatFeed(ctx, time.Time{})
	if err != nil {
		log.Printf("Failed to fetch threat feed: %v", err)
		return
	}

	if len(entries) == 0 {
		return
	}

	applied := 0
	duration := ban.DurationThreatFeed

	for _, e := range entries {
		// Only ban high-confidence, high-score threats. The feed is shared by
		// every customer, so its bar is set high enough that a false positive
		// is unlikely to block someone's legitimate traffic.
		if e.Confidence < 0.7 || e.ThreatScore < 50 {
			continue
		}

		// Skip if already banned
		if a.banManager.IsBanned(e.IP) {
			continue
		}

		reason := fmt.Sprintf("threat_feed:score=%.1f,conf=%.0f%%", e.ThreatScore, e.Confidence*100)
		if e.IsBotnet {
			reason += ",botnet"
		}
		if e.IsScanner {
			reason += ",scanner"
		}

		if err := a.banManager.BanWithDuration(e.IP, duration, reason); err != nil {
			log.Printf("Failed to apply threat feed ban for %s: %v", e.IP, err)
		} else {
			applied++
			atomic.AddInt64(&a.totalBans, 1)
		}
	}

	if applied > 0 {
		log.Printf("Applied %d threat feed bans", applied)
	}
}

// threatFeedSyncLoop refreshes threat feed bans every 6 hours. The feed changes
// slowly and its bans last much longer than that, so a tighter loop would add
// load without adding protection.
func (a *Agent) threatFeedSyncLoop(ctx context.Context) {
	// Sync every 6 hours
	ticker := time.NewTicker(6 * time.Hour)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.fetchAndApplyThreatFeed(ctx)
		}
	}
}

// receiverWhitelistRefreshLoop periodically re-resolves receiver hostnames
// to handle IP address changes (e.g., DNS updates, failover)
func (a *Agent) receiverWhitelistRefreshLoop(ctx context.Context) {
	// Refresh every hour to catch IP changes
	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.receiverWhitelist.RefreshReceivers()
		}
	}
}

// getFirewallStatus returns the current firewall status for the dashboard.
// Bans are read from the firewall backend when possible, rather than from the
// agent's cache, so bans changed with the CLI or by hand are reported as they
// really are.
func (a *Agent) getFirewallStatus(requestID string) map[string]interface{} {
	now := time.Now().UTC()
	status := map[string]interface{}{
		"request_id": requestID,
		"timestamp":  now.Format(time.RFC3339),
	}

	// Add backend type (required by frontend)
	status["backend"] = a.banManager.BackendName()

	// Get banned IPs from backend (authoritative) with cache info where available.
	// This ensures we return accurate data even if bans were changed via CLI.
	bannedEntries, err := a.banManager.ListBannedFromBackendWithInfo()
	if err != nil {
		// Fallback to cache-only if backend query fails
		bannedEntries = a.banManager.ListBannedWithInfo()
	}
	bannedObjects := make([]map[string]interface{}, 0, len(bannedEntries))
	for _, entry := range bannedEntries {
		reason := entry.Reason
		if reason == "" {
			reason = "TarPit.pro honeypot"
		}
		bannedObjects = append(bannedObjects, map[string]interface{}{
			"ip":         entry.IP,
			"reason":     reason,
			"banned_at":  entry.BannedAt.Format(time.RFC3339),
			"expires_at": entry.ExpiresAt.Format(time.RFC3339),
		})
	}
	status["banned_count"] = len(bannedEntries)
	status["banned_ips"] = bannedObjects

	// Add managed firewall rules from dashboard
	managedRules := a.firewallManager.GetRules()
	rulesArray := make([]map[string]interface{}, 0, len(managedRules))
	for _, r := range managedRules {
		source := r.Source
		if source == "" {
			source = "manual" // Default for rules without explicit source
		}
		rulesArray = append(rulesArray, map[string]interface{}{
			"id":             r.ID,
			"action":         r.Action,
			"protocol":       r.Protocol,
			"source_ip":      r.SourceIP,
			"destination_ip": r.DestinationIP,
			"remote_port":    r.RemotePort,
			"local_port":     r.LocalPort,
			"comment":        r.Comment,
			"source":         source,
		})
	}
	status["rules"] = rulesArray

	status["chains"] = a.banManager.Chains()

	// Add active ports
	status["active_ports"] = a.honeypot.ActivePortList()

	// Add uptime
	status["uptime_seconds"] = int64(time.Since(a.startTime).Seconds())

	// Add total bans
	status["total_bans"] = atomic.LoadInt64(&a.totalBans)

	// Add OS info
	status["os"] = runtime.GOOS
	status["arch"] = runtime.GOARCH
	status["os_version"] = getOSVersion()

	// Add internal IPs
	status["internal_ips"] = getInternalIPs()

	return status
}

// getOSVersion returns the full OS version string (e.g., "Darwin 24.6.0" or "Ubuntu 22.04.3 LTS").
// It is sent at registration and in the firewall status, so the dashboard can show what
// each server runs.
func getOSVersion() string {
	switch runtime.GOOS {
	case "linux":
		// Try /etc/os-release first for distro info
		if data, err := os.ReadFile("/etc/os-release"); err == nil {
			lines := strings.Split(string(data), "\n")
			var prettyName string
			for _, line := range lines {
				if strings.HasPrefix(line, "PRETTY_NAME=") {
					prettyName = strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), "\"")
					break
				}
			}
			if prettyName != "" {
				// Get kernel version
				if out, err := exec.Command("uname", "-r").Output(); err == nil {
					return prettyName + " (" + strings.TrimSpace(string(out)) + ")"
				}
				return prettyName
			}
		}
		// Fallback to uname -a
		if out, err := exec.Command("uname", "-a").Output(); err == nil {
			return strings.TrimSpace(string(out))
		}

	case "darwin":
		// Get macOS version
		var version bytes.Buffer
		if out, err := exec.Command("sw_vers", "-productName").Output(); err == nil {
			version.WriteString(strings.TrimSpace(string(out)))
		}
		if out, err := exec.Command("sw_vers", "-productVersion").Output(); err == nil {
			if version.Len() > 0 {
				version.WriteString(" ")
			}
			version.WriteString(strings.TrimSpace(string(out)))
		}
		// Add Darwin kernel version
		if out, err := exec.Command("uname", "-r").Output(); err == nil {
			if version.Len() > 0 {
				version.WriteString(" (Darwin ")
				version.WriteString(strings.TrimSpace(string(out)))
				version.WriteString(")")
			}
		}
		if version.Len() > 0 {
			return version.String()
		}
		// Fallback to uname -a
		if out, err := exec.Command("uname", "-a").Output(); err == nil {
			return strings.TrimSpace(string(out))
		}

	case "windows":
		// Get Windows version
		if out, err := exec.Command("cmd", "/c", "ver").Output(); err == nil {
			return strings.TrimSpace(string(out))
		}
	}

	// Ultimate fallback
	return runtime.GOOS + "/" + runtime.GOARCH
}

// getInternalIPs returns all non-loopback internal IP addresses
func getInternalIPs() []string {
	var ips []string
	ifaces, err := net.Interfaces()
	if err != nil {
		return ips
	}

	for _, iface := range ifaces {
		// Skip loopback and down interfaces
		if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
			continue
		}

		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}

		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}

			// Skip loopback and link-local addresses
			if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
				continue
			}

			// Only include IPv4 for now
			if ip.To4() != nil {
				ips = append(ips, ip.String())
			}
		}
	}

	return ips
}

// onTokenRotate stores a secret the platform re-issued and switches every client to it.
// The file is replaced atomically before the platform is told, because the platform
// revokes the old secret as soon as it hears back.
func (a *Agent) onTokenRotate(secret string) error {
	if err := config.SaveSecret(secret); err != nil {
		return err
	}
	a.token.SetSecret(secret)
	return nil
}

// onUpgrade handles a signed upgrade command from the platform. The target is
// whatever version https://api.tarpit.pro reports as latest; PerformUpgrade
// downloads it from https://releases.tarpit.pro and installs it only if its
// signature chains to the embedded CA and binds a newer version. The result is
// always the official release build, whatever binary was running before.
func (a *Agent) onUpgrade() {
	log.Println("Upgrade command received from platform, checking for updates...")

	latestVersion, err := upgrade.GetLatestVersion()
	if err != nil {
		log.Printf("Upgrade failed: could not get latest version: %v", err)
		return
	}

	if upgrade.IsUpToDate(a.version, latestVersion) {
		log.Printf("Agent is already up to date (version %s)", a.version)
		return
	}

	log.Printf("Upgrading agent from %s to %s...", a.version, latestVersion)

	if err := upgrade.PerformUpgrade(latestVersion, a.version, false); err != nil {
		log.Printf("Upgrade failed: %v", err)
		return
	}

	log.Printf("Upgrade to %s successful, restarting service...", latestVersion)

	// Report new version to platform immediately (before restart, in case restart fails)
	if a.streamClient != nil && a.streamClient.IsConnected() {
		if err := a.streamClient.SendVersionReport(latestVersion); err != nil {
			log.Printf("Warning: failed to send version report: %v", err)
		}
	}

	// Restart via OS service manager. The new binary is already in place, so
	// whatever the service manager starts next is the upgraded agent.
	switch runtime.GOOS {
	case "linux":
		cmd := exec.Command("systemctl", "restart", "tarpit-pro")
		if err := cmd.Start(); err != nil {
			log.Printf("Failed to restart service via systemctl: %v", err)
		}
	case "darwin":
		plist := "/Library/LaunchDaemons/pro.tarpit.agent.plist"
		unload := exec.Command("launchctl", "unload", plist)
		unload.Run()
		load := exec.Command("launchctl", "load", plist)
		if err := load.Start(); err != nil {
			log.Printf("Failed to restart service via launchctl: %v", err)
		}
	default:
		if a.restartSelf != nil {
			a.restartSelf()
			return
		}
		log.Printf("Auto-restart not supported on %s, please restart manually", runtime.GOOS)
	}
}

// onExit handles a signed exit command from the platform (server deleted or
// unlinked). It ends the process directly, without Stop, so the ban cache is
// not written and storage is not flushed.
func (a *Agent) onExit(reason string) {
	log.Printf("Exit command received from platform: %s", reason)
	log.Println("Server has been deleted or unlinked. Shutting down agent...")

	// Close WebSocket connection
	if a.streamClient != nil {
		a.streamClient.Close()
	}

	// Give the command response, written just before this handler ran, a
	// moment to leave the socket buffer.
	time.Sleep(500 * time.Millisecond)

	// Exit the process
	os.Exit(0)
}
