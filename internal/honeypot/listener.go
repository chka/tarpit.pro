package honeypot

import (
	"context"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/tarpit-pro/tarpit-agent/internal/config"
)

// AttackHandler is called for each captured attack, from a single goroutine
// and in emission order. It must not retain the record's payload past its
// return without copying, because the capture budget is released then.
type AttackHandler func(*Attack)

const (
	// A single source holding more sockets than this is flooding, not scanning;
	// without a per-source cap one IP can exhaust connSem and blind every port.
	maxConnsPerIP = 8
	// Bounds how long one connection can hold a slot, independent of
	// maxBytes*delay (which is hours at the default tarpit settings), so every
	// connection is recorded and banned within this window.
	maxConnDuration = 2 * time.Minute
	// A client that connects and never reads would block the banner write
	// once its receive window is full; the banner is small, so this only
	// bites on a deliberately stalled peer.
	bannerWriteTimeout = 10 * time.Second
)

// Honeypot manages all port listeners. Locks: mu guards config, the listener
// maps, failedPorts and the UDP state; statsMu guards stats; perIPMu guards
// the per-source counters. No code path holds two of them at once, so there
// is no lock order to respect.
type Honeypot struct {
	config        Config
	listeners     map[int]net.Listener // Primary listener per port (for ActivePortList)
	allListeners  []net.Listener       // All listeners (IPv4 + IPv6)
	failedPorts   map[int]string       // Ports that failed to bind (port → error reason)
	mu            sync.RWMutex
	stats         Stats
	statsMu       sync.RWMutex // Protects all stats field access
	attacks       chan *Attack
	wg            sync.WaitGroup
	attackHandler AttackHandler
	stopped       sync.Once
	connSem       chan struct{} // Limits concurrent connections

	perIPMu    sync.Mutex
	perIP      map[string]int
	floodingIP map[string]bool // already reported for exceeding maxConnsPerIP

	captureBudget *captureBudget

	attractorPorts map[int]bool // reserved ports, guarded by mu; see attractor_ports.go
	packets        PacketCollector
	udpConns       map[int][]net.PacketConn // guarded by mu
}

// New creates a Honeypot with defaults filled in for any capture setting left
// at zero. It binds nothing; call Start.
func New(cfg Config) *Honeypot {
	if cfg.CaptureIdle <= 0 {
		cfg.CaptureIdle = DefaultCaptureIdle
	}
	cfg.CaptureMaxBytes = ClampCaptureMaxBytes(cfg.CaptureMaxBytes)
	if cfg.CaptureBudgetBytes <= 0 {
		cfg.CaptureBudgetBytes = DefaultCaptureBudgetBytes
	}
	return &Honeypot{
		config:       cfg,
		listeners:    make(map[int]net.Listener),
		allListeners: make([]net.Listener, 0),
		failedPorts:  make(map[int]string),
		stats: Stats{
			StartTime:   time.Now(),
			ActivePorts: len(cfg.Ports),
		},
		attacks:    make(chan *Attack, 1000),
		connSem:    make(chan struct{}, 1000), // Max 1000 concurrent connections
		perIP:      make(map[string]int),
		floodingIP: make(map[string]bool),
		udpConns:   make(map[int][]net.PacketConn),

		captureBudget: &captureBudget{limit: cfg.CaptureBudgetBytes},
	}
}

// Start begins listening on all configured ports and blocks until ctx is
// cancelled. Individual bind failures are recorded and skipped, because a
// honeypot on most of its ports is far more useful than one that refuses to
// start over a single conflict; only a total failure is an error.
func (h *Honeypot) Start(ctx context.Context) error {
	h.statsMu.Lock()
	h.stats.StartTime = time.Now()
	h.statsMu.Unlock()

	// Start attack handler goroutine
	go h.handleAttacks(ctx)

	// Start listener for each port
	var startedPorts int
	h.mu.RLock()
	profilePorts := h.profilePortsLocked(h.config.Ports)
	h.mu.RUnlock()
	for _, port := range profilePorts {
		if err := h.startListener(ctx, port); err != nil {
			fmt.Printf("Warning: Failed to listen on port %d: %v\n", port, err)
			h.mu.Lock()
			h.failedPorts[port] = err.Error()
			h.mu.Unlock()
			continue
		}
		startedPorts++
	}

	if startedPorts == 0 {
		return fmt.Errorf("failed to start any listeners")
	}

	fmt.Printf("Listening on %d ports\n", startedPorts)
	h.statsMu.Lock()
	h.stats.ActivePorts = startedPorts
	h.statsMu.Unlock()

	// Wait for context cancellation
	<-ctx.Done()

	// Stop all listeners
	h.Stop()

	return nil
}

// Stop closes all listeners, waits for the accept and UDP read loops to exit
// and closes the attack channel. It is idempotent.
//
// Connection handler goroutines are not part of h.wg, so a handler still
// running when Stop returns can call emitAttack after the channel is closed.
// Start cancels ctx before calling Stop, which makes those handlers return
// quickly, but the window is not closed by construction.
func (h *Honeypot) Stop() {
	h.stopped.Do(func() {
		h.mu.Lock()
		// Close all listeners (both IPv4 and IPv6)
		for _, listener := range h.allListeners {
			listener.Close()
		}
		h.allListeners = nil
		for port := range h.listeners {
			delete(h.listeners, port)
		}
		for port, pcs := range h.udpConns {
			for _, pc := range pcs {
				pc.Close()
			}
			delete(h.udpConns, port)
		}
		h.mu.Unlock()

		// Wait for all handlers to complete
		h.wg.Wait()
		close(h.attacks)
	})
}

// startListener binds port on IPv4 and IPv6 as two separate sockets.
//
// Go opens a "tcp6" wildcard listener with IPV6_V6ONLY set, so the [::] socket
// accepts only native IPv6 and does not collide with the 0.0.0.0 socket. Two
// sockets rather than one dual-stack socket mean each family succeeds or
// fails on its own: a host with IPv6 disabled, or a real service already on
// one family, still gets a decoy on the other. The same holds on Linux,
// macOS and Windows. When both fail the IPv4 error is returned, because that
// is the family operators check first.
//
// The port's UDP side, if its mode calls for one, is opened at the end.
func (h *Honeypot) startListener(ctx context.Context, port int) error {
	var listeners []net.Listener

	// Try IPv4
	addr4 := fmt.Sprintf("0.0.0.0:%d", port)
	listener4, err4 := net.Listen("tcp4", addr4)
	if err4 == nil {
		listeners = append(listeners, listener4)
	}

	// Try IPv6
	addr6 := fmt.Sprintf("[::]:%d", port)
	listener6, err6 := net.Listen("tcp6", addr6)
	if err6 == nil {
		listeners = append(listeners, listener6)
	}

	// If neither worked, return error
	if len(listeners) == 0 {
		if err4 != nil {
			return err4
		}
		return err6
	}

	h.mu.Lock()
	h.listeners[port] = listeners[0] // Primary listener for ActivePortList
	h.allListeners = append(h.allListeners, listeners...)
	h.mu.Unlock()

	// Start accepting connections on all listeners
	for _, listener := range listeners {
		h.wg.Add(1)
		go func(l net.Listener) {
			defer h.wg.Done()
			h.acceptConnections(ctx, l, port)
		}(listener)
	}

	h.syncUDP(ctx, port)
	return nil
}

// acceptConnections accepts on one listener until it is closed or ctx ends.
//
// Admission order is deliberate. The per-source check runs before the global
// semaphore so a flooding source is recorded even when the honeypot is full,
// and so its excess sockets never take a global slot. A rejected connection is
// closed at once instead of queued: queuing would let a flood hold slots that
// the next real decoy hit needs.
func (h *Honeypot) acceptConnections(ctx context.Context, listener net.Listener, port int) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		// Accept has no context parameter, so a one-second deadline turns the
		// blocking call into a poll that notices cancellation promptly.
		if tcpListener, ok := listener.(*net.TCPListener); ok {
			tcpListener.SetDeadline(time.Now().Add(1 * time.Second))
		}

		conn, err := listener.Accept()
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				continue
			}
			// Listener closed by Stop or stopListenerForPort.
			return
		}

		remoteAddr, ok := conn.RemoteAddr().(*net.TCPAddr)
		if !ok {
			conn.Close()
			continue
		}
		ip := sourceKey(remoteAddr.IP)

		admitted, firstExcess := h.acquireIP(ip)
		if !admitted {
			conn.Close()
			if firstExcess {
				// Recorded at connect time so the ban does not wait for the
				// flooder's existing tarpitted sockets to finish.
				h.emitAttack(BuildAttackRecord(remoteAddr, port, "", time.Now(), nil, h.config.Tier))
			}
			continue
		}

		// Limit concurrent connections; drop if at capacity.
		select {
		case h.connSem <- struct{}{}:
		default:
			h.releaseIP(ip)
			conn.Close()
			continue
		}

		h.statsMu.Lock()
		h.stats.ConnectionsNow++
		h.statsMu.Unlock()

		go func() {
			defer func() {
				<-h.connSem
				h.releaseIP(ip)
				h.statsMu.Lock()
				h.stats.ConnectionsNow--
				h.statsMu.Unlock()
			}()
			h.handleConnection(ctx, conn, port)
		}()
	}
}

// paidSpillDir only lets paid tiers write large captures: free tiers keep no
// payload at all, so a file would never be uploaded.
func paidSpillDir(c Config) string {
	if c.Tier == "starter" || c.Tier == "pro" {
		return c.CaptureSpillDir
	}
	return ""
}

// handleConnection serves one admitted TCP connection and emits its record.
//
// Collector-mode ports go to the protocol emulator first. If it declines (it
// returns nil without touching conn), the default path runs: banner, capture,
// optional tarpit. On the default path every connection is bounded by
// maxConnDuration whatever the tarpit settings, so the attacker is recorded
// and banned within two minutes of connecting. Emulator sessions are bounded
// by the limits in internal/service.
func (h *Honeypot) handleConnection(ctx context.Context, conn net.Conn, port int) {
	defer conn.Close()

	h.mu.RLock()
	mode := h.config.PortModes[port]
	collector := h.config.Collector
	h.mu.RUnlock()
	if mode.Mode == "collector" && collector != nil {
		if attack := collector(ctx, conn, port, mode.Persona); attack != nil {
			h.emitAttack(attack)
			return
		}
	}

	startTime := time.Now()
	remoteAddr := conn.RemoteAddr().(*net.TCPAddr)
	hardDeadline := startTime.Add(maxConnDuration)

	conn.SetWriteDeadline(time.Now().Add(bannerWriteTimeout))
	bannerSent := sendBanner(conn, port)

	// Snapshot the tarpit and capture settings under the lock; they can
	// change at runtime and this connection must see one consistent set.
	h.mu.RLock()
	tarpitEnabled := h.config.TarpitEnabled
	tarpitDelay := h.config.TarpitDelay
	p := captureParams{
		idle:              h.config.CaptureIdle,
		maxBytes:          h.config.CaptureMaxBytes,
		limit:             h.config.CaptureLimit,
		spillDir:          paidSpillDir(h.config),
		spillName:         fmt.Sprintf("%s-%d", remoteAddr.IP, port),
		firstByteDeadline: startTime.Add(silentClientWait),
		holdDeadline:      hardDeadline,
		budget:            h.captureBudget,
	}
	h.mu.RUnlock()
	// An operator limit replaces the platform cap for memory too, but memory
	// and the platform never get more than MaxCaptureMaxBytes; the spill file
	// carries the rest.
	if p.limit > 0 {
		p.maxBytes = int(min(p.limit, MaxCaptureMaxBytes))
	}

	// Under the tarpit a silent client is held for the whole hold window
	// instead of silentClientWait: a scanner waiting for a banner that never
	// comes is exactly the client the tarpit is meant to stall.
	if tarpitEnabled && tarpitDelay > 0 {
		hold := startTime.Add(tarpitHoldBytes * tarpitDelay * 2)
		if hardDeadline.Before(hold) {
			hold = hardDeadline
		}
		p.tarpitDelay = tarpitDelay
		p.firstByteDeadline = hold
		p.holdDeadline = hold
	}

	got := collectPayload(ctx, conn, p)
	attack := BuildAttackRecord(remoteAddr, port, bannerSent, startTime, got.payload, h.config.Tier)
	if got.spillPath != "" {
		// Named by attack ID so the uploader, and a retry after a restart, know
		// which attack the file belongs to.
		named := filepath.Join(filepath.Dir(got.spillPath), attack.ID+".bin")
		if err := os.Rename(got.spillPath, named); err != nil {
			log.Printf("Payload file %s: %v", got.spillPath, err)
			os.Remove(got.spillPath)
		} else {
			attack.PayloadTotal, attack.PayloadFile = got.total, named
		}
	}
	if attack.PayloadSize > 0 {
		// The hex and ASCII copies stay in memory until the handler has stored
		// the attack, so the reservation is held until then, not just until close.
		attack.release = got.release
	} else {
		got.release()
	}
	h.emitAttack(attack)
}

// emitAttack queues a record for the handler without blocking. Blocking here
// would stall connection goroutines, and with them their connSem slots,
// behind a slow handler (a full disk, a slow firewall call). Dropping a
// record under that pressure loses one report; blocking would stall the
// whole honeypot.
func (h *Honeypot) emitAttack(attack *Attack) {
	select {
	case h.attacks <- attack:
		h.statsMu.Lock()
		h.stats.TotalAttacks++
		h.statsMu.Unlock()
	default:
		// Channel full: drop the record and return its capture budget.
		attack.releaseCapture()
	}
}

// acquireIP reserves a per-source connection slot. firstExcess is true only for
// the first rejected connection of a flood, so one record is emitted per flood
// rather than one per dropped socket.
func (h *Honeypot) acquireIP(ip string) (admitted, firstExcess bool) {
	h.perIPMu.Lock()
	defer h.perIPMu.Unlock()
	if h.perIP[ip] >= maxConnsPerIP {
		if h.floodingIP[ip] {
			return false, false
		}
		h.floodingIP[ip] = true
		return false, true
	}
	h.perIP[ip]++
	return true, false
}

// sourceKey groups IPv6 sources by /64, since a single host usually controls a
// whole /64 and could otherwise rotate addresses to dodge maxConnsPerIP.
// IPv4 and IPv4-mapped IPv6 addresses (To4 != nil) are keyed by the plain
// address, so the same host is counted once whichever socket it reached.
func sourceKey(ip net.IP) string {
	if ip.To4() == nil {
		return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
	}
	return ip.String()
}

// releaseIP returns a slot taken by acquireIP. When the source's last socket
// closes its flood flag is cleared too, so a later flood is reported again.
func (h *Honeypot) releaseIP(ip string) {
	h.perIPMu.Lock()
	defer h.perIPMu.Unlock()
	h.perIP[ip]--
	if h.perIP[ip] <= 0 {
		delete(h.perIP, ip)
		delete(h.floodingIP, ip)
	}
}

// SetTarpitDelay updates the tarpit delay at runtime. A zero delay disables
// the tarpit. Connections in progress keep the settings they started with,
// because handleConnection copies them under h.mu.
func (h *Honeypot) SetTarpitDelay(delay time.Duration) {
	h.mu.Lock()
	h.config.TarpitDelay = delay
	h.config.TarpitEnabled = delay > 0
	h.mu.Unlock()
}

// SetCaptureMaxBytes changes the per-connection payload cap at runtime. The
// value is clamped like the configured one; connections already reading keep
// the cap they started with.
func (h *Honeypot) SetCaptureMaxBytes(n int) {
	h.mu.Lock()
	h.config.CaptureMaxBytes = ClampCaptureMaxBytes(n)
	h.mu.Unlock()
}

// sendBanner writes the port banner to the connection and returns what was
// sent, or "" when the port has no banner or the write failed. Protocols where
// the client speaks first (HTTP, TLS, most binary database protocols) get no
// banner, because an unsolicited greeting would mark the port as fake.
func sendBanner(conn net.Conn, port int) string {
	banner := GetBanner(port)
	if banner != "" {
		if _, err := conn.Write([]byte(banner)); err == nil {
			return banner
		}
	}
	return ""
}

// BuildAttackRecord creates an Attack from connection data and optional payload
// analysis, keeping payload fields only on the tiers that pay for them.
//
// WasBanned is true because a TCP source has completed a handshake and so
// owns its address. Callers that cannot say that (datagram sources) clear it
// and set SourceUnverified. The UDP path converts its *net.UDPAddr into a
// *net.TCPAddr only to reuse this function; the transport is not recorded.
func BuildAttackRecord(remoteAddr *net.TCPAddr, port int, bannerSent string, startTime time.Time, payload []byte, tier string) *Attack {
	attack := &Attack{
		ID:         uuid.New().String(),
		Timestamp:  startTime,
		SourceIP:   remoteAddr.IP.String(),
		SourcePort: remoteAddr.Port,
		TargetPort: port,
		Service:    GetServiceName(port),
		BannerSent: bannerSent,
		Duration:   time.Since(startTime).Seconds(),
		WasBanned:  true,
	}

	if (tier == "starter" || tier == "pro") && len(payload) > 0 {
		attack.PayloadHex = hex.EncodeToString(payload)
		attack.PayloadASCII = sanitizeASCII(payload)
		attack.PayloadSize = len(payload)
		attack.AttackType = DetectAttackType(payload, port)
		attack.Credentials = ExtractCredentials(payload, port)
		attack.Commands = ExtractCommands(payload)
		attack.Exploits = DetectExploits(payload)
	}

	if tier == "pro" && len(payload) > 0 {
		attack.CVEMatches = DetectCVE(payload)
	}

	return attack
}

// SetAttackHandler sets the callback that receives every attack record. It
// may be called before or after Start; records consumed while no handler is
// set are logged to stdout and otherwise discarded.
func (h *Honeypot) SetAttackHandler(handler AttackHandler) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.attackHandler = handler
}

// handleAttacks is the single consumer of the attack channel. One consumer
// keeps the handler's side effects (storage, sync, firewall) serialised, so
// the agent does not have to make them safe for concurrent calls.
func (h *Honeypot) handleAttacks(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case attack, ok := <-h.attacks:
			if !ok {
				return
			}

			fmt.Printf("[%s] Attack from %s on port %d (%s)\n",
				attack.Timestamp.Format("15:04:05"),
				attack.SourceIP,
				attack.TargetPort,
				attack.Service,
			)

			h.mu.RLock()
			handler := h.attackHandler
			h.mu.RUnlock()

			if handler != nil {
				handler(attack)
			}
			attack.releaseCapture()
		}
	}
}

// Stats returns current honeypot statistics
func (h *Honeypot) Stats() Stats {
	h.statsMu.RLock()
	defer h.statsMu.RUnlock()
	return Stats{
		StartTime:      h.stats.StartTime,
		TotalAttacks:   h.stats.TotalAttacks,
		BannedIPs:      h.stats.BannedIPs,
		ActivePorts:    h.stats.ActivePorts,
		ConnectionsNow: h.stats.ConnectionsNow,
	}
}

// ActivePortList returns the list of ports currently being listened on (sorted numerically)
func (h *Honeypot) ActivePortList() []int {
	h.mu.RLock()
	defer h.mu.RUnlock()

	ports := make([]int, 0, len(h.listeners))
	for port := range h.listeners {
		ports = append(ports, port)
	}
	sort.Ints(ports)
	return ports
}

// FailedPortList returns ports that failed to bind with their error reasons
func (h *Honeypot) FailedPortList() map[int]string {
	h.mu.RLock()
	defer h.mu.RUnlock()

	// Return a copy to avoid race conditions
	result := make(map[int]string, len(h.failedPorts))
	for port, reason := range h.failedPorts {
		result[port] = reason
	}
	return result
}

// UpdatePorts applies a new port profile pushed from the platform or the CLI.
// It stops listeners for removed ports, starts listeners for new ports and
// retries ports that previously failed to bind. Ports that keep listening are
// left alone, so their established connections are not dropped; only their
// UDP side is re-evaluated in case the mode or persona changed.
//
// New listeners use context.Background() because the caller's context is
// short-lived. They stop when Stop closes them, not on cancellation.
func (h *Honeypot) UpdatePorts(newPorts []int, modes map[int]config.PortMode) {
	h.mu.Lock()
	h.config.PortModes = modes
	h.config.Ports = newPorts
	newPorts = h.profilePortsLocked(newPorts)

	// Create sets for comparison
	currentPorts := make(map[int]bool)
	for port := range h.listeners {
		currentPorts[port] = true
	}

	newPortSet := make(map[int]bool)
	for _, port := range newPorts {
		newPortSet[port] = true
	}

	// Find ports to stop (in current but not in new)
	portsToStop := []int{}
	for port := range currentPorts {
		if !newPortSet[port] {
			portsToStop = append(portsToStop, port)
		}
	}

	// Find ports to start (in new but not in current). A port that failed
	// before is retried, because the conflicting service may have gone.
	portsToStart := []int{}
	for port := range newPortSet {
		if !currentPorts[port] {
			delete(h.failedPorts, port)
			portsToStart = append(portsToStart, port)
		}
	}

	// Clean up failed ports that are no longer requested
	for port := range h.failedPorts {
		if !newPortSet[port] {
			delete(h.failedPorts, port)
		}
	}

	h.mu.Unlock()

	// Stop removed ports
	for _, port := range portsToStop {
		h.stopListenerForPort(port)
	}

	ctx := context.Background()
	for _, port := range portsToStart {
		if err := h.startListener(ctx, port); err != nil {
			fmt.Printf("Warning: Failed to listen on port %d: %v\n", port, err)
			h.mu.Lock()
			h.failedPorts[port] = err.Error()
			h.mu.Unlock()
		}
	}

	// A kept port may have changed mode or persona, which decides whether it
	// also listens for datagrams.
	for port := range newPortSet {
		if currentPorts[port] {
			h.syncUDP(ctx, port)
		}
	}

	h.mu.RLock()
	portCount := len(h.listeners)
	h.mu.RUnlock()
	h.statsMu.Lock()
	h.stats.ActivePorts = portCount
	h.statsMu.Unlock()

	fmt.Printf("Ports updated: stopped %d, started %d, now listening on %d ports\n",
		len(portsToStop), len(portsToStart), len(h.listeners))
}

// stopListenerForPort closes every socket on port: the primary listener, any
// second-family listener and the UDP side. The accept loops exit when their
// listener is closed. Connections already accepted run to completion.
func (h *Honeypot) stopListenerForPort(port int) {
	h.mu.Lock()
	defer h.mu.Unlock()

	listener, ok := h.listeners[port]
	if !ok {
		return
	}

	// Close the primary listener
	listener.Close()
	delete(h.listeners, port)

	// The other family's listener is only in allListeners, so rebuild that
	// slice without this port, closing what is dropped. Closing the primary
	// twice is harmless; the second Close returns an error that is ignored.
	newAllListeners := make([]net.Listener, 0)
	for _, l := range h.allListeners {
		addr := l.Addr().String()
		isTargetPort := false
		if tcpAddr, ok := l.Addr().(*net.TCPAddr); ok {
			if tcpAddr.Port == port {
				isTargetPort = true
				l.Close()
			}
		}
		if !isTargetPort {
			newAllListeners = append(newAllListeners, l)
		} else {
			_ = addr // suppress unused warning
		}
	}
	h.allListeners = newAllListeners
	h.stopUDPLocked(port)
}

// sanitizeASCII renders a payload for display: printable ASCII and line
// breaks pass through, everything else becomes '.', as in a hex dump's text
// column. This strips ESC and other control bytes, so terminal escape
// sequences in attacker data cannot act on a terminal that prints the field.
func sanitizeASCII(data []byte) string {
	var sb strings.Builder
	for _, b := range data {
		if b >= 32 && b < 127 {
			sb.WriteByte(b)
		} else if b == '\n' || b == '\r' || b == '\t' {
			sb.WriteByte(b)
		} else {
			sb.WriteByte('.')
		}
	}
	return sb.String()
}

const (
	// maxUDPSources bounds the live per-source sessions on one UDP socket. A
	// source costs nothing to forge, so this, not the source count, is what
	// keeps a spoofed flood from taking memory.
	maxUDPSources = 256
	// udpQueue is how many datagrams wait for a busy session; more are
	// dropped as a congested network would.
	udpQueue = 16
	// maxUDPSourceBytes bounds what one source can hand its session.
	maxUDPSourceBytes = 256 << 10
	// maxDatagram covers the largest possible UDP payload, so ReadFrom never
	// truncates a datagram.
	maxDatagram = 65535
)

// PacketCollector serves collector-mode ports over UDP. The honeypot owns the
// sockets and splits datagrams by source; each source becomes one session
// that ends as one Attack through the same emit path as a TCP connection.
type PacketCollector struct {
	// Persona names the persona that answers datagrams on port given the
	// profile's choice ("" for the port's default), or "" when none does.
	Persona func(port int, persona string) string
	// Serve runs one source's session. in carries that source's datagrams
	// and is never closed; replies go only to src through pc.
	Serve func(ctx context.Context, pc net.PacketConn, src *net.UDPAddr, in <-chan []byte, port int, persona string) *Attack
}

// SetPacketCollector enables UDP on collector ports whose persona speaks it.
// It must be called before Start, because startListener decides whether to
// open the UDP side when the port is first bound.
func (h *Honeypot) SetPacketCollector(pc PacketCollector) {
	h.mu.Lock()
	h.packets = pc
	h.mu.Unlock()
}

// udpPersona is the persona that should answer datagrams on port now, or "".
// Reserved ports and non-collector ports never get UDP: the tarpit has no
// meaning without a connection to hold.
func (h *Honeypot) udpPersona(port int) string {
	h.mu.RLock()
	mode := h.config.PortModes[port]
	pk := h.packets
	attractor := h.attractorPorts[port]
	h.mu.RUnlock()
	if attractor || mode.Mode != "collector" || pk.Persona == nil || pk.Serve == nil {
		return ""
	}
	return pk.Persona(port, mode.Persona)
}

// syncUDP opens or closes the port's UDP side to match its current persona.
// The bind happens outside h.mu; startUDPListener rechecks for a concurrent
// open before storing its sockets.
func (h *Honeypot) syncUDP(ctx context.Context, port int) {
	want := h.udpPersona(port) != ""
	h.mu.Lock()
	_, have := h.udpConns[port]
	if !want && have {
		h.stopUDPLocked(port)
	}
	h.mu.Unlock()
	if want && !have {
		if err := h.startUDPListener(ctx, port); err != nil {
			log.Printf("Warning: Failed to listen on UDP port %d: %v", port, err)
		}
	}
}

// stopUDPLocked closes the port's UDP sockets; servePackets exits on the
// resulting read error. Caller holds h.mu.
func (h *Honeypot) stopUDPLocked(port int) {
	for _, pc := range h.udpConns[port] {
		pc.Close()
	}
	delete(h.udpConns, port)
}

// startUDPListener binds the port on UDP for IPv4 and IPv6, like
// startListener and for the same reasons. If another goroutine opened the
// port while this one was binding, the new sockets are closed and the
// existing ones kept.
func (h *Honeypot) startUDPListener(ctx context.Context, port int) error {
	var pcs []net.PacketConn
	pc4, err4 := net.ListenPacket("udp4", fmt.Sprintf("0.0.0.0:%d", port))
	if err4 == nil {
		pcs = append(pcs, pc4)
	}
	pc6, err6 := net.ListenPacket("udp6", fmt.Sprintf("[::]:%d", port))
	if err6 == nil {
		pcs = append(pcs, pc6)
	}
	if len(pcs) == 0 {
		if err4 != nil {
			return err4
		}
		return err6
	}
	h.mu.Lock()
	if _, dup := h.udpConns[port]; dup {
		h.mu.Unlock()
		for _, pc := range pcs {
			pc.Close()
		}
		return nil
	}
	h.udpConns[port] = pcs
	h.mu.Unlock()
	for _, pc := range pcs {
		h.wg.Add(1)
		go func(pc net.PacketConn) {
			defer h.wg.Done()
			h.servePackets(ctx, pc, port)
		}(pc)
	}
	return nil
}

// udpSource is the read loop's handle on one live session. bytes counts what
// has been queued to it so far, for maxUDPSourceBytes.
type udpSource struct {
	in    chan []byte
	bytes int
}

// servePackets reads the socket and hands each datagram to its source's
// session, starting one for a new source within the same per-source and
// global caps as TCP connections.
//
// Sessions are keyed by address and port, as a UDP "connection" is, while
// admission is keyed by sourceKey, so one host on many source ports shares
// one maxConnsPerIP allowance. Datagrams are copied before queuing because
// buf is reused on the next read. A datagram that would exceed the source's
// byte allowance, or that finds the session's queue full, is dropped, as a
// congested network would drop it; UDP clients must already cope with that.
func (h *Honeypot) servePackets(ctx context.Context, pc net.PacketConn, port int) {
	defer pc.Close()
	var mu sync.Mutex
	sources := make(map[string]*udpSource)
	buf := make([]byte, maxDatagram)
	for {
		if ctx.Err() != nil {
			return
		}
		pc.SetReadDeadline(time.Now().Add(time.Second))
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return
		}
		src, ok := addr.(*net.UDPAddr)
		if !ok || n == 0 {
			continue
		}
		key := src.String()

		mu.Lock()
		u := sources[key]
		if u == nil {
			u = h.startUDPSource(ctx, pc, src, port, len(sources), func() {
				mu.Lock()
				delete(sources, key)
				mu.Unlock()
			})
			if u == nil {
				mu.Unlock()
				continue
			}
			sources[key] = u
		}
		if u.bytes+n <= maxUDPSourceBytes {
			select {
			case u.in <- append([]byte(nil), buf[:n]...):
				u.bytes += n
			default:
			}
		}
		mu.Unlock()
	}
}

// startUDPSource admits a new source and runs its session, or returns nil
// when a cap or the port's mode turns it away. done runs once the session
// has ended, before its attack is emitted, so a new datagram from the same
// source starts a fresh session rather than queuing to a finished one.
//
// live is the session count on this socket, read by the caller under its
// lock; maxUDPSources is enforced per socket, not per port.
func (h *Honeypot) startUDPSource(ctx context.Context, pc net.PacketConn, src *net.UDPAddr, port, live int, done func()) *udpSource {
	if live >= maxUDPSources {
		return nil
	}
	persona := h.udpPersona(port)
	if persona == "" {
		return nil
	}
	h.mu.RLock()
	serve := h.packets.Serve
	h.mu.RUnlock()

	ip := sourceKey(src.IP)
	remote := &net.TCPAddr{IP: src.IP, Port: src.Port, Zone: src.Zone}
	admitted, firstExcess := h.acquireIP(ip)
	if !admitted {
		if firstExcess {
			// Nothing proves a datagram's source, so this is recorded, never banned.
			a := BuildAttackRecord(remote, port, "", time.Now(), nil, h.config.Tier)
			a.WasBanned = false
			a.SourceUnverified = true
			h.emitAttack(a)
		}
		return nil
	}
	select {
	case h.connSem <- struct{}{}:
	default:
		h.releaseIP(ip)
		return nil
	}
	h.statsMu.Lock()
	h.stats.ConnectionsNow++
	h.statsMu.Unlock()

	u := &udpSource{in: make(chan []byte, udpQueue)}
	go func() {
		defer func() {
			<-h.connSem
			h.releaseIP(ip)
			h.statsMu.Lock()
			h.stats.ConnectionsNow--
			h.statsMu.Unlock()
		}()
		attack := serve(ctx, pc, src, u.in, port, persona)
		done()
		if attack != nil {
			// A datagram session clears WasBanned exactly when its source never
			// answered the emulator's challenge (see Session.VerifiedSource in
			// internal/service).
			if !attack.WasBanned {
				attack.SourceUnverified = true
			}
			h.emitAttack(attack)
		}
	}()
	return u
}
