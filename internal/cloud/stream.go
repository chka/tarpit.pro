// This file is the persistent WebSocket stream between the agent and a
// regional receiver: connection set-up and the receiver's session challenge,
// the reconnect loop, the messages the agent sends and the dispatch of
// messages it receives, each state-changing one only after its API signature
// has been verified. The package documentation describes the protocol.

package cloud

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/tarpit-pro/tarpit-agent/internal/config"
	"github.com/tarpit-pro/tarpit-agent/internal/honeypot"
	"github.com/tarpit-pro/tarpit-agent/internal/signing"
	"github.com/tarpit-pro/tarpit-agent/internal/token"
)

// maxStreamMessageBytes caps a single inbound WebSocket message. Large enough
// for a full fleet_sync of a big fleet, small enough that a hostile or broken
// peer cannot make the root-privileged agent buffer unbounded data.
const maxStreamMessageBytes = 16 << 20

// platformAuthTimeout bounds the session challenge. A receiver that cannot prove it holds
// a CA-certified platform key in time is treated as an impostor.
const platformAuthTimeout = 10 * time.Second

// ErrPlatformAuth means the receiver failed the session challenge; the agent disconnects
// and fails over instead of sending data to it.
var ErrPlatformAuth = errors.New("platform authentication failed")

// signedCommandTypes change agent or host state and are only executed with a valid API
// signature addressed to this server. Receivers relay them but cannot mint them.
// attractor_install and attractor_remove serve features of the commercial build; this
// edition verifies them like the rest and then declines them (no handler is registered).
var signedCommandTypes = map[string]bool{
	"whitelist_update":     true,
	"fleet_ban":            true,
	"config_update":        true,
	"fleet_sync":           true,
	"firewall_rule_add":    true,
	"firewall_rule_modify": true,
	"firewall_rule_remove": true,
	"firewall_deduplicate": true,
	"unban":                true,
	"clear_all_bans":       true,
	"ports_update":         true,
	"run_test":             true,
	"banners_update":       true,
	"exit":                 true,
	"upgrade":              true,
	"token_rotate":         true,
	"attractor_install":    true,
	"attractor_remove":     true,
}

// readOnlyCommandTypes only report state. They are accepted unsigned, but a signature
// that is present must still verify, so a forged signature is never silently ignored.
// Any type in neither map is not a command and is never verified (acks, auth messages,
// "revoked").
var readOnlyCommandTypes = map[string]bool{
	"firewall_status_request": true,
	"report_ports":            true,
	"report_banners":          true,
}

// StreamClient handles the WebSocket stream, for every tier. Writes from any
// goroutine are serialised by mu, because a WebSocket connection allows only
// one concurrent writer; reads happen only in Listen.
type StreamClient struct {
	token       *token.Token
	failoverMgr *FailoverManager
	conn        *websocket.Conn
	mu          sync.Mutex
	connected   bool
	agentID     string

	// Identity the API reported at registration; signed commands must be addressed to it.
	serverID  string
	companyID string
	verifier  *signing.CommandVerifier

	// Messages that arrived during the session challenge, handled once it passed.
	pending []WSMessage

	// reconnecting is 1 while onReconnect runs, so a flapping network cannot
	// stack up overlapping re-fetches.
	reconnecting int32

	// Callbacks
	onWhitelistUpdate       func([]WhitelistEntry)
	onFleetBan              func(FleetBanMessage)
	onConfigUpdate          func(map[string]interface{})
	onFirewallStatusRequest func(requestID string) map[string]interface{}
	onFleetSync             func(FleetSyncMessage)
	onFirewallRuleAdd       func(FirewallRuleMessage) error
	onFirewallRuleModify    func(FirewallRuleMessage) error
	onFirewallRuleRemove    func(string) error
	onFirewallDeduplicate   func() (int, error)
	firewallAckHook         func(FirewallRuleAck) // tests only
	onUnban                 func(string) error
	onClearAllBans          func() (int, error)
	onPortsUpdate           func([]int, map[int]config.PortMode)
	onRunTest               func(RunTestRequest)
	onReportPorts           func() (activePorts []int, failedPorts map[int]string)
	onBannersUpdate         func([]BannerEntry)
	onReportBanners         func() []BannerEntry
	onExit                  func(reason string) // Called when exit command received
	onUpgrade               func()              // Called when upgrade command received
	onAttackAck             func(ids []string)  // Called when platform confirms attack delivery
	onReconnect             func()              // Called after WebSocket reconnect
	onTokenRotate           func(secret string) error
	onAttractorInstall      func(AttractorOrder)
	onAttractorRemove       func(AttractorOrder)
}

// AttractorOrder is a signed attractor_install or attractor_remove command. The
// type is kept so these commands still parse and are answered; this edition
// registers no handler for them.
type AttractorOrder struct {
	RequestID   string `json:"request_id"`
	AttractorID string `json:"attractor_id"`
	Version     string `json:"version"`
	Hostname    string `json:"hostname"`
	Primary     bool   `json:"primary"`
}

// BannerEntry represents a custom banner from the platform
type BannerEntry struct {
	Port        int    `json:"port"`
	ServiceName string `json:"service_name"`
	BannerText  string `json:"banner_text"`
}

// RunTestRequest contains parameters for remote test attack generation
type RunTestRequest struct {
	IPs          []string `json:"ips"`           // Real attacker IPs from platform
	Count        int      `json:"count"`         // Number of attacks to generate
	DurationSecs int      `json:"duration_secs"` // Spread attacks over this duration
}

// NewStreamClient creates a new WebSocket stream client.
// Auth is handled via token.Secret. On a development build the command verifier
// cannot be created; the client still works for reporting but refuses every
// state-changing command.
func NewStreamClient(tok *token.Token) *StreamClient {
	verifier, err := signing.NewCommandVerifier()
	if err != nil {
		log.Printf("Command signatures cannot be verified (%v); state-changing platform commands will be refused", err)
	}
	return &StreamClient{
		token:    tok,
		verifier: verifier,
	}
}

// PersistCommandNonces keeps the replay cache for signed commands at path across restarts.
func (s *StreamClient) PersistCommandNonces(path string) {
	if s.verifier != nil {
		s.verifier.PersistNonces(path)
	}
}

// SetIdentity records the server and company the API registered this agent as.
func (s *StreamClient) SetIdentity(serverID, companyID string) {
	s.mu.Lock()
	s.serverID = serverID
	s.companyID = companyID
	s.mu.Unlock()
}

func (s *StreamClient) identity() (serverID, companyID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.serverID, s.companyID
}

// SetTokenRotateCallback sets the handler that durably stores a re-issued secret and
// switches the agent to it. It must not return before the secret is safely on disk.
func (s *StreamClient) SetTokenRotateCallback(cb func(secret string) error) {
	s.onTokenRotate = cb
}

// SetFailoverManager sets the failover manager for receiver selection
func (s *StreamClient) SetFailoverManager(fm *FailoverManager) {
	s.failoverMgr = fm
}

// SetAgentID sets the agent ID
func (s *StreamClient) SetAgentID(id string) {
	s.agentID = id
}

// SetTier updates the tier in the token (used when tier changes at runtime).
// SendAttack reads it per message, so the next attack is filtered for the new tier.
func (s *StreamClient) SetTier(tier string) {
	if s.token != nil {
		s.token.Tier = tier
	}
}

// SetCallbacks sets the message handlers
func (s *StreamClient) SetCallbacks(
	onWhitelist func([]WhitelistEntry),
	onFleetBan func(FleetBanMessage),
	onConfig func(map[string]interface{}),
) {
	s.onWhitelistUpdate = onWhitelist
	s.onFleetBan = onFleetBan
	s.onConfigUpdate = onConfig
}

// SetFirewallStatusCallback sets the callback for firewall status requests
func (s *StreamClient) SetFirewallStatusCallback(cb func(requestID string) map[string]interface{}) {
	s.onFirewallStatusRequest = cb
}

// SetFleetSyncCallback sets the callback for fleet sync messages
func (s *StreamClient) SetFleetSyncCallback(cb func(FleetSyncMessage)) {
	s.onFleetSync = cb
}

// SetFirewallRuleCallbacks sets the callbacks for firewall rule management
func (s *StreamClient) SetFirewallRuleCallbacks(
	onAdd func(FirewallRuleMessage) error,
	onModify func(FirewallRuleMessage) error,
	onRemove func(string) error,
) {
	s.onFirewallRuleAdd = onAdd
	s.onFirewallRuleModify = onModify
	s.onFirewallRuleRemove = onRemove
}

// SetFirewallDeduplicateCallback sets the callback for deduplication requests
func (s *StreamClient) SetFirewallDeduplicateCallback(cb func() (int, error)) {
	s.onFirewallDeduplicate = cb
}

// SetUnbanCallback sets the callback for unban messages from dashboard
func (s *StreamClient) SetUnbanCallback(cb func(string) error) {
	s.onUnban = cb
}

// SetClearAllBansCallback sets the callback for clear all bans messages from dashboard
func (s *StreamClient) SetClearAllBansCallback(cb func() (int, error)) {
	s.onClearAllBans = cb
}

// SetPortsUpdateCallback sets the callback for port profile updates from dashboard
func (s *StreamClient) SetPortsUpdateCallback(cb func([]int, map[int]config.PortMode)) {
	s.onPortsUpdate = cb
}

// SetAttractorCallbacks sets the handlers for attractor orders, a feature of
// the commercial build. Nothing in this edition calls it. Handlers would run
// off the read loop, since an install can take a while.
func (s *StreamClient) SetAttractorCallbacks(install, remove func(AttractorOrder)) {
	s.onAttractorInstall, s.onAttractorRemove = install, remove
}

// SetRunTestCallback sets the callback for remote test attack generation from dashboard
func (s *StreamClient) SetRunTestCallback(cb func(RunTestRequest)) {
	s.onRunTest = cb
}

// SetReportPortsCallback sets the callback for port status reporting
func (s *StreamClient) SetReportPortsCallback(cb func() ([]int, map[int]string)) {
	s.onReportPorts = cb
}

// SetBannersUpdateCallback sets the callback for banner updates from dashboard
func (s *StreamClient) SetBannersUpdateCallback(cb func([]BannerEntry)) {
	s.onBannersUpdate = cb
}

// SetReportBannersCallback sets the callback for banner status reporting
func (s *StreamClient) SetReportBannersCallback(cb func() []BannerEntry) {
	s.onReportBanners = cb
}

// SetExitCallback sets the callback for exit commands from the platform
func (s *StreamClient) SetExitCallback(cb func(reason string)) {
	s.onExit = cb
}

// SetUpgradeCallback sets the callback for upgrade commands from the platform
func (s *StreamClient) SetUpgradeCallback(cb func()) {
	s.onUpgrade = cb
}

// SetAttackAckCallback sets the callback for attack delivery acknowledgements
func (s *StreamClient) SetAttackAckCallback(cb func(ids []string)) {
	s.onAttackAck = cb
}

// SetReconnectCallback sets the callback invoked after a successful WebSocket reconnect.
// Use this to re-fetch config/whitelist/bans that may have changed while offline.
func (s *StreamClient) SetReconnectCallback(cb func()) {
	s.onReconnect = cb
}

// Connect establishes the WebSocket connection.
// Uses failover manager if available, otherwise falls back to token-based selection.
func (s *StreamClient) Connect(ctx context.Context) error {
	// Choose target URL: failover manager (if available) → receiver → fallback → central API
	var baseURL string
	if s.failoverMgr != nil {
		baseURL = s.failoverMgr.GetActiveReceiverURL()
	} else {
		baseURL = s.token.APIURL
		if s.token.ReceiverURL != "" {
			baseURL = s.token.ReceiverURL
		} else if s.token.FallbackURL != "" {
			baseURL = s.token.FallbackURL
		}
	}

	// Convert HTTPS URL to WSS. An http URL becomes ws and is then refused by
	// RequireSecureURL unless the development escape hatch is set.
	wsURL := baseURL
	if len(wsURL) > 5 && wsURL[:5] == "https" {
		wsURL = "wss" + wsURL[5:]
	} else if len(wsURL) > 4 && wsURL[:4] == "http" {
		wsURL = "ws" + wsURL[4:]
	}
	wsURL = wsURL + "/v1/agent/stream"
	if err := RequireSecureURL(wsURL); err != nil {
		return err
	}

	header := http.Header{}
	header.Set("Authorization", "Bearer "+s.token.CurrentSecret())

	// Force HTTP/1.1 through ALPN: the WebSocket upgrade is an HTTP/1.1
	// mechanism, and a TLS front end serving HTTP/2 on the same port would
	// otherwise negotiate h2 and the upgrade would fail. The 10 second handshake
	// timeout keeps a dead receiver from holding up failover.
	dialer := websocket.Dialer{
		HandshakeTimeout:  10 * time.Second,
		ReadBufferSize:    4096,
		WriteBufferSize:   4096,
		EnableCompression: true,
		TLSClientConfig: &tls.Config{
			NextProtos: []string{"http/1.1"},
		},
	}

	debugLog("WS CONNECT dialing %s", wsURL)

	conn, resp, err := dialer.DialContext(ctx, wsURL, header)
	if err != nil {
		debugLog("WS CONNECT failed: %v", err)
		// Check if it's a 401 response (authentication failed)
		if resp != nil && resp.StatusCode == http.StatusUnauthorized {
			return ErrAuthFailed
		}
		return fmt.Errorf("failed to connect to WebSocket: %w", err)
	}
	conn.SetReadLimit(maxStreamMessageBytes)

	// Reset read deadline on server pings so the connection stays alive even
	// when no data messages are flowing. The receiver pings every 15s; without
	// this handler the WebSocket library answers pings automatically but does
	// not reset the 30s read deadline, causing spurious disconnects.
	conn.SetPingHandler(func(appData string) error {
		conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		return conn.WriteControl(websocket.PongMessage, []byte(appData), time.Now().Add(10*time.Second))
	})

	// The connection is not published (s.conn stays unset) until the receiver
	// has proved itself, so nothing can be sent to an impostor.
	early, err := s.authenticateServer(conn)
	if err != nil {
		conn.Close()
		return err
	}

	s.mu.Lock()
	s.conn = conn
	s.connected = true
	s.pending = early
	s.mu.Unlock()

	debugLog("WS CONNECT established to %s", wsURL)
	return nil
}

// authenticateServer runs the session challenge before the connection is used: the
// receiver must sign our nonce, our server ID and a fresh timestamp with a CA-certified
// "platform" key. Any other outcome disconnects. Messages that arrive first are returned
// so they can be handled once the session is trusted.
func (s *StreamClient) authenticateServer(conn *websocket.Conn) ([]WSMessage, error) {
	nonceBytes := make([]byte, 32)
	if _, err := rand.Read(nonceBytes); err != nil {
		return nil, fmt.Errorf("failed to generate nonce: %w", err)
	}
	nonce := hex.EncodeToString(nonceBytes)
	challengeData, _ := json.Marshal(map[string]string{"nonce": nonce})

	deadline := time.Now().Add(platformAuthTimeout)
	conn.SetWriteDeadline(deadline)
	err := conn.WriteJSON(WSMessage{Type: "auth_challenge", Data: challengeData})
	conn.SetWriteDeadline(time.Time{})
	if err != nil {
		return nil, fmt.Errorf("%w: sending challenge: %v", ErrPlatformAuth, err)
	}

	// A receiver may push queued messages before it answers. They are kept, up
	// to 64 so a hostile peer cannot grow memory, and handled once the session
	// is trusted; signed commands among them still face full verification.
	var early []WSMessage
	for {
		conn.SetReadDeadline(deadline)
		var msg WSMessage
		if err := conn.ReadJSON(&msg); err != nil {
			return nil, fmt.Errorf("%w: no auth_response: %v", ErrPlatformAuth, err)
		}
		switch msg.Type {
		case "auth_response":
			if err := s.verifyAuthResponse(nonce, msg.Data); err != nil {
				return nil, err
			}
			conn.SetReadDeadline(time.Time{})
			return early, nil
		case "auth_not_supported":
			return nil, fmt.Errorf("%w: receiver has no platform signing key", ErrPlatformAuth)
		default:
			if len(early) < 64 {
				early = append(early, msg)
			}
		}
	}
}

// verifyAuthResponse checks the receiver's signed answer to our nonce. On a
// development build (no CA key) it cannot check anything and accepts the
// receiver with a warning; such a build also refuses every signed command, so
// an unverified receiver can read its reports but cannot control it.
func (s *StreamClient) verifyAuthResponse(nonce string, data json.RawMessage) error {
	var resp struct {
		Certificate signing.Certificate `json:"certificate"`
		Signature   string              `json:"signature"`
		AgentID     string              `json:"agent_id"`
		Timestamp   int64               `json:"timestamp"`
	}
	if err := json.Unmarshal(data, &resp); err != nil {
		return fmt.Errorf("%w: malformed auth_response: %v", ErrPlatformAuth, err)
	}
	err := signing.VerifyPlatformChallenge(&resp.Certificate, resp.Signature, nonce, resp.AgentID, resp.Timestamp)
	if errors.Is(err, signing.ErrNoCAKey) {
		log.Printf("Development build without CA key: platform identity not verified")
		return nil
	}
	if err != nil {
		return fmt.Errorf("%w: %v", ErrPlatformAuth, err)
	}
	// Binding the response to our own server ID stops a receiver relaying our nonce through
	// another agent's session; the timestamp bound stops replay of an old response.
	if serverID, _ := s.identity(); serverID != "" && resp.AgentID != serverID {
		return fmt.Errorf("%w: response is bound to another server", ErrPlatformAuth)
	}
	// The signature covers our fresh random nonce, so this response cannot be a replay
	// and its timestamp is a trustworthy reading of the platform clock. A skewed local
	// clock is therefore no reason to refuse the session; it is corrected for when
	// checking command freshness instead.
	s.learnClockOffset(time.Until(time.Unix(resp.Timestamp, 0)))
	debugLog("WS AUTH platform authenticated (cert=%s)", resp.Certificate.KeyID)
	return nil
}

// learnClockOffset passes the measured clock difference to the command
// verifier and warns the operator when it is large. Beyond MaxClockOffset the
// verifier refuses to correct, so signed commands stop working until the host
// clock is fixed; attack reporting is unaffected.
func (s *StreamClient) learnClockOffset(offset time.Duration) {
	if s.verifier == nil {
		return
	}
	abs := offset
	if abs < 0 {
		abs = -abs
	}
	if !s.verifier.SetClockOffset(offset) {
		log.Printf("WARNING: this host's clock is %s off the platform's, more than the %s that can be corrected for. "+
			"Attacks are still reported, but signed commands (upgrades, bans, firewall changes) will be refused until the clock is fixed (enable NTP).",
			abs.Round(time.Second), signing.MaxClockOffset)
		return
	}
	if abs > signing.CommandMaxSkew {
		log.Printf("WARNING: this host's clock is %s off the platform's; correcting for it when checking commands. Enable NTP to fix the clock.",
			abs.Round(time.Second))
	}
}

// Close closes the WebSocket connection. It is also how the agent forces a
// reconnect (after a token rotation, or to return to the primary receiver):
// Listen notices the closed stream and dials again.
func (s *StreamClient) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	debugLog("WS CLOSE disconnecting")
	s.connected = false
	if s.conn != nil {
		return s.conn.Close()
	}
	return nil
}

// IsConnected returns the connection status
func (s *StreamClient) IsConnected() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.connected
}

// WSMessage represents a WebSocket message. Sig is the API's signature over a command,
// relayed unchanged by the receiver.
type WSMessage struct {
	Type string                 `json:"type"`
	Data json.RawMessage        `json:"data"`
	Sig  *signing.SignedCommand `json:"sig,omitempty"`
}

// FleetBanMessage for fleet ban propagation
type FleetBanMessage struct {
	Action      string `json:"action"` // ban or unban
	IP          string `json:"ip"`
	Reason      string `json:"reason"`
	Duration    string `json:"duration"`
	SourceAgent string `json:"source_agent"`
	RequestID   string `json:"request_id,omitempty"`
}

// FleetSyncBan represents a ban in fleet sync
type FleetSyncBan struct {
	IP        string    `json:"ip"`
	Reason    string    `json:"reason"`
	Permanent bool      `json:"permanent"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
}

// FleetSyncMessage for syncing fleet settings when server joins fleet
type FleetSyncMessage struct {
	FleetID   string           `json:"fleet_id"`
	FleetName string           `json:"fleet_name"`
	Bans      []FleetSyncBan   `json:"bans"`
	Whitelist []WhitelistEntry `json:"whitelist"`
}

// FirewallRuleMessage for firewall rule push from dashboard
type FirewallRuleMessage struct {
	ID            string `json:"id"`
	Action        string `json:"action"`                   // "allow" or "block"
	Protocol      string `json:"protocol"`                 // "tcp", "udp", "all"
	SourceIP      string `json:"source_ip,omitempty"`      // Source IP/CIDR (who connects)
	DestinationIP string `json:"destination_ip,omitempty"` // Destination IP/CIDR (where traffic goes)
	RemotePort    int    `json:"remote_port,omitempty"`
	LocalPort     int    `json:"local_port,omitempty"`
	Comment       string `json:"comment,omitempty"`
	IsActive      *bool  `json:"is_active,omitempty"`
	Enabled       *bool  `json:"enabled,omitempty"`
	RuleID        string `json:"rule_id,omitempty"`
	Source        string `json:"source,omitempty"` // "manual", "tarpit-fw", "whitelist"
}

// EffectiveID prefers rule_id, which removals carry instead of id.
func (m FirewallRuleMessage) EffectiveID() string {
	if m.RuleID != "" {
		return m.RuleID
	}
	return m.ID
}

// IsRemoval is the explicit {"action":"remove","rule_id":...} command.
func (m FirewallRuleMessage) IsRemoval() bool {
	return m.Action == "remove"
}

// IsEnabled reads enabled, then is_active. A disabled rule must be removed:
// ignoring the flag kept a disabled allow rule open on every host.
func (m FirewallRuleMessage) IsEnabled() bool {
	if m.Enabled != nil {
		return *m.Enabled
	}
	if m.IsActive != nil {
		return *m.IsActive
	}
	return true
}

// FirewallRuleAck reports one rule's apply outcome. status and error are
// what older platforms read; result, reason, refused and trigger are added.
type FirewallRuleAck struct {
	RuleID  string `json:"rule_id"`
	Status  string `json:"status"`           // "synced", "removed" or "failed"
	Error   string `json:"error,omitempty"`  // same as reason when failed
	Result  string `json:"result"`           // "applied", "removed" or "failed"
	Reason  string `json:"reason,omitempty"` // why it failed or was refused
	Refused bool   `json:"refused,omitempty"`
	Trigger string `json:"trigger,omitempty"` // "push" or "reconcile"
}

// NewFirewallRuleAck builds an ack from an apply outcome.
func NewFirewallRuleAck(ruleID, result, reason string, refused bool, trigger string) FirewallRuleAck {
	ack := FirewallRuleAck{RuleID: ruleID, Result: result, Reason: reason, Refused: refused, Trigger: trigger}
	switch result {
	case "applied":
		ack.Status = "synced"
	case "removed":
		ack.Status = "removed"
	default:
		ack.Result = "failed"
		ack.Status = "failed"
		ack.Error = reason
	}
	return ack
}

func firewallAckFromErr(ruleID string, removal bool, err error) FirewallRuleAck {
	if err != nil {
		var r interface{ Refused() bool }
		refused := errors.As(err, &r) && r.Refused()
		reason := err.Error()
		if refused {
			reason = strings.TrimPrefix(reason, "refused: ")
		}
		return NewFirewallRuleAck(ruleID, "failed", reason, refused, "push")
	}
	if removal {
		return NewFirewallRuleAck(ruleID, "removed", "", false, "push")
	}
	return NewFirewallRuleAck(ruleID, "applied", "", false, "push")
}

// AttackMessage for sending attacks
type AttackMessage struct {
	Type string           `json:"type"`
	Data *AttackWithAgent `json:"data"`
}

// AttackWithAgent wraps an attack with the agent_id embedded
type AttackWithAgent struct {
	AgentID string `json:"agent_id"`
	honeypot.Attack
}

// HeartbeatMessage for WebSocket heartbeat
type HeartbeatMessage struct {
	Type string                 `json:"type"`
	Data map[string]interface{} `json:"data"`
}

// streamWire is the copy of an attack sent over the stream. Free tier is
// stripped here as well as at capture because a collector keeps the tier it
// started with, so an agent downgraded without a restart still produces
// attacks carrying payloads and files.
func streamWire(attack *honeypot.Attack, tier string) honeypot.Attack {
	w := *forWire(attack)
	if tier == "free" {
		w.BannerSent = ""
		w.Duration = 0
		w.PayloadHex = ""
		w.PayloadASCII = ""
		w.Credentials = nil
		w.Commands = nil
		w.Exploits = nil
		w.AttackType = ""
		w.Files = nil
		w.FileData = nil
	}
	return w
}

// SendAttack sends an attack over WebSocket.
// For free tier, sends minimal data (no banner, duration, payload details).
// A nil error only means the message was written; the attack stays unsynced
// in local storage until an attack_ack names its ID.
func (s *StreamClient) SendAttack(attack *honeypot.Attack) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.connected || s.conn == nil {
		return fmt.Errorf("not connected")
	}

	tier := ""
	if s.token != nil {
		tier = s.token.Tier
	}
	msg := AttackMessage{
		Type: "attack",
		Data: &AttackWithAgent{
			AgentID: s.agentID,
			Attack:  streamWire(attack, tier),
		},
	}

	// Log full JSON payload
	jsonBytes, _ := json.Marshal(msg)
	debugLog(">>> SEND: %s", string(jsonBytes))

	return s.conn.WriteJSON(msg)
}

// SendHeartbeat sends a heartbeat over WebSocket
func (s *StreamClient) SendHeartbeat(uptime int64, attacks int64, bansActive int64, bansTotal int64, portsNo int, internalIP, ipv6 string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.connected || s.conn == nil {
		return fmt.Errorf("not connected")
	}

	data := map[string]interface{}{
		"agent_id":      s.agentID,
		"uptime":        uptime,
		"attacks_total": attacks,
		"bans_active":   bansActive,
		"bans_total":    bansTotal,
		"ports_no":      portsNo,
	}
	if internalIP != "" {
		data["internal_ip"] = internalIP
	}
	if ipv6 != "" {
		data["ipv6"] = ipv6
	}

	msg := HeartbeatMessage{
		Type: "heartbeat",
		Data: data,
	}

	// Log full JSON payload
	jsonBytes, _ := json.Marshal(msg)
	debugLog(">>> SEND: %s", string(jsonBytes))

	return s.conn.WriteJSON(msg)
}

// SendVersionReport sends a one-time version report after connecting.
// This ensures the platform has the correct agent version after upgrades.
func (s *StreamClient) SendVersionReport(version string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.connected || s.conn == nil {
		return fmt.Errorf("not connected")
	}

	msg := WSMessage{
		Type: "version_report",
		Data: json.RawMessage(fmt.Sprintf(`{"agent_id":"%s","version":"%s"}`, s.agentID, version)),
	}

	jsonBytes, _ := json.Marshal(msg)
	debugLog(">>> SEND: %s", string(jsonBytes))

	return s.conn.WriteJSON(msg)
}

// SendBan reports a new ban to the platform, which may propagate it to the
// customer's other servers as a fleet_ban. Free tier sends only the IP.
// There is no retry: a report lost while the stream is down is not resent.
func (s *StreamClient) SendBan(ip, reason, duration string, port int, service string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.connected || s.conn == nil {
		return fmt.Errorf("not connected")
	}

	msg := WSMessage{
		Type: "ban",
	}

	// For free tier, send minimal data (just IP for stats tracking)
	var data []byte
	if s.token != nil && s.token.Tier == "free" {
		data, _ = json.Marshal(map[string]interface{}{
			"ip": ip,
		})
	} else {
		data, _ = json.Marshal(map[string]interface{}{
			"ip":       ip,
			"reason":   reason,
			"duration": duration,
			"port":     port,
			"service":  service,
		})
	}
	msg.Data = data

	// Log full JSON payload
	jsonBytes, _ := json.Marshal(msg)
	debugLog(">>> SEND: %s", string(jsonBytes))

	return s.conn.WriteJSON(msg)
}

// SendWebStatus reports the web tripwire's state; data is the status object
// itself. The platform rate limits these, so callers coalesce.
func (s *StreamClient) SendWebStatus(status interface{}) error {
	return s.SendWebMessage("web_status", status)
}

// SendWebMessage sends one of the web tripwire's messages: web_status,
// web_preview (a deny rule's blast radius) or web_unbans (addresses a deny
// rule's removal or pause lifted, for the fleet to lift too).
func (s *StreamClient) SendWebMessage(typ string, payload interface{}) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.connected || s.conn == nil {
		return fmt.Errorf("not connected")
	}
	msg := WSMessage{Type: typ, Data: data}
	jsonBytes, _ := json.Marshal(msg)
	debugLog(">>> SEND: %s", string(jsonBytes))
	return s.conn.WriteJSON(msg)
}

// SendFirewallStatusPush pushes the current firewall status to the platform
// This is called after unban/clear_all_bans to update the dashboard immediately
func (s *StreamClient) SendFirewallStatusPush(status map[string]interface{}) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.connected || s.conn == nil {
		return fmt.Errorf("not connected")
	}

	data, _ := json.Marshal(status)
	msg := WSMessage{
		Type: "firewall_status_push",
		Data: data,
	}

	jsonBytes, _ := json.Marshal(msg)
	debugLog(">>> SEND: %s", string(jsonBytes))

	return s.conn.WriteJSON(msg)
}

// SendFirewallRuleAck sends a rule's apply outcome to the platform. It
// returns false when there is no connection, so the caller can report again.
func (s *StreamClient) SendFirewallRuleAck(ack FirewallRuleAck) bool {
	if s.firewallAckHook != nil {
		s.firewallAckHook(ack)
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.connected || s.conn == nil {
		return false
	}

	dataBytes, _ := json.Marshal(ack)
	msg := map[string]interface{}{
		"type": "firewall_rule_ack",
		"data": json.RawMessage(dataBytes),
	}

	jsonBytes, _ := json.Marshal(msg)
	debugLog(">>> SEND: %s", string(jsonBytes))

	return s.conn.WriteJSON(msg) == nil
}

// ControlAddrs returns the live stream connection's local and remote
// addresses, so the firewall can refuse rules that would cut it. Without that
// guard a mistaken dashboard rule could disconnect the agent from the only
// channel able to remove the rule again.
func (s *StreamClient) ControlAddrs() (local, remote net.Addr, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.connected || s.conn == nil {
		return nil, nil, false
	}
	return s.conn.LocalAddr(), s.conn.RemoteAddr(), true
}

// Listen is the stream's read loop and reconnect supervisor; it runs until ctx
// ends. Messages are handled one at a time in arrival order, which keeps, for
// example, a firewall_rule_add and a following firewall_rule_remove for the same
// rule in sequence. Handlers that may take long (tests, upgrades) start their
// own goroutines.
func (s *StreamClient) Listen(ctx context.Context) {
	backoff := time.Second
	const maxBackoff = 5 * time.Minute

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		if !s.IsConnected() {
			// Attempt reconnect with exponential backoff
			debugLog("WS LISTEN not connected, attempting reconnect (backoff: %v)", backoff)
			if err := s.reconnect(ctx); err != nil {
				log.Printf("WebSocket reconnect failed: %v (retry in %v)", err, backoff)
				select {
				case <-ctx.Done():
					return
				case <-time.After(backoff):
				}
				// Exponential backoff: 1s, 2s, 4s, 8s, ..., up to 5 minutes
				backoff *= 2
				if backoff > maxBackoff {
					backoff = maxBackoff
				}
				continue
			}
			backoff = time.Second
			log.Println("WebSocket reconnected successfully")

			// Invoke reconnect callback to re-fetch config/whitelist/bans.
			// Atomic guard prevents concurrent execution on fast network flaps.
			if s.onReconnect != nil && atomic.CompareAndSwapInt32(&s.reconnecting, 0, 1) {
				go func() {
					defer atomic.StoreInt32(&s.reconnecting, 0)
					s.onReconnect()
				}()
			}
		}

		// Handle what arrived during the session challenge before reading on, so
		// ordering is preserved.
		s.mu.Lock()
		early := s.pending
		s.pending = nil
		s.mu.Unlock()
		for _, m := range early {
			s.handleMessage(m)
		}
		if !s.IsConnected() {
			continue
		}

		// Set read deadline: if no message (including heartbeat_ack) received
		// within 30s, consider the connection dead and trigger reconnect.
		// The agent sends heartbeats every 30s, so the receiver should ack
		// well within this window.
		s.conn.SetReadDeadline(time.Now().Add(30 * time.Second))

		var msg WSMessage
		err := s.conn.ReadJSON(&msg)
		if err != nil {
			log.Printf("WebSocket read error: %v", err)
			s.mu.Lock()
			s.connected = false
			s.mu.Unlock()
			continue
		}

		s.handleMessage(msg)
	}
}

// handleMessage authorises and dispatches one inbound message. Verification
// comes first and replaces msg.Data with the signed payload, so no handler
// below ever sees data the receiver could have altered.
func (s *StreamClient) handleMessage(msg WSMessage) {
	jsonBytes, _ := json.Marshal(msg)
	debugLog("<<< RECV: %s", string(jsonBytes))

	if signedCommandTypes[msg.Type] || (readOnlyCommandTypes[msg.Type] && msg.Sig != nil) {
		data, err := s.authorizeCommand(msg)
		if err != nil {
			log.Printf("Refusing %s command from platform: %v", msg.Type, err)
			s.sendCommandResponse(requestIDOf(msg.Data), false, nil, "command rejected by agent: "+err.Error())
			return
		}
		msg.Data = data
	}

	switch msg.Type {
	case "heartbeat_ack":
		// Server acknowledged our heartbeat
		return

	case "attack_ack":
		// Platform confirmed attack delivery: mark attacks as synced. An ack is
		// unsigned; a forged one could only make the agent stop resending
		// attacks it believes delivered, never change the host.
		if s.onAttackAck != nil {
			var ack struct {
				IDs []string `json:"ids"`
			}
			if err := json.Unmarshal(msg.Data, &ack); err == nil && len(ack.IDs) > 0 {
				s.onAttackAck(ack.IDs)
				debugLog("WS attack_ack: marked %d attacks as synced", len(ack.IDs))
			}
		}
		return

	case "auth_response", "auth_not_supported":
		// Only meaningful during the session challenge in Connect.
		return

	case "whitelist_update":
		// Two payload shapes exist: an object with request_id and entries, and a
		// bare array from older platforms. An empty list is ignored rather than
		// applied, so a malformed message cannot wipe the whitelist.
		var wrapped struct {
			RequestID string           `json:"request_id"`
			Entries   []WhitelistEntry `json:"entries"`
		}
		var entries []WhitelistEntry
		var reqID string

		if err := json.Unmarshal(msg.Data, &wrapped); err == nil && len(wrapped.Entries) > 0 {
			entries = wrapped.Entries
			reqID = wrapped.RequestID
		} else {
			json.Unmarshal(msg.Data, &entries)
		}

		if s.onWhitelistUpdate != nil && len(entries) > 0 {
			s.onWhitelistUpdate(entries)
			s.sendCommandResponse(reqID, true, map[string]int{"entries": len(entries)}, "")
		} else if reqID != "" {
			s.sendCommandResponse(reqID, false, nil, "whitelist_update handler not registered or no entries")
		}

	case "fleet_ban":
		if s.onFleetBan != nil {
			var ban FleetBanMessage
			if err := json.Unmarshal(msg.Data, &ban); err == nil {
				s.onFleetBan(ban)
				if ban.RequestID != "" {
					s.sendCommandResponse(ban.RequestID, true, map[string]string{"ip": ban.IP, "status": "applied"}, "")
				}
			}
		}

	case "config_update":
		if s.onConfigUpdate != nil {
			var config map[string]interface{}
			if err := json.Unmarshal(msg.Data, &config); err == nil {
				s.onConfigUpdate(config)
			}
		}

	case "fleet_sync":
		var reqID string
		var reqData struct {
			RequestID string `json:"request_id"`
		}
		json.Unmarshal(msg.Data, &reqData)
		reqID = reqData.RequestID

		if s.onFleetSync != nil {
			var sync FleetSyncMessage
			if err := json.Unmarshal(msg.Data, &sync); err == nil {
				s.onFleetSync(sync)
				s.sendCommandResponse(reqID, true, map[string]string{"status": "synced"}, "")
			} else {
				s.sendCommandResponse(reqID, false, nil, err.Error())
			}
		} else {
			s.sendCommandResponse(reqID, false, nil, "fleet_sync handler not registered")
		}

	case "firewall_status_request":
		// Platform is requesting firewall status
		var req struct {
			RequestID string `json:"request_id"`
		}
		if err := json.Unmarshal(msg.Data, &req); err == nil {
			if s.onFirewallStatusRequest != nil {
				status := s.onFirewallStatusRequest(req.RequestID)
				// Send response back with {type, data} format
				dataPayload, _ := json.Marshal(map[string]interface{}{
					"request_id": req.RequestID,
					"status":     status,
				})
				resp := map[string]interface{}{
					"type": "firewall_status_response",
					"data": json.RawMessage(dataPayload),
				}
				// Log full JSON payload
				jsonBytes, _ := json.Marshal(resp)
				debugLog(">>> SEND: %s", string(jsonBytes))
				s.mu.Lock()
				if s.conn != nil {
					s.conn.WriteJSON(resp)
				}
				s.mu.Unlock()
			}
		}

	case "firewall_rule_add", "firewall_rule_modify":
		var rule FirewallRuleMessage
		if err := json.Unmarshal(msg.Data, &rule); err != nil {
			break
		}
		s.handleFirewallRule(msg.Type, rule)

	case "firewall_rule_remove":
		var rule FirewallRuleMessage
		if err := json.Unmarshal(msg.Data, &rule); err != nil {
			break
		}
		rule.Action = "remove"
		s.handleFirewallRule(msg.Type, rule)

	case "firewall_deduplicate":
		if s.onFirewallDeduplicate != nil {
			removed, err := s.onFirewallDeduplicate()
			if err != nil {
				log.Printf("Failed to deduplicate firewall rules: %v", err)
			} else if removed > 0 {
				log.Printf("Deduplicated firewall rules: removed %d duplicates", removed)
			}
		}

	case "unban":
		var req struct {
			RequestID string `json:"request_id"`
			IPAddress string `json:"ip_address"`
		}
		if err := json.Unmarshal(msg.Data, &req); err == nil {
			if s.onUnban != nil {
				if err := s.onUnban(req.IPAddress); err != nil {
					log.Printf("Failed to unban IP %s: %v", req.IPAddress, err)
					s.sendCommandResponse(req.RequestID, false, nil, err.Error())
				} else {
					log.Printf("Unbanned IP %s from dashboard", req.IPAddress)
					s.sendCommandResponse(req.RequestID, true, map[string]string{"ip": req.IPAddress, "status": "unbanned"}, "")
					// Push updated firewall status to dashboard
					if s.onFirewallStatusRequest != nil {
						status := s.onFirewallStatusRequest("")
						s.SendFirewallStatusPush(status)
					}
				}
			} else {
				s.sendCommandResponse(req.RequestID, false, nil, "unban handler not registered")
			}
		}

	case "clear_all_bans":
		var req struct {
			RequestID string `json:"request_id"`
		}
		json.Unmarshal(msg.Data, &req)

		if s.onClearAllBans != nil {
			cleared, err := s.onClearAllBans()
			if err != nil {
				log.Printf("Failed to clear all bans: %v", err)
				s.sendCommandResponse(req.RequestID, false, nil, err.Error())
			} else {
				log.Printf("Cleared %d bans from dashboard", cleared)
				s.sendCommandResponse(req.RequestID, true, map[string]int{"cleared": cleared}, "")
				// Push updated firewall status to dashboard
				if s.onFirewallStatusRequest != nil {
					status := s.onFirewallStatusRequest("")
					s.SendFirewallStatusPush(status)
				}
			}
		} else {
			s.sendCommandResponse(req.RequestID, false, nil, "clear_all_bans handler not registered")
		}

	case "ports_update":
		var update struct {
			RequestID string                  `json:"request_id"`
			ServerID  string                  `json:"server_id"`
			Ports     []int                   `json:"ports"`
			Modes     map[int]config.PortMode `json:"modes"`
		}
		if err := json.Unmarshal(msg.Data, &update); err == nil {
			if s.onPortsUpdate != nil {
				log.Printf("Received port profile update: %d ports", len(update.Ports))
				// nil (no "modes" key) keeps the current modes: single-port
				// add/remove broadcasts carry none. {} clears them.
				s.onPortsUpdate(update.Ports, update.Modes)
				s.sendCommandResponse(update.RequestID, true, map[string]int{"ports": len(update.Ports)}, "")
			} else {
				s.sendCommandResponse(update.RequestID, false, nil, "ports_update handler not registered")
			}
		}

	case "attractor_install", "attractor_remove":
		// Commercial-build feature. In this edition no callback is registered,
		// so a valid order is answered "handler not registered".
		var order AttractorOrder
		if err := json.Unmarshal(msg.Data, &order); err != nil || order.AttractorID == "" {
			s.sendCommandResponse(order.RequestID, false, nil, "malformed "+msg.Type)
			return
		}
		cb := s.onAttractorInstall
		if msg.Type == "attractor_remove" {
			cb = s.onAttractorRemove
		}
		if cb == nil {
			s.sendCommandResponse(order.RequestID, false, nil, msg.Type+" handler not registered")
			return
		}
		log.Printf("Received %s for %s", msg.Type, order.AttractorID)
		s.sendCommandResponse(order.RequestID, true, map[string]bool{"accepted": true}, "")
		go cb(order)

	case "run_test":
		// Fire-and-forget: no response needed, UI shows progress via WebSocket stream
		if s.onRunTest != nil {
			var req RunTestRequest
			if err := json.Unmarshal(msg.Data, &req); err == nil {
				log.Printf("Received run_test command: %d attacks over %d seconds with %d IPs",
					req.Count, req.DurationSecs, len(req.IPs))
				// Run in goroutine to avoid blocking WebSocket read loop
				go s.onRunTest(req)
			} else {
				log.Printf("Failed to parse run_test data: %v", err)
			}
		}

	case "report_ports":
		var req struct {
			RequestID string `json:"request_id"`
		}
		json.Unmarshal(msg.Data, &req)

		if s.onReportPorts != nil {
			activePorts, failedPorts := s.onReportPorts()
			log.Printf("Reporting ports: %d active, %d failed", len(activePorts), len(failedPorts))
			s.sendCommandResponse(req.RequestID, true, map[string]interface{}{
				"trap_started": activePorts,
				"trap_refused": failedPorts,
			}, "")
		} else {
			s.sendCommandResponse(req.RequestID, false, nil, "report_ports handler not registered")
		}

	case "banners_update":
		var update struct {
			RequestID string        `json:"request_id"`
			Banners   []BannerEntry `json:"banners"`
		}
		if err := json.Unmarshal(msg.Data, &update); err == nil {
			if s.onBannersUpdate != nil {
				log.Printf("Received banners update: %d banners", len(update.Banners))
				s.onBannersUpdate(update.Banners)
				s.sendCommandResponse(update.RequestID, true, map[string]int{"banners": len(update.Banners)}, "")
			} else {
				s.sendCommandResponse(update.RequestID, false, nil, "banners_update handler not registered")
			}
		}

	case "report_banners":
		var req struct {
			RequestID string `json:"request_id"`
		}
		json.Unmarshal(msg.Data, &req)

		if s.onReportBanners != nil {
			banners := s.onReportBanners()
			log.Printf("Reporting banners: %d custom banners", len(banners))
			s.sendCommandResponse(req.RequestID, true, map[string]interface{}{
				"banners": banners,
			}, "")
		} else {
			s.sendCommandResponse(req.RequestID, false, nil, "report_banners handler not registered")
		}

	case "revoked":
		// Unsigned, so it is not trusted to stop the agent: it only closes the
		// stream. Listen then reconnects, and if the secret really was revoked
		// the reconnect is refused with a 401.
		log.Println("Token has been revoked. Shutting down...")
		s.Close()

	case "exit":
		var req struct {
			RequestID string `json:"request_id"`
			Reason    string `json:"reason"`
		}
		json.Unmarshal(msg.Data, &req)
		reason := req.Reason
		if reason == "" {
			reason = "exit_command"
		}
		log.Printf("Received exit command from platform: %s", reason)
		// Answer before acting: the exit handler ends the process.
		s.sendCommandResponse(req.RequestID, true, map[string]string{"status": "exiting"}, "")
		if s.onExit != nil {
			s.onExit(reason)
		} else {
			// Default behavior: close connection and exit
			s.Close()
		}

	case "upgrade":
		// The command carries no version: the handler installs whatever the
		// official release channel currently offers (package upgrade).
		var req struct {
			RequestID string `json:"request_id"`
		}
		json.Unmarshal(msg.Data, &req)
		log.Printf("Received upgrade command from platform")
		s.sendCommandResponse(req.RequestID, true, map[string]string{"status": "upgrading"}, "")
		if s.onUpgrade != nil {
			// Run in a goroutine so the ack is written first and the read loop is
			// not blocked by the download.
			go s.onUpgrade()
		}

	case "token_rotate":
		s.handleTokenRotate(msg.Data)

	default:
		log.Printf("Unknown message type: %s", msg.Type)
	}
}

// authorizeCommand verifies the command's signature, target, freshness and nonce, and
// returns the signed payload (never the relayed copy) with the receiver's routing
// request_id added back.
func (s *StreamClient) authorizeCommand(msg WSMessage) (json.RawMessage, error) {
	if s.verifier == nil {
		return nil, signing.ErrNoCAKey
	}
	serverID, companyID := s.identity()
	env, err := s.verifier.Verify(msg.Sig, msg.Type, serverID, companyID)
	if err != nil {
		return nil, err
	}
	return withRequestID(env.Payload, requestIDOf(msg.Data))
}

// requestIDOf extracts the receiver-assigned request_id used to route the response.
// It is read from the relayed, unsigned copy on purpose: it only routes the reply
// and grants nothing.
func requestIDOf(data json.RawMessage) string {
	var r struct {
		RequestID string `json:"request_id"`
	}
	json.Unmarshal(data, &r)
	return r.RequestID
}

// withRequestID adds the routing request_id to a signed payload, overwriting
// any request_id the signed payload carried.
func withRequestID(payload json.RawMessage, requestID string) (json.RawMessage, error) {
	var fields map[string]json.RawMessage
	if len(payload) == 0 || string(payload) == "null" {
		fields = map[string]json.RawMessage{}
	} else if err := json.Unmarshal(payload, &fields); err != nil {
		// Not an object (e.g. a bare whitelist array): there is nowhere to put a request_id.
		return payload, nil
	}
	if requestID != "" {
		id, _ := json.Marshal(requestID)
		fields["request_id"] = id
	}
	return json.Marshal(fields)
}

// handleTokenRotate stores a secret the platform re-issued, confirms, and reconnects with
// it. The secret is encrypted under a key derived from the current secret, so receivers
// that do not already hold this agent's secret cannot read it in transit.
//
// The order is what makes rotation safe: the new secret is on disk before the
// confirmation is sent, because the platform revokes the old one on hearing it.
// Closing the stream afterwards makes the reconnect authenticate with the new
// secret straight away.
func (s *StreamClient) handleTokenRotate(data json.RawMessage) {
	var req struct {
		RequestID string `json:"request_id"`
		TokenID   string `json:"token_id"`
		SecretEnc string `json:"secret_enc"`
	}
	if err := json.Unmarshal(data, &req); err != nil || req.TokenID == "" || req.SecretEnc == "" {
		s.sendCommandResponse(req.RequestID, false, nil, "malformed token_rotate")
		return
	}
	if s.onTokenRotate == nil {
		s.sendCommandResponse(req.RequestID, false, nil, "token_rotate handler not registered")
		return
	}
	serverID, _ := s.identity()
	secret, err := OpenRotatedSecret(s.token.CurrentSecret(), req.SecretEnc, req.TokenID, serverID)
	if err != nil {
		log.Printf("Re-issued secret could not be decrypted: %v", err)
		s.sendCommandResponse(req.RequestID, false, nil, "cannot decrypt re-issued secret")
		return
	}
	if err := s.onTokenRotate(secret); err != nil {
		log.Printf("Failed to store re-issued secret, keeping the current one: %v", err)
		s.sendCommandResponse(req.RequestID, false, nil, "failed to store secret")
		return
	}
	s.sendCommandResponse(req.RequestID, true, map[string]string{"token_id": req.TokenID}, "")
	log.Printf("Platform re-issued this agent's secret; reconnecting with it")
	s.Close()
}

// reconnect makes five connection attempts with a linearly growing pause (0, 2,
// 4, 6 and 8 seconds). Every failure is reported to the failover manager, so
// successive attempts usually go to different receivers. Listen adds
// exponential backoff between rounds.
func (s *StreamClient) reconnect(ctx context.Context) error {
	debugLog("WS RECONNECT starting (5 attempts)")
	for i := 0; i < 5; i++ {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(i*2) * time.Second):
		}

		debugLog("WS RECONNECT attempt %d/5", i+1)
		if err := s.Connect(ctx); err == nil {
			log.Println("Reconnected to WebSocket")
			// Record success with failover manager
			if s.failoverMgr != nil {
				s.failoverMgr.RecordSuccess()
			}
			return nil
		} else {
			// Record failure: triggers failover to the next receiver.
			if s.failoverMgr != nil {
				s.failoverMgr.RecordFailure(fmt.Sprintf("websocket reconnect failed: %v", err))
			}
		}
	}
	return fmt.Errorf("failed to reconnect after 5 attempts")
}

// sendCommandResponse sends a response back to the platform for request-reply commands.
// Write errors are ignored: the command has already been acted on, and a lost
// reply only means the requester does not see the outcome.
func (s *StreamClient) sendCommandResponse(requestID string, success bool, data interface{}, errMsg string) {
	if requestID == "" {
		return // No request ID means fire-and-forget, no response needed
	}

	dataBytes, _ := json.Marshal(data)
	resp := map[string]interface{}{
		"type": "command_response",
		"data": json.RawMessage(mustMarshal(map[string]interface{}{
			"request_id": requestID,
			"success":    success,
			"data":       json.RawMessage(dataBytes),
			"error":      errMsg,
		})),
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn != nil {
		respBytes, _ := json.Marshal(resp)
		debugLog(">>> SEND: %s", string(respBytes))
		s.conn.WriteJSON(resp)
	}
}

func mustMarshal(v interface{}) []byte {
	b, _ := json.Marshal(v)
	return b
}

// handleFirewallRule applies one pushed rule and acknowledges the outcome.
// Removals may arrive as firewall_rule_remove or as {"action":"remove"}
// inside any firewall rule command. A rule pushed as disabled is acknowledged
// as removed, because the firewall manager takes it out.
func (s *StreamClient) handleFirewallRule(cmdType string, rule FirewallRuleMessage) {
	id := rule.EffectiveID()
	removal := rule.IsRemoval() || !rule.IsEnabled()
	var err error
	switch {
	case rule.IsRemoval():
		if s.onFirewallRuleRemove == nil {
			return
		}
		err = s.onFirewallRuleRemove(id)
	case cmdType == "firewall_rule_modify":
		if s.onFirewallRuleModify == nil {
			return
		}
		err = s.onFirewallRuleModify(rule)
	default:
		if s.onFirewallRuleAdd == nil {
			return
		}
		err = s.onFirewallRuleAdd(rule)
	}
	if err != nil {
		log.Printf("Firewall rule %s (%s) failed: %v", id, cmdType, err)
	} else if removal {
		log.Printf("Removed firewall rule %s", id)
	} else {
		log.Printf("Applied firewall rule %s: %s src=%s dst=%s", id, rule.Action, rule.SourceIP, rule.DestinationIP)
	}
	s.SendFirewallRuleAck(firewallAckFromErr(id, removal, err))
}
