// This file is the HTTP side of the platform connection: registration, the
// attack batch fallback and the read-only fetches (whitelist, fleet bans,
// threat feed, firewall rules, banners) plus the calls the CLI makes. The
// persistent WebSocket stream is in stream.go, receiver selection in
// failover.go.

package cloud

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	neturl "net/url"
	"strconv"
	"sync"
	"time"

	"github.com/tarpit-pro/tarpit-agent/internal/honeypot"
	"github.com/tarpit-pro/tarpit-agent/internal/token"
)

// ErrAuthFailed indicates authentication failed (401) - token is invalid or expired
var ErrAuthFailed = errors.New("authentication failed: token is invalid or expired")

const (
	// defaultBatchSize attacks in the buffer trigger an immediate flush.
	defaultBatchSize     = 100
	defaultBatchInterval = 60 * time.Second
	// A raised capture cap makes one attack up to ~3 MiB of JSON (hex plus
	// ASCII). Requests stay under the receiver's 10 MB body limit and the 8 MB
	// message limit of the platform's internal message bus; a batch above
	// either would be refused every time and retried forever.
	maxBatchBodyBytes = 4 << 20
)

// Client handles HTTP communication with the cloud platform. It is safe for
// concurrent use: the secret is read through token.CurrentSecret and the batch
// buffer has its own mutex.
type Client struct {
	token      *token.Token
	httpClient *http.Client
	agentID    string

	// Batch buffer for the HTTP fallback path. Attacks normally go over the
	// stream; the storage package queues here only when the stream is down.
	attackBuffer  []*honeypot.Attack
	bufferMu      sync.Mutex
	batchSize     int
	batchInterval time.Duration

	// Failover management
	failoverMgr *FailoverManager
}

// NewClient creates a new cloud client.
// Auth is handled via token.Secret for Bearer authentication. The transport is
// wrapped so that no request can leave TLS (secure.go); the debug transport, if
// enabled, sits inside it and so only ever sees requests that passed that check.
// The 30 second timeout suits the small JSON calls; payload uploads use their
// own client without it.
func NewClient(tok *token.Token) *Client {
	var transport http.RoundTripper
	if DebugEnabled() {
		transport = newDebugTransport(nil)
	}
	transport = newSecureTransport(transport)

	c := &Client{
		token: tok,
		httpClient: &http.Client{
			Timeout:   30 * time.Second,
			Transport: transport,
		},
		attackBuffer:  make([]*honeypot.Attack, 0, defaultBatchSize),
		batchSize:     defaultBatchSize,
		batchInterval: defaultBatchInterval,
	}

	// Initialize failover manager
	c.failoverMgr = NewFailoverManager(tok)

	return c
}

// GetFailoverManager returns the failover manager
func (c *Client) GetFailoverManager() *FailoverManager {
	return c.failoverMgr
}

// receiverURL returns the best URL for data ingestion.
// Uses the failover manager to determine the active receiver. It is read again
// on every attempt, so a failover recorded by one attempt redirects the next.
func (c *Client) receiverURL() string {
	if c.failoverMgr != nil {
		return c.failoverMgr.GetActiveReceiverURL()
	}
	// Fallback to token-based selection if no failover manager
	if c.token.ReceiverURL != "" {
		return c.token.ReceiverURL
	}
	if c.token.FallbackURL != "" {
		return c.token.FallbackURL
	}
	return c.token.APIURL
}

// useReceiver returns true if a receiver endpoint is configured
func (c *Client) useReceiver() bool {
	return c.token.ReceiverURL != "" || c.token.FallbackURL != ""
}

// authHeader returns the Authorization header for the central API (plain secret).
// The API and the receivers accept the same credential; the two helpers exist so
// either side could change scheme independently.
func (c *Client) authHeader() string {
	return "Bearer " + c.token.CurrentSecret()
}

// receiverAuthHeader returns the Authorization header for receiver endpoints.
func (c *Client) receiverAuthHeader() string {
	return "Bearer " + c.token.CurrentSecret()
}

// SetAgentID sets the agent ID after registration
func (c *Client) SetAgentID(id string) {
	c.agentID = id
}

// AgentRegisterRequest for registering an agent
type AgentRegisterRequest struct {
	Hostname        string `json:"hostname"`
	OS              string `json:"os"`
	Arch            string `json:"arch"`
	OSVersion       string `json:"os_version,omitempty"`
	Version         string `json:"version"`
	FirewallBackend string `json:"firewall_backend,omitempty"`
}

// AgentRegisterResponse from agent registration.
// ServerID and CompanyID are empty from platforms that predate command signing; the agent
// then refuses every state-changing command because it cannot check who it is addressed to.
type AgentRegisterResponse struct {
	AgentID   string `json:"agent_id"`
	ServerID  string `json:"server_id,omitempty"`
	CompanyID string `json:"company_id,omitempty"`
}

// Register registers the agent with the platform. It is called at every start
// and again whenever the agent still lacks its server ID.
func (c *Client) Register(ctx context.Context, req AgentRegisterRequest) (*AgentRegisterResponse, error) {
	url := fmt.Sprintf("%s/v1/agent/register", c.token.APIURL)

	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	httpReq.Header.Set("Authorization", "Bearer "+c.token.CurrentSecret())
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("failed to send request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized {
		return nil, ErrAuthFailed
	}

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("registration failed with status: %d", resp.StatusCode)
	}

	var regResp AgentRegisterResponse
	if err := json.NewDecoder(resp.Body).Decode(&regResp); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}

	c.agentID = regResp.AgentID
	return &regResp, nil
}

// AttackBatchRequest for submitting attacks
type AttackBatchRequest struct {
	AgentID string             `json:"agent_id"`
	Attacks []*honeypot.Attack `json:"attacks"`
}

// QueueAttack adds an attack to the batch buffer. A full buffer is flushed in a
// new goroutine so the caller, which may be on the attack path, never waits on
// the network.
func (c *Client) QueueAttack(attack *honeypot.Attack) {
	c.bufferMu.Lock()
	defer c.bufferMu.Unlock()

	c.attackBuffer = append(c.attackBuffer, attack)

	// Flush if buffer is full
	if len(c.attackBuffer) >= c.batchSize {
		go c.FlushBatch(context.Background())
	}
}

// FlushBatch sends all buffered attacks to the platform. The buffer is swapped
// out under the lock and sent without it, so new attacks can be queued while a
// slow send is in progress. A failed send does not put the attacks back: they
// are still unsynced in local storage, which resends them on its next pass.
func (c *Client) FlushBatch(ctx context.Context) error {
	c.bufferMu.Lock()
	if len(c.attackBuffer) == 0 {
		c.bufferMu.Unlock()
		return nil
	}

	attacks := make([]*honeypot.Attack, len(c.attackBuffer))
	copy(attacks, c.attackBuffer)
	c.attackBuffer = c.attackBuffer[:0]
	c.bufferMu.Unlock()

	filteredAttacks := c.filterAttacksByTier(attacks)

	return c.sendBatch(ctx, filteredAttacks)
}

// sendBatch sends attacks in as many requests as maxBatchBodyBytes requires.
// A failure part way resends the earlier requests on retry; the platform
// ignores duplicate attack IDs.
func (c *Client) sendBatch(ctx context.Context, attacks []*honeypot.Attack) error {
	wire := make([]*honeypot.Attack, len(attacks))
	for i, a := range attacks {
		wire[i] = forWire(a)
	}
	for _, chunk := range splitBatchBySize(wire, maxBatchBodyBytes) {
		if err := c.sendOneBatch(ctx, chunk); err != nil {
			return err
		}
	}
	return nil
}

// forWire drops the ASCII rendering of payloads above the default capture cap.
// The platform stores only the hex and derives ASCII from it, and JSON escaping
// can make the ASCII copy several times the payload, which would push a 1 MiB
// capture past the receiver's message limit. Smaller payloads go unchanged.
func forWire(a *honeypot.Attack) *honeypot.Attack {
	if a.PayloadSize <= honeypot.DefaultCaptureMaxBytes || a.PayloadASCII == "" {
		return a
	}
	cp := *a
	cp.PayloadASCII = ""
	return &cp
}

// splitBatchBySize groups attacks into requests whose JSON body stays under
// limit, measuring each attack by marshalling it. A single attack larger than
// limit still gets a request of its own rather than being dropped here; the
// receiver decides what to do with it.
func splitBatchBySize(attacks []*honeypot.Attack, limit int) [][]*honeypot.Attack {
	const envelope = 128 // {"agent_id":"<uuid>","attacks":[]} with room to spare
	var out [][]*honeypot.Attack
	var cur []*honeypot.Attack
	size := envelope
	for _, a := range attacks {
		b, err := json.Marshal(a)
		n := len(b) + 1
		if err != nil {
			n = 0
		}
		if len(cur) > 0 && size+n > limit {
			out = append(out, cur)
			cur, size = nil, envelope
		}
		cur = append(cur, a)
		size += n
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	return out
}

// sendOneBatch sends a batch of attacks to the platform with automatic failover.
// There is no sleep between attempts: each failure moves the failover manager to
// another receiver, so the retry goes somewhere else rather than hammering the
// same one. Only connection errors and 5xx answers count as receiver failures;
// a 4xx means the request itself was refused and another receiver would refuse
// it too.
func (c *Client) sendOneBatch(ctx context.Context, attacks []*honeypot.Attack) error {
	maxAttempts := 3
	var lastErr error

	for attempt := 0; attempt < maxAttempts; attempt++ {
		url := fmt.Sprintf("%s/v1/agent/attacks", c.receiverURL())

		req := AttackBatchRequest{
			AgentID: c.agentID,
			Attacks: attacks,
		}

		body, err := json.Marshal(req)
		if err != nil {
			return fmt.Errorf("failed to marshal attacks: %w", err)
		}

		httpReq, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(body))
		if err != nil {
			return fmt.Errorf("failed to create request: %w", err)
		}

		httpReq.Header.Set("Authorization", c.receiverAuthHeader())
		httpReq.Header.Set("Content-Type", "application/json")

		resp, err := c.httpClient.Do(httpReq)
		if err != nil {
			lastErr = err
			if c.failoverMgr != nil {
				c.failoverMgr.RecordFailure(fmt.Sprintf("connection error: %v", err))
				// Report the newest failover event without blocking the retry.
				// This reports the last recorded event, which is a repeat when
				// the manager was already offline and recorded nothing new.
				go c.failoverMgr.ReportFailoverEvent(ctx, c.failoverMgr.GetFailoverEvents()[len(c.failoverMgr.GetFailoverEvents())-1])
			}
			continue
		}

		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusAccepted {
			resp.Body.Close()
			lastErr = fmt.Errorf("batch submission failed with status: %d", resp.StatusCode)
			if c.failoverMgr != nil && resp.StatusCode >= 500 {
				c.failoverMgr.RecordFailure(fmt.Sprintf("server error: %d", resp.StatusCode))
			}
			continue
		}

		resp.Body.Close()
		// Success - record it
		if c.failoverMgr != nil {
			c.failoverMgr.RecordSuccess()
		}
		return nil
	}

	// All attempts failed. The counter only feeds status output; the attacks
	// themselves stay unsynced in local storage.
	if c.failoverMgr != nil && c.failoverMgr.GetState() == StateOffline {
		c.failoverMgr.IncrementOfflineData()
	}

	return fmt.Errorf("failed to send attacks after %d attempts: %w", maxAttempts, lastErr)
}

// filterAttacksByTier removes data based on the tier before an HTTP batch:
//   - Free: basic attack info only (IP, port, service, timestamp, banned flag)
//   - Starter: adds the payload and what was extracted from it (no banner)
//   - Pro: everything including the banner and CVE matches
//
// The honeypot already withholds payload capture on lower tiers; filtering
// again here means a tier downgrade takes effect for attacks recorded before it.
func (c *Client) filterAttacksByTier(attacks []*honeypot.Attack) []*honeypot.Attack {
	if c.token.Tier == "pro" {
		// Pro tier gets everything
		return attacks
	}

	filtered := make([]*honeypot.Attack, len(attacks))
	for i, a := range attacks {
		// Free tier: basic info only
		filtered[i] = &honeypot.Attack{
			ID:         a.ID,
			Timestamp:  a.Timestamp,
			SourceIP:   a.SourceIP,
			TargetPort: a.TargetPort,
			Service:    a.Service,
			WasBanned:  a.WasBanned,

			SourceUnverified: a.SourceUnverified,
		}

		// Starter tier: full payload analysis (no banner)
		if c.token.Tier == "starter" {
			filtered[i].SourcePort = a.SourcePort
			filtered[i].AttackType = a.AttackType
			filtered[i].PayloadHex = a.PayloadHex
			filtered[i].PayloadASCII = a.PayloadASCII
			filtered[i].PayloadSize = a.PayloadSize
			filtered[i].Credentials = a.Credentials
			filtered[i].Commands = a.Commands
			filtered[i].Exploits = a.Exploits
			filtered[i].Duration = a.Duration
			filtered[i].Files = a.Files
			filtered[i].FileData = a.FileData
		}
	}

	return filtered
}

// HeartbeatRequest for agent heartbeat
type HeartbeatRequest struct {
	AgentID      string `json:"agent_id"`
	Uptime       int64  `json:"uptime"`
	TotalAttacks int64  `json:"attacks_total"`
	BansActive   int64  `json:"bans_active"`
	BansTotal    int64  `json:"bans_total,omitempty"`
	PortsNo      int    `json:"ports_no"`
	InternalIP   string `json:"internal_ip,omitempty"`
	IPv6         string `json:"ipv6,omitempty"`
}

// HeartbeatResponse from the server. ForceRelogin asks the agent to register
// again (its tier or server binding changed); Tier, when set, is the tier the
// platform now holds for this server.
type HeartbeatResponse struct {
	OK           bool   `json:"ok"`
	ForceRelogin bool   `json:"force_relogin"`
	Tier         string `json:"tier,omitempty"`
}

// Heartbeat sends a heartbeat to the platform with failover support. It is
// the HTTP fallback for when the stream is down, and the storage package also
// uses an empty heartbeat as its connectivity probe.
func (c *Client) Heartbeat(ctx context.Context, req HeartbeatRequest) (*HeartbeatResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal heartbeat: %w", err)
	}

	// Same retry policy as sendOneBatch: three attempts, each on whichever
	// receiver the failover manager now prefers.
	maxAttempts := 3
	var lastErr error

	for attempt := 0; attempt < maxAttempts; attempt++ {
		url := fmt.Sprintf("%s/v1/agent/heartbeat", c.receiverURL())

		httpReq, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(body))
		if err != nil {
			return nil, fmt.Errorf("failed to create request: %w", err)
		}

		httpReq.Header.Set("Authorization", c.receiverAuthHeader())
		httpReq.Header.Set("Content-Type", "application/json")

		resp, err := c.httpClient.Do(httpReq)
		if err != nil {
			lastErr = fmt.Errorf("failed to send heartbeat: %w", err)
			if c.failoverMgr != nil {
				c.failoverMgr.RecordFailure(fmt.Sprintf("heartbeat connection error: %v", err))
			}
			continue
		}

		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			lastErr = fmt.Errorf("heartbeat failed with status: %d", resp.StatusCode)
			if c.failoverMgr != nil && resp.StatusCode >= 500 {
				c.failoverMgr.RecordFailure(fmt.Sprintf("heartbeat server error: %d", resp.StatusCode))
			}
			continue
		}

		// Parse response body
		var hbResp HeartbeatResponse
		if err := json.NewDecoder(resp.Body).Decode(&hbResp); err != nil {
			resp.Body.Close()
			// Older receivers answer 200 with no body; the heartbeat still
			// arrived, so that is success with nothing to act on.
			if c.failoverMgr != nil {
				c.failoverMgr.RecordSuccess()
			}
			return &HeartbeatResponse{OK: true}, nil
		}
		resp.Body.Close()

		// Success - record it
		if c.failoverMgr != nil {
			c.failoverMgr.RecordSuccess()
		}
		return &hbResp, nil
	}

	return nil, lastErr
}

// WhitelistEntry represents an IP/CIDR in the whitelist
type WhitelistEntry struct {
	IPNetwork   string `json:"ip_network"`
	Description string `json:"description"`
}

// PortScanResult for submitting port scan results
type PortScanResult struct {
	AvailablePorts []int `json:"available_ports"`
}

// GetWhitelist fetches the dashboard whitelist from the platform. Used at start
// and after every reconnect; changes in between arrive as signed
// whitelist_update commands.
func (c *Client) GetWhitelist(ctx context.Context) ([]WhitelistEntry, error) {
	url := fmt.Sprintf("%s/v1/agent/whitelist", c.token.APIURL)

	httpReq, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	httpReq.Header.Set("Authorization", "Bearer "+c.token.CurrentSecret())

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch whitelist: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("failed to fetch whitelist with status: %d", resp.StatusCode)
	}

	var entries []WhitelistEntry
	if err := json.NewDecoder(resp.Body).Decode(&entries); err != nil {
		return nil, fmt.Errorf("failed to decode whitelist: %w", err)
	}

	return entries, nil
}

// SubmitPortScan sends port scan results to the platform. Not called by the
// agent in this edition.
func (c *Client) SubmitPortScan(ctx context.Context, serverID string, availablePorts []int) error {
	url := fmt.Sprintf("%s/v1/dashboard/servers/%s/port-scan", c.token.APIURL, serverID)

	result := PortScanResult{
		AvailablePorts: availablePorts,
	}

	body, err := json.Marshal(result)
	if err != nil {
		return fmt.Errorf("failed to marshal port scan result: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}

	httpReq.Header.Set("Authorization", "Bearer "+c.token.CurrentSecret())
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return fmt.Errorf("failed to submit port scan: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return fmt.Errorf("port scan submission failed with status: %d", resp.StatusCode)
	}

	return nil
}

// ValidateLicenseResponse from license validation
type ValidateLicenseResponse struct {
	Valid   bool   `json:"valid"`
	Tier    string `json:"tier"`
	Message string `json:"message,omitempty"`
}

// ValidateLicense validates the license/token with the cloud platform. A 401 is
// reported as an invalid license rather than an error, so callers can tell a
// revoked token from a network problem. Not called by the agent in this edition.
func (c *Client) ValidateLicense(ctx context.Context) (*ValidateLicenseResponse, error) {
	url := fmt.Sprintf("%s/v1/agent/validate", c.token.APIURL)

	httpReq, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	httpReq.Header.Set("Authorization", "Bearer "+c.token.CurrentSecret())

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("failed to validate license: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized {
		return &ValidateLicenseResponse{
			Valid:   false,
			Message: "Invalid or expired token",
		}, nil
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("license validation failed with status: %d", resp.StatusCode)
	}

	var result ValidateLicenseResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}

	return &result, nil
}

// AttackEntry represents an attack from the cloud API, as listed by
// `tarpit-pro attacks list`.
type AttackEntry struct {
	ID         string    `json:"id"`
	SourceIP   string    `json:"source_ip"`
	TargetPort int       `json:"target_port"`
	Service    string    `json:"service"`
	AttackType string    `json:"attack_type"`
	WasBanned  bool      `json:"was_banned"`
	CVE        string    `json:"cve"`
	Country    string    `json:"country"`
	Server     string    `json:"server"`
	Timestamp  time.Time `json:"timestamp"`
}

// GetAttacks fetches recent attacks from the cloud API: this server's only,
// or the whole fleet's when all is set.
func (c *Client) GetAttacks(ctx context.Context, limit int, ipFilter string, all bool) ([]AttackEntry, error) {
	q := neturl.Values{"limit": {strconv.Itoa(limit)}}
	if ipFilter != "" {
		q.Set("ip", ipFilter)
	}
	if all {
		q.Set("scope", "all")
	}
	url := c.token.APIURL + "/v1/agent/attacks/list?" + q.Encode()

	httpReq, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	httpReq.Header.Set("Authorization", "Bearer "+c.token.CurrentSecret())

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch attacks: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("failed to fetch attacks with status: %d", resp.StatusCode)
	}

	var attacks []AttackEntry
	if err := json.NewDecoder(resp.Body).Decode(&attacks); err != nil {
		return nil, fmt.Errorf("failed to decode attacks: %w", err)
	}

	return attacks, nil
}

// GetFleetBans fetches fleet bans from the platform. With since set only bans
// created after it are returned, which lets the agent poll every few minutes
// cheaply; nil asks for the full set, used once at start.
func (c *Client) GetFleetBans(ctx context.Context, since *time.Time) ([]FleetBan, error) {
	url := fmt.Sprintf("%s/v1/agent/fleet-bans", c.token.APIURL)
	if since != nil {
		url += "?since=" + since.Format(time.RFC3339)
	}

	httpReq, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	httpReq.Header.Set("Authorization", "Bearer "+c.token.CurrentSecret())

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch fleet bans: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("failed to fetch fleet bans with status: %d", resp.StatusCode)
	}

	var bans []FleetBan
	if err := json.NewDecoder(resp.Body).Decode(&bans); err != nil {
		return nil, fmt.Errorf("failed to decode fleet bans: %w", err)
	}

	return bans, nil
}

// FleetBan represents a fleet-wide ban
type FleetBan struct {
	IP        string    `json:"ip"`
	Reason    string    `json:"reason"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
	Permanent bool      `json:"permanent"`
}

// GetThreatFeed fetches the global threat feed: addresses the platform has
// scored as hostile across all customers. The agent decides locally which
// entries are confident enough to ban (package agent).
func (c *Client) GetThreatFeed(ctx context.Context, since time.Time) ([]ThreatEntry, error) {
	url := fmt.Sprintf("%s/v1/agent/threat-feed", c.token.APIURL)
	if !since.IsZero() {
		url += fmt.Sprintf("?since=%s", since.Format(time.RFC3339))
	}

	httpReq, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	httpReq.Header.Set("Authorization", "Bearer "+c.token.CurrentSecret())

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch threat feed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("failed to fetch threat feed with status: %d", resp.StatusCode)
	}

	var entries []ThreatEntry
	if err := json.NewDecoder(resp.Body).Decode(&entries); err != nil {
		return nil, fmt.Errorf("failed to decode threat feed: %w", err)
	}

	return entries, nil
}

// ThreatEntry represents an entry in the global threat feed
type ThreatEntry struct {
	IP          string   `json:"ip"`
	ThreatScore float64  `json:"threat_score"`
	Confidence  float64  `json:"confidence"`
	AttackTypes []string `json:"attack_types,omitempty"`
	IsBotnet    bool     `json:"is_botnet"`
	IsScanner   bool     `json:"is_scanner"`
}

// Agent represents a registered agent in the fleet
type Agent struct {
	ID       string    `json:"id"`
	Hostname string    `json:"hostname"`
	OS       string    `json:"os"`
	Arch     string    `json:"arch"`
	Version  string    `json:"version"`
	Online   bool      `json:"online"`
	LastSeen time.Time `json:"last_seen"`
}

// GetAgents fetches all agents in the company fleet
func (c *Client) GetAgents(ctx context.Context) ([]Agent, error) {
	url := fmt.Sprintf("%s/v1/agent/fleet", c.token.APIURL)

	httpReq, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	httpReq.Header.Set("Authorization", "Bearer "+c.token.CurrentSecret())

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch agents: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("failed to fetch agents with status: %d", resp.StatusCode)
	}

	var agents []Agent
	if err := json.NewDecoder(resp.Body).Decode(&agents); err != nil {
		return nil, fmt.Errorf("failed to decode agents: %w", err)
	}

	return agents, nil
}

// AIInsights represents AI-generated threat intelligence
type AIInsights struct {
	TopThreats []struct {
		IP             string  `json:"ip"`
		ThreatScore    float64 `json:"threat_score"`
		AttackCount    int     `json:"attack_count"`
		Classification string  `json:"classification"`
	} `json:"top_threats"`
	PermanentBanCandidates []struct {
		IP           string  `json:"ip"`
		Reason       string  `json:"reason"`
		OffenseCount int     `json:"offense_count"`
		ThreatScore  float64 `json:"threat_score"`
	} `json:"permanent_ban_candidates"`
	SubnetAnalysis []struct {
		Subnet         string  `json:"subnet"`
		IPCount        int     `json:"ip_count"`
		TotalAttacks   int     `json:"total_attacks"`
		AvgThreatScore float64 `json:"avg_threat_score"`
	} `json:"subnet_analysis"`
	AttackPatterns []struct {
		Hour  int `json:"hour"`
		Count int `json:"count"`
	} `json:"attack_patterns"`
}

// GetAIInsights fetches AI-generated threat insights (Pro tier only). Used by
// the CLI; the platform computes them, the agent only displays them.
func (c *Client) GetAIInsights(ctx context.Context) (*AIInsights, error) {
	url := fmt.Sprintf("%s/v1/agent/ai/insights", c.token.APIURL)

	httpReq, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	httpReq.Header.Set("Authorization", "Bearer "+c.token.CurrentSecret())

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch AI insights: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("failed to fetch AI insights with status: %d", resp.StatusCode)
	}

	var insights AIInsights
	if err := json.NewDecoder(resp.Body).Decode(&insights); err != nil {
		return nil, fmt.Errorf("failed to decode AI insights: %w", err)
	}

	return &insights, nil
}

// ApplyPermanentBan reports a permanent ban, made from the CLI, to the platform.
func (c *Client) ApplyPermanentBan(ctx context.Context, ip string) error {
	url := fmt.Sprintf("%s/v1/agent/permanent-ban", c.token.APIURL)

	body, err := json.Marshal(map[string]string{"ip": ip})
	if err != nil {
		return fmt.Errorf("failed to marshal request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}

	httpReq.Header.Set("Authorization", "Bearer "+c.token.CurrentSecret())
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return fmt.Errorf("failed to apply permanent ban: %w", err)
	}
	defer resp.Body.Close()

	// 202 means the platform kept the ban local to this server until another
	// server sees the same IP; the local ban stands, so it is not a failure.
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusAccepted {
		return fmt.Errorf("failed to apply permanent ban with status: %d", resp.StatusCode)
	}

	return nil
}

// FirewallRule represents a firewall rule from the platform
type FirewallRule struct {
	ID            string     `json:"id"`
	Action        string     `json:"action"`
	Protocol      string     `json:"protocol"`
	SourceIP      *string    `json:"source_ip,omitempty"`
	DestinationIP *string    `json:"destination_ip,omitempty"`
	RemotePort    *int       `json:"remote_port,omitempty"`
	LocalPort     *int       `json:"local_port,omitempty"`
	Comment       *string    `json:"comment,omitempty"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	RuleID        string     `json:"rule_id,omitempty"`
	Enabled       *bool      `json:"enabled,omitempty"`
	IsActive      *bool      `json:"is_active,omitempty"`
}

// EffectiveID prefers rule_id, the field the platform now sends explicitly.
func (r FirewallRule) EffectiveID() string {
	if r.RuleID != "" {
		return r.RuleID
	}
	return r.ID
}

// IsEnabled reads the explicit enabled flag, then is_active; a rule the
// platform lists without either is active, which is all it used to send.
func (r FirewallRule) IsEnabled() bool {
	if r.Enabled != nil {
		return *r.Enabled
	}
	if r.IsActive != nil {
		return *r.IsActive
	}
	return true
}

// GetFirewallRules fetches the platform's full rule set for this server. The
// agent reconciles its firewall to this set at start, on reconnect and every
// few minutes, so a missed push is corrected without operator action.
// serverID must be the servers.id the platform reported at registration,
// not the agent ID: server-scoped rules are stored against the server.
func (c *Client) GetFirewallRules(ctx context.Context, serverID string) ([]FirewallRule, error) {
	url := fmt.Sprintf("%s/v1/agent/firewall/rules", c.token.APIURL)
	if serverID != "" {
		url += "?server_id=" + neturl.QueryEscape(serverID)
	}

	httpReq, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	httpReq.Header.Set("Authorization", "Bearer "+c.token.CurrentSecret())

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch firewall rules: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("failed to fetch firewall rules with status: %d", resp.StatusCode)
	}

	var rules []FirewallRule
	if err := json.NewDecoder(resp.Body).Decode(&rules); err != nil {
		return nil, fmt.Errorf("failed to decode firewall rules: %w", err)
	}

	return rules, nil
}

// FetchReceivers fetches the full list of active receivers from the platform
// and stores them for failover purposes, replacing the built-in list.
func (c *Client) FetchReceivers(ctx context.Context) error {
	if c.failoverMgr == nil {
		return nil
	}
	return c.failoverMgr.FetchReceivers(ctx)
}

// StartPrimaryRecoveryLoop starts the background primary recovery loop
func (c *Client) StartPrimaryRecoveryLoop(ctx context.Context) {
	if c.failoverMgr != nil {
		go c.failoverMgr.StartPrimaryRecoveryLoop(ctx)
	}
}

// GetFailoverState returns the current failover state
func (c *Client) GetFailoverState() string {
	if c.failoverMgr == nil {
		return "unknown"
	}
	return c.failoverMgr.GetState().String()
}

// GetOfflineStats returns offline duration and data count
func (c *Client) GetOfflineStats() (duration time.Duration, dataCount int64) {
	if c.failoverMgr == nil {
		return 0, 0
	}
	return c.failoverMgr.GetOfflineStats()
}

// CustomBanner represents a custom banner from the platform
type CustomBanner struct {
	Port        int    `json:"port"`
	ServiceName string `json:"service_name"`
	BannerText  string `json:"banner_text"`
}

// GetBanners fetches custom service banners from the platform. They replace the
// default greeting a decoy port sends, so a fleet can present banners matching
// the software the customer actually runs.
func (c *Client) GetBanners(ctx context.Context) ([]CustomBanner, error) {
	url := fmt.Sprintf("%s/v1/agent/banners", c.token.APIURL)

	httpReq, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	httpReq.Header.Set("Authorization", "Bearer "+c.token.CurrentSecret())

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch banners: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		// Non-pro tiers get empty banners, which is fine
		if resp.StatusCode == http.StatusForbidden {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to fetch banners with status: %d", resp.StatusCode)
	}

	var result struct {
		Banners []CustomBanner `json:"banners"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("failed to decode banners: %w", err)
	}

	return result.Banners, nil
}
