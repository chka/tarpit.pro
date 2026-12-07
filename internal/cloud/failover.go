// This file chooses which receiver the agent talks to. Receivers are
// interchangeable relays in several regions, so losing one should cost the
// agent seconds, not data: every request failure moves the agent one step down
// a fixed ladder (primary, secondary, any listed receiver, offline), and a
// background probe moves it back to the primary once that recovers.

package cloud

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/tarpit-pro/tarpit-agent/internal/token"
)

// ReceiverInfo represents a receiver endpoint
type ReceiverInfo struct {
	ID       string `json:"id"`
	URL      string `json:"url"`
	Hostname string `json:"hostname"`
	Region   string `json:"region"`
	Healthy  bool   `json:"healthy"`
}

// FailoverState tracks the current failover state. The states are ordered as a
// ladder; RecordFailure only ever moves down it and only TryPrimaryRecovery
// jumps back to the top.
type FailoverState int

const (
	StateOnPrimary FailoverState = iota
	StateOnSecondary
	StateOnFallback
	StateOffline
)

func (s FailoverState) String() string {
	switch s {
	case StateOnPrimary:
		return "primary"
	case StateOnSecondary:
		return "secondary"
	case StateOnFallback:
		return "fallback"
	case StateOffline:
		return "offline"
	default:
		return "unknown"
	}
}

// FailoverEvent represents a failover event for monitoring
type FailoverEvent struct {
	Timestamp   time.Time     `json:"timestamp"`
	FromState   FailoverState `json:"from_state"`
	ToState     FailoverState `json:"to_state"`
	Reason      string        `json:"reason"`
	ReceiverURL string        `json:"receiver_url,omitempty"`
}

// FailoverManager manages receiver failover and offline resilience
type FailoverManager struct {
	token      *token.Token
	httpClient *http.Client

	mu                sync.RWMutex
	state             FailoverState
	activeReceiverURL string
	receivers         []ReceiverInfo // Full list of receivers for fallback
	failoverEvents    []FailoverEvent

	// Offline tracking
	offlineSince     time.Time
	offlineDataCount int64

	// Primary retry state
	lastPrimaryAttempt time.Time
	primaryRetryCount  int

	// Callbacks. They are invoked without fm.mu held, so they may call back
	// into the manager.
	onStateChange    func(FailoverState, string)
	onFailoverEvent  func(FailoverEvent)
	onReceiversFetch func([]ReceiverInfo)
}

// defaultReceivers is the last resort when the API is unreachable and has
// never supplied its own list. FetchReceivers replaces it. These are the
// public TarPit.pro receivers; see the package documentation for what that
// implies for an agent pointed at a different platform.
var defaultReceivers = []ReceiverInfo{
	{ID: "eu02", URL: "https://receiver-eu02.tarpit.pro", Hostname: "receiver-eu02.tarpit.pro", Region: "eu-west", Healthy: true},
	{ID: "us-east", URL: "https://receiver-us-east.tarpit.pro", Hostname: "receiver-us-east.tarpit.pro", Region: "us-east", Healthy: true},
	{ID: "asia", URL: "https://receiver-asia.tarpit.pro", Hostname: "receiver-asia.tarpit.pro", Region: "asia-southeast", Healthy: true},
}

// NewFailoverManager creates a new failover manager
func NewFailoverManager(tok *token.Token) *FailoverManager {
	// Start with default receivers as fallback
	receivers := make([]ReceiverInfo, len(defaultReceivers))
	copy(receivers, defaultReceivers)

	return &FailoverManager{
		token: tok,
		httpClient: &http.Client{
			Timeout:   10 * time.Second,
			Transport: newSecureTransport(nil),
		},
		state:             StateOnPrimary,
		activeReceiverURL: tok.ReceiverURL,
		receivers:         receivers,
		failoverEvents:    make([]FailoverEvent, 0, 100),
	}
}

// SetCallbacks sets the failover event callbacks
func (fm *FailoverManager) SetCallbacks(
	onStateChange func(FailoverState, string),
	onFailoverEvent func(FailoverEvent),
	onReceiversFetch func([]ReceiverInfo),
) {
	fm.onStateChange = onStateChange
	fm.onFailoverEvent = onFailoverEvent
	fm.onReceiversFetch = onReceiversFetch
}

// GetState returns the current failover state
func (fm *FailoverManager) GetState() FailoverState {
	fm.mu.RLock()
	defer fm.mu.RUnlock()
	return fm.state
}

// GetActiveReceiverURL returns the currently active receiver URL, or the API
// URL when no receiver is configured; the API accepts the same agent endpoints.
func (fm *FailoverManager) GetActiveReceiverURL() string {
	fm.mu.RLock()
	defer fm.mu.RUnlock()
	if fm.activeReceiverURL != "" {
		return fm.activeReceiverURL
	}
	return fm.token.APIURL
}

// GetOfflineStats returns offline duration and data count
func (fm *FailoverManager) GetOfflineStats() (duration time.Duration, dataCount int64) {
	fm.mu.RLock()
	defer fm.mu.RUnlock()

	if fm.state == StateOffline && !fm.offlineSince.IsZero() {
		duration = time.Since(fm.offlineSince)
	}
	dataCount = fm.offlineDataCount
	return
}

// FetchReceivers fetches the full list of active receivers from the platform
func (fm *FailoverManager) FetchReceivers(ctx context.Context) error {
	url := fmt.Sprintf("%s/v1/agent/receivers", fm.token.APIURL)

	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+fm.token.CurrentSecret())

	resp, err := fm.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("failed to fetch receivers: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("failed to fetch receivers with status: %d", resp.StatusCode)
	}

	var receivers []ReceiverInfo
	if err := json.NewDecoder(resp.Body).Decode(&receivers); err != nil {
		return fmt.Errorf("failed to decode receivers: %w", err)
	}

	// The list comes from the network; a non-TLS entry would carry the secret
	// in cleartext, so it is dropped rather than trusted. Filtering in place
	// reuses the decoded slice.
	secure := receivers[:0]
	for _, r := range receivers {
		if err := RequireSecureURL(r.URL); err != nil {
			log.Printf("Ignoring receiver %s: %v", r.ID, err)
			continue
		}
		secure = append(secure, r)
	}
	receivers = secure

	fm.mu.Lock()
	fm.receivers = receivers
	fm.mu.Unlock()

	if fm.onReceiversFetch != nil {
		fm.onReceiversFetch(receivers)
	}

	log.Printf("Fetched %d receivers from platform", len(receivers))
	return nil
}

// GetReceivers returns the cached list of receivers. The slice is shared, not
// copied; callers must not modify it.
func (fm *FailoverManager) GetReceivers() []ReceiverInfo {
	fm.mu.RLock()
	defer fm.mu.RUnlock()
	return fm.receivers
}

// RecordFailure records a failure for the current receiver and moves one step
// down the ladder. There is no failure threshold: receivers are cheap to switch
// between and a single failed request is enough evidence to try another.
// In the fallback state it moves to another listed receiver; it goes offline
// only when the list holds no receiver other than the current one, so with two
// or more listed receivers it keeps rotating instead.
func (fm *FailoverManager) RecordFailure(reason string) {
	fm.mu.Lock()
	defer fm.mu.Unlock()

	oldState := fm.state

	switch fm.state {
	case StateOnPrimary:
		// Try secondary
		if fm.token.FallbackURL != "" {
			fm.state = StateOnSecondary
			fm.activeReceiverURL = fm.token.FallbackURL
			log.Printf("Failover: primary unavailable, switching to secondary (%s)", fm.token.FallbackURL)
		} else if len(fm.receivers) > 0 {
			// Try a random receiver from the list
			fm.state = StateOnFallback
			fm.activeReceiverURL = fm.selectRandomReceiver()
			log.Printf("Failover: primary unavailable, switching to fallback (%s)", fm.activeReceiverURL)
		} else {
			fm.state = StateOffline
			fm.offlineSince = time.Now()
			log.Println("Failover: all receivers unavailable, going offline")
		}

	case StateOnSecondary:
		// Try fallback list
		if len(fm.receivers) > 0 {
			fm.state = StateOnFallback
			fm.activeReceiverURL = fm.selectRandomReceiver()
			log.Printf("Failover: secondary unavailable, switching to fallback (%s)", fm.activeReceiverURL)
		} else {
			fm.state = StateOffline
			fm.offlineSince = time.Now()
			log.Println("Failover: all receivers unavailable, going offline")
		}

	case StateOnFallback:
		// Try another fallback or go offline
		altReceiver := fm.selectAlternateReceiver(fm.activeReceiverURL)
		if altReceiver != "" {
			fm.activeReceiverURL = altReceiver
			log.Printf("Failover: trying alternate fallback (%s)", altReceiver)
		} else {
			fm.state = StateOffline
			fm.offlineSince = time.Now()
			log.Println("Failover: all receivers unavailable, going offline")
		}

	case StateOffline:
		// Already offline, nothing to do
		return
	}

	// Record event
	event := FailoverEvent{
		Timestamp:   time.Now(),
		FromState:   oldState,
		ToState:     fm.state,
		Reason:      reason,
		ReceiverURL: fm.activeReceiverURL,
	}
	fm.failoverEvents = append(fm.failoverEvents, event)

	// Keep only the last 100 events so a long outage cannot grow memory.
	if len(fm.failoverEvents) > 100 {
		fm.failoverEvents = fm.failoverEvents[len(fm.failoverEvents)-100:]
	}

	// Notify callbacks with the lock released: the agent's state callback closes
	// the stream, which can lead back into this manager.
	state := fm.state
	url := fm.activeReceiverURL
	fm.mu.Unlock()

	if fm.onStateChange != nil {
		fm.onStateChange(state, url)
	}
	if fm.onFailoverEvent != nil {
		fm.onFailoverEvent(event)
	}

	fm.mu.Lock() // Re-lock for the deferred unlock.
}

// RecordSuccess records a successful connection. Leaving the offline state
// lands on "fallback", whichever receiver answered, because only the primary
// recovery probe may declare the primary healthy again.
func (fm *FailoverManager) RecordSuccess() {
	fm.mu.Lock()
	defer fm.mu.Unlock()

	if fm.state == StateOffline {
		// Coming back online
		fm.state = StateOnFallback
		fm.offlineSince = time.Time{}
		log.Printf("Back online via %s", fm.activeReceiverURL)
	}
}

// TryPrimaryRecovery attempts to reconnect to primary receiver.
// Returns true if primary is available and should be used.
//
// The probe is an unauthenticated GET of /health with a 5 second timeout; it
// sends no credential, which is why it does not go through the TLS-only
// transport. Probes are limited to one a minute however often this is called.
func (fm *FailoverManager) TryPrimaryRecovery(ctx context.Context) bool {
	fm.mu.Lock()

	// Only try if we're not already on primary
	if fm.state == StateOnPrimary {
		fm.mu.Unlock()
		return true
	}

	if time.Since(fm.lastPrimaryAttempt) < time.Minute {
		fm.mu.Unlock()
		return false
	}
	fm.lastPrimaryAttempt = time.Now()
	primaryURL := fm.token.ReceiverURL
	fm.mu.Unlock()

	if primaryURL == "" {
		return false
	}

	// Try to reach primary
	url := fmt.Sprintf("%s/health", primaryURL)
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return false
	}

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		debugLog("Primary recovery check failed: %v", err)
		return false
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return false
	}

	// Primary is back. The state callback lets the agent drop its current
	// stream so the next connection goes to the primary.
	fm.mu.Lock()
	oldState := fm.state
	fm.state = StateOnPrimary
	fm.activeReceiverURL = primaryURL
	fm.primaryRetryCount = 0

	event := FailoverEvent{
		Timestamp:   time.Now(),
		FromState:   oldState,
		ToState:     StateOnPrimary,
		Reason:      "primary_recovered",
		ReceiverURL: primaryURL,
	}
	fm.failoverEvents = append(fm.failoverEvents, event)
	fm.mu.Unlock()

	log.Printf("Primary receiver recovered, switching back to %s", primaryURL)

	if fm.onStateChange != nil {
		fm.onStateChange(StateOnPrimary, primaryURL)
	}
	if fm.onFailoverEvent != nil {
		fm.onFailoverEvent(event)
	}

	return true
}

// IncrementOfflineData counts a batch that could not be delivered while
// offline. It is a statistic only; the data itself stays in local storage.
func (fm *FailoverManager) IncrementOfflineData() {
	fm.mu.Lock()
	defer fm.mu.Unlock()
	fm.offlineDataCount++
}

// ResetOfflineData resets the offline data counter (after successful flush)
func (fm *FailoverManager) ResetOfflineData() {
	fm.mu.Lock()
	defer fm.mu.Unlock()
	fm.offlineDataCount = 0
}

// GetFailoverEvents returns recent failover events
func (fm *FailoverManager) GetFailoverEvents() []FailoverEvent {
	fm.mu.RLock()
	defer fm.mu.RUnlock()

	events := make([]FailoverEvent, len(fm.failoverEvents))
	copy(events, fm.failoverEvents)
	return events
}

// selectRandomReceiver selects a receiver from the list, preferring ones that
// are healthy and not the primary or secondary that just failed, and relaxing
// those preferences step by step until something is left. Callers hold fm.mu.
func (fm *FailoverManager) selectRandomReceiver() string {
	// First try: healthy receivers excluding primary and fallback
	healthy := make([]ReceiverInfo, 0)
	for _, r := range fm.receivers {
		if r.Healthy && r.URL != fm.token.ReceiverURL && r.URL != fm.token.FallbackURL {
			healthy = append(healthy, r)
		}
	}

	// Second try: any receiver excluding primary and fallback
	if len(healthy) == 0 {
		for _, r := range fm.receivers {
			if r.URL != fm.token.ReceiverURL && r.URL != fm.token.FallbackURL {
				healthy = append(healthy, r)
			}
		}
	}

	// Third try: any healthy receiver (including primary/fallback - they might be back up)
	if len(healthy) == 0 {
		for _, r := range fm.receivers {
			if r.Healthy {
				healthy = append(healthy, r)
			}
		}
	}

	// Last resort: any receiver at all
	if len(healthy) == 0 {
		healthy = fm.receivers
	}

	if len(healthy) == 0 {
		return ""
	}

	// The clock's nanoseconds serve as a cheap random index. It only needs to
	// spread a fleet of agents across receivers, not resist prediction.
	idx := time.Now().UnixNano() % int64(len(healthy))
	return healthy[idx].URL
}

// selectAlternateReceiver selects a receiver different from the current one.
// Callers hold fm.mu.
func (fm *FailoverManager) selectAlternateReceiver(current string) string {
	// First: try any healthy receiver different from current
	for _, r := range fm.receivers {
		if r.URL != current && r.Healthy {
			return r.URL
		}
	}
	// Second: try any receiver different from current
	for _, r := range fm.receivers {
		if r.URL != current {
			return r.URL
		}
	}
	return ""
}

// ReportFailoverEvent reports a failover event to the platform for monitoring.
// It goes to the central API rather than a receiver, since a receiver failing
// is usually the reason for the event. Errors are swallowed: monitoring must
// never hold up delivery.
func (fm *FailoverManager) ReportFailoverEvent(ctx context.Context, event FailoverEvent) error {
	url := fmt.Sprintf("%s/v1/agent/failover-event", fm.token.APIURL)

	body, err := json.Marshal(event)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+fm.token.CurrentSecret())
	req.Header.Set("Content-Type", "application/json")

	// Use a dedicated client for reporting (don't block main operations)
	client := &http.Client{Timeout: 5 * time.Second, Transport: newSecureTransport(nil)}
	resp, err := client.Do(req)
	if err != nil {
		// Non-fatal - just log
		debugLog("Failed to report failover event: %v", err)
		return nil
	}
	defer resp.Body.Close()

	return nil
}

// StartPrimaryRecoveryLoop probes the primary every 5 minutes until ctx ends.
// Once back on the primary each tick is a no-op.
func (fm *FailoverManager) StartPrimaryRecoveryLoop(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			fm.TryPrimaryRecovery(ctx)
		}
	}
}
