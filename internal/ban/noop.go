package ban

import (
	"log"
	"time"
)

// NoopBackend is the backend for platforms without a supported firewall. It
// logs what it would have done, so the honeypot still runs and reports while
// enforcement is visibly absent. The Manager's cache still records bans.
type NoopBackend struct{}

// NewNoopBackend creates a new no-op backend
func NewNoopBackend() *NoopBackend {
	return &NoopBackend{}
}

// Ban logs the ban but doesn't actually ban
func (n *NoopBackend) Ban(ip string, duration time.Duration, reason string) error {
	log.Printf("NOOP: Would ban %s for %s: %s", ip, duration, reason)
	return nil
}

// Unban logs the unban but doesn't actually unban
func (n *NoopBackend) Unban(ip string) error {
	log.Printf("NOOP: Would unban %s", ip)
	return nil
}

// IsBanned always returns false
func (n *NoopBackend) IsBanned(ip string) (bool, error) {
	return false, nil
}

// ListBanned returns empty list
func (n *NoopBackend) ListBanned() ([]string, error) {
	return nil, nil
}
