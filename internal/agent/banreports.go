package agent

import (
	"sync"
	"time"
)

// banReports remembers when each source was last reported to the fleet, so a
// server that never blocks the attacker itself reports it once per ban period.
type banReports struct {
	mu   sync.Mutex
	last map[string]time.Time
}

func newBanReports() *banReports { return &banReports{last: map[string]time.Time{}} }

// reportEvery is how long one report covers: the fleet ban it causes lasts
// the agent's ban duration, one longer than a day is renewed daily.
func reportEvery(banFor time.Duration) time.Duration {
	if banFor <= 0 || banFor > 24*time.Hour {
		return 24 * time.Hour
	}
	return banFor
}

// due records a report for ip and returns true unless one went out within
// every. When the table is full of live entries the source goes unreported
// rather than growing memory without bound. The table shares its size limit
// with the flood guard, and expired entries are only swept when it is full,
// which keeps the common path to one map lookup.
func (r *banReports) due(ip string, now time.Time, every time.Duration) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if t, ok := r.last[ip]; ok && now.Sub(t) < every {
		return false
	}
	if len(r.last) >= floodMaxSources {
		for k, t := range r.last {
			if now.Sub(t) >= every {
				delete(r.last, k)
			}
		}
		if len(r.last) >= floodMaxSources {
			return false
		}
	}
	r.last[ip] = now
	return true
}
