package ban

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"strings"
	"time"
)

// Agents up to 1.122 installed without a ban duration put bans in the
// nftables sets with no timeout, so they never ran out. This file gives those
// entries an end.

// timedBan is one address and how long it stays banned.
type timedBan struct {
	ip     string
	d      time.Duration
	reason string
}

// unexpiringLister is a backend that can hold bans without a timeout.
type unexpiringLister interface {
	listUnexpiring() ([]string, error)
	retime([]timedBan) error
}

// ExpireUnexpiring gives every firewall ban without a timeout what its cache
// entry has left, or the default duration when the cache does not know it.
// It returns the addresses the cache did not know, whose real expiry only the
// fleet database has; pass them to SettleUnexpiring once it has been read.
func (m *Manager) ExpireUnexpiring() []string {
	b, ok := m.backend.(unexpiringLister)
	if !ok || m.BansDisabled() {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	ips, err := b.listUnexpiring()
	if err != nil || len(ips) == 0 {
		return nil
	}
	bans := make([]timedBan, 0, len(ips))
	var unknown []string
	for _, ip := range ips {
		e, cached := m.cache.GetEntry(ip)
		if !cached {
			e = BanEntry{Reason: serverRuleReason, ExpiresAt: time.Now().Add(orDefault(m.duration))}
			m.cache.AddWithReason(ip, orDefault(m.duration), serverRuleReason)
		}
		if e.Reason == serverRuleReason {
			unknown = append(unknown, ip)
		}
		bans = append(bans, timedBan{ip, time.Until(e.ExpiresAt), e.Reason})
	}
	if err := b.retime(bans); err != nil {
		log.Printf("Failed to give %d bans without an expiry one: %v", len(bans), err)
		return nil
	}
	log.Printf("Gave %d bans without an expiry one", len(bans))
	return unknown
}

// SettleUnexpiring applies the fleet database to the addresses
// ExpireUnexpiring returned: a ban still active there gets its real
// remaining time from remaining, any other ran out and is lifted.
func (m *Manager) SettleUnexpiring(ips []string, remaining map[string]time.Duration) (kept, lifted int) {
	b, ok := m.backend.(unexpiringLister)
	if !ok {
		return 0, 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var bans []timedBan
	for _, ip := range ips {
		// Banned again or lifted since: that decision stands.
		if e, ok := m.cache.GetEntry(ip); !ok || e.Reason != serverRuleReason {
			continue
		}
		if d := remaining[ip]; d > 0 {
			bans = append(bans, timedBan{ip, d, "fleet_ban"})
			continue
		}
		if err := m.backend.Unban(ip); err != nil {
			continue
		}
		m.cache.Remove(ip)
		lifted++
	}
	if len(bans) == 0 {
		return 0, lifted
	}
	if err := b.retime(bans); err != nil {
		log.Printf("Failed to set the fleet expiry on %d bans: %v", len(bans), err)
		return 0, lifted
	}
	for _, t := range bans {
		m.cache.AddWithReason(t.ip, t.d, t.reason)
	}
	return len(bans), lifted
}

func (n *NftablesBackend) listUnexpiring() ([]string, error) {
	var out []string
	for _, set := range []string{nftSetName, nftSet6Name} {
		data, err := fwExec("nft", "-j", "list", "set", "inet", nftTableName, set)
		if err != nil {
			return nil, err
		}
		ips, err := parseNftUnexpiring(data)
		if err != nil {
			return nil, err
		}
		out = append(out, ips...)
	}
	return out, nil
}

// parseNftUnexpiring returns the set elements that carry no timeout. Newer
// kernels print a timeout of zero for them, older ones leave it out.
func parseNftUnexpiring(data []byte) ([]string, error) {
	var doc struct {
		Nftables []struct {
			Set *struct {
				Elem []json.RawMessage `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	var out []string
	for _, obj := range doc.Nftables {
		if obj.Set == nil {
			continue
		}
		for _, raw := range obj.Set.Elem {
			var ip string
			if json.Unmarshal(raw, &ip) != nil {
				var w struct {
					Elem struct {
						Val     json.RawMessage `json:"val"`
						Timeout int64           `json:"timeout"`
						Expires int64           `json:"expires"`
					} `json:"elem"`
				}
				if json.Unmarshal(raw, &w) != nil || w.Elem.Timeout > 0 || w.Elem.Expires > 0 ||
					json.Unmarshal(w.Elem.Val, &ip) != nil {
					continue
				}
			}
			if net.ParseIP(ip) != nil {
				out = append(out, ip)
			}
		}
	}
	return out, nil
}

// retimeBatch bounds one nft transaction.
const retimeBatch = 500

// retime replaces elements in one transaction per batch, so no address is
// open between losing its old entry and getting the new one.
func (n *NftablesBackend) retime(bans []timedBan) error {
	for len(bans) > 0 {
		k := min(len(bans), retimeBatch)
		if _, err := fwExecInput(nftRetimeScript(bans[:k]), "nft", "-f", "-"); err != nil {
			return fwErr(err)
		}
		bans = bans[k:]
	}
	return nil
}

func nftRetimeScript(bans []timedBan) string {
	var b strings.Builder
	for _, t := range bans {
		ip := net.ParseIP(t.ip)
		if ip == nil {
			continue
		}
		set := setFor(ip)
		// add first: deleting an element that ran out meanwhile would fail
		// the whole transaction.
		fmt.Fprintf(&b, "add element inet %s %s { %s }\n", nftTableName, set, ip)
		fmt.Fprintf(&b, "delete element inet %s %s { %s }\n", nftTableName, set, ip)
		fmt.Fprintf(&b, "add element inet %s %s { %s timeout %s comment \"%s\" }\n",
			nftTableName, set, ip, formatDuration(max(t.d, time.Second)), sanitizeComment(t.reason))
	}
	return b.String()
}
