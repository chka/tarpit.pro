package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tarpit-pro/tarpit-agent/internal/honeypot"
	"github.com/tarpit-pro/tarpit-agent/internal/webguard"
)

// The receiver accepts at most two web_unbans per ten seconds per session,
// so one goes out per tick. An unacknowledged message goes again after
// webUnbanResend, until the platform acknowledges its seq.
const (
	webUnbanFile      = "webguard-unbans.json"
	webUnbanTick      = 5 * time.Second
	webUnbanResend    = time.Minute
	webUnbanBatch     = 500
	webUnbanQueueMax  = 200
	webDenyProblemTTL = time.Hour
)

// webUnbanMsg is one web_unbans message: addresses a removed or paused
// deny rule lifted here, for the platform to lift across the fleet.
type webUnbanMsg struct {
	Seq    int64    `json:"seq"`
	RuleID string   `json:"rule_id"`
	IPs    []string `json:"ips"`
	Reason string   `json:"reason"`
}

type webUnbanQueue struct {
	mu      sync.Mutex
	loaded  bool
	NextSeq int64         `json:"next_seq"`
	Items   []webUnbanMsg `json:"items"`
	sent    map[int64]time.Time

	// problem is the latest deny ban refused on the attack path, shown in
	// last_error for a while.
	problem   string
	problemAt time.Time
}

func (a *Agent) unbanQueuePath() string { return filepath.Join(a.webDataDir(), webUnbanFile) }

// loadLocked reads the queue once. Called with q.mu held.
func (q *webUnbanQueue) loadLocked(path string) {
	if q.loaded {
		return
	}
	q.loaded = true
	q.sent = map[int64]time.Time{}
	b, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			log.Printf("Web tripwire: unban queue unreadable: %v", err)
		}
		return
	}
	if err := json.Unmarshal(b, q); err != nil {
		log.Printf("Web tripwire: unban queue corrupt, starting empty: %v", err)
		q.Items = nil
	}
}

func (q *webUnbanQueue) saveLocked(path string) {
	b, err := json.Marshal(q)
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		log.Printf("Web tripwire: saving the unban queue: %v", err)
		return
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		log.Printf("Web tripwire: saving the unban queue: %v", err)
	}
}

// enqueueUnbans adds lifted addresses, split into receiver-sized batches.
func (a *Agent) enqueueUnbans(ruleID, why string, ips []string) {
	q := &a.web.unbans
	q.mu.Lock()
	q.loadLocked(a.unbanQueuePath())
	for len(ips) > 0 {
		n := min(len(ips), webUnbanBatch)
		q.NextSeq++
		q.Items = append(q.Items, webUnbanMsg{Seq: q.NextSeq, RuleID: ruleID, IPs: append([]string(nil), ips[:n]...), Reason: why})
		ips = ips[n:]
	}
	if n := len(q.Items) - webUnbanQueueMax; n > 0 {
		log.Printf("Web tripwire: unban queue full, %d oldest messages dropped unsent", n)
		q.Items = q.Items[n:]
	}
	q.saveLocked(a.unbanQueuePath())
	q.mu.Unlock()
}

// ackUnbans drops the messages the platform acknowledged.
func (a *Agent) ackUnbans(seqs []int64) {
	if len(seqs) == 0 {
		return
	}
	ack := map[int64]bool{}
	for _, s := range seqs {
		ack[s] = true
	}
	q := &a.web.unbans
	q.mu.Lock()
	defer q.mu.Unlock()
	q.loadLocked(a.unbanQueuePath())
	kept := q.Items[:0]
	for _, m := range q.Items {
		if ack[m.Seq] {
			delete(q.sent, m.Seq)
			continue
		}
		kept = append(kept, m)
	}
	q.Items = kept
	q.saveLocked(a.unbanQueuePath())
}

// nextUnban picks the next message due: never sent, or unacknowledged for
// webUnbanResend.
func (a *Agent) nextUnban(now time.Time) (webUnbanMsg, bool) {
	q := &a.web.unbans
	q.mu.Lock()
	defer q.mu.Unlock()
	q.loadLocked(a.unbanQueuePath())
	for _, m := range q.Items {
		if t, ok := q.sent[m.Seq]; !ok || now.Sub(t) >= webUnbanResend {
			q.sent[m.Seq] = now
			return m, true
		}
	}
	return webUnbanMsg{}, false
}

func (a *Agent) webUnbanLoop(ctx context.Context) {
	t := time.NewTicker(webUnbanTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if a.streamClient == nil || !a.streamClient.IsConnected() {
			continue
		}
		m, ok := a.nextUnban(time.Now())
		if !ok {
			continue
		}
		if err := a.streamClient.SendWebMessage("web_unbans", m); err != nil {
			log.Printf("Web tripwire: web_unbans %d not sent: %v", m.Seq, err)
		}
	}
}

func denyReason(id string) string { return "deny:" + id }

// liftDenyBans unbans here what a removed or paused deny rule banned, and
// only bans it still owns: a ban something else put on the same address
// stays. What was lifted, or had already run out, goes to the platform.
func (a *Agent) liftDenyBans(u webguard.Unbans) {
	var report []string
	for _, ip := range u.IPs {
		if a.banManager == nil {
			report = append(report, ip)
			continue
		}
		lifted, err := a.banManager.UnbanIfReason(ip, denyReason(u.RuleID))
		if err != nil {
			log.Printf("Web tripwire: lifting %s (deny rule %s %s) failed: %v", ip, u.RuleID, u.Why, err)
			continue
		}
		if _, still := a.banManager.BannedFor(ip); lifted || !still {
			report = append(report, ip)
		}
	}
	log.Printf("Web tripwire: deny rule %s %s, lifted %d of %d bans", u.RuleID, u.Why, len(report), len(u.IPs))
	if len(report) > 0 {
		a.enqueueUnbans(u.RuleID, u.Why, report)
	}
}

func (a *Agent) noteDenyProblem(msg string) {
	log.Printf("Web tripwire: %s", msg)
	q := &a.web.unbans
	q.mu.Lock()
	q.problem, q.problemAt = msg, time.Now()
	q.mu.Unlock()
}

func (a *Agent) denyProblem() string {
	q := &a.web.unbans
	q.mu.Lock()
	defer q.mu.Unlock()
	if time.Since(q.problemAt) > webDenyProblemTTL {
		return ""
	}
	return q.problem
}

// denyRefusal says why a deny rule's ban on attack must not happen, or ""
// to go ahead. It is asked before the attack is stored and again right
// before the ban, as the rule may change in between.
func (a *Agent) denyRefusal(attack *honeypot.Attack) string {
	g := a.web.liveGuard.Load()
	if g == nil {
		return "the tripwire stopped"
	}
	if err := g.CheckDenyBan(attack.DenyRule, attack.SourceIP); err != nil {
		if errors.Is(err, webguard.ErrDenyFull) || errors.Is(err, webguard.ErrDenyProxy) {
			a.noteDenyProblem(fmt.Sprintf("deny rule %s did not ban %s: %v", attack.DenyRule, attack.SourceIP, err))
		}
		return err.Error()
	}
	if a.banManager == nil {
		return "no firewall"
	}
	if a.banManager.IsProtected(attack.SourceIP) {
		return "protected address"
	}
	// Already banned for something else: that ban is not the rule's to own
	// or lift, and there is nothing to add.
	if _, banned := a.banManager.BannedFor(attack.SourceIP); banned {
		return "already banned"
	}
	return ""
}

// denyBan applies a deny rule's ban: here, recorded against the rule only
// once applied, and reported for the fleet under deny:<id>.
func (a *Agent) denyBan(attack *honeypot.Attack) {
	id, ip := attack.DenyRule, attack.SourceIP
	if a.noLocalBans() {
		// Observe and collector servers ban nothing here, so there is
		// nothing for the rule to track or lift; the fleet still bans.
		if g := a.web.liveGuard.Load(); g != nil && !g.ProxyLike(ip) {
			a.syncManager.ReportBan(ip, denyReason(id), a.banManager.Duration().String(), attack.TargetPort, attack.Service)
		}
		return
	}
	if why := a.denyRefusal(attack); why != "" {
		return
	}
	if err := a.banManager.Ban(ip, denyReason(id)); err != nil {
		log.Printf("Failed to ban %s (deny rule %s): %v", ip, id, err)
		return
	}
	g := a.web.liveGuard.Load()
	if g == nil || !g.RecordDenyBan(id, ip, true) {
		// Removed between the check and the ban: take it back.
		a.banManager.UnbanIfReason(ip, denyReason(id))
		return
	}
	// The watchdog may have paused the rule on this very ban and lifted it.
	if r, ok := a.banManager.BannedFor(ip); !ok || r != denyReason(id) {
		return
	}
	atomic.AddInt64(&a.totalBans, 1)
	a.syncManager.ReportBan(ip, denyReason(id), a.banManager.Duration().String(), attack.TargetPort, attack.Service)
}
