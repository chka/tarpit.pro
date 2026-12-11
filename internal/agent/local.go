package agent

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tarpit-pro/tarpit-agent/internal/config"
	"github.com/tarpit-pro/tarpit-agent/internal/whitelist"
)

// This file covers the agent's local, file-based interface with the CLI and
// the deactivated (offline) start path.

// localWhitelistPoll is how often the agent looks for `tarpit-pro whitelist`
// changes. Unix CLIs also send SIGHUP for an immediate reload; Windows has no
// such signal, so the poll is what applies them there.
const localWhitelistPoll = 10 * time.Second

// isWhitelisted reports whether ip is on the operator's local whitelist or
// the dashboard's. Whitelisted addresses are never banned and their
// connections are not recorded.
func (a *Agent) isWhitelisted(ip string) bool {
	return (a.localWhitelist != nil && a.localWhitelist.IsWhitelisted(ip)) ||
		(a.whitelist != nil && a.whitelist.IsWhitelisted(ip))
}

// localWhitelistDir is where the CLI saves whitelist.json; tests point it elsewhere.
var localWhitelistDir = config.ConfigDir

func localWhitelistPath() string {
	return filepath.Join(localWhitelistDir(), "whitelist.json")
}

// loadLocalWhitelist reads the entries `tarpit-pro whitelist add` saved and
// reports whether they changed since the last load.
//
// Modification time plus size is a cheap change detector that avoids parsing
// the file every poll. An unreadable or corrupt file keeps the previous list:
// dropping to an empty whitelist would start banning addresses the operator
// allowed.
func (a *Agent) loadLocalWhitelist() bool {
	a.localWhitelistMu.Lock()
	defer a.localWhitelistMu.Unlock()
	stamp := ""
	if fi, err := os.Stat(localWhitelistPath()); err == nil {
		stamp = fmt.Sprintf("%d/%d", fi.ModTime().UnixNano(), fi.Size())
	}
	if stamp == a.localWhitelistStamp {
		return false
	}
	cache := whitelist.NewCache(localWhitelistDir())
	if err := cache.Load(); err != nil {
		log.Printf("Local whitelist unreadable, keeping the previous one: %v", err)
		return false
	}
	entries := append(append([]whitelist.Entry{}, whitelist.DefaultWhitelistEntries...), cache.Entries()...)
	a.localWhitelist.Update(entries)
	a.localWhitelistStamp = stamp
	if n := len(cache.Entries()); n > 0 {
		log.Printf("Local whitelist: %d entries", n)
	}
	return true
}

// ReloadWhitelist applies a `tarpit-pro whitelist` change now and lifts any
// ban on a newly whitelisted address.
func (a *Agent) ReloadWhitelist() {
	if !a.loadLocalWhitelist() {
		return
	}
	if n := a.banManager.UnbanMatching(a.localWhitelist.IsWhitelisted); n > 0 {
		log.Printf("Lifted %d bans on whitelisted addresses", n)
	}
}

// UnbanRequestsPath is where `tarpit-pro bans unban` queues addresses, one
// per line, for the running agent. The CLI lifts the firewall rule itself,
// but only the agent can drop the ban from the cache it saves, which would
// otherwise put the rule back at the next start.
func UnbanRequestsPath() string {
	return filepath.Join(localWhitelistDir(), "unban-requests")
}

// ApplyUnbanRequests lifts every ban the CLI queued and empties the queue.
func (a *Agent) ApplyUnbanRequests() {
	if drainUnbanRequests(a.banManager.Unban) > 0 {
		if err := a.banManager.Flush(); err != nil {
			log.Printf("Failed to save the ban cache after unbans: %v", err)
		}
	}
}

func drainUnbanRequests(unban func(ip string) error) int {
	path := UnbanRequestsPath()
	work := path + ".work"
	// A rename claims the queue, so lines the CLI appends meanwhile land in a
	// new file and wait for the next pass.
	// A failed rename usually means there is no queue. A .work file left by a
	// pass that crashed half way is still processed; unbanning an address
	// twice is harmless.
	if err := os.Rename(path, work); err != nil {
		if _, statErr := os.Stat(work); statErr != nil {
			return 0
		}
	}
	data, err := os.ReadFile(work)
	if err != nil {
		log.Printf("Unban requests unreadable: %v", err)
		return 0
	}
	lifted := 0
	for _, ip := range strings.Fields(string(data)) {
		if err := unban(ip); err != nil {
			log.Printf("Unban request for %s failed: %v", ip, err)
			continue
		}
		log.Printf("Unbanned %s (tarpit-pro bans unban)", ip)
		lifted++
	}
	os.Remove(work)
	return lifted
}

// localWhitelistLoop applies whitelist and unban queue changes every
// localWhitelistPoll, which is the only trigger on Windows and a safety net
// for a missed SIGHUP elsewhere.
func (a *Agent) localWhitelistLoop(ctx context.Context) {
	t := time.NewTicker(localWhitelistPoll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.ReloadWhitelist()
			a.ApplyUnbanRequests()
			a.ReloadWeb()
		}
	}
}

// startOffline runs the trap and the bans with no platform: after
// `tarpit-pro deactivate` the agent holds no credentials to call it with.
// No stream, heartbeat, fleet or threat feed loop is started and nothing is
// sent to the platform; the local whitelist and the CLI unban queue still work.
func (a *Agent) startOffline(ctx context.Context) error {
	log.Printf("Cloud sync is off (tarpit-pro deactivate): trapping and banning locally only")

	// With no clients the sync manager only stores attacks and prunes old ones.
	a.syncManager.Start(ctx)
	a.buildHoneypot()

	// Spilled payloads normally wait for upload; offline there is none.
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case p := <-a.payloadQueue:
				os.Remove(p)
			}
		}
	}()
	go a.localWhitelistLoop(ctx)
	a.startWeb(ctx)

	return a.honeypot.Start(ctx)
}
