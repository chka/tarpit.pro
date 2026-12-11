package webguard

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/tarpit-pro/tarpit-agent/internal/config"
	"github.com/tarpit-pro/tarpit-agent/internal/honeypot"
)

// FamilyCustom holds the operator's deny rules. It has no learning: the
// operator already judged the request, so it always bans everywhere.
const (
	FamilyCustom = "custom"
	RuleCustom   = "custom"
)

func denyCovers(d config.WebDenyRule, rawPath string, status int) bool {
	return exceptionCovers(config.WebException{Path: d.Path, Match: d.Match, Status: d.Status, Family: FamilyCustom}, rawPath, status, FamilyCustom)
}

// denied returns the deny rule that bans this request, or nil. When an
// exception also covers it, the deny rule wins only when it names a longer
// (more specific) path: a tie goes to the exception, so the tripwire never
// bans what the operator said to allow. Called with mu held.
func (g *Guard) denied(e Entry) *config.WebDenyRule {
	var hit *config.WebDenyRule
	for i := range g.denies {
		d := &g.denies[i]
		if denyCovers(*d, e.Path, e.Status) && (hit == nil || len(d.Path) > len(hit.Path)) {
			hit = d
		}
	}
	if hit == nil {
		return nil
	}
	for _, x := range g.excs {
		if allowCovers(x, e.Path, e.Status) && len(x.Path) >= len(hit.Path) {
			return nil
		}
	}
	return hit
}

// allowCovers: an exception's path and status cover the request, whatever
// family it is scoped to.
func allowCovers(x config.WebException, rawPath string, status int) bool {
	x.Family = ""
	return exceptionCovers(x, rawPath, status, FamilyCustom)
}

// SetDenyRules replaces the deny rules. A rule that is gone lifts every
// ban it caused.
func (g *Guard) SetDenyRules(ds []config.WebDenyRule) {
	g.mu.Lock()
	g.denies = append([]config.WebDenyRule(nil), ds...)
	lift := g.orphanUnbans()
	g.saveLocked()
	g.mu.Unlock()
	g.liftAll(lift)
}

// detectDenied handles a request a deny rule matched. A paused rule only
// records, like a learning family. Nothing is recorded against the rule
// here: the agent records the ban once it really applied it. Called with mu
// held.
func (g *Guard) detectDenied(e Entry, id string, now time.Time) *honeypot.Attack {
	a := g.detect(e, RuleCustom, now)
	if a == nil {
		return nil
	}
	a.DenyRule = id
	if d := g.st.Denies[id]; d != nil && !d.PausedAt.IsZero() {
		a.AttackType, a.WasBanned = learnPrefix+FamilyCustom, false
	}
	return a
}

// Reasons a deny ban is refused just before it is applied.
var (
	ErrDenyGone   = errors.New("the deny rule was removed")
	ErrDenyPaused = errors.New("the deny rule is paused")
	ErrDenyFull   = fmt.Errorf("the deny rule already tracks %d bans; remove or narrow it", denyBannedMax)
	ErrDenyProxy  = errors.New("a CDN, trusted or suspected proxy address hides the real client")
)

// CheckDenyBan is asked right before a deny rule's ban is applied: the
// rule may have been removed or paused since the detection, and a ban the
// rule could not track could never be lifted by its removal.
func (g *Guard) CheckDenyBan(id, ip string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.hasDeny(id) {
		return ErrDenyGone
	}
	if g.proxyLike(ip) {
		return ErrDenyProxy
	}
	d := g.st.Denies[id]
	if d == nil {
		return nil
	}
	if !d.PausedAt.IsZero() {
		return ErrDenyPaused
	}
	g.st.expireDenyBans(g.now(), g.cfg.BanDuration)
	if len(d.Banned) >= denyBannedMax && !d.has(ip) {
		return ErrDenyFull
	}
	return nil
}

func (g *Guard) hasDeny(id string) bool {
	for _, d := range g.denies {
		if d.ID == id {
			return true
		}
	}
	return false
}

// proxyLike: an address whose log lines are not one client. Called with mu
// held.
func (g *Guard) proxyLike(ip string) bool {
	return g.proxy.contains(ip) || !g.st.Edges[ip].IsZero()
}

// ProxyLike reports whether ip is a CDN edge, trusted proxy or suspected
// proxy, which must never be banned on a verdict.
func (g *Guard) ProxyLike(ip string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.proxyLike(ip)
}

// ProxyLikeOffline answers ProxyLike from the saved state, for when the
// guard is not running.
func ProxyLikeOffline(dataDir string, trusted []string, ip string) bool {
	if ps, err := newProxySet(trusted); err == nil && ps.contains(ip) {
		return true
	}
	s, err := loadState(dataDir)
	return err == nil && !s.Edges[ip].IsZero()
}

// DenyStates reports every deny rule's state by id.
func (g *Guard) DenyStates() map[string]DenyInfo {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.st.denyInfos()
}

func (s *state) denyInfos() map[string]DenyInfo {
	out := make(map[string]DenyInfo, len(s.Denies))
	for id, d := range s.Denies {
		out[id] = d.info()
	}
	return out
}

// The watchdog: a deny rule that bans watchdogVisitors addresses that
// browse like people within watchdogWindow was clicked by mistake or drawn
// too wide, so it pauses itself and lifts what it did to them.
const (
	watchdogVisitors = 3
	watchdogWindow   = time.Hour
	denyBannedMax    = 1000

	// Seven days of per path counts answer "who would this rule ban?".
	pathSeenDays = 7
	pathSeenMax  = 2000
	pathSeenIPs  = 32
)

// denyState is what a deny rule has done: the addresses it banned, so its
// removal lifts every one, and whether the watchdog paused it.
type denyState struct {
	Banned           []denyBan `json:"banned,omitempty"`
	PausedAt         time.Time `json:"paused_at,omitzero"`
	PausedReason     string    `json:"paused_reason,omitempty"`
	ResumedAt        time.Time `json:"resumed_at,omitzero"`
	VisitorIPsBanned int       `json:"visitor_ips_banned,omitempty"`
}

type denyBan struct {
	IP      string    `json:"ip"`
	At      time.Time `json:"at"`
	Visitor bool      `json:"visitor,omitempty"`
}

// DenyInfo is a deny rule's state for the CLI and web_status.
type DenyInfo struct {
	PausedAt         *time.Time `json:"paused_at"`
	PausedReason     string     `json:"paused_reason"`
	VisitorIPsBanned int        `json:"visitor_ips_banned"`
	IPsBanned        int        `json:"ips_banned"`
}

// Unbans are addresses lifted because of a deny rule, for the agent to
// unban here and report so the fleet lifts them too.
type Unbans struct {
	RuleID string   `json:"rule_id"`
	IPs    []string `json:"ips"`
	Why    string   `json:"reason"` // removed or paused
}

func (d *denyState) info() DenyInfo {
	in := DenyInfo{PausedReason: d.PausedReason, VisitorIPsBanned: d.VisitorIPsBanned, IPsBanned: len(d.Banned)}
	if !d.PausedAt.IsZero() {
		t := d.PausedAt
		in.PausedAt = &t
	}
	return in
}

func (s *state) deny(id string) *denyState {
	d := s.Denies[id]
	if d == nil {
		d = &denyState{}
		s.Denies[id] = d
	}
	return d
}

func (d *denyState) has(ip string) bool {
	for _, b := range d.Banned {
		if b.IP == ip {
			return true
		}
	}
	return false
}

// expireDenyBans forgets bans that ran out by themselves; a permanent ban
// duration (0) keeps them.
func (s *state) expireDenyBans(now time.Time, banFor time.Duration) {
	if banFor <= 0 {
		return
	}
	for _, d := range s.Denies {
		kept := d.Banned[:0]
		for _, b := range d.Banned {
			if now.Sub(b.At) < banFor {
				kept = append(kept, b)
			}
		}
		d.Banned = kept
	}
}

// recordDenyBan notes a ban the agent applied for rule id and runs the
// watchdog. It returns false when the rule is gone, so the caller lifts
// the ban it just made. Called with mu held.
func (g *Guard) recordDenyBan(id, ip string, watch bool) (bool, *Unbans) {
	if !g.hasDeny(id) {
		return false, nil
	}
	now := g.now()
	d := g.st.deny(id)
	g.dirty = true
	if d.has(ip) {
		return true, nil
	}
	v := g.st.Visitors[ip]
	visitor := watch && v != nil && v.real()
	d.Banned = append(d.Banned, denyBan{IP: ip, At: now, Visitor: visitor})
	if !visitor {
		return true, nil
	}
	d.VisitorIPsBanned++
	since := now.Add(-watchdogWindow)
	if d.ResumedAt.After(since) {
		since = d.ResumedAt
	}
	recent := 0
	for _, b := range d.Banned {
		if b.Visitor && !b.At.Before(since) {
			recent++
		}
	}
	if recent < watchdogVisitors {
		return true, nil
	}
	d.PausedAt = now
	d.PausedReason = fmt.Sprintf("banned %d addresses that browse like normal visitors within %s", recent, watchdogWindow)
	log.Printf("webguard: deny rule %s paused: %s", id, d.PausedReason)
	// Every visitor this rule banned is lifted, not only this hour's: the
	// rule is suspect as a whole. They leave its list as they are lifted.
	u := &Unbans{RuleID: id, Why: "paused"}
	kept := d.Banned[:0]
	for _, b := range d.Banned {
		if b.Visitor {
			u.IPs = append(u.IPs, b.IP)
		} else {
			kept = append(kept, b)
		}
	}
	d.Banned = kept
	return true, u
}

// RecordDenyBan records a ban the agent just applied for deny rule id
// (watch: a detection, which the watchdog judges; not the operator's own
// devil click). False means the rule was removed meanwhile and the caller
// must lift the ban it made.
func (g *Guard) RecordDenyBan(id, ip string, watch bool) bool {
	g.mu.Lock()
	ok, lift := g.recordDenyBan(id, ip, watch)
	g.saveLocked()
	g.mu.Unlock()
	if lift != nil {
		g.liftAll([]Unbans{*lift})
	}
	return ok
}

// RecordDenyBanOffline records a devil click's ban in the saved state when
// the guard is not running, so the rule's removal still lifts it.
func RecordDenyBanOffline(dataDir, id, ip string) error {
	s, err := loadState(dataDir)
	if errors.Is(err, fs.ErrNotExist) {
		s, err = newState(time.Now(), defaultLearnDays), nil
	}
	if err != nil {
		return err
	}
	d := s.deny(id)
	if !d.has(ip) {
		if len(d.Banned) >= denyBannedMax {
			return ErrDenyFull
		}
		d.Banned = append(d.Banned, denyBan{IP: ip, At: time.Now()})
	}
	return s.save(dataDir)
}

// ResumeDeny lifts the watchdog's pause on a rule; only visitor bans after
// now count towards pausing it again.
func (g *Guard) ResumeDeny(id string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	d := g.st.Denies[id]
	if d == nil || d.PausedAt.IsZero() {
		return false
	}
	d.PausedAt, d.PausedReason, d.ResumedAt = time.Time{}, "", g.now()
	g.dirty = true
	g.saveLocked()
	return true
}

// orphanUnbans takes the state of rules no longer configured: every address
// they banned is to be lifted. Called with mu held.
func (g *Guard) orphanUnbans() []Unbans {
	have := map[string]bool{}
	for _, d := range g.denies {
		have[d.ID] = true
	}
	var out []Unbans
	for id, d := range g.st.Denies {
		if have[id] {
			continue
		}
		u := Unbans{RuleID: id, Why: "removed"}
		seen := map[string]bool{}
		for _, b := range d.Banned {
			if !seen[b.IP] {
				seen[b.IP] = true
				u.IPs = append(u.IPs, b.IP)
			}
		}
		delete(g.st.Denies, id)
		g.dirty = true
		if len(u.IPs) > 0 {
			out = append(out, u)
		}
	}
	return out
}

func (g *Guard) liftAll(us []Unbans) {
	if g.cfg.Unban == nil {
		return
	}
	for _, u := range us {
		g.cfg.Unban(u)
	}
}

// pathSeen counts, per path and status, the last seven days of requests
// and the addresses behind them.
type pathSeen struct {
	Days map[int64]int64  `json:"d"`           // unix day -> requests
	IPs  map[string]int64 `json:"i"`           // address -> unix day last seen
	More int64            `json:"m,omitempty"` // addresses beyond pathSeenIPs
	Last int64            `json:"l"`
}

func day(t time.Time) int64 { return t.Unix() / 86400 }

// seePath counts a request for deny previews.
func (s *state) seePath(e Entry, now time.Time) {
	p := stripQuery(e.Path)
	if len(p) > hitPathMax {
		return
	}
	key := p + "\x00" + strconv.Itoa(e.Status)
	ps := s.PathSeen[key]
	if ps == nil {
		if len(s.PathSeen) >= pathSeenMax {
			s.trimPathSeen(pathSeenMax * 9 / 10)
		}
		ps = &pathSeen{Days: map[int64]int64{}, IPs: map[string]int64{}}
		s.PathSeen[key] = ps
	}
	d := day(now)
	ps.Days[d]++
	ps.Last = d
	if _, ok := ps.IPs[e.RemoteIP]; ok || len(ps.IPs) < pathSeenIPs {
		ps.IPs[e.RemoteIP] = d
	} else {
		ps.More++
	}
}

// trimPathSeen keeps the n paths requested most recently.
func (s *state) trimPathSeen(n int) {
	type kv struct {
		k    string
		last int64
	}
	all := make([]kv, 0, len(s.PathSeen))
	for k, ps := range s.PathSeen {
		all = append(all, kv{k, ps.Last})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].last > all[j].last })
	for _, e := range all[min(n, len(all)):] {
		delete(s.PathSeen, e.k)
	}
}

// sweepPathSeen forgets counts older than seven days.
func (s *state) sweepPathSeen(now time.Time) {
	old := day(now) - pathSeenDays
	for k, ps := range s.PathSeen {
		for d := range ps.Days {
			if d <= old {
				delete(ps.Days, d)
			}
		}
		for ip, d := range ps.IPs {
			if d <= old {
				delete(ps.IPs, ip)
			}
		}
		if len(ps.Days) == 0 {
			delete(s.PathSeen, k)
		}
	}
}

// LoadPreview answers a preview from the saved state.
func LoadPreview(dataDir string, d config.WebDenyRule) (Preview, error) {
	s, err := loadState(dataDir)
	if errors.Is(err, fs.ErrNotExist) {
		return Preview{}, nil
	}
	if err != nil {
		return Preview{}, err
	}
	return s.preview(d, time.Now()), nil
}

// Preview is a deny rule's blast radius over the last seven days.
type Preview struct {
	Requests       int64 `json:"requests_7d"`
	DistinctIPs    int64 `json:"distinct_ips_7d"`
	VisitorLikeIPs int64 `json:"visitor_like_ips_7d"`
}

// Preview answers "who would this deny rule have banned in the last seven
// days?", so a too-wide rule is caught before anyone is banned.
func (g *Guard) Preview(d config.WebDenyRule) Preview {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.st.preview(d, g.now())
}

func (s *state) preview(d config.WebDenyRule, now time.Time) Preview {
	old := day(now) - pathSeenDays
	var pv Preview
	ips := map[string]bool{}
	for k, ps := range s.PathSeen {
		p, st, _ := strings.Cut(k, "\x00")
		status, _ := strconv.Atoi(st)
		if !denyCovers(d, p, status) {
			continue
		}
		for dd, n := range ps.Days {
			if dd > old {
				pv.Requests += n
			}
		}
		for ip, dd := range ps.IPs {
			if dd > old {
				ips[ip] = true
			}
		}
		pv.DistinctIPs += ps.More
	}
	pv.DistinctIPs += int64(len(ips))
	for ip := range ips {
		if v := s.Visitors[ip]; v != nil && v.real() {
			pv.VisitorLikeIPs++
		}
	}
	return pv
}
