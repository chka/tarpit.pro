package webguard

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"math"
	"net/url"
	"path"
	"sort"
	"strings"
	"time"
)

// Families group the rules an operator arms together.
const (
	FamilySecretFiles  = "secret_files"
	FamilyTraversal    = "traversal"
	FamilyExploits     = "exploits"
	FamilyWebshells    = "webshells"
	FamilyAdminPanels  = "admin_panels"
	FamilyScannerTools = "scanner_tools"
	FamilyBurst        = "burst"
	FamilyTraps        = "traps"
	FamilyMaze         = "maze"

	// Modelled on AppArmor's complain and enforce: learning records only,
	// local bans on this server for a day and tells nobody, everywhere bans
	// and reports so the fleet blocks the address too.
	StateOff        = "off"
	StateLearning   = "learning"
	StateLocal      = "local"
	StateEverywhere = "everywhere"
	// The maze is either on or off.
	StateOn = "on"

	// LocalBanFor is fixed: a local ban is a probation sentence, not the
	// operator's normal ban length.
	LocalBanFor = 24 * time.Hour
	// Gates: local from armMinPercent, everywhere only when ready.
	everywherePercent = 100
)

// LogFamilies are the families judged from access logs, in display order.
var LogFamilies = []string{
	FamilySecretFiles, FamilyTraversal, FamilyExploits, FamilyWebshells,
	FamilyAdminPanels, FamilyScannerTools, FamilyBurst, FamilyTraps,
}

// Families is every family, the maze last. The maze never learns: it only
// ever meets addresses that are already banned.
var Families = append(append([]string(nil), LogFamilies...), FamilyMaze)

var ruleFamily = map[string]string{
	RuleCustom:            FamilyCustom,
	RuleSensitiveFile:     FamilySecretFiles,
	RuleTraversal:         FamilyTraversal,
	RuleExploitProbe:      FamilyExploits,
	RulePayload:           FamilyExploits,
	RuleWebshell:          FamilyWebshells,
	RuleAdminProbe:        FamilyAdminPanels,
	RuleScannerUA:         FamilyScannerTools,
	RuleAuthorizedScanner: FamilyScannerTools,
	RuleBurst:             FamilyBurst,
	RuleHoneylink:         FamilyTraps,
	RuleRobotsTrap:        FamilyTraps,
}

// FamilyOf returns the family a rule belongs to.
func FamilyOf(rule string) string { return ruleFamily[rule] }

func IsLogFamily(f string) bool { return familyBit(f) != 0 }

func IsFamily(f string) bool { return f == FamilyMaze || IsLogFamily(f) }

// ValidState reports whether family f can be put in state st.
func ValidState(f, st string) bool {
	switch st {
	case StateOff:
		return IsFamily(f)
	case StateOn:
		return f == FamilyMaze
	case StateLearning, StateLocal, StateEverywhere:
		return IsLogFamily(f)
	}
	return false
}

// Bans reports whether a family state bans at all.
func Bans(st string) bool { return st == StateLocal || st == StateEverywhere }

func familyBit(f string) uint16 {
	for i, x := range LogFamilies {
		if x == f {
			return 1 << i
		}
	}
	return 0
}

const (
	// A family's false-alarm share is taken over at least this many detecting
	// addresses: one odd visitor on a quiet site must not zero a family.
	falseAlarmMinSample = 5
	// Real visitors fetch a few known pages and either the page assets or
	// move between pages; a scanner fetching /.env does neither.
	visitorMinOK  = 3
	visitorsMax   = 20000
	visitorsKeep  = 16000
	siteHostsMax  = 64
	siteHostMinN  = 3
	hourlyBuckets = 24
)

type familyState struct {
	State         string          `json:"state,omitempty"`
	ArmedAt       time.Time       `json:"armed_at,omitzero"` // when it last moved to local or everywhere
	LastDemotion  *Demotion       `json:"last_demotion,omitempty"`
	DetectingIPs  int64           `json:"detecting_ips"`
	FalseAlarmIPs int64           `json:"false_alarm_ips"`
	Total         int64           `json:"detections_total"`
	Hourly        map[int64]int64 `json:"hourly,omitempty"`   // unix hour -> detections
	Excepted      map[int64]int64 `json:"excepted,omitempty"` // unix hour -> suppressed by an exception

	StreakStarted   time.Time `json:"streak_started"`
	StreakRequests  int64     `json:"streak_requests"`
	LastResetAt     time.Time `json:"last_reset_at,omitzero"`
	LastResetReason string    `json:"last_reset_reason,omitempty"`
}

func (f *familyState) count(now time.Time) {
	f.Total++
	bump(f.Hourly, now)
}

func bump(m map[int64]int64, now time.Time) {
	h := now.Unix() / 3600
	m[h]++
	for k := range m {
		if k <= h-hourlyBuckets {
			delete(m, k)
		}
	}
}

func (f *familyState) last24h(now time.Time) int64 { return sum24h(f.Hourly, now) }

func sum24h(m map[int64]int64, now time.Time) int64 {
	h := now.Unix() / 3600
	var n int64
	for k, v := range m {
		if k > h-hourlyBuckets && k <= h {
			n += v
		}
	}
	return n
}

// visitor is what one source address has done, kept to tell a real visitor
// who tripped a rule (a false alarm) from a tool.
type visitor struct {
	// Hits are the detections behind Detected, kept so a later exception
	// can take them back. Overflow marks families with more hits than kept,
	// which an exception then never takes back.
	Hits       []hitRec  `json:"hits,omitempty"`
	Overflow   uint16    `json:"overflow,omitempty"`
	OK         int       `json:"ok"`
	Static     bool      `json:"static,omitempty"`
	SameSite   bool      `json:"same_site,omitempty"`
	Detected   uint16    `json:"detected,omitempty"`
	FalseAlarm uint16    `json:"false_alarm,omitempty"`
	Denied     bool      `json:"denied,omitempty"` // matched an operator's deny rule
	Last       time.Time `json:"last"`
}

type hitRec struct {
	F string `json:"f"`
	P string `json:"p"`
	S int    `json:"s"`
}

const (
	visitorMaxHits = 4
	hitPathMax     = 256
)

func (v *visitor) hitPath(f string) string {
	for i := len(v.Hits) - 1; i >= 0; i-- {
		if v.Hits[i].F == f {
			return v.Hits[i].P
		}
	}
	return "?"
}

func (v *visitor) real() bool { return v.OK >= visitorMinOK && (v.Static || v.SameSite) }

var staticExts = map[string]bool{
	".css": true, ".js": true, ".mjs": true, ".png": true, ".jpg": true, ".jpeg": true, ".gif": true,
	".svg": true, ".webp": true, ".avif": true, ".ico": true, ".woff": true, ".woff2": true, ".ttf": true,
	".map": true,
}

func isStatic(p string) bool { return staticExts[strings.ToLower(path.Ext(stripQuery(p)))] }

func refererHost(ref string) string {
	if ref == "" || ref == "-" {
		return ""
	}
	u, err := url.Parse(ref)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

func (s *state) visitor(ip string, now time.Time) *visitor {
	v := s.Visitors[ip]
	if v == nil {
		if len(s.Visitors) >= visitorsMax {
			s.trimVisitors()
		}
		v = &visitor{}
		s.Visitors[ip] = v
	}
	v.Last = now
	return v
}

func (s *state) trimVisitors() {
	type kv struct {
		ip   string
		last time.Time
	}
	all := make([]kv, 0, len(s.Visitors))
	for ip, v := range s.Visitors {
		all = append(all, kv{ip, v.Last})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].last.After(all[j].last) })
	for _, e := range all[visitorsKeep:] {
		delete(s.Visitors, e.ip)
	}
}

// observeVisitor records an ordinary request. A page asset loaded with a
// referer names the site's own host: browsers send the page that pulled
// the asset in, and that page is almost always on the site itself.
func (s *state) observeVisitor(e Entry, knownPath bool, now time.Time) {
	ok := servedStatus(e.Status)
	v := s.visitor(e.RemoteIP, now)
	if ok && knownPath {
		v.OK++
	}
	if ok && isStatic(e.Path) {
		v.Static = true
		if h := refererHost(e.Referer); h != "" {
			if _, seen := s.SiteHosts[h]; seen || len(s.SiteHosts) < siteHostsMax {
				s.SiteHosts[h]++
			}
		}
	}
	if s.sameSite(e.Referer) {
		v.SameSite = true
	}
	s.markFalseAlarms(e.RemoteIP, v, now)
}

func (s *state) sameSite(ref string) bool {
	h := refererHost(ref)
	if h == "" {
		return false
	}
	n := s.SiteHosts[h]
	if n < siteHostMinN {
		return false
	}
	var top int64
	for _, c := range s.SiteHosts {
		top = max(top, c)
	}
	return n*10 >= top
}

// noteDetection records that ip tripped family f with e.
func (s *state) noteDetection(e Entry, f string, now time.Time) {
	fs := s.Families[f]
	fs.count(now)
	v := s.visitor(e.RemoteIP, now)
	bit := familyBit(f)
	if len(v.Hits) < visitorMaxHits {
		p := stripQuery(e.Path)
		if len(p) > hitPathMax {
			p = p[:hitPathMax]
		}
		v.Hits = append(v.Hits, hitRec{F: f, P: p, S: e.Status})
	} else {
		v.Overflow |= bit
	}
	if v.Detected&bit == 0 {
		v.Detected |= bit
		fs.DetectingIPs++
	}
	s.markFalseAlarms(e.RemoteIP, v, now)
}

func (s *state) markFalseAlarms(ip string, v *visitor, now time.Time) {
	pending := v.Detected &^ v.FalseAlarm
	if pending == 0 || !v.real() {
		return
	}
	for i, f := range LogFamilies {
		if pending&(1<<i) != 0 {
			s.Families[f].FalseAlarmIPs++
			s.falsePositive(f, fmt.Sprintf("false positive from %s on %s", ip, v.hitPath(f)), now)
		}
	}
	v.FalseAlarm |= pending
}

// FamilyStatus is one family as reported to the CLI and the platform.
type FamilyStatus struct {
	Name            string     `json:"name"`
	State           string     `json:"state"`
	Confidence      int        `json:"confidence"`
	StreakStarted   time.Time  `json:"streak_started"`
	StreakRequests  int64      `json:"streak_requests"`
	LastResetAt     *time.Time `json:"last_reset_at"`
	LastResetReason string     `json:"last_reset_reason"`
	DetectingIPs    int64      `json:"detecting_ips"`
	FalseAlarmIPs   int64      `json:"false_alarm_ips"`
	Detections24h   int64      `json:"detections_24h"`
	DetectionsTotal int64      `json:"detections_total"`
	Excepted24h     int64      `json:"excepted_24h"`
	ArmedAt         *time.Time `json:"armed_at"`
	LastDemotion    *Demotion  `json:"last_demotion"`
}

// Demotion is a family stepped down by a false positive.
type Demotion struct {
	At     time.Time `json:"at"`
	From   string    `json:"from"`
	To     string    `json:"to"`
	Reason string    `json:"reason"`
}

// familyConfidence is the owner's readiness test: how far the family's
// clean streak (no false alarm of its own, nothing new about the site) is
// towards ReadyDays of time AND ReadyRequests of traffic. The weaker of the
// two decides, so a quiet site cannot be ready on time alone.
func (s *state) familyConfidence(f *familyState, now time.Time) int {
	days, reqs := s.ReadyDays, s.ReadyRequests
	if days <= 0 {
		days = DefaultReadyDays
	}
	if reqs <= 0 {
		reqs = DefaultReadyRequests
	}
	byTime := float64(now.Sub(f.StreakStarted)) / float64(time.Duration(days)*24*time.Hour)
	byReqs := float64(f.StreakRequests) / float64(reqs)
	return int(math.Floor(100 * math.Max(0, math.Min(1, math.Min(byTime, byReqs)))))
}

// resetFamily restarts one family's clean streak.
func (s *state) resetFamily(f, reason string, now time.Time) {
	fs := s.Families[f]
	fs.StreakStarted, fs.StreakRequests = now, 0
	fs.LastResetAt, fs.LastResetReason = now, reason
}

// resetAll restarts every streak: something new about the site means none
// of the families has seen it whole yet.
func (s *state) resetAll(reason string, now time.Time) {
	for _, f := range LogFamilies {
		s.resetFamily(f, reason, now)
	}
}

func (s *state) countStreakRequest() {
	for _, f := range s.Families {
		f.StreakRequests++
	}
}

func (s *state) familyStatus(name string, f *familyState, now time.Time) FamilyStatus {
	fst := FamilyStatus{
		Name: name, State: f.State, Confidence: s.familyConfidence(f, now),
		StreakStarted: f.StreakStarted, StreakRequests: f.StreakRequests, LastResetReason: f.LastResetReason,
		DetectingIPs: f.DetectingIPs, FalseAlarmIPs: f.FalseAlarmIPs,
		Detections24h: f.last24h(now), DetectionsTotal: f.Total, Excepted24h: sum24h(f.Excepted, now),
	}
	if !f.LastResetAt.IsZero() {
		t := f.LastResetAt
		fst.LastResetAt = &t
	}
	if Bans(f.State) && !f.ArmedAt.IsZero() {
		t := f.ArmedAt
		fst.ArmedAt = &t
	}
	fst.LastDemotion = f.LastDemotion
	return fst
}

// Refusal is an arming the confidence floor turned down.
type Refusal struct {
	Family     string
	Confidence int
	Need       int
}

func (r Refusal) Error() string {
	return fmt.Sprintf("%s: confidence %d%% < %d%%", r.Family, r.Confidence, r.Need)
}

// gate is the confidence a state needs without force.
func gate(st string) int {
	switch st {
	case StateLocal:
		return armMinPercent
	case StateEverywhere:
		return everywherePercent
	}
	return 0
}

// demote steps a family down one level after a false positive:
// everywhere to local, local to learning.
func (s *state) demote(f, reason string, now time.Time) {
	fs := s.Families[f]
	to := ""
	switch fs.State {
	case StateEverywhere:
		to = StateLocal
	case StateLocal:
		to = StateLearning
	default:
		return
	}
	fs.LastDemotion = &Demotion{At: now, From: fs.State, To: to, Reason: reason}
	fs.State = to
	if to == StateLearning {
		fs.ArmedAt = time.Time{}
	}
	log.Printf("webguard: %s stepped down from %s to %s: %s", f, fs.LastDemotion.From, to, reason)
}

// falsePositive restarts a family's streak and steps it down.
func (s *state) falsePositive(f, reason string, now time.Time) {
	s.resetFamily(f, reason, now)
	s.demote(f, reason, now)
}

// RefusalText joins refusals the way the platform shows them.
func RefusalText(rs []Refusal) string {
	parts := make([]string, len(rs))
	for i, r := range rs {
		parts[i] = r.Error()
	}
	return strings.Join(parts, "; ")
}

// ValidateChanges rejects unknown log families and states before anything
// is applied, so a bad request changes nothing.
func ValidateChanges(changes map[string]string) error {
	for f, st := range changes {
		if !IsLogFamily(f) {
			return fmt.Errorf("unknown web tripwire family %q", f)
		}
		if !ValidState(f, st) {
			return fmt.Errorf("%s: invalid state %q (off, learning, local or everywhere)", f, st)
		}
	}
	return nil
}

// setFamilies applies state changes. Arming below the confidence floor is
// refused unless forced; the family stays where it was.
func (s *state) setFamilies(changes map[string]string, force bool, now time.Time) ([]Refusal, error) {
	if err := ValidateChanges(changes); err != nil {
		return nil, err
	}
	var refused []Refusal
	for _, f := range LogFamilies {
		want, ok := changes[f]
		fs := s.Families[f]
		if !ok || fs.State == want {
			continue
		}
		if floor := gate(want); floor > 0 && !force {
			if pct := s.familyConfidence(fs, now); pct < floor {
				refused = append(refused, Refusal{Family: f, Confidence: pct, Need: floor})
				continue
			}
		}
		fs.State = want
		fs.ArmedAt = time.Time{}
		if Bans(want) {
			fs.ArmedAt = now
		}
	}
	return refused, nil
}

// Status is the tripwire's state as `tarpit-pro web status` and the
// platform see it.
type Status struct {
	NotStarted   bool             `json:"not_started"`
	LearnStarted time.Time        `json:"learn_started"`
	LearnDays    int              `json:"learn_days"`
	ReminderDue  bool             `json:"reminder_due"` // learning longer than learn_days: time to look at arming
	Days         float64          `json:"days"`         // since learning started
	Allowlist    int              `json:"allowlist"`
	Requests     int64            `json:"requests"`
	ProxyHits    int64            `json:"proxy_hits"` // in the last ProxyWindow, from ProxyAddrs
	Detections   map[string]int64 `json:"detections"` // by rule
	Families     []FamilyStatus   `json:"families"`   // the log families, in LogFamilies order
	// SuspectedProxies behaved like a proxy or load balancer for days; their
	// bans are withheld until the operator confirms or rejects them.
	SuspectedProxies []string            `json:"suspected_proxies"`
	Maze24h          int64               `json:"maze_24h"`
	MazeTotal        int64               `json:"maze_total"`
	Custom24h        int64               `json:"custom_24h"`
	CustomTotal      int64               `json:"custom_total"`
	Denies           map[string]DenyInfo `json:"denies"`
	Logs             []string            `json:"logs,omitempty"`
	ProxyAddrs       []ProxyAddr         `json:"proxy_addrs,omitempty"`
}

// Family returns the status of one log family.
func (st Status) Family(name string) (FamilyStatus, bool) {
	for _, f := range st.Families {
		if f.Name == name {
			return f, true
		}
	}
	return FamilyStatus{}, false
}

func (s *state) status(now time.Time) Status {
	det := make(map[string]int64, len(s.Detections))
	for k, v := range s.Detections {
		det[k] = v
	}
	days := math.Max(0, now.Sub(s.LearnStarted).Hours()/24)
	st := Status{
		LearnStarted: s.LearnStarted, LearnDays: s.LearnDays,
		ReminderDue: s.anyLearning() && s.LearnDays > 0 && days >= float64(s.LearnDays),
		Days:        days, Allowlist: len(s.Allowlist), Requests: s.Requests, Detections: det,
		ProxyHits: s.proxyHits(now), ProxyAddrs: s.proxyAddrs(now), Maze24h: s.Maze.last24h(now), MazeTotal: s.Maze.Total,
		Custom24h: s.Custom.last24h(now), CustomTotal: s.Custom.Total, Denies: s.denyInfos(),
		SuspectedProxies: s.suspectedEdges(now),
	}
	for _, f := range LogFamilies {
		st.Families = append(st.Families, s.familyStatus(f, s.Families[f], now))
	}
	return st
}

// LoadStatus reads the persisted state without a running agent. NotStarted
// is set, with every family learning at zero confidence, when webguard has
// never run in dataDir.
func LoadStatus(dataDir string) (Status, error) {
	now := time.Now()
	s, err := loadState(dataDir)
	if errors.Is(err, fs.ErrNotExist) {
		st := newState(now, defaultLearnDays).status(now)
		st.NotStarted, st.LearnStarted = true, time.Time{}
		return st, nil
	}
	if err != nil {
		return Status{}, err
	}
	return s.status(now), nil
}

// SetFamilies changes family states on disk, for the CLI or for an agent
// whose tripwire is not running. A running guard adopts the change at its
// next sync. Refused armings come back; the rest are applied.
func SetFamilies(dataDir string, changes map[string]string, force bool) ([]Refusal, error) {
	if err := ValidateChanges(changes); err != nil {
		return nil, err
	}
	// A running guard that read the file just before this write can still
	// land its own save just after; reading back catches that and retries.
	for attempt := 0; ; attempt++ {
		refused, gen, err := setFamiliesOnce(dataDir, changes, force)
		if err != nil {
			return nil, err
		}
		time.Sleep(verifyDelay)
		disk, err := loadState(dataDir)
		if err != nil {
			return nil, err
		}
		if disk.Generation >= gen || attempt == 2 {
			return refused, nil
		}
	}
}

var verifyDelay = 150 * time.Millisecond

func setFamiliesOnce(dataDir string, changes map[string]string, force bool) ([]Refusal, int64, error) {
	now := time.Now()
	s, err := loadState(dataDir)
	if errors.Is(err, fs.ErrNotExist) {
		s = newState(now, defaultLearnDays)
	} else if err != nil {
		return nil, 0, err
	}
	refused, err := s.setFamilies(changes, force, now)
	if err != nil {
		return nil, 0, err
	}
	s.Generation++
	return refused, s.Generation, s.save(dataDir)
}

// Relearn drops everything learned and puts every family back in learning.
func Relearn(dataDir string) error {
	learnDays := defaultLearnDays
	var gen int64
	var keep *state
	if old, err := loadState(dataDir); err == nil {
		learnDays, gen, keep = old.LearnDays, old.Generation, old
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	s := newState(time.Now(), learnDays)
	s.Generation = gen + 1
	// Only what was learned about the site starts again. The operator's
	// verdicts are not learning: deny rules keep their pause state and the
	// bans they must lift on removal, and the counts stay.
	if keep != nil {
		s.Denies, s.Custom, s.Maze = keep.Denies, keep.Custom, keep.Maze
		s.ProxyDaily, s.ProxyAddrs = keep.ProxyDaily, keep.ProxyAddrs
		s.ReadyDays, s.ReadyRequests = keep.ReadyDays, keep.ReadyRequests
		s.fill()
	}
	return s.save(dataDir)
}
