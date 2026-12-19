package webguard

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	stateFile = "webguard-state.json"

	allowlistMax     = 20000
	allowlistKeep    = 18000
	armMinPercent    = 30
	defaultLearnDays = 7
	// The owner's readiness test: a week, and on a quiet site at least 100
	// requests, without a false alarm or anything new about the site.
	DefaultReadyDays     = 7
	DefaultReadyRequests = 100
)

type pathStat struct {
	N     int64     `json:"n"`
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
}

// state is everything webguard keeps across restarts. Generation is bumped
// by the CLI (SetFamilies, Relearn) so a running guard can tell an
// operator's change from its own last write and adopt it.
type state struct {
	LearnStarted time.Time `json:"learn_started"`
	LearnDays    int       `json:"learn_days"`
	// ReadyDays and ReadyRequests are the readiness test the confidence
	// measures streaks against, kept here so the CLI reads the same numbers.
	ReadyDays     int                     `json:"ready_days"`
	ReadyRequests int64                   `json:"ready_requests"`
	Generation    int64                   `json:"generation"`
	Requests      int64                   `json:"requests"`
	Allowlist     map[string]*pathStat    `json:"allowlist"`
	Detections    map[string]int64        `json:"detections"` // by rule
	Families      map[string]*familyState `json:"families"`
	Maze          *familyState            `json:"maze,omitempty"`   // counts only: the maze's on/off lives in the config
	Custom        *familyState            `json:"custom,omitempty"` // deny-rule detections, counts only
	Denies        map[string]*denyState   `json:"denies,omitempty"`
	PathSeen      map[string]*pathSeen    `json:"path_seen,omitempty"`
	Visitors      map[string]*visitor     `json:"visitors,omitempty"`
	SiteHosts     map[string]int64        `json:"site_hosts,omitempty"`
	// Panels are admin panels the site has been seen to really run; they
	// are never treated as probes again.
	Panels map[string]bool `json:"panels,omitempty"`
	// Edges are suspected proxies (at most suspectMax), with when they were
	// last seen; their bans are withheld until the operator decides.
	Edges map[string]time.Time `json:"edges,omitempty"`
	// Pending are paths served to one address so far, with that address.
	Pending     map[string]string         `json:"pending,omitempty"`
	NormalTotal int64                     `json:"normal_total"`
	Candidates  map[string]*edgeCandidate `json:"edge_candidates,omitempty"`
	Tainted     map[string]bool           `json:"edge_tainted,omitempty"`
	// ProxyDaily counts, by unix day, suspicious requests that arrived
	// through a proxy hiding the visitor; ProxyAddrs are those proxies.
	ProxyDaily map[int64]int64       `json:"proxy_daily,omitempty"`
	ProxyAddrs map[string]*proxyAddr `json:"proxy_addrs,omitempty"`
}

func newState(now time.Time, learnDays int) *state {
	s := &state{LearnStarted: now, LearnDays: learnDays}
	s.fill()
	return s
}

// fill makes every map and family present, so state written by an older
// agent or by hand loads with all families learning.
func (s *state) fill() {
	if s.Allowlist == nil {
		s.Allowlist = map[string]*pathStat{}
	}
	if s.Detections == nil {
		s.Detections = map[string]int64{}
	}
	if s.Families == nil {
		s.Families = map[string]*familyState{}
	}
	for _, f := range LogFamilies {
		fs := s.Families[f]
		if fs == nil {
			fs = &familyState{State: StateLearning}
			s.Families[f] = fs
		}
		if !ValidState(f, fs.State) {
			fs.State = StateLearning
		}
		if fs.Hourly == nil {
			fs.Hourly = map[int64]int64{}
		}
		if fs.Excepted == nil {
			fs.Excepted = map[int64]int64{}
		}
		// Phase 1 states had "armed", which banned and reported: everywhere.
		if fs.State == "armed" {
			fs.State = StateEverywhere
		}
		if fs.StreakStarted.IsZero() {
			fs.StreakStarted = s.LearnStarted
		}
	}
	for f := range s.Families {
		if !IsLogFamily(f) {
			delete(s.Families, f)
		}
	}
	if s.Maze == nil {
		s.Maze = &familyState{}
	}
	if s.Denies == nil {
		s.Denies = map[string]*denyState{}
	}
	if s.PathSeen == nil {
		s.PathSeen = map[string]*pathSeen{}
	}
	if s.Custom == nil {
		s.Custom = &familyState{}
	}
	if s.Custom.Hourly == nil {
		s.Custom.Hourly = map[int64]int64{}
	}
	if s.Maze.Hourly == nil {
		s.Maze.Hourly = map[int64]int64{}
	}
	if s.Visitors == nil {
		s.Visitors = map[string]*visitor{}
	}
	if s.SiteHosts == nil {
		s.SiteHosts = map[string]int64{}
	}
	if s.Panels == nil {
		s.Panels = map[string]bool{}
	}
	if s.Edges == nil {
		s.Edges = map[string]time.Time{}
	}
	if s.ProxyDaily == nil {
		s.ProxyDaily = map[int64]int64{}
	}
	if s.ProxyAddrs == nil {
		s.ProxyAddrs = map[string]*proxyAddr{}
	}
	if s.Pending == nil {
		s.Pending = map[string]string{}
	}
	if s.Candidates == nil {
		s.Candidates = map[string]*edgeCandidate{}
	}
	if s.Tainted == nil {
		s.Tainted = map[string]bool{}
	}
}

func (s *state) anyLearning() bool {
	for _, f := range s.Families {
		if f.State == StateLearning {
			return true
		}
	}
	return false
}

func statePath(dataDir string) string { return filepath.Join(dataDir, stateFile) }

func loadState(dataDir string) (*state, error) {
	b, err := os.ReadFile(statePath(dataDir))
	if err != nil {
		return nil, err
	}
	var s state
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("webguard state %s: %w", statePath(dataDir), err)
	}
	s.fill()
	return &s, nil
}

// maxStateBytes bounds the state file: a flood of unique paths or sources
// must not turn every save into a multi-megabyte write.
var maxStateBytes = 8 << 20

func (s *state) marshal() ([]byte, error) {
	// Only visitors that tripped a rule or a deny rule are worth a restart:
	// they keep a false alarm from being counted twice, and keep the deny
	// watchdog's view of who browses like a person.
	out := *s
	out.Visitors = make(map[string]*visitor, len(s.Visitors))
	for ip, v := range s.Visitors {
		if v.Detected != 0 || v.Denied {
			out.Visitors[ip] = v
		}
	}
	return json.Marshal(&out)
}

func (s *state) save(dataDir string) error {
	b, err := s.marshal()
	for i := 0; err == nil && len(b) > maxStateBytes && i < 8; i++ {
		s.shrink()
		b, err = s.marshal()
	}
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dataDir, stateFile+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), statePath(dataDir))
}

// shrink drops the oldest and least used quarter of what grows without
// bound, for when the state file passes maxStateBytes.
func (s *state) shrink() {
	s.Pending = map[string]string{}
	s.trimPathSeen(len(s.PathSeen) * 3 / 4)
	if n := len(s.Allowlist) * 3 / 4; n > 0 {
		s.trimAllowlistTo(n)
	}
	type kv struct {
		ip   string
		last time.Time
	}
	var det []kv
	for ip, v := range s.Visitors {
		if v.Detected != 0 || v.Denied {
			det = append(det, kv{ip, v.Last})
		}
	}
	sort.Slice(det, func(i, j int) bool { return det[i].last.Before(det[j].last) })
	for _, e := range det[:min(len(det), len(det)/4+1)] {
		delete(s.Visitors, e.ip)
	}
}

// servedStatus: content the site really served. Redirects are not: anyone
// can make a site answer 301 for a made-up path, which would poison the
// allowlist and the panel list.
func servedStatus(status int) bool { return status >= 200 && status < 300 || status == 304 }

const (
	allowlistKeyMax = 256
	pendingMax      = 20000
)

// learn records a path served to ip. A path enters the allowlist only once
// a second address was served it, so one client cannot teach the site, and
// never from an address that tripped a rule. A new page reached by someone
// browsing like a person is new behaviour, and restarts every streak;
// attackers inventing paths that answer 200 cannot do that.
func (s *state) learn(p, ip string, now time.Time) {
	key := normalisePath(p)
	if len(key) > allowlistKeyMax {
		return
	}
	v := s.Visitors[ip]
	if v != nil && (v.Detected != 0 || v.Denied) {
		return
	}
	ps := s.Allowlist[key]
	if ps == nil {
		first, seen := s.Pending[key]
		if !seen || first == ip {
			if !seen {
				if len(s.Pending) >= pendingMax {
					s.Pending = map[string]string{}
				}
				s.Pending[key] = ip
			}
			return
		}
		delete(s.Pending, key)
		ps = &pathStat{First: now}
		s.Allowlist[key] = ps
		if v != nil && v.real() {
			s.resetAll("new page "+key+" learned", now)
		}
	}
	ps.N++
	ps.Last = now
	if len(s.Allowlist) > allowlistMax {
		s.trimAllowlist()
	}
}

// trimAllowlist keeps the most requested paths: the long tail of one-off
// URLs is what an attacker's 200s would look like anyway.
func (s *state) trimAllowlist() { s.trimAllowlistTo(allowlistKeep) }

func (s *state) trimAllowlistTo(keep int) {
	type kv struct {
		k string
		n int64
	}
	all := make([]kv, 0, len(s.Allowlist))
	for k, v := range s.Allowlist {
		all = append(all, kv{k, v.N})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].n > all[j].n })
	for _, e := range all[keep:] {
		delete(s.Allowlist, e.k)
	}
}

func (s *state) allowed(p string) bool {
	_, ok := s.Allowlist[normalisePath(p)]
	return ok
}

var (
	reDigits = regexp.MustCompile(`^[0-9]+$`)
	reHex    = regexp.MustCompile(`^[0-9a-fA-F]{16,}$`)
	reUUID   = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reB64    = regexp.MustCompile(`^[A-Za-z0-9_\-+=]{20,}$`)
	reLetter = regexp.MustCompile(`[A-Za-z]`)
	reDigit  = regexp.MustCompile(`[0-9]`)
)

// normalisePath folds IDs, hashes and tokens to placeholders so
// /order/1234 and /order/5678 are one learned path, not two.
func normalisePath(p string) string {
	p = stripQuery(p)
	segs := strings.Split(p, "/")
	for i, s := range segs {
		switch {
		case s == "":
		case reDigits.MatchString(s):
			segs[i] = "{n}"
		case reUUID.MatchString(s):
			segs[i] = "{uuid}"
		case reHex.MatchString(s):
			segs[i] = "{hex}"
		case reB64.MatchString(s) && reLetter.MatchString(s) && reDigit.MatchString(s):
			segs[i] = "{b64}"
		}
	}
	return strings.Join(segs, "/")
}
