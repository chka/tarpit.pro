package maze

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"sync"
	"time"
)

const (
	baitKeyFile   = "maze_bait.key"
	baitIndexFile = "maze_bait_index.json"
	baitKeyLen    = 32

	// Each address carries a handful of tokens, so this bounds the index at
	// roughly 100k entries while covering weeks of banned scanners.
	maxBaitIPs = 20000

	lookupTextMax    = 64 << 10
	lookupTextTokens = 256
)

const (
	upper    = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	lower    = "abcdefghijklmnopqrstuvwxyz"
	digits   = "0123456789"
	alnum    = upper + lower + digits
	b32      = upper + "234567"
	b64      = alnum + "/+"
	passChar = alnum + "_-"
)

var (
	akiaRe   = regexp.MustCompile(`AKIA[A-Z2-7]{16}`)
	passRe   = regexp.MustCompile(`[A-Za-z0-9_-]{12,}`)
	secretRe = regexp.MustCompile(`[A-Za-z0-9/+]{40,}`)
)

// Creds is the bait one source address is shown. Every secret is derived from
// the address, so the same scanner sees the same values on every visit and a
// value seen later names the address it was handed to.
type Creds struct {
	DBName    string
	DBUser    string
	DBPass    string
	AWSKeyID  string
	AWSSecret string
	SMTPPass  string
	AdminUser string
	AdminPass string
	GitToken  string
}

// tokens are the values distinctive enough to index. Names like the DB user
// repeat across addresses and would link unrelated actors.
func (c Creds) tokens() []string {
	return []string{c.DBPass, c.AWSKeyID, c.AWSSecret, c.SMTPPass, c.AdminPass, c.GitToken}
}

// Bait derives per-address credentials and remembers which addresses were
// handed bait, so a reused value can be traced back to them.
type Bait struct {
	key       []byte
	indexPath string

	mu     sync.RWMutex
	issued map[string]int64 // address -> unix time last served
	tokens map[string]string
	dirty  bool
}

// OpenBait loads the HMAC key and the index from dataDir, creating the key on
// first use. The key never changes afterwards: a new one would orphan every
// credential already in a scanner's loot.
func OpenBait(dataDir string) (*Bait, error) {
	if dataDir == "" {
		return nil, errors.New("maze: bait needs a data dir")
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("maze: data dir: %w", err)
	}
	key, err := loadKey(filepath.Join(dataDir, baitKeyFile))
	if err != nil {
		return nil, err
	}
	b := &Bait{
		key:       key,
		indexPath: filepath.Join(dataDir, baitIndexFile),
		issued:    make(map[string]int64),
		tokens:    make(map[string]string),
	}
	b.loadIndex()
	return b, nil
}

func loadKey(p string) ([]byte, error) {
	raw, err := os.ReadFile(p)
	if err == nil {
		if len(raw) != baitKeyLen {
			return nil, fmt.Errorf("maze: bait key %s has %d bytes, want %d", p, len(raw), baitKeyLen)
		}
		return raw, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("maze: bait key: %w", err)
	}
	key := make([]byte, baitKeyLen)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(p, key); err != nil {
		return nil, fmt.Errorf("maze: bait key: %w", err)
	}
	return key, nil
}

type indexFile struct {
	Version int              `json:"version"`
	Issued  map[string]int64 `json:"issued"`
}

// loadIndex stores only addresses; the tokens are rederived from the key, so
// the file stays small and cannot drift from what the maze serves.
func (b *Bait) loadIndex() {
	raw, err := os.ReadFile(b.indexPath)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			log.Printf("Maze: bait index %s unreadable, starting empty: %v", b.indexPath, err)
		}
		return
	}
	var f indexFile
	if err := json.Unmarshal(raw, &f); err != nil {
		log.Printf("Maze: bait index %s corrupt, starting empty: %v", b.indexPath, err)
		return
	}
	for ip, t := range f.Issued {
		b.issued[ip] = t
		for _, tok := range b.derive(ip).tokens() {
			b.tokens[tok] = ip
		}
	}
	b.evictLocked()
}

// Flush writes the index if it changed since the last flush.
func (b *Bait) Flush() error {
	b.mu.Lock()
	if !b.dirty {
		b.mu.Unlock()
		return nil
	}
	f := indexFile{Version: 1, Issued: make(map[string]int64, len(b.issued))}
	for ip, t := range b.issued {
		f.Issued[ip] = t
	}
	b.dirty = false
	b.mu.Unlock()

	raw, err := json.Marshal(f)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(b.indexPath, raw); err != nil {
		b.mu.Lock()
		b.dirty = true
		b.mu.Unlock()
		return err
	}
	return nil
}

// For returns the bait for ip and records that ip was handed it.
func (b *Bait) For(ip string) Creds {
	ip = canonIP(ip)
	c := b.derive(ip)
	now := time.Now().Unix()
	b.mu.Lock()
	if _, ok := b.issued[ip]; !ok {
		for _, tok := range c.tokens() {
			b.tokens[tok] = ip
		}
	}
	b.issued[ip] = now
	b.dirty = true
	b.evictLocked()
	b.mu.Unlock()
	return c
}

// Lookup reports which address was handed user or pass as bait. Both are
// checked because tools replay an AWS key ID or token in the username slot.
func (b *Bait) Lookup(user, pass string) (string, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	for _, v := range []string{pass, user} {
		if v == "" {
			continue
		}
		if ip, ok := b.tokens[v]; ok {
			return ip, true
		}
	}
	return "", false
}

// LookupText finds a bait value anywhere in s, such as an AWS key in a
// captured payload. The scan is bounded so a huge payload costs little.
func (b *Bait) LookupText(s string) (string, bool) {
	if len(s) > lookupTextMax {
		s = s[:lookupTextMax]
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	if len(b.tokens) == 0 {
		return "", false
	}
	for _, m := range akiaRe.FindAllString(s, lookupTextTokens) {
		if ip, ok := b.tokens[m]; ok {
			return ip, true
		}
	}
	for _, m := range passRe.FindAllString(s, lookupTextTokens) {
		if ip, ok := b.tokens[m]; ok {
			return ip, true
		}
	}
	// A secret can sit flush against other base64 characters, so a longer
	// run is checked at every offset, within reason.
	for _, m := range secretRe.FindAllString(s, lookupTextTokens) {
		if len(m) > 200 {
			continue
		}
		for i := 0; i+40 <= len(m); i++ {
			if ip, ok := b.tokens[m[i:i+40]]; ok {
				return ip, true
			}
		}
	}
	return "", false
}

// evictLocked drops the longest-unseen tenth once the cap is passed, so the
// sort runs rarely rather than on every new address.
func (b *Bait) evictLocked() {
	if len(b.issued) <= maxBaitIPs {
		return
	}
	type seen struct {
		ip string
		t  int64
	}
	all := make([]seen, 0, len(b.issued))
	for ip, t := range b.issued {
		all = append(all, seen{ip, t})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].t < all[j].t })
	drop := len(all) - maxBaitIPs + maxBaitIPs/10
	for _, e := range all[:drop] {
		delete(b.issued, e.ip)
		for _, tok := range b.derive(e.ip).tokens() {
			if b.tokens[tok] == e.ip {
				delete(b.tokens, tok)
			}
		}
	}
	b.dirty = true
}

var (
	dbPrefixes  = []string{"app", "web", "wp", "site", "prod", "shop", "cms", "portal", "api", "crm"}
	dbSuffixes  = []string{"user", "prod", "rw", "svc", "app", "admin", "live"}
	dbNames     = []string{"production", "app_prod", "wordpress", "shop", "website", "portal", "crm_live", "main"}
	adminLogins = []string{"admin", "administrator", "webadmin", "sysadmin", "root", "siteadmin"}
)

func (b *Bait) derive(ip string) Creds {
	r := func(label string) *stream { return newStream(b.key, label, ip) }
	db := r("db")
	c := Creds{
		DBUser: db.pickWord(dbPrefixes) + "_" + db.pickWord(dbSuffixes),
		DBName: db.pickWord(dbNames),
	}
	c.DBPass = r("dbpass").password(16, 22)
	c.AWSKeyID = "AKIA" + r("awsid").chars(b32, 16)
	c.AWSSecret = r("awssecret").chars(b64, 40)
	c.SMTPPass = r("smtp").password(16, 20)
	admin := r("admin")
	c.AdminUser = admin.pickWord(adminLogins)
	c.AdminPass = admin.password(12, 16)
	c.GitToken = "glpat-" + r("git").chars(alnum+"_-", 20)
	return c
}

// stream is an HMAC-SHA256 counter-mode byte source keyed per label and
// address, so each field is independent and stable.
type stream struct {
	key   []byte
	label string
	ip    string
	ctr   uint32
	buf   []byte
}

func newStream(key []byte, label, ip string) *stream {
	return &stream{key: key, label: label, ip: ip}
}

func (s *stream) byte() byte {
	if len(s.buf) == 0 {
		m := hmac.New(sha256.New, s.key)
		m.Write([]byte(s.label))
		m.Write([]byte{0})
		m.Write([]byte(s.ip))
		var c [4]byte
		binary.BigEndian.PutUint32(c[:], s.ctr)
		m.Write(c[:])
		s.ctr++
		s.buf = m.Sum(nil)
	}
	v := s.buf[0]
	s.buf = s.buf[1:]
	return v
}

// intn rejects the biased tail so every alphabet position is equally likely.
func (s *stream) intn(n int) int {
	limit := 256 - 256%n
	for {
		v := int(s.byte())
		if v < limit {
			return v % n
		}
	}
}

func (s *stream) chars(alphabet string, n int) string {
	out := make([]byte, n)
	for i := range out {
		out[i] = alphabet[s.intn(len(alphabet))]
	}
	return string(out)
}

func (s *stream) pickWord(words []string) string { return words[s.intn(len(words))] }

// password looks like a generated one: mixed case and digits, sometimes a
// separator, never a character that would need quoting in a config file.
func (s *stream) password(minLen, maxLen int) string {
	n := minLen + s.intn(maxLen-minLen+1)
	for {
		p := s.chars(passChar, n)
		if hasClass(p, upper) && hasClass(p, lower) && hasClass(p, digits) && p[0] != '-' {
			return p
		}
	}
}

func hasClass(s, class string) bool {
	for i := 0; i < len(s); i++ {
		for j := 0; j < len(class); j++ {
			if s[i] == class[j] {
				return true
			}
		}
	}
	return false
}

// canonIP makes the IPv6 spellings and IPv4-mapped forms of one address key
// the same bait.
func canonIP(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	return a.Unmap().String()
}

func writeFileAtomic(p string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(p), "."+filepath.Base(p)+".*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	return os.Rename(name, p)
}

// Issued reports how many distinct addresses the index holds as handed bait.
func (b *Bait) Issued() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.issued)
}
