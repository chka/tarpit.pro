package webguard

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"time"
)

// Resolver is the subset of *net.Resolver the crawler check needs.
type Resolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

type crawlerOp struct {
	uaMarkers []string
	domains   []string
}

var crawlerOps = []crawlerOp{
	{[]string{"googlebot", "adsbot-google", "mediapartners-google", "googleother", "google-inspectiontool", "storebot-google"},
		// Only App Engine's googleusercontent subdomain: the rest of it is
		// customer cloud VMs, which anyone can rent and name.
		[]string{"googlebot.com", "google.com", "gae.googleusercontent.com"}},
	{[]string{"bingbot", "adidxbot", "bingpreview", "msnbot"}, []string{"search.msn.com"}},
	{[]string{"applebot"}, []string{"applebot.apple.com"}},
	{[]string{"duckduckbot"}, []string{"duckduckgo.com"}},
	{[]string{"yandexbot", "yandex.com/bots"}, []string{"yandex.ru", "yandex.net", "yandex.com"}},
	{[]string{"baiduspider"}, []string{"baidu.com", "baidu.jp"}},
}

// claimedCrawler returns the index into crawlerOps the user agent claims, or -1.
func claimedCrawler(ua string) int {
	l := strings.ToLower(ua)
	for i, op := range crawlerOps {
		for _, m := range op.uaMarkers {
			if strings.Contains(l, m) {
				return i
			}
		}
	}
	return -1
}

type crawlerState int

const (
	crawlerPending   crawlerState = iota // lookup queued or not started
	crawlerVerified                      // rDNS in the operator's domain and forward-confirmed
	crawlerFake                          // definite mismatch
	crawlerUndecided                     // DNS failed transiently
)

const (
	crawlerCacheTTL     = 24 * time.Hour
	crawlerRetryTTL     = 5 * time.Minute
	crawlerCacheMax     = 20000
	crawlerQueueSize    = 512
	crawlerWorkers      = 4
	crawlerLookupBudget = 5 * time.Second
)

type crawlerResult struct {
	state   crawlerState
	expires time.Time
}

type verifyReq struct {
	ip string
	op int
}

// verifier checks crawler claims off the tailing path: a flood of fake
// Googlebots fills a bounded queue and is dropped, it never blocks parsing.
type verifier struct {
	res  Resolver
	now  func() time.Time
	done chan<- string

	mu      sync.Mutex
	cache   map[string]crawlerResult
	pending map[string]bool
	queue   chan verifyReq
}

func newVerifier(res Resolver, now func() time.Time, done chan<- string) *verifier {
	return &verifier{
		res: res, now: now, done: done,
		cache:   map[string]crawlerResult{},
		pending: map[string]bool{},
		queue:   make(chan verifyReq, crawlerQueueSize),
	}
}

func (v *verifier) run(ctx context.Context) {
	var wg sync.WaitGroup
	for i := 0; i < crawlerWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case r := <-v.queue:
					st := v.lookup(ctx, r.ip, crawlerOps[r.op].domains)
					v.store(r.ip, st)
					select {
					case v.done <- r.ip:
					case <-ctx.Done():
						return
					}
				}
			}
		}()
	}
	wg.Wait()
}

// state returns the cached verdict, queueing a lookup on a miss. ok=false
// means the queue was full: the caller should drop the request unjudged.
func (v *verifier) state(ip string, op int) (st crawlerState, ok bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if r, hit := v.cache[ip]; hit && v.now().Before(r.expires) {
		return r.state, true
	}
	if v.pending[ip] {
		return crawlerPending, true
	}
	select {
	case v.queue <- verifyReq{ip, op}:
		v.pending[ip] = true
		return crawlerPending, true
	default:
		return crawlerPending, false
	}
}

func (v *verifier) store(ip string, st crawlerState) {
	ttl := crawlerCacheTTL
	if st == crawlerUndecided {
		ttl = crawlerRetryTTL
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	delete(v.pending, ip)
	if len(v.cache) >= crawlerCacheMax {
		now := v.now()
		for k, r := range v.cache {
			if now.After(r.expires) {
				delete(v.cache, k)
			}
		}
		// Still full: drop an arbitrary tenth rather than grow without bound.
		for k := range v.cache {
			if len(v.cache) < crawlerCacheMax*9/10 {
				break
			}
			delete(v.cache, k)
		}
	}
	v.cache[ip] = crawlerResult{st, v.now().Add(ttl)}
}

// lookup is the operators' documented check: reverse DNS into their domain,
// then forward DNS of that name back to the same address. A DNS outage must
// not turn a real Googlebot into a ban, so transient errors are undecided.
func (v *verifier) lookup(ctx context.Context, ip string, domains []string) crawlerState {
	ctx, cancel := context.WithTimeout(ctx, crawlerLookupBudget)
	defer cancel()
	names, err := v.res.LookupAddr(ctx, ip)
	if err != nil {
		if isNotFound(err) {
			return crawlerFake
		}
		return crawlerUndecided
	}
	undecided := false
	for _, name := range names {
		name = strings.TrimSuffix(strings.ToLower(name), ".")
		if !inDomains(name, domains) {
			continue
		}
		addrs, err := v.res.LookupIPAddr(ctx, name)
		if err != nil {
			if !isNotFound(err) {
				undecided = true
			}
			continue
		}
		want := net.ParseIP(ip)
		for _, a := range addrs {
			if a.IP.Equal(want) {
				return crawlerVerified
			}
		}
	}
	if undecided {
		return crawlerUndecided
	}
	return crawlerFake
}

func inDomains(name string, domains []string) bool {
	for _, d := range domains {
		if strings.HasSuffix(name, "."+d) {
			return true
		}
	}
	return false
}

func isNotFound(err error) bool {
	var de *net.DNSError
	return errors.As(err, &de) && de.IsNotFound
}
