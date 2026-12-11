package webguard

import (
	"container/list"
	"hash/fnv"
	"time"
)

const (
	burstMaxIPs      = 50000
	burstMaxPathsPer = 256

	weightMiss      = 1
	weightLibraryUA = 3
	weightFakeBot   = 5
)

func burstStatus(status int) bool {
	switch status {
	case 400, 401, 403, 404, 405:
		return true
	}
	return false
}

// Paths are kept as 64-bit hashes: a wordlist run sends long, unique paths,
// and 50k sources times 256 strings each would be real memory.
type burstHit struct {
	at     time.Time
	path   uint64
	weight int
}

type burstIP struct {
	ip    string
	hits  []burstHit
	paths map[uint64]bool
	score int
	elem  *list.Element
}

// burstScorer counts distinct missed paths per source inside a sliding
// window. Real visitors hit a dead link or two; content discovery tools walk
// a wordlist. Memory is capped by evicting the least recently seen source.
type burstScorer struct {
	window time.Duration
	limit  int
	ips    map[string]*burstIP
	lru    *list.List
}

func newBurstScorer(window time.Duration, threshold int) *burstScorer {
	return &burstScorer{window: window, limit: threshold, ips: map[string]*burstIP{}, lru: list.New()}
}

// add records a miss and reports whether the source crossed the threshold.
// Crossing resets the source so one tool run yields one detection.
func pathHash(p string) uint64 {
	h := fnv.New64a()
	h.Write([]byte(p))
	return h.Sum64()
}

func (b *burstScorer) add(ip, p string, weight int, now time.Time) bool {
	path := pathHash(p)
	s := b.ips[ip]
	if s == nil {
		if b.lru.Len() >= burstMaxIPs {
			old := b.lru.Back()
			delete(b.ips, old.Value.(*burstIP).ip)
			b.lru.Remove(old)
		}
		s = &burstIP{ip: ip, paths: map[uint64]bool{}}
		s.elem = b.lru.PushFront(s)
		b.ips[ip] = s
	} else {
		b.lru.MoveToFront(s.elem)
	}

	cut := now.Add(-b.window)
	i := 0
	for ; i < len(s.hits) && !s.hits[i].at.After(cut); i++ {
		delete(s.paths, s.hits[i].path)
		s.score -= s.hits[i].weight
	}
	s.hits = s.hits[i:]

	if s.paths[path] || len(s.hits) >= burstMaxPathsPer {
		return false
	}
	s.paths[path] = true
	s.hits = append(s.hits, burstHit{now, path, weight})
	s.score += weight
	if s.score >= b.limit {
		b.forget(ip)
		return true
	}
	return false
}

func (b *burstScorer) forget(ip string) {
	if s := b.ips[ip]; s != nil {
		b.lru.Remove(s.elem)
		delete(b.ips, ip)
	}
}

// sweep drops sources whose last miss has left the window, so a long quiet
// spell gives the memory back instead of waiting for the LRU cap.
func (b *burstScorer) sweep(now time.Time) {
	cut := now.Add(-b.window)
	for e := b.lru.Back(); e != nil; {
		s := e.Value.(*burstIP)
		if len(s.hits) > 0 && s.hits[len(s.hits)-1].at.After(cut) {
			return
		}
		prev := e.Prev()
		b.lru.Remove(e)
		delete(b.ips, s.ip)
		e = prev
	}
}
