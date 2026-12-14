package limits

import (
	"container/list"
	"net/netip"
	"sync"
	"time"
)

// TokenBucket is a thread-safe token bucket rate limiter.
type TokenBucket struct {
	mu         sync.Mutex
	rate       float64
	burst      float64
	tokens     float64
	lastRefill time.Time
	nowFunc    func() time.Time
}

func NewTokenBucket(rate float64, burst int, nowFunc func() time.Time) *TokenBucket {
	if nowFunc == nil {
		nowFunc = time.Now
	}
	b := float64(burst)
	if b < 1 {
		b = 1
	}
	return &TokenBucket{
		rate:       rate,
		burst:      b,
		tokens:     b,
		lastRefill: nowFunc(),
		nowFunc:    nowFunc,
	}
}

func (tb *TokenBucket) Allow() bool {
	return tb.AllowN(1)
}

func (tb *TokenBucket) AllowN(n float64) bool {
	tb.mu.Lock()
	defer tb.mu.Unlock()
	now := tb.nowFunc()
	elapsed := now.Sub(tb.lastRefill).Seconds()
	if elapsed > 0 {
		tb.tokens += elapsed * tb.rate
		if tb.tokens > tb.burst {
			tb.tokens = tb.burst
		}
		tb.lastRefill = now
	}
	if tb.tokens >= n {
		tb.tokens -= n
		return true
	}
	return false
}

// KeyedLimiter enforces per-key token buckets inside a strictly bounded LRU table.
// This ensures spoofed-source floods cannot cause unbounded memory growth.
type KeyedLimiter struct {
	mu         sync.Mutex
	rate       float64
	burst      float64
	maxEntries int
	nowFunc    func() time.Time
	entries    map[string]*list.Element
	lru        *list.List
}

type keyedEntry struct {
	key        string
	tokens     float64
	lastRefill time.Time
}

func NewKeyedLimiter(rate float64, burst int, maxEntries int, nowFunc func() time.Time) *KeyedLimiter {
	if nowFunc == nil {
		nowFunc = time.Now
	}
	if maxEntries <= 0 {
		maxEntries = 4096
	}
	b := float64(burst)
	if b < 1 {
		b = 1
	}
	return &KeyedLimiter{
		rate:       rate,
		burst:      b,
		maxEntries: maxEntries,
		nowFunc:    nowFunc,
		entries:    make(map[string]*list.Element),
		lru:        list.New(),
	}
}

func (kl *KeyedLimiter) Allow(key string) bool {
	kl.mu.Lock()
	defer kl.mu.Unlock()

	now := kl.nowFunc()
	if elem, ok := kl.entries[key]; ok {
		e := elem.Value.(*keyedEntry)
		kl.lru.MoveToFront(elem)
		elapsed := now.Sub(e.lastRefill).Seconds()
		if elapsed > 0 {
			e.tokens += elapsed * kl.rate
			if e.tokens > kl.burst {
				e.tokens = kl.burst
			}
			e.lastRefill = now
		}
		if e.tokens >= 1 {
			e.tokens -= 1
			return true
		}
		return false
	}

	// Evict least-recently-used key when at hard memory bound.
	if kl.lru.Len() >= kl.maxEntries {
		back := kl.lru.Back()
		if back != nil {
			old := back.Value.(*keyedEntry)
			delete(kl.entries, old.key)
			kl.lru.Remove(back)
		}
	}

	e := &keyedEntry{
		key:        key,
		tokens:     kl.burst - 1,
		lastRefill: now,
	}
	elem := kl.lru.PushFront(e)
	kl.entries[key] = elem
	return true
}

func (kl *KeyedLimiter) AllowIP(addr netip.Addr) bool {
	return kl.Allow(addr.Unmap().String())
}

func (kl *KeyedLimiter) Len() int {
	kl.mu.Lock()
	defer kl.mu.Unlock()
	return len(kl.entries)
}

// ConnTracker tracks active connections globally, per listener, and per tenant under hard limits.
type ConnTracker struct {
	mu                sync.Mutex
	maxTotal          int
	maxPerListener    int
	maxPerTenant      int
	total             int
	byListener        map[string]int
	byTenant          map[string]int
}

func NewConnTracker(maxTotal, maxPerListener, maxPerTenant int) *ConnTracker {
	return &ConnTracker{
		maxTotal:       maxTotal,
		maxPerListener: maxPerListener,
		maxPerTenant:   maxPerTenant,
		byListener:     make(map[string]int),
		byTenant:       make(map[string]int),
	}
}

func (ct *ConnTracker) Acquire(listenerID, tenantID string) bool {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	if ct.total >= ct.maxTotal {
		return false
	}
	if listenerID != "" && ct.byListener[listenerID] >= ct.maxPerListener {
		return false
	}
	if tenantID != "" && ct.byTenant[tenantID] >= ct.maxPerTenant {
		return false
	}
	ct.total++
	if listenerID != "" {
		ct.byListener[listenerID]++
	}
	if tenantID != "" {
		ct.byTenant[tenantID]++
	}
	return true
}

// AcquireGlobal reserves a global FD slot before protocol/route demuxing on shared sockets.
func (ct *ConnTracker) AcquireGlobal() bool {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	if ct.total >= ct.maxTotal {
		return false
	}
	ct.total++
	return true
}

func (ct *ConnTracker) ReleaseGlobal() {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	if ct.total > 0 {
		ct.total--
	}
}

// AcquireScoped reserves per-listener and per-tenant slots after route resolution on shared sockets.
func (ct *ConnTracker) AcquireScoped(listenerID, tenantID string) bool {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	if listenerID != "" && ct.byListener[listenerID] >= ct.maxPerListener {
		return false
	}
	if tenantID != "" && ct.byTenant[tenantID] >= ct.maxPerTenant {
		return false
	}
	if listenerID != "" {
		ct.byListener[listenerID]++
	}
	if tenantID != "" {
		ct.byTenant[tenantID]++
	}
	return true
}

func (ct *ConnTracker) ReleaseScoped(listenerID, tenantID string) {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	if listenerID != "" {
		if ct.byListener[listenerID] <= 1 {
			delete(ct.byListener, listenerID)
		} else {
			ct.byListener[listenerID]--
		}
	}
	if tenantID != "" {
		if ct.byTenant[tenantID] <= 1 {
			delete(ct.byTenant, tenantID)
		} else {
			ct.byTenant[tenantID]--
		}
	}
}

func (ct *ConnTracker) Release(listenerID, tenantID string) {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	if ct.total > 0 {
		ct.total--
	}
	if listenerID != "" {
		if ct.byListener[listenerID] <= 1 {
			delete(ct.byListener, listenerID)
		} else {
			ct.byListener[listenerID]--
		}
	}
	if tenantID != "" {
		if ct.byTenant[tenantID] <= 1 {
			delete(ct.byTenant, tenantID)
		} else {
			ct.byTenant[tenantID]--
		}
	}
}

func (ct *ConnTracker) Counts() (total int, listeners int, tenants int) {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	return ct.total, len(ct.byListener), len(ct.byTenant)
}
