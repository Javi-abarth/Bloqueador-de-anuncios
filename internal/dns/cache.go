package dnsserver

import (
	"fmt"
	"sync"
	"time"

	"github.com/miekg/dns"
)

type cacheEntry struct {
	msg       *dns.Msg
	expiresAt time.Time
	storedAt  time.Time
}

// Cache is a thread-safe in-memory DNS response cache that respects TTLs.
type Cache struct {
	mu      sync.RWMutex
	items   map[string]cacheEntry
	maxSize int
	stopCh  chan struct{}
}

// NewCache creates a DNS cache with background expiration cleanup.
func NewCache(maxSize int) *Cache {
	if maxSize <= 0 {
		maxSize = 10000
	}
	c := &Cache{
		items:   make(map[string]cacheEntry, 1024),
		maxSize: maxSize,
		stopCh:  make(chan struct{}),
	}
	go c.cleanupLoop()
	return c
}

func cacheKey(name string, qtype uint16, qclass uint16) string {
	return fmt.Sprintf("%s|%d|%d", name, qtype, qclass)
}

// Get retrieves a cloned DNS response if present and not expired, adjusting TTLs.
func (c *Cache) Get(q dns.Question) (*dns.Msg, bool) {
	key := cacheKey(q.Name, q.Qtype, q.Qclass)
	c.mu.RLock()
	entry, ok := c.items[key]
	c.mu.RUnlock()
	if !ok {
		return nil, false
	}

	now := time.Now()
	if now.After(entry.expiresAt) {
		c.mu.Lock()
		delete(c.items, key)
		c.mu.Unlock()
		return nil, false
	}

	elapsed := uint32(now.Sub(entry.storedAt).Seconds())
	msg := entry.msg.Copy()
	for _, rr := range msg.Answer {
		if rr.Header().Ttl > elapsed {
			rr.Header().Ttl -= elapsed
		} else {
			rr.Header().Ttl = 1
		}
	}
	for _, rr := range msg.Ns {
		if rr.Header().Ttl > elapsed {
			rr.Header().Ttl -= elapsed
		} else {
			rr.Header().Ttl = 1
		}
	}
	return msg, true
}

// Set stores a DNS response using the minimum TTL of its answer records.
func (c *Cache) Set(q dns.Question, msg *dns.Msg) {
	if msg == nil || len(msg.Answer) == 0 {
		return
	}
	if msg.Rcode != dns.RcodeSuccess {
		return
	}

	var minTTL uint32
	for i, rr := range msg.Answer {
		ttl := rr.Header().Ttl
		if i == 0 || ttl < minTTL {
			minTTL = ttl
		}
	}
	if minTTL == 0 {
		return
	}
	// Cap cache TTL at 24h to avoid stale records indefinitely.
	if minTTL > 86400 {
		minTTL = 86400
	}

	now := time.Now()
	entry := cacheEntry{
		msg:       msg.Copy(),
		storedAt:  now,
		expiresAt: now.Add(time.Duration(minTTL) * time.Second),
	}

	key := cacheKey(q.Name, q.Qtype, q.Qclass)
	c.mu.Lock()
	if len(c.items) >= c.maxSize {
		// Evict expired entries first, or clear if still full.
		for k, v := range c.items {
			if now.After(v.expiresAt) {
				delete(c.items, k)
			}
		}
		if len(c.items) >= c.maxSize {
			clear(c.items)
		}
	}
	c.items[key] = entry
	c.mu.Unlock()
}

// Clear removes all entries from the cache.
func (c *Cache) Clear() {
	c.mu.Lock()
	clear(c.items)
	c.mu.Unlock()
}

// Size returns the current number of cached entries.
func (c *Cache) Size() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.items)
}

// Close stops the background cleanup goroutine.
func (c *Cache) Close() {
	select {
	case <-c.stopCh:
	default:
		close(c.stopCh)
	}
}

func (c *Cache) cleanupLoop() {
	ticker := time.NewTicker(2 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			now := time.Now()
			c.mu.Lock()
			for k, v := range c.items {
				if now.After(v.expiresAt) {
					delete(c.items, k)
				}
			}
			c.mu.Unlock()
		case <-c.stopCh:
			return
		}
	}
}
