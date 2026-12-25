package dnsserver

import (
	"bufio"
	"context"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Javi-abarth/Bloqueador-de-anuncios/internal/storage"
)

// Decision represents the outcome of evaluating a domain against rules and blocklists.
type Decision struct {
	Blocked bool
	Reason  string
}

// BlockerStatus summarizes current in-memory lists.
type BlockerStatus struct {
	BlockedDomains int   `json:"blocked_domains"`
	WhitelistCount int   `json:"whitelist_count"`
	BlacklistCount int   `json:"blacklist_count"`
	LastRefresh    int64 `json:"last_refresh"`
	Refreshing     bool  `json:"refreshing"`
}

// Blocker holds in-memory sets for O(1) thread-safe DNS domain filtering.
type Blocker struct {
	store      *storage.Store
	httpClient *http.Client

	mu          sync.RWMutex
	blocklist   map[string]struct{}
	whitelist   map[string]struct{}
	blacklist   map[string]struct{}
	lastRefresh time.Time
	refreshing  bool
	refreshMu   sync.Mutex
}

// NewBlocker creates a new Blocker backed by the SQLite store.
func NewBlocker(store *storage.Store) *Blocker {
	return &Blocker{
		store: store,
		httpClient: &http.Client{
			Timeout: 45 * time.Second,
		},
		blocklist: make(map[string]struct{}),
		whitelist: make(map[string]struct{}),
		blacklist: make(map[string]struct{}),
	}
}

// Evaluate checks a domain with absolute Whitelist priority, then Blacklist, then blocklists.
func (b *Blocker) Evaluate(domain string) Decision {
	d := storage.NormalizeDomain(domain)
	if d == "" {
		return Decision{Blocked: false}
	}

	b.mu.RLock()
	defer b.mu.RUnlock()

	if _, ok := b.whitelist[d]; ok {
		return Decision{Blocked: false, Reason: "whitelist"}
	}
	if _, ok := b.blacklist[d]; ok {
		return Decision{Blocked: true, Reason: "blacklist"}
	}
	if _, ok := b.blocklist[d]; ok {
		return Decision{Blocked: true, Reason: "blocklist"}
	}
	return Decision{Blocked: false, Reason: ""}
}

// ReloadRules refreshes only the manual whitelist and blacklist from SQLite.
func (b *Blocker) ReloadRules(ctx context.Context) error {
	rules, err := b.store.ListRules(ctx, "")
	if err != nil {
		return err
	}

	wl := make(map[string]struct{})
	bl := make(map[string]struct{})
	for _, r := range rules {
		d := storage.NormalizeDomain(r.Domain)
		if d == "" {
			continue
		}
		switch r.Type {
		case storage.RuleWhitelist:
			wl[d] = struct{}{}
		case storage.RuleBlacklist:
			bl[d] = struct{}{}
		}
	}

	b.mu.Lock()
	b.whitelist = wl
	b.blacklist = bl
	b.mu.Unlock()
	return nil
}

// RefreshBlocklists downloads all enabled blocklists, parses them, and atomically swaps
// the in-memory blocklist map so concurrent DNS lookups are never blocked on I/O.
func (b *Blocker) RefreshBlocklists(ctx context.Context) error {
	b.refreshMu.Lock()
	if b.refreshing {
		b.refreshMu.Unlock()
		return nil
	}
	b.refreshing = true
	b.refreshMu.Unlock()

	defer func() {
		b.refreshMu.Lock()
		b.refreshing = false
		b.refreshMu.Unlock()
	}()

	if err := b.ReloadRules(ctx); err != nil {
		log.Printf("[blocker] failed to reload manual rules: %v", err)
	}

	lists, err := b.store.ListBlocklists(ctx)
	if err != nil {
		return fmt.Errorf("list blocklists: %w", err)
	}

	newSet := make(map[string]struct{}, 65536)
	for _, bl := range lists {
		if !bl.Enabled {
			continue
		}
		domains, err := b.fetchAndParse(ctx, bl.URL)
		if err != nil {
			log.Printf("[blocker] error loading %q (%s): %v", bl.Name, bl.URL, err)
			_ = b.store.UpdateBlocklistStatus(ctx, bl.ID, bl.DomainCount, err.Error())
			continue
		}
		for _, d := range domains {
			newSet[d] = struct{}{}
		}
		_ = b.store.UpdateBlocklistStatus(ctx, bl.ID, len(domains), "")
		log.Printf("[blocker] loaded %d domains from %q", len(domains), bl.Name)
	}

	b.mu.Lock()
	b.blocklist = newSet
	b.lastRefresh = time.Now()
	b.mu.Unlock()
	log.Printf("[blocker] active blocklist updated: %d unique domains", len(newSet))
	return nil
}

// StartAutoRefresh runs an initial reload and then refreshes blocklists periodically.
func (b *Blocker) StartAutoRefresh(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 24 * time.Hour
	}
	go func() {
		if err := b.RefreshBlocklists(ctx); err != nil {
			log.Printf("[blocker] initial refresh error: %v", err)
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				log.Printf("[blocker] running scheduled blocklist refresh")
				if err := b.RefreshBlocklists(ctx); err != nil {
					log.Printf("[blocker] scheduled refresh error: %v", err)
				}
			case <-ctx.Done():
				return
			}
		}
	}()
}

// Status returns current counts and refresh state.
func (b *Blocker) Status() BlockerStatus {
	b.mu.RLock()
	st := BlockerStatus{
		BlockedDomains: len(b.blocklist),
		WhitelistCount: len(b.whitelist),
		BlacklistCount: len(b.blacklist),
	}
	if !b.lastRefresh.IsZero() {
		st.LastRefresh = b.lastRefresh.Unix()
	}
	b.mu.RUnlock()

	b.refreshMu.Lock()
	st.Refreshing = b.refreshing
	b.refreshMu.Unlock()
	return st
}

func (b *Blocker) fetchAndParse(ctx context.Context, rawURL string) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "NetShield-DNS-Sinkhole/1.0")

	resp, err := b.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d %s", resp.StatusCode, resp.Status)
	}

	var domains []string
	scanner := bufio.NewScanner(resp.Body)
	// Support very long lines if needed.
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	for scanner.Scan() {
		for _, d := range parseBlocklistLine(scanner.Text()) {
			domains = append(domains, d)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return domains, nil
}

// parseBlocklistLine supports hosts format, plain domain list, wildcard (*.example.com),
// and basic adblock syntax (||example.com^).
func parseBlocklistLine(line string) []string {
	if idx := strings.IndexByte(line, '#'); idx >= 0 {
		line = line[:idx]
	}
	if idx := strings.IndexByte(line, '!'); idx >= 0 {
		// Adblock comment line
		if strings.TrimSpace(line[:idx]) == "" {
			return nil
		}
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return nil
	}

	// Adblock domain rule: ||example.com^
	if strings.HasPrefix(line, "||") {
		d := strings.TrimPrefix(line, "||")
		if idx := strings.IndexAny(d, "^/$"); idx >= 0 {
			d = d[:idx]
		}
		if d = storage.NormalizeDomain(d); isValidDomain(d) {
			return []string{d}
		}
		return nil
	}

	fields := strings.Fields(line)
	if len(fields) == 0 {
		return nil
	}

	// Hosts format: e.g. "0.0.0.0 ads.example.com tracking.example.com"
	if len(fields) >= 2 && isHostsIP(fields[0]) {
		var out []string
		for _, f := range fields[1:] {
			d := storage.NormalizeDomain(f)
			if isValidDomain(d) && !isLocalHost(d) {
				out = append(out, d)
			}
		}
		return out
	}

	// Plain domain or wildcard domain format: "ads.example.com" or "*.ads.example.com"
	token := strings.TrimPrefix(fields[0], "*.")
	d := storage.NormalizeDomain(token)
	if isValidDomain(d) && !isLocalHost(d) {
		return []string{d}
	}
	return nil
}

func isHostsIP(s string) bool {
	return s == "0.0.0.0" || s == "127.0.0.1" || s == "::" || s == "::1"
}

func isLocalHost(d string) bool {
	switch d {
	case "localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost", "ip6-loopback":
		return true
	default:
		return false
	}
}

func isValidDomain(d string) bool {
	if len(d) < 3 || len(d) > 253 {
		return false
	}
	if !strings.ContainsRune(d, '.') {
		return false
	}
	if strings.ContainsAny(d, " /\\:@?=&*") {
		return false
	}
	return true
}
