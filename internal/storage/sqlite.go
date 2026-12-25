package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

const (
	ActionAllowed = "allowed"
	ActionBlocked = "blocked"
	ActionCached  = "cached"

	RuleWhitelist = "whitelist"
	RuleBlacklist = "blacklist"
)

// QueryLog represents a single logged DNS query.
type QueryLog struct {
	ID         int64  `json:"id"`
	Timestamp  int64  `json:"timestamp"`
	ClientIP   string `json:"client_ip"`
	Domain     string `json:"domain"`
	QType      string `json:"qtype"`
	Action     string `json:"action"`
	Reason     string `json:"reason"`
	ResponseMS int64  `json:"response_ms"`
}

// Blocklist represents a remote blocklist subscription.
type Blocklist struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	URL         string `json:"url"`
	Enabled     bool   `json:"enabled"`
	DomainCount int    `json:"domain_count"`
	LastUpdated int64  `json:"last_updated"`
	LastError   string `json:"last_error"`
}

// Rule represents a manual whitelist or blacklist entry.
type Rule struct {
	ID        int64  `json:"id"`
	Domain    string `json:"domain"`
	Type      string `json:"type"`
	Comment   string `json:"comment"`
	CreatedAt int64  `json:"created_at"`
}

// StatsSummary holds dashboard KPIs.
type StatsSummary struct {
	TotalQueries   int64   `json:"total_queries"`
	BlockedQueries int64   `json:"blocked_queries"`
	CachedQueries  int64   `json:"cached_queries"`
	AllowedQueries int64   `json:"allowed_queries"`
	BlockedPercent float64 `json:"blocked_percent"`
}

// HourlyStat represents query counts for a single hour bucket.
type HourlyStat struct {
	Hour    string `json:"hour"`
	Allowed int64  `json:"allowed"`
	Blocked int64  `json:"blocked"`
	Cached  int64  `json:"cached"`
	Total   int64  `json:"total"`
}

// RankItem represents a top-N domain or client entry.
type RankItem struct {
	Key   string `json:"key"`
	Count int64  `json:"count"`
}

// Store wraps SQLite and an async batch writer for DNS query logs.
type Store struct {
	db      *sql.DB
	logCh   chan QueryLog
	stopCh  chan struct{}
	wg      sync.WaitGroup
	mu      sync.Mutex
	closed  bool
}

// New opens (or creates) the SQLite database, runs migrations, seeds defaults,
// and starts the background batch logger.
func New(dbPath string, defaultUpstreams []string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		return nil, fmt.Errorf("create db dir: %w", err)
	}

	dsn := fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)", dbPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// SQLite works best with a single writer connection in WAL mode.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	if err := migrate(db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}

	if err := seed(db, defaultUpstreams); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("seed: %w", err)
	}

	s := &Store{
		db:     db,
		logCh:  make(chan QueryLog, 8192),
		stopCh: make(chan struct{}),
	}
	s.wg.Add(1)
	go s.logWriterLoop()
	return s, nil
}

func migrate(db *sql.DB) error {
	schema := `
	CREATE TABLE IF NOT EXISTS query_logs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp INTEGER NOT NULL,
		client_ip TEXT NOT NULL,
		domain TEXT NOT NULL,
		qtype TEXT NOT NULL,
		action TEXT NOT NULL,
		reason TEXT NOT NULL DEFAULT '',
		response_ms INTEGER NOT NULL DEFAULT 0
	);
	CREATE INDEX IF NOT EXISTS idx_query_logs_ts ON query_logs(timestamp DESC);
	CREATE INDEX IF NOT EXISTS idx_query_logs_action ON query_logs(action);
	CREATE INDEX IF NOT EXISTS idx_query_logs_domain ON query_logs(domain);
	CREATE INDEX IF NOT EXISTS idx_query_logs_client ON query_logs(client_ip);

	CREATE TABLE IF NOT EXISTS blocklists (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL,
		url TEXT NOT NULL UNIQUE,
		enabled INTEGER NOT NULL DEFAULT 1,
		domain_count INTEGER NOT NULL DEFAULT 0,
		last_updated INTEGER NOT NULL DEFAULT 0,
		last_error TEXT NOT NULL DEFAULT ''
	);

	CREATE TABLE IF NOT EXISTS rules (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		domain TEXT NOT NULL,
		type TEXT NOT NULL CHECK(type IN ('whitelist','blacklist')),
		comment TEXT NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL,
		UNIQUE(domain, type)
	);

	CREATE TABLE IF NOT EXISTS settings (
		key TEXT PRIMARY KEY,
		value TEXT NOT NULL
	);
	`
	_, err := db.Exec(schema)
	return err
}

func seed(db *sql.DB, defaultUpstreams []string) error {
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM blocklists`).Scan(&count); err != nil {
		return err
	}
	if count == 0 {
		defaults := []struct {
			name    string
			url     string
			enabled int
		}{
			{
				name:    "StevenBlack Unified Hosts",
				url:     "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
				enabled: 1,
			},
			{
				name:    "OISD Small (Domains)",
				url:     "https://small.oisd.nl/domainswild2",
				enabled: 0,
			},
		}
		for _, d := range defaults {
			if _, err := db.Exec(
				`INSERT OR IGNORE INTO blocklists (name, url, enabled) VALUES (?, ?, ?)`,
				d.name, d.url, d.enabled,
			); err != nil {
				return err
			}
		}
	}

	var existing string
	err := db.QueryRow(`SELECT value FROM settings WHERE key = 'upstreams'`).Scan(&existing)
	if err == sql.ErrNoRows {
		raw, _ := json.Marshal(defaultUpstreams)
		if _, err := db.Exec(`INSERT INTO settings (key, value) VALUES ('upstreams', ?)`, string(raw)); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	return nil
}

// LogQuery enqueues a query log entry without blocking the caller.
func (s *Store) LogQuery(entry QueryLog) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()

	select {
	case s.logCh <- entry:
	default:
		// Drop log entry rather than stalling DNS resolution under extreme load.
	}
}

func (s *Store) logWriterLoop() {
	defer s.wg.Done()
	const batchSize = 200
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	batch := make([]QueryLog, 0, batchSize)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		if err := s.insertLogBatch(batch); err != nil {
			log.Printf("[storage] error flushing query log batch (%d rows): %v", len(batch), err)
		}
		batch = batch[:0]
	}

	for {
		select {
		case entry := <-s.logCh:
			batch = append(batch, entry)
			if len(batch) >= batchSize {
				flush()
			}
		case <-ticker.C:
			flush()
		case <-s.stopCh:
			for {
				select {
				case entry := <-s.logCh:
					batch = append(batch, entry)
					if len(batch) >= batchSize {
						flush()
					}
				default:
					flush()
					return
				}
			}
		}
	}
}

func (s *Store) insertLogBatch(entries []QueryLog) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	stmt, err := tx.Prepare(`
		INSERT INTO query_logs (timestamp, client_ip, domain, qtype, action, reason, response_ms)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	defer stmt.Close()

	for _, e := range entries {
		if _, err := stmt.Exec(e.Timestamp, e.ClientIP, e.Domain, e.QType, e.Action, e.Reason, e.ResponseMS); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

// Close flushes pending logs and closes the SQLite connection.
func (s *Store) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	close(s.stopCh)
	s.mu.Unlock()

	s.wg.Wait()
	return s.db.Close()
}

// GetQueryLogs returns recent query logs with optional search and action filters.
func (s *Store) GetQueryLogs(ctx context.Context, search, action string, limit int) ([]QueryLog, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var clauses []string
	var args []any

	if search = strings.TrimSpace(strings.ToLower(search)); search != "" {
		clauses = append(clauses, `(LOWER(domain) LIKE ? OR LOWER(client_ip) LIKE ?)`)
		pattern := "%" + search + "%"
		args = append(args, pattern, pattern)
	}
	if action = strings.TrimSpace(strings.ToLower(action)); action != "" && action != "all" {
		clauses = append(clauses, `action = ?`)
		args = append(args, action)
	}

	query := `SELECT id, timestamp, client_ip, domain, qtype, action, reason, response_ms FROM query_logs`
	if len(clauses) > 0 {
		query += ` WHERE ` + strings.Join(clauses, " AND ")
	}
	query += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	logs := make([]QueryLog, 0)
	for rows.Next() {
		var l QueryLog
		if err := rows.Scan(&l.ID, &l.Timestamp, &l.ClientIP, &l.Domain, &l.QType, &l.Action, &l.Reason, &l.ResponseMS); err != nil {
			return nil, err
		}
		logs = append(logs, l)
	}
	return logs, rows.Err()
}

// GetStatsSummary computes KPIs over the last 24 hours.
func (s *Store) GetStatsSummary(ctx context.Context) (StatsSummary, error) {
	since := time.Now().Add(-24 * time.Hour).Unix()
	var sum StatsSummary
	row := s.db.QueryRowContext(ctx, `
		SELECT
			COUNT(*),
			COALESCE(SUM(CASE WHEN action = 'blocked' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN action = 'cached' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN action = 'allowed' THEN 1 ELSE 0 END), 0)
		FROM query_logs
		WHERE timestamp >= ?
	`, since)
	if err := row.Scan(&sum.TotalQueries, &sum.BlockedQueries, &sum.CachedQueries, &sum.AllowedQueries); err != nil {
		return sum, err
	}
	if sum.TotalQueries > 0 {
		sum.BlockedPercent = float64(sum.BlockedQueries) * 100.0 / float64(sum.TotalQueries)
	}
	return sum, nil
}

// GetHourlyStats returns 24 hourly buckets ending at the current hour.
func (s *Store) GetHourlyStats(ctx context.Context) ([]HourlyStat, error) {
	now := time.Now().Truncate(time.Hour)
	since := now.Add(-23 * time.Hour)

	rows, err := s.db.QueryContext(ctx, `
		SELECT
			(timestamp / 3600) * 3600 AS bucket,
			COALESCE(SUM(CASE WHEN action = 'allowed' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN action = 'blocked' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN action = 'cached' THEN 1 ELSE 0 END), 0)
		FROM query_logs
		WHERE timestamp >= ?
		GROUP BY bucket
		ORDER BY bucket ASC
	`, since.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	byBucket := make(map[int64]HourlyStat)
	for rows.Next() {
		var bucket, allowed, blocked, cached int64
		if err := rows.Scan(&bucket, &allowed, &blocked, &cached); err != nil {
			return nil, err
		}
		byBucket[bucket] = HourlyStat{
			Allowed: allowed,
			Blocked: blocked,
			Cached:  cached,
			Total:   allowed + blocked + cached,
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	out := make([]HourlyStat, 0, 24)
	for i := 0; i < 24; i++ {
		t := since.Add(time.Duration(i) * time.Hour)
		b := t.Unix()
		stat := byBucket[b]
		stat.Hour = t.Format("15:04")
		out = append(out, stat)
	}
	return out, nil
}

// GetTopBlockedDomains returns the top N blocked domains in the last 24 hours.
func (s *Store) GetTopBlockedDomains(ctx context.Context, limit int) ([]RankItem, error) {
	if limit <= 0 {
		limit = 10
	}
	since := time.Now().Add(-24 * time.Hour).Unix()
	rows, err := s.db.QueryContext(ctx, `
		SELECT domain, COUNT(*) AS cnt
		FROM query_logs
		WHERE timestamp >= ? AND action = 'blocked'
		GROUP BY domain
		ORDER BY cnt DESC
		LIMIT ?
	`, since, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := make([]RankItem, 0)
	for rows.Next() {
		var it RankItem
		if err := rows.Scan(&it.Key, &it.Count); err != nil {
			return nil, err
		}
		items = append(items, it)
	}
	return items, rows.Err()
}

// GetTopClients returns the top N client IPs in the last 24 hours.
func (s *Store) GetTopClients(ctx context.Context, limit int) ([]RankItem, error) {
	if limit <= 0 {
		limit = 10
	}
	since := time.Now().Add(-24 * time.Hour).Unix()
	rows, err := s.db.QueryContext(ctx, `
		SELECT client_ip, COUNT(*) AS cnt
		FROM query_logs
		WHERE timestamp >= ?
		GROUP BY client_ip
		ORDER BY cnt DESC
		LIMIT ?
	`, since, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := make([]RankItem, 0)
	for rows.Next() {
		var it RankItem
		if err := rows.Scan(&it.Key, &it.Count); err != nil {
			return nil, err
		}
		items = append(items, it)
	}
	return items, rows.Err()
}

// ListBlocklists returns all configured blocklists.
func (s *Store) ListBlocklists(ctx context.Context) ([]Blocklist, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, url, enabled, domain_count, last_updated, last_error
		FROM blocklists ORDER BY id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	lists := make([]Blocklist, 0)
	for rows.Next() {
		var b Blocklist
		var enabled int
		if err := rows.Scan(&b.ID, &b.Name, &b.URL, &enabled, &b.DomainCount, &b.LastUpdated, &b.LastError); err != nil {
			return nil, err
		}
		b.Enabled = enabled == 1
		lists = append(lists, b)
	}
	return lists, rows.Err()
}

// AddBlocklist inserts a new blocklist URL.
func (s *Store) AddBlocklist(ctx context.Context, name, url string) (Blocklist, error) {
	name = strings.TrimSpace(name)
	url = strings.TrimSpace(url)
	if url == "" {
		return Blocklist{}, fmt.Errorf("url cannot be empty")
	}
	if name == "" {
		name = url
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO blocklists (name, url, enabled) VALUES (?, ?, 1)`, name, url)
	if err != nil {
		return Blocklist{}, err
	}
	id, _ := res.LastInsertId()
	return Blocklist{ID: id, Name: name, URL: url, Enabled: true}, nil
}

// ToggleBlocklist enables or disables a blocklist.
func (s *Store) ToggleBlocklist(ctx context.Context, id int64, enabled bool) error {
	val := 0
	if enabled {
		val = 1
	}
	_, err := s.db.ExecContext(ctx, `UPDATE blocklists SET enabled = ? WHERE id = ?`, val, id)
	return err
}

// DeleteBlocklist removes a blocklist by ID.
func (s *Store) DeleteBlocklist(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM blocklists WHERE id = ?`, id)
	return err
}

// UpdateBlocklistStatus records the latest fetch result for a blocklist.
func (s *Store) UpdateBlocklistStatus(ctx context.Context, id int64, count int, lastErr string) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE blocklists SET domain_count = ?, last_updated = ?, last_error = ? WHERE id = ?
	`, count, time.Now().Unix(), lastErr, id)
	return err
}

// ListRules returns all whitelist/blacklist rules, optionally filtered by type.
func (s *Store) ListRules(ctx context.Context, ruleType string) ([]Rule, error) {
	var rows *sql.Rows
	var err error
	if ruleType == RuleWhitelist || ruleType == RuleBlacklist {
		rows, err = s.db.QueryContext(ctx, `
			SELECT id, domain, type, comment, created_at FROM rules WHERE type = ? ORDER BY created_at DESC
		`, ruleType)
	} else {
		rows, err = s.db.QueryContext(ctx, `
			SELECT id, domain, type, comment, created_at FROM rules ORDER BY type ASC, created_at DESC
		`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	rules := make([]Rule, 0)
	for rows.Next() {
		var r Rule
		if err := rows.Scan(&r.ID, &r.Domain, &r.Type, &r.Comment, &r.CreatedAt); err != nil {
			return nil, err
		}
		rules = append(rules, r)
	}
	return rules, rows.Err()
}

// AddRule adds or replaces a manual whitelist/blacklist rule.
// If the domain exists in the opposite list, it is removed there so intent is unambiguous.
func (s *Store) AddRule(ctx context.Context, domain, ruleType, comment string) (Rule, error) {
	domain = NormalizeDomain(domain)
	if domain == "" {
		return Rule{}, fmt.Errorf("invalid domain")
	}
	if ruleType != RuleWhitelist && ruleType != RuleBlacklist {
		return Rule{}, fmt.Errorf("invalid rule type")
	}
	opposite := RuleBlacklist
	if ruleType == RuleBlacklist {
		opposite = RuleWhitelist
	}
	_, _ = s.db.ExecContext(ctx, `DELETE FROM rules WHERE domain = ? AND type = ?`, domain, opposite)

	now := time.Now().Unix()
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO rules (domain, type, comment, created_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(domain, type) DO UPDATE SET comment = excluded.comment
	`, domain, ruleType, strings.TrimSpace(comment), now)
	if err != nil {
		return Rule{}, err
	}
	id, _ := res.LastInsertId()
	return Rule{ID: id, Domain: domain, Type: ruleType, Comment: strings.TrimSpace(comment), CreatedAt: now}, nil
}

// DeleteRule removes a rule by ID.
func (s *Store) DeleteRule(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM rules WHERE id = ?`, id)
	return err
}

// GetUpstreams returns the configured upstream DNS server addresses.
func (s *Store) GetUpstreams(ctx context.Context) ([]string, error) {
	var raw string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = 'upstreams'`).Scan(&raw)
	if err != nil {
		return nil, err
	}
	var upstreams []string
	if err := json.Unmarshal([]byte(raw), &upstreams); err != nil {
		return nil, err
	}
	return upstreams, nil
}

// SetUpstreams persists the configured upstream DNS server addresses.
func (s *Store) SetUpstreams(ctx context.Context, upstreams []string) error {
	cleaned := make([]string, 0, len(upstreams))
	seen := make(map[string]struct{})
	for _, u := range upstreams {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		if !strings.Contains(u, ":") {
			u += ":53"
		}
		if _, ok := seen[u]; !ok {
			seen[u] = struct{}{}
			cleaned = append(cleaned, u)
		}
	}
	if len(cleaned) == 0 {
		return fmt.Errorf("at least one upstream DNS server is required")
	}
	raw, _ := json.Marshal(cleaned)
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO settings (key, value) VALUES ('upstreams', ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value
	`, string(raw))
	return err
}

// NormalizeDomain trims whitespace, leading/trailing dots, and lowercases a domain name.
func NormalizeDomain(d string) string {
	d = strings.TrimSpace(strings.ToLower(d))
	d = strings.Trim(d, ".")
	return d
}
