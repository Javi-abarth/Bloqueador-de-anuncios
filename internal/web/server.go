package web

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	dnsserver "github.com/Javi-abarth/Bloqueador-de-anuncios/internal/dns"
	"github.com/Javi-abarth/Bloqueador-de-anuncios/internal/storage"
)

//go:embed static/*
var staticFiles embed.FS

const sessionCookieName = "netshield_session"

// Server exposes the REST API and embedded dark-mode web panel.
type Server struct {
	addr          string
	adminPassword string
	store         *storage.Store
	blocker       *dnsserver.Blocker
	dnsServer     *dnsserver.Server
	cache         *dnsserver.Cache

	httpServer *http.Server

	sessMu   sync.RWMutex
	sessions map[string]time.Time
}

// NewServer builds the HTTP server with all routes registered.
func NewServer(
	addr string,
	adminPassword string,
	store *storage.Store,
	blocker *dnsserver.Blocker,
	dnsSrv *dnsserver.Server,
	cache *dnsserver.Cache,
) *Server {
	s := &Server{
		addr:          addr,
		adminPassword: adminPassword,
		store:         store,
		blocker:       blocker,
		dnsServer:     dnsSrv,
		cache:         cache,
		sessions:      make(map[string]time.Time),
	}

	mux := http.NewServeMux()

	// Health & Auth (public)
	mux.HandleFunc("GET /api/health", s.handleHealth)
	mux.HandleFunc("GET /api/auth/status", s.handleAuthStatus)
	mux.HandleFunc("POST /api/login", s.handleLogin)
	mux.HandleFunc("POST /api/logout", s.handleLogout)

	// Protected API endpoints
	mux.HandleFunc("GET /api/stats", s.requireAuth(s.handleStats))
	mux.HandleFunc("GET /api/logs", s.requireAuth(s.handleGetLogs))
	mux.HandleFunc("GET /api/blocklists", s.requireAuth(s.handleListBlocklists))
	mux.HandleFunc("POST /api/blocklists", s.requireAuth(s.handleAddBlocklist))
	mux.HandleFunc("PATCH /api/blocklists/{id}", s.requireAuth(s.handleToggleBlocklist))
	mux.HandleFunc("DELETE /api/blocklists/{id}", s.requireAuth(s.handleDeleteBlocklist))
	mux.HandleFunc("POST /api/blocklists/refresh", s.requireAuth(s.handleRefreshBlocklists))

	mux.HandleFunc("GET /api/rules", s.requireAuth(s.handleListRules))
	mux.HandleFunc("POST /api/rules", s.requireAuth(s.handleAddRule))
	mux.HandleFunc("DELETE /api/rules/{id}", s.requireAuth(s.handleDeleteRule))

	mux.HandleFunc("GET /api/settings/upstreams", s.requireAuth(s.handleGetUpstreams))
	mux.HandleFunc("PUT /api/settings/upstreams", s.requireAuth(s.handleSetUpstreams))
	mux.HandleFunc("POST /api/cache/clear", s.requireAuth(s.handleClearCache))

	// Embedded frontend
	sub, err := fs.Sub(staticFiles, "static")
	if err != nil {
		log.Fatalf("[web] failed to load embedded static files: %v", err)
	}
	fileServer := http.FileServer(http.FS(sub))
	mux.Handle("GET /", fileServer)

	s.httpServer = &http.Server{
		Addr:         addr,
		Handler:      mux,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
	}
	return s
}

// Start begins listening for HTTP connections.
func (s *Server) Start() error {
	log.Printf("[web] listening on %s", s.addr)
	go func() {
		if err := s.httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("[web] http server error: %v", err)
		}
	}()
	return nil
}

// Shutdown gracefully stops the HTTP server.
func (s *Server) Shutdown(ctx context.Context) error {
	return s.httpServer.Shutdown(ctx)
}

func (s *Server) isAuthenticated(r *http.Request) bool {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return false
	}
	s.sessMu.RLock()
	exp, ok := s.sessions[c.Value]
	s.sessMu.RUnlock()
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		s.sessMu.Lock()
		delete(s.sessions, c.Value)
		s.sessMu.Unlock()
		return false
	}
	return true
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.isAuthenticated(r) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "No autorizado"})
			return
		}
		next(w, r)
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"blocker": s.blocker.Status(),
		"cache":   s.cache.Size(),
	})
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]bool{
		"authenticated": s.isAuthenticated(r),
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "JSON inválido"})
		return
	}

	if subtle.ConstantTimeCompare([]byte(body.Password), []byte(s.adminPassword)) != 1 {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Contraseña incorrecta"})
		return
	}

	token := generateToken()
	s.sessMu.Lock()
	s.sessions[token] = time.Now().Add(7 * 24 * time.Hour)
	s.sessMu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   7 * 24 * 3600,
	})
	writeJSON(w, http.StatusOK, map[string]bool{"authenticated": true})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookieName); err == nil {
		s.sessMu.Lock()
		delete(s.sessions, c.Value)
		s.sessMu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]bool{"authenticated": false})
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	summary, err := s.store.GetStatsSummary(ctx)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	hourly, err := s.store.GetHourlyStats(ctx)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	topBlocked, err := s.store.GetTopBlockedDomains(ctx, 10)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	topClients, err := s.store.GetTopClients(ctx, 10)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"summary":     summary,
		"hourly":      hourly,
		"top_blocked": topBlocked,
		"top_clients": topClients,
		"blocker":     s.blocker.Status(),
		"cache_size":  s.cache.Size(),
	})
}

func (s *Server) handleGetLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	search := q.Get("search")
	action := q.Get("action")
	limit := 150
	if l, err := strconv.Atoi(q.Get("limit")); err == nil && l > 0 {
		limit = l
	}

	logs, err := s.store.GetQueryLogs(r.Context(), search, action, limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, logs)
}

func (s *Server) handleListBlocklists(w http.ResponseWriter, r *http.Request) {
	lists, err := s.store.ListBlocklists(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, lists)
}

func (s *Server) handleAddBlocklist(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name string `json:"name"`
		URL  string `json:"url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "JSON inválido"})
		return
	}
	if !strings.HasPrefix(body.URL, "http://") && !strings.HasPrefix(body.URL, "https://") {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "La URL debe empezar por http:// o https://"})
		return
	}
	bl, err := s.store.AddBlocklist(r.Context(), body.Name, body.URL)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		_ = s.blocker.RefreshBlocklists(ctx)
	}()
	writeJSON(w, http.StatusCreated, bl)
}

func (s *Server) handleToggleBlocklist(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ID inválido"})
		return
	}
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "JSON inválido"})
		return
	}
	if err := s.store.ToggleBlocklist(r.Context(), id, body.Enabled); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		_ = s.blocker.RefreshBlocklists(ctx)
	}()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleDeleteBlocklist(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ID inválido"})
		return
	}
	if err := s.store.DeleteBlocklist(r.Context(), id); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		_ = s.blocker.RefreshBlocklists(ctx)
	}()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleRefreshBlocklists(w http.ResponseWriter, r *http.Request) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		_ = s.blocker.RefreshBlocklists(ctx)
	}()
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "refreshing"})
}

func (s *Server) handleListRules(w http.ResponseWriter, r *http.Request) {
	ruleType := r.URL.Query().Get("type")
	rules, err := s.store.ListRules(r.Context(), ruleType)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, rules)
}

func (s *Server) handleAddRule(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Domain  string `json:"domain"`
		Type    string `json:"type"`
		Comment string `json:"comment"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "JSON inválido"})
		return
	}
	rule, err := s.store.AddRule(r.Context(), body.Domain, body.Type, body.Comment)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := s.blocker.ReloadRules(r.Context()); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, rule)
}

func (s *Server) handleDeleteRule(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ID inválido"})
		return
	}
	if err := s.store.DeleteRule(r.Context(), id); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if err := s.blocker.ReloadRules(r.Context()); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleGetUpstreams(w http.ResponseWriter, r *http.Request) {
	upstreams, err := s.store.GetUpstreams(r.Context())
	if err != nil {
		upstreams = s.dnsServer.GetUpstreams()
	}
	writeJSON(w, http.StatusOK, map[string]any{"upstreams": upstreams})
}

func (s *Server) handleSetUpstreams(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Upstreams []string `json:"upstreams"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "JSON inválido"})
		return
	}
	if err := s.store.SetUpstreams(r.Context(), body.Upstreams); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	updated, _ := s.store.GetUpstreams(r.Context())
	s.dnsServer.SetUpstreams(updated)
	writeJSON(w, http.StatusOK, map[string]any{"upstreams": updated})
}

func (s *Server) handleClearCache(w http.ResponseWriter, r *http.Request) {
	s.cache.Clear()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func generateToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
