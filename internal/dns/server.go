package dnsserver

import (
	"context"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/Javi-abarth/Bloqueador-de-anuncios/internal/storage"
)

// Server runs concurrent UDP and TCP DNS listeners backed by Blocker and Cache.
type Server struct {
	addr      string
	store     *storage.Store
	blocker   *Blocker
	cache     *Cache
	udpClient *dns.Client
	tcpClient *dns.Client

	mu        sync.RWMutex
	upstreams []string

	udpServer *dns.Server
	tcpServer *dns.Server
}

// NewServer creates a new DNS sinkhole server.
func NewServer(addr string, store *storage.Store, blocker *Blocker, cache *Cache, upstreams []string) *Server {
	if len(upstreams) == 0 {
		upstreams = []string{"1.1.1.1:53", "9.9.9.9:53"}
	}
	return &Server{
		addr:      addr,
		store:     store,
		blocker:   blocker,
		cache:     cache,
		upstreams: upstreams,
		udpClient: &dns.Client{Net: "udp", Timeout: 4 * time.Second},
		tcpClient: &dns.Client{Net: "tcp", Timeout: 4 * time.Second},
	}
}

// SetUpstreams updates the upstream DNS servers at runtime.
func (s *Server) SetUpstreams(upstreams []string) {
	cleaned := make([]string, 0, len(upstreams))
	for _, u := range upstreams {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		if !strings.Contains(u, ":") {
			u += ":53"
		}
		cleaned = append(cleaned, u)
	}
	if len(cleaned) == 0 {
		return
	}
	s.mu.Lock()
	s.upstreams = cleaned
	s.mu.Unlock()
}

// GetUpstreams returns a copy of the active upstream DNS servers.
func (s *Server) GetUpstreams() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, len(s.upstreams))
	copy(out, s.upstreams)
	return out
}

// Start launches both UDP and TCP DNS servers concurrently.
func (s *Server) Start() error {
	mux := dns.NewServeMux()
	mux.HandleFunc(".", s.handleQuery)

	s.udpServer = &dns.Server{Addr: s.addr, Net: "udp", Handler: mux, ReusePort: false}
	s.tcpServer = &dns.Server{Addr: s.addr, Net: "tcp", Handler: mux, ReusePort: false}

	errCh := make(chan error, 2)
	go func() {
		log.Printf("[dns] listening on %s (UDP)", s.addr)
		if err := s.udpServer.ListenAndServe(); err != nil {
			errCh <- fmt.Errorf("udp server: %w", err)
		}
	}()
	go func() {
		log.Printf("[dns] listening on %s (TCP)", s.addr)
		if err := s.tcpServer.ListenAndServe(); err != nil {
			errCh <- fmt.Errorf("tcp server: %w", err)
		}
	}()

	select {
	case err := <-errCh:
		return err
	case <-time.After(150 * time.Millisecond):
		return nil
	}
}

// Shutdown gracefully stops both DNS servers.
func (s *Server) Shutdown(ctx context.Context) error {
	var firstErr error
	if s.udpServer != nil {
		if err := s.udpServer.ShutdownContext(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if s.tcpServer != nil {
		if err := s.tcpServer.ShutdownContext(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (s *Server) handleQuery(w dns.ResponseWriter, r *dns.Msg) {
	start := time.Now()
	if len(r.Question) == 0 {
		msg := new(dns.Msg)
		msg.SetRcode(r, dns.RcodeFormatError)
		_ = w.WriteMsg(msg)
		return
	}

	q := r.Question[0]
	domain := storage.NormalizeDomain(q.Name)
	qtype := dns.TypeToString[q.Qtype]
	if qtype == "" {
		qtype = fmt.Sprintf("TYPE%d", q.Qtype)
	}
	clientIP := extractClientIP(w.RemoteAddr())

	// 1. Evaluate whitelist -> blacklist -> blocklist.
	decision := s.blocker.Evaluate(domain)
	if decision.Blocked {
		resp := s.buildBlockedResponse(r, q)
		_ = w.WriteMsg(resp)
		s.store.LogQuery(storage.QueryLog{
			Timestamp:  time.Now().Unix(),
			ClientIP:   clientIP,
			Domain:     domain,
			QType:      qtype,
			Action:     storage.ActionBlocked,
			Reason:     decision.Reason,
			ResponseMS: time.Since(start).Milliseconds(),
		})
		return
	}

	// 2. Check in-memory TTL-aware cache.
	if cached, ok := s.cache.Get(q); ok {
		cached.SetReply(r)
		_ = w.WriteMsg(cached)
		s.store.LogQuery(storage.QueryLog{
			Timestamp:  time.Now().Unix(),
			ClientIP:   clientIP,
			Domain:     domain,
			QType:      qtype,
			Action:     storage.ActionCached,
			Reason:     decision.Reason,
			ResponseMS: time.Since(start).Milliseconds(),
		})
		return
	}

	// 3. Forward to upstream DNS servers.
	resp, err := s.forward(r, isTCP(w))
	if err != nil {
		log.Printf("[dns] upstream error for %s (%s): %v", domain, qtype, err)
		fail := new(dns.Msg)
		fail.SetRcode(r, dns.RcodeServerFailure)
		_ = w.WriteMsg(fail)
		s.store.LogQuery(storage.QueryLog{
			Timestamp:  time.Now().Unix(),
			ClientIP:   clientIP,
			Domain:     domain,
			QType:      qtype,
			Action:     storage.ActionAllowed,
			Reason:     "upstream_error",
			ResponseMS: time.Since(start).Milliseconds(),
		})
		return
	}

	// Cache valid answers respecting TTL.
	s.cache.Set(q, resp)
	resp.SetReply(r)
	_ = w.WriteMsg(resp)

	s.store.LogQuery(storage.QueryLog{
		Timestamp:  time.Now().Unix(),
		ClientIP:   clientIP,
		Domain:     domain,
		QType:      qtype,
		Action:     storage.ActionAllowed,
		Reason:     decision.Reason,
		ResponseMS: time.Since(start).Milliseconds(),
	})
}

func (s *Server) buildBlockedResponse(r *dns.Msg, q dns.Question) *dns.Msg {
	resp := new(dns.Msg)
	resp.SetReply(r)
	resp.Authoritative = true

	const sinkTTL = 60
	switch q.Qtype {
	case dns.TypeA:
		resp.Answer = append(resp.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: sinkTTL},
			A:   net.ParseIP("0.0.0.0").To4(),
		})
	case dns.TypeAAAA:
		resp.Answer = append(resp.Answer, &dns.AAAA{
			Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: sinkTTL},
			AAAA: net.ParseIP("::").To16(),
		})
	default:
		// Return empty NOERROR for other record types (e.g., HTTPS/SVCB).
		resp.Rcode = dns.RcodeSuccess
	}
	return resp
}

func (s *Server) forward(r *dns.Msg, useTCP bool) (*dns.Msg, error) {
	upstreams := s.GetUpstreams()
	var lastErr error

	for _, addr := range upstreams {
		req := r.Copy()
		client := s.udpClient
		if useTCP {
			client = s.tcpClient
		}
		resp, _, err := client.Exchange(req, addr)
		if err == nil && resp != nil {
			// Retry over TCP if response was truncated.
			if resp.Truncated && !useTCP {
				if tcpResp, _, tcpErr := s.tcpClient.Exchange(r.Copy(), addr); tcpErr == nil && tcpResp != nil {
					return tcpResp, nil
				}
			}
			return resp, nil
		}
		lastErr = err
	}
	return nil, fmt.Errorf("all upstreams failed: %w", lastErr)
}

func extractClientIP(addr net.Addr) string {
	if addr == nil {
		return "unknown"
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	return host
}

func isTCP(w dns.ResponseWriter) bool {
	if w.RemoteAddr() == nil {
		return false
	}
	return w.RemoteAddr().Network() == "tcp"
}
