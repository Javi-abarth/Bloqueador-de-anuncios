package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Javi-abarth/Bloqueador-de-anuncios/internal/config"
	dnsserver "github.com/Javi-abarth/Bloqueador-de-anuncios/internal/dns"
	"github.com/Javi-abarth/Bloqueador-de-anuncios/internal/storage"
	"github.com/Javi-abarth/Bloqueador-de-anuncios/internal/web"
)

func main() {
	log.SetFlags(log.LstdFlags | log.Lmsgprefix)
	log.SetPrefix("[netshield] ")

	cfg := config.Load()

	store, err := storage.New(cfg.DBPath, cfg.DefaultUpstreams)
	if err != nil {
		log.Fatalf("failed to initialize storage at %s: %v", cfg.DBPath, err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			log.Printf("error closing storage: %v", err)
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	upstreams, err := store.GetUpstreams(ctx)
	if err != nil || len(upstreams) == 0 {
		upstreams = cfg.DefaultUpstreams
	}

	blocker := dnsserver.NewBlocker(store)
	cache := dnsserver.NewCache(10000)
	defer cache.Close()

	// Load manual rules immediately and start 24h background blocklist updates.
	if err := blocker.ReloadRules(ctx); err != nil {
		log.Printf("warning: could not load initial rules: %v", err)
	}
	blocker.StartAutoRefresh(ctx, time.Duration(cfg.RefreshHours)*time.Hour)

	dnsSrv := dnsserver.NewServer(cfg.DNSAddr, store, blocker, cache, upstreams)
	if err := dnsSrv.Start(); err != nil {
		log.Fatalf("failed to start DNS server on %s: %v", cfg.DNSAddr, err)
	}

	webSrv := web.NewServer(cfg.HTTPAddr, cfg.AdminPassword, store, blocker, dnsSrv, cache)
	if err := webSrv.Start(); err != nil {
		log.Fatalf("failed to start web server on %s: %v", cfg.HTTPAddr, err)
	}

	log.Printf("ready — DNS=%s (UDP/TCP), Web=%s, DB=%s, Upstreams=%v", cfg.DNSAddr, cfg.HTTPAddr, cfg.DBPath, upstreams)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	sig := <-sigCh
	log.Printf("received signal %s, shutting down...", sig)

	cancel()
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()

	if err := webSrv.Shutdown(shutdownCtx); err != nil {
		log.Printf("web shutdown error: %v", err)
	}
	if err := dnsSrv.Shutdown(shutdownCtx); err != nil {
		log.Printf("dns shutdown error: %v", err)
	}
	log.Printf("shutdown complete")
}
