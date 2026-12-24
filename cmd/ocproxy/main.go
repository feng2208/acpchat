package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	configPath := flag.String("config", "config.yaml", "path to ocproxy YAML configuration file")
	debug := flag.Bool("debug", false, "print client request, upstream request, and upstream response traces")
	flag.Parse()

	cfg, err := LoadConfig(*configPath)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}

	ps, err := NewProxyServer(cfg, *debug)
	if err != nil {
		log.Fatalf("init proxy: %v", err)
	}
	defer ps.Close()

	httpServer := &http.Server{
		Addr:              cfg.Listen,
		Handler:           ps.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	rootCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer ps.Wait()
	defer stop()

	ps.StartModelsFetch(rootCtx)

	errCh := make(chan error, 1)
	go func() {
		log.Printf("ocproxy listening on http://%s -> %s (addr=%q, ua=%q, project=%s, session=%s, debug=%v)",
			cfg.Listen, cfg.UpstreamURL, cfg.UpstreamAddress, cfg.UserAgent, cfg.OpencodeProject, cfg.OpencodeSession, *debug)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-rootCtx.Done():
		stop()
		log.Printf("shutting down...")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			log.Printf("http shutdown: %v", err)
		}
	case err := <-errCh:
		if err != nil {
			log.Printf("http server error: %v", err)
			stop()
			ps.Wait()
			ps.Close()
			os.Exit(1)
		}
	}
}
