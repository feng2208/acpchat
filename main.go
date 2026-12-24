package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"acpchat/internal/acpagent"
	"acpchat/internal/config"
	"acpchat/internal/debuglog"
	"acpchat/internal/openai"
	"acpchat/internal/store"
)

func main() {
	configPath := flag.String("config", "config.yaml", "path to YAML configuration file")
	debug := flag.Bool("debug", false, "print formatted 4-part request/agent/response traces to terminal")
	debugMITM := flag.Bool("debug-mitm", false, "start loopback MITM proxy for agent subprocesses and print /chat/completions and /v1/responses HTTP traces (keeps Authorization visible)")
	dumpMITMDir := flag.String("dump-mitm-dir", "", "directory to save untruncated /chat/completions and /v1/responses request bodies when -debug-mitm is enabled (defaults to data_dir)")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}

	st, err := store.Open(cfg.DataDir)
	if err != nil {
		log.Fatalf("open sqlite store: %v", err)
	}
	defer func() {
		if err := st.Close(); err != nil {
			log.Printf("close sqlite store: %v", err)
		}
	}()

	rootCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	dbg := debuglog.New(*debug)
	dbg.SetMITMEnabled(*debugMITM)
	resolvedDumpDir := ""
	if *debugMITM {
		resolvedDumpDir = strings.TrimSpace(*dumpMITMDir)
		if resolvedDumpDir == "" {
			resolvedDumpDir = cfg.DataDir
		}
		if err := dbg.SetMITMDumpDir(resolvedDumpDir); err != nil {
			log.Fatalf("set mitm dump dir: %v", err)
		}
	}
	manager, err := acpagent.NewManager(rootCtx, cfg, st, dbg)
	if err != nil {
		log.Fatalf("start agents: %v", err)
	}
	defer func() {
		if err := manager.Close(); err != nil {
			log.Printf("close agent manager: %v", err)
		}
	}()

	apiServer := openai.NewServer(cfg, st, manager, dbg)
	httpServer := &http.Server{
		Addr:              cfg.Listen,
		Handler:           apiServer.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("acpchat listening on http://%s (models=%v, debug=%v, debug_mitm=%v, dump_mitm_dir=%q)", cfg.Listen, cfg.ModelIDs(), *debug, *debugMITM, resolvedDumpDir)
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
		if err := manager.Close(); err != nil {
			log.Printf("close agent manager: %v", err)
		}
	case err := <-errCh:
		if err != nil {
			log.Printf("http server error: %v", err)
			if closeErr := manager.Close(); closeErr != nil {
				log.Printf("close agent manager: %v", closeErr)
			}
			_ = st.Close()
			os.Exit(1)
		}
	}
}
