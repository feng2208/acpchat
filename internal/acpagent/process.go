package acpagent

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"strings"
	"time"

	acp "github.com/coder/acp-go-sdk"

	"acpchat/internal/mitm"
)

const passthroughWarmupTimeout = 45 * time.Second

func (w *AgentWorker) spawnAndInit(ctx context.Context) error {
	if w.closing.Load() || ctx.Err() != nil {
		return ErrAgentClosed
	}
	cmd := exec.Command(w.cfg.Command, w.cfg.Args...)
	cmd.Dir = w.cfg.Cwd
	w.procMu.Lock()
	proxy := w.mitm
	w.procMu.Unlock()
	if proxy != nil {
		cmd.Env = proxy.Env(os.Environ())
	}
	configureCmdSysProcAttr(cmd)

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("agent %q stdin pipe: %w", w.cfg.Name, err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("agent %q stdout pipe: %w", w.cfg.Name, err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return fmt.Errorf("agent %q stderr pipe: %w", w.cfg.Name, err)
	}

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start agent %q (%s): %w", w.cfg.Name, w.cfg.Command, err)
	}

	go drainStderr(w.cfg.Name, stderr)

	conn := acp.NewClientSideConnection(w.client, stdin, stdout)

	initCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	initResp, err := conn.Initialize(initCtx, acp.InitializeRequest{
		ProtocolVersion: acp.ProtocolVersionNumber,
		ClientInfo: &acp.Implementation{
			Name:    "acpchat",
			Version: "1.0.0",
		},
		ClientCapabilities: acp.ClientCapabilities{
			Session: &acp.ClientSessionCapabilities{
				ConfigOptions: &acp.SessionConfigOptionsCapabilities{
					Boolean: &acp.BooleanConfigOptionCapabilities{},
				},
			},
		},
	})
	if err != nil {
		_ = stdin.Close()
		killProcessGroup(cmd)
		<-conn.Done()
		_ = cmd.Wait()
		return fmt.Errorf("initialize agent %q: %w", w.cfg.Name, err)
	}

	if w.debug.Enabled() {
		w.inspectAndPrintStartupOptions(initCtx, conn, initResp.AgentCapabilities)
	}

	var warmupSessionID string
	if !w.cfg.ChatModeEnabled() && proxy != nil {
		warmupSessionID = w.warmupPassthroughSession(ctx, conn, proxy)
	}

	w.procMu.Lock()
	if w.closing.Load() || ctx.Err() != nil {
		w.procMu.Unlock()
		_ = stdin.Close()
		killProcessGroup(cmd)
		<-conn.Done()
		_ = cmd.Wait()
		return ErrAgentClosed
	}
	deadCh := make(chan struct{})
	go func() {
		<-conn.Done()
		_ = cmd.Wait()
		close(deadCh)
	}()
	w.cmd = cmd
	w.stdin = stdin
	w.conn = conn
	w.caps = initResp.AgentCapabilities
	w.liveSessions = make(map[string]*liveSessionState)
	w.passthroughSessionID = warmupSessionID
	w.deadCh = deadCh
	close(w.restartedCh)
	w.restartedCh = make(chan struct{})
	w.procMu.Unlock()

	log.Printf("[agent:%s] started and initialized (loadSession=%v, resume=%v, image=%v, audio=%v)",
		w.cfg.Name,
		initResp.AgentCapabilities.LoadSession,
		initResp.AgentCapabilities.SessionCapabilities.Resume != nil,
		initResp.AgentCapabilities.PromptCapabilities.Image,
		initResp.AgentCapabilities.PromptCapabilities.Audio,
	)
	return nil
}

// warmupPassthroughSession creates the reusable passthrough session and runs one real
// prompt through the proxy before unhijacked request blocking is re-enabled, so one-time
// initialization and title-generation requests complete during startup rather than on client traffic.
func (w *AgentWorker) warmupPassthroughSession(ctx context.Context, conn *acp.ClientSideConnection, proxy *mitm.Proxy) string {
	if w.closing.Load() || ctx.Err() != nil {
		return ""
	}
	start := time.Now()
	warmupCtx, cancel := context.WithTimeout(ctx, passthroughWarmupTimeout)
	defer cancel()

	// Temporarily allow outbound /chat/completions during startup warmup, always restoring blocking.
	proxy.SetBlockUnhijacked(false)
	defer proxy.SetBlockUnhijacked(true)

	newResp, err := conn.NewSession(warmupCtx, acp.NewSessionRequest{
		Cwd:        w.cfg.Cwd,
		McpServers: []acp.McpServer{},
	})
	if err != nil {
		log.Printf("[agent:%s] passthrough warmup session/new failed (continuing): %v", w.cfg.Name, err)
		return ""
	}
	sessionID := string(newResp.SessionId)

	if _, err := conn.Prompt(warmupCtx, acp.PromptRequest{
		SessionId: newResp.SessionId,
		Prompt:    []acp.ContentBlock{acp.TextBlock("hi")},
	}); err != nil {
		log.Printf("[agent:%s] passthrough warmup prompt failed (session=%s, continuing with blocking enabled): %v", w.cfg.Name, sessionID, err)
		return sessionID
	}

	log.Printf("[agent:%s] passthrough session warmed up (session=%s, took=%s)", w.cfg.Name, sessionID, time.Since(start).Round(time.Millisecond))
	return sessionID
}

func drainStderr(name string, r io.Reader) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 16*1024), 512*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" {
			log.Printf("[agent:%s stderr] %s", name, line)
		}
	}
}

func (w *AgentWorker) monitorLoop() {
	defer w.wg.Done()
	for {
		if w.closing.Load() {
			return
		}
		w.procMu.Lock()
		deadCh := w.deadCh
		w.procMu.Unlock()

		if deadCh != nil {
			select {
			case <-w.stopCh:
				return
			case <-deadCh:
			}
		}
		if w.closing.Load() {
			return
		}

		log.Printf("[agent:%s] subprocess exited unexpectedly; restarting...", w.cfg.Name)
		w.procMu.Lock()
		w.conn = nil
		w.cmd = nil
		w.stdin = nil
		w.deadCh = nil
		w.liveSessions = make(map[string]*liveSessionState)
		w.passthroughSessionID = ""
		w.procMu.Unlock()

		backoff := time.Second
		for {
			if w.closing.Load() {
				return
			}
			err := w.spawnAndInit(w.stopCtx)
			if err == nil {
				break
			}
			if w.closing.Load() || errors.Is(err, ErrAgentClosed) {
				return
			}
			log.Printf("[agent:%s] restart failed: %v (retrying in %s)", w.cfg.Name, err, backoff)
			timer := time.NewTimer(backoff)
			select {
			case <-w.stopCh:
				timer.Stop()
				return
			case <-timer.C:
			}
			if backoff < 30*time.Second {
				backoff *= 2
				if backoff > 30*time.Second {
					backoff = 30 * time.Second
				}
			}
		}
	}
}

func (w *AgentWorker) waitForConnection(ctx context.Context) (*acp.ClientSideConnection, acp.AgentCapabilities, error) {
	for {
		w.procMu.Lock()
		conn := w.conn
		caps := w.caps
		restartedCh := w.restartedCh
		w.procMu.Unlock()

		if conn != nil {
			select {
			case <-conn.Done():
				// Connection already closed; wait for monitorLoop to spawn a fresh one.
			default:
				return conn, caps, nil
			}
		}
		if w.closing.Load() {
			return nil, acp.AgentCapabilities{}, ErrAgentClosed
		}

		select {
		case <-w.stopCh:
			return nil, acp.AgentCapabilities{}, ErrAgentClosed
		case <-ctx.Done():
			return nil, acp.AgentCapabilities{}, ctx.Err()
		case <-restartedCh:
		}
	}
}
