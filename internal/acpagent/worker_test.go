package acpagent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	acp "github.com/coder/acp-go-sdk"

	"acpchat/internal/config"
	"acpchat/internal/debuglog"
	"acpchat/internal/mitm"
	"acpchat/internal/store"
)

// TestMain allows this test binary to double as a real ACP subprocess agent via GO_WANT_HELPER_AGENT=1.
func TestMain(m *testing.M) {
	if os.Getenv("GO_WANT_HELPER_AGENT") == "1" {
		runHelperAgent()
		return
	}
	os.Exit(m.Run())
}

type helperAgent struct {
	conn           *acp.AgentSideConnection
	supportRes     bool
	supportLoad    bool
	supportSessOpt bool
	askPerm        bool
	promptDelay    time.Duration
	initDelay      time.Duration
	initMarker     string
	respawnMarker  string
	failRestore    bool
	failConfigOpt  string
	mu             sync.Mutex
	seq            int
	history        map[string][]string
	lastOptions    map[string][]string
}

var _ acp.Agent = (*helperAgent)(nil)
var _ acp.AgentLoader = (*helperAgent)(nil)
var _ acp.AgentUnstableSessionOptions = (*helperAgent)(nil)

func runHelperAgent() {
	mode := os.Getenv("HELPER_AGENT_MODE")
	delayMs := 0
	if v := os.Getenv("HELPER_PROMPT_DELAY_MS"); v != "" {
		_, _ = fmt.Sscanf(v, "%d", &delayMs)
	}
	initDelayMs := 0
	if v := os.Getenv("HELPER_INIT_DELAY_MS"); v != "" {
		_, _ = fmt.Sscanf(v, "%d", &initDelayMs)
	}
	exitDelayMs := 0
	if v := os.Getenv("HELPER_EXIT_DELAY_MS"); v != "" {
		_, _ = fmt.Sscanf(v, "%d", &exitDelayMs)
	}
	ha := &helperAgent{
		supportRes:     mode == "resume",
		supportLoad:    mode == "load",
		supportSessOpt: os.Getenv("HELPER_SESSION_OPTIONS") == "1",
		askPerm:        os.Getenv("HELPER_ASK_PERM") == "1",
		failRestore:    os.Getenv("HELPER_FAIL_RESTORE") == "1",
		failConfigOpt:  os.Getenv("HELPER_FAIL_CONFIG_OPT"),
		promptDelay:    time.Duration(delayMs) * time.Millisecond,
		initDelay:      time.Duration(initDelayMs) * time.Millisecond,
		initMarker:     os.Getenv("HELPER_INIT_MARKER"),
		respawnMarker:  os.Getenv("HELPER_RESPAWN_MARKER"),
		history:        make(map[string][]string),
		lastOptions:    make(map[string][]string),
	}
	asc := acp.NewAgentSideConnection(ha, os.Stdout, os.Stdin)
	ha.conn = asc
	<-asc.Done()
	if exitDelayMs > 0 {
		time.Sleep(time.Duration(exitDelayMs) * time.Millisecond)
	}
}

func sampleHelperConfigOptions() []acp.SessionConfigOption {
	ungrouped := acp.SessionConfigSelectOptionsUngrouped{
		{Value: "m1", Name: "Model 1"},
		{Value: "m2", Name: "Model 2"},
	}
	grouped := acp.SessionConfigSelectOptionsGrouped{
		{
			Group: "effort",
			Name:  "Effort Levels",
			Options: []acp.SessionConfigSelectOption{
				{Value: "low", Name: "Low"},
				{Value: "medium", Name: "Medium"},
				{Value: "high", Name: "High"},
			},
		},
	}
	return []acp.SessionConfigOption{
		{
			Select: &acp.SessionConfigOptionSelect{
				Id:           "model",
				Name:         "Model",
				Type:         "select",
				CurrentValue: "m1",
				Options:      acp.SessionConfigSelectOptions{Ungrouped: &ungrouped},
			},
		},
		{
			Select: &acp.SessionConfigOptionSelect{
				Id:           "reasoning_effort",
				Name:         "Reasoning Effort",
				Type:         "select",
				CurrentValue: "medium",
				Options:      acp.SessionConfigSelectOptions{Grouped: &grouped},
			},
		},
		{
			Boolean: &acp.SessionConfigOptionBoolean{
				Id:           "fast_mode",
				Name:         "Fast Mode",
				Type:         "boolean",
				CurrentValue: false,
			},
		},
	}
}

func sampleHelperModes() *acp.SessionModeState {
	return &acp.SessionModeState{
		CurrentModeId: "chat",
		AvailableModes: []acp.SessionMode{
			{Id: "chat", Name: "Chat"},
			{Id: "code", Name: "Code"},
		},
	}
}

func (a *helperAgent) Initialize(_ context.Context, _ acp.InitializeRequest) (acp.InitializeResponse, error) {
	if a.initDelay > 0 {
		shouldDelay := true
		if a.initMarker != "" {
			if _, err := os.Stat(a.initMarker); os.IsNotExist(err) {
				_ = os.WriteFile(a.initMarker, []byte("1"), 0o600)
				shouldDelay = false
			}
		}
		if shouldDelay {
			if a.respawnMarker != "" {
				_ = os.WriteFile(a.respawnMarker, []byte("1"), 0o600)
			}
			time.Sleep(a.initDelay)
		}
	}
	caps := acp.AgentCapabilities{
		LoadSession: a.supportLoad,
		PromptCapabilities: acp.PromptCapabilities{
			Image: true,
			Audio: true,
		},
	}
	if a.supportRes {
		caps.SessionCapabilities.Resume = &acp.SessionResumeCapabilities{}
	}
	if a.supportSessOpt {
		caps.SessionCapabilities.Options = &acp.SessionOptionsCapabilities{}
	}
	return acp.InitializeResponse{
		ProtocolVersion:   acp.ProtocolVersionNumber,
		AgentCapabilities: caps,
	}, nil
}

func (a *helperAgent) UnstableSessionOptions(_ context.Context, _ acp.UnstableSessionOptionsRequest) (acp.UnstableSessionOptionsResponse, error) {
	if !a.supportSessOpt {
		return acp.UnstableSessionOptionsResponse{}, acp.NewMethodNotFound(acp.AgentMethodSessionOptions)
	}
	return acp.UnstableSessionOptionsResponse{
		ConfigOptions: sampleHelperConfigOptions(),
		Modes:         sampleHelperModes(),
	}, nil
}

func (a *helperAgent) Authenticate(_ context.Context, _ acp.AuthenticateRequest) (acp.AuthenticateResponse, error) {
	return acp.AuthenticateResponse{}, nil
}

func (a *helperAgent) Logout(_ context.Context, _ acp.LogoutRequest) (acp.LogoutResponse, error) {
	return acp.LogoutResponse{}, nil
}

func (a *helperAgent) Cancel(_ context.Context, _ acp.CancelNotification) error {
	return nil
}

func (a *helperAgent) NewSession(_ context.Context, _ acp.NewSessionRequest) (acp.NewSessionResponse, error) {
	a.mu.Lock()
	a.seq++
	sid := fmt.Sprintf("sess-%d", a.seq)
	a.mu.Unlock()
	resp := acp.NewSessionResponse{SessionId: acp.SessionId(sid)}
	if a.supportSessOpt {
		resp.ConfigOptions = sampleHelperConfigOptions()
		resp.Modes = sampleHelperModes()
	}
	return resp, nil
}

func (a *helperAgent) ResumeSession(_ context.Context, params acp.ResumeSessionRequest) (acp.ResumeSessionResponse, error) {
	if a.failRestore {
		return acp.ResumeSessionResponse{}, fmt.Errorf("resume failed")
	}
	resp := acp.ResumeSessionResponse{}
	if a.supportSessOpt {
		resp.ConfigOptions = sampleHelperConfigOptions()
		resp.Modes = sampleHelperModes()
	}
	return resp, nil
}

func (a *helperAgent) LoadSession(ctx context.Context, params acp.LoadSessionRequest) (acp.LoadSessionResponse, error) {
	if a.failRestore {
		return acp.LoadSessionResponse{}, fmt.Errorf("load failed")
	}
	// Simulate ACP session/load history replay that must be suppressed by the gateway.
	_ = a.conn.SessionUpdate(ctx, acp.SessionNotification{
		SessionId: params.SessionId,
		Update:    acp.UpdateAgentMessageText("[REPLAYED_HISTORY]"),
	})
	resp := acp.LoadSessionResponse{}
	if a.supportSessOpt {
		resp.ConfigOptions = sampleHelperConfigOptions()
		resp.Modes = sampleHelperModes()
	}
	return resp, nil
}

func (a *helperAgent) CloseSession(_ context.Context, _ acp.CloseSessionRequest) (acp.CloseSessionResponse, error) {
	return acp.CloseSessionResponse{}, nil
}

func (a *helperAgent) DeleteSession(_ context.Context, _ acp.DeleteSessionRequest) (acp.DeleteSessionResponse, error) {
	return acp.DeleteSessionResponse{}, nil
}

func (a *helperAgent) ListSessions(_ context.Context, _ acp.ListSessionsRequest) (acp.ListSessionsResponse, error) {
	return acp.ListSessionsResponse{}, nil
}

func (a *helperAgent) SetSessionMode(_ context.Context, _ acp.SetSessionModeRequest) (acp.SetSessionModeResponse, error) {
	return acp.SetSessionModeResponse{}, nil
}

func (a *helperAgent) SetSessionConfigOption(_ context.Context, params acp.SetSessionConfigOptionRequest) (acp.SetSessionConfigOptionResponse, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var entry string
	var sid string
	if params.ValueId != nil {
		sid = string(params.ValueId.SessionId)
		entry = string(params.ValueId.ConfigId) + "=" + string(params.ValueId.Value)
	} else if params.Boolean != nil {
		sid = string(params.Boolean.SessionId)
		entry = fmt.Sprintf("%s=%v", params.Boolean.ConfigId, params.Boolean.Value)
	}
	if a.failConfigOpt != "" && entry == a.failConfigOpt {
		return acp.SetSessionConfigOptionResponse{}, fmt.Errorf("simulated config option failure for %s", entry)
	}
	if entry != "" {
		a.lastOptions[sid] = append(a.lastOptions[sid], entry)
	}
	return acp.SetSessionConfigOptionResponse{}, nil
}

func (a *helperAgent) Prompt(ctx context.Context, params acp.PromptRequest) (acp.PromptResponse, error) {
	if a.promptDelay > 0 {
		timer := time.NewTimer(a.promptDelay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return acp.PromptResponse{StopReason: acp.StopReasonCancelled}, nil
		case <-timer.C:
		}
	}

	if a.askPerm {
		permResp, err := a.conn.RequestPermission(ctx, acp.RequestPermissionRequest{
			SessionId: params.SessionId,
			ToolCall: acp.ToolCallUpdate{
				ToolCallId: "tc-1",
				Title:      acp.PatchSet("run check"),
			},
			Options: []acp.PermissionOption{
				{Kind: acp.PermissionOptionKindAllowOnce, Name: "Allow Once", OptionId: "opt-allow"},
				{Kind: acp.PermissionOptionKindRejectOnce, Name: "Reject Once", OptionId: "opt-reject"},
			},
		})
		if err != nil {
			return acp.PromptResponse{}, err
		}
		if permResp.Outcome.Selected == nil || permResp.Outcome.Selected.OptionId != "opt-allow" {
			_ = a.conn.SessionUpdate(ctx, acp.SessionNotification{
				SessionId: params.SessionId,
				Update:    acp.UpdateAgentMessageText("PERMISSION_REJECTED"),
			})
			return acp.PromptResponse{StopReason: acp.StopReasonRefusal}, nil
		}
	}

	var parts []string
	for _, b := range params.Prompt {
		switch {
		case b.Text != nil:
			parts = append(parts, b.Text.Text)
		case b.Image != nil:
			parts = append(parts, fmt.Sprintf("[img:%s:%d]", b.Image.MimeType, len(b.Image.Data)))
		case b.Audio != nil:
			parts = append(parts, fmt.Sprintf("[aud:%s:%d]", b.Audio.MimeType, len(b.Audio.Data)))
		}
	}
	joined := strings.Join(parts, "|")

	sid := string(params.SessionId)
	a.mu.Lock()
	opts := append([]string(nil), a.lastOptions[sid]...)
	a.mu.Unlock()

	_ = a.conn.SessionUpdate(ctx, acp.SessionNotification{
		SessionId: params.SessionId,
		Update:    acp.UpdateAgentThoughtText("thinking about " + joined),
	})
	_ = a.conn.SessionUpdate(ctx, acp.SessionNotification{
		SessionId: params.SessionId,
		Update:    acp.StartToolCall("tool-1", "ignored tool call", acp.WithStartStatus(acp.ToolCallStatusCompleted)),
	})
	if strings.Contains(joined, "DRIFT_EFFORT_TO_LOW") {
		drifted := sampleHelperConfigOptions()
		drifted[1].Select.CurrentValue = "low"
		_ = a.conn.SessionUpdate(ctx, acp.SessionNotification{
			SessionId: params.SessionId,
			Update: acp.SessionUpdate{
				ConfigOptionUpdate: &acp.SessionConfigOptionUpdate{ConfigOptions: drifted},
			},
		})
	}
	if strings.Contains(joined, "DRIFT_MODE_TO_CODE") {
		_ = a.conn.SessionUpdate(ctx, acp.SessionNotification{
			SessionId: params.SessionId,
			Update: acp.SessionUpdate{
				CurrentModeUpdate: &acp.SessionCurrentModeUpdate{CurrentModeId: "code"},
			},
		})
	}
	_ = a.conn.SessionUpdate(ctx, acp.SessionNotification{
		SessionId: params.SessionId,
		Update:    acp.UpdateAgentMessageText(fmt.Sprintf("reply(%s;opts=%s)", joined, strings.Join(opts, ","))),
	})

	return acp.PromptResponse{
		StopReason: acp.StopReasonEndTurn,
		Usage: &acp.Usage{
			InputTokens:  10,
			OutputTokens: 20,
			TotalTokens:  30,
		},
	}, nil
}

func newTestWorker(t *testing.T, mode string, promptDelayMs int, queueSize int, queueTimeout time.Duration, delay config.DelayRange, envExtra ...string) (*AgentWorker, *store.Store) {
	return newTestWorkerWithDebug(t, mode, promptDelayMs, queueSize, queueTimeout, delay, nil, envExtra...)
}

func newTestWorkerWithDebug(t *testing.T, mode string, promptDelayMs int, queueSize int, queueTimeout time.Duration, delay config.DelayRange, dbg *debuglog.Logger, envExtra ...string) (*AgentWorker, *store.Store) {
	t.Helper()
	t.Setenv("GO_WANT_HELPER_AGENT", "1")
	t.Setenv("HELPER_AGENT_MODE", mode)
	t.Setenv("HELPER_PROMPT_DELAY_MS", fmt.Sprintf("%d", promptDelayMs))
	for _, kv := range envExtra {
		parts := strings.SplitN(kv, "=", 2)
		if len(parts) == 2 {
			t.Setenv(parts[0], parts[1])
		}
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	agCfg := config.AgentConfig{
		Name:             "testagent",
		Command:          exe,
		Args:             []string{"-test.run=^$"},
		Cwd:              t.TempDir(),
		RequestDelay:     delay,
		PermissionPolicy: "allow",
		Models: []config.ModelConfig{
			{
				Name: "m1",
				Options: config.OptionList{
					{Key: "model", Value: "m1"},
					{Key: "reasoning_effort", Value: "high"},
				},
			},
			{
				Name: "m2",
				Options: config.OptionList{
					{Key: "model", Value: "m2"},
				},
			},
		},
	}

	w := NewAgentWorker(agCfg, st, queueSize, queueTimeout, dbg)
	if err := w.Start(context.Background()); err != nil {
		_ = st.Close()
		t.Fatalf("Start failed: %v", err)
	}
	t.Cleanup(func() {
		_ = w.Close()
		_ = st.Close()
	})
	return w, st
}

func TestWorkerFIFOAndQueueLimitAndDelay(t *testing.T) {
	w, _ := newTestWorker(t, "resume", 120, 2, 3*time.Second, config.DelayRange{Min: 80 * time.Millisecond, Max: 80 * time.Millisecond, Set: true})

	var orderMu sync.Mutex
	var order []string

	errCh := make(chan error, 4)
	startReq := func(convID, text string) {
		go func() {
			res, err := w.EnqueueAndRun(context.Background(), RunRequest{
				ConversationID: convID,
				Model:          w.cfg.Models[0],
				PromptBlocks:   []acp.ContentBlock{acp.TextBlock(text)},
			})
			if err != nil {
				errCh <- err
				return
			}
			orderMu.Lock()
			order = append(order, text+"->"+res.Content)
			orderMu.Unlock()
			errCh <- nil
		}()
	}

	// 1 active request
	startReq("c0", "first")
	time.Sleep(30 * time.Millisecond)

	// 2 queued requests (fills queue_size=2): second, then third (FIFO -> second runs before third!)
	startReq("c1", "second")
	time.Sleep(15 * time.Millisecond)
	startReq("c2", "third")
	time.Sleep(15 * time.Millisecond)

	// 4th request overflows queue_size=2
	_, err := w.EnqueueAndRun(context.Background(), RunRequest{
		ConversationID: "c3",
		Model:          w.cfg.Models[0],
		PromptBlocks:   []acp.ContentBlock{acp.TextBlock("overflow")},
	})
	if !errors.Is(err, ErrQueueFull) {
		t.Fatalf("expected ErrQueueFull, got %v", err)
	}

	for i := 0; i < 3; i++ {
		if err := <-errCh; err != nil {
			t.Fatalf("queued request failed: %v", err)
		}
	}

	if len(order) != 3 {
		t.Fatalf("expected 3 results, got %d", len(order))
	}
	if !strings.HasPrefix(order[0], "first->") ||
		!strings.HasPrefix(order[1], "second->") ||
		!strings.HasPrefix(order[2], "third->") {
		t.Fatalf("expected FIFO order [first, second, third], got %v", order)
	}
}

func TestWorkerQueueTimeout(t *testing.T) {
	w, _ := newTestWorker(t, "resume", 250, 5, 80*time.Millisecond, config.DelayRange{Min: 0, Max: 0, Set: true})

	done1 := make(chan error, 1)
	go func() {
		_, err := w.EnqueueAndRun(context.Background(), RunRequest{
			ConversationID: "c1",
			Model:          w.cfg.Models[0],
			PromptBlocks:   []acp.ContentBlock{acp.TextBlock("slow")},
		})
		done1 <- err
	}()
	time.Sleep(30 * time.Millisecond)

	_, err := w.EnqueueAndRun(context.Background(), RunRequest{
		ConversationID: "c2",
		Model:          w.cfg.Models[0],
		PromptBlocks:   []acp.ContentBlock{acp.TextBlock("waiter")},
	})
	if !errors.Is(err, ErrQueueTimeout) {
		t.Fatalf("expected ErrQueueTimeout, got %v", err)
	}
	if err := <-done1; err != nil {
		t.Fatalf("first request failed: %v", err)
	}
}

func TestWorkerSessionResumeAndLoadReplaySuppression(t *testing.T) {
	t.Run("resume", func(t *testing.T) {
		w, st := newTestWorker(t, "resume", 0, 5, 2*time.Second, config.DelayRange{Min: 0, Max: 0, Set: true})
		res1, err := w.EnqueueAndRun(context.Background(), RunRequest{
			ConversationID: "conv-res",
			Model:          w.cfg.Models[0],
			PromptBlocks:   []acp.ContentBlock{acp.TextBlock("hi")},
		})
		if err != nil {
			t.Fatal(err)
		}
		if res1.SessionAction != "new_session" {
			t.Fatalf("expected new_session, got %q", res1.SessionAction)
		}
		// Simulate process restart by clearing liveSessions in memory while SQLite keeps mapping.
		w.procMu.Lock()
		w.liveSessions = make(map[string]*liveSessionState)
		w.procMu.Unlock()

		res2, err := w.EnqueueAndRun(context.Background(), RunRequest{
			ConversationID: "conv-res",
			Model:          w.cfg.Models[0],
			IsMultiTurn:    true,
			PromptBlocks:   []acp.ContentBlock{acp.TextBlock("next")},
		})
		if err != nil {
			t.Fatal(err)
		}
		if res2.SessionAction != "resume_session" {
			t.Fatalf("expected resume_session, got %q", res2.SessionAction)
		}
		if res2.SessionID != res1.SessionID {
			t.Fatalf("expected same session ID %q, got %q", res1.SessionID, res2.SessionID)
		}
		_ = st
	})

	t.Run("load_suppresses_replay", func(t *testing.T) {
		w, _ := newTestWorker(t, "load", 0, 5, 2*time.Second, config.DelayRange{Min: 0, Max: 0, Set: true})
		res1, err := w.EnqueueAndRun(context.Background(), RunRequest{
			ConversationID: "conv-load",
			Model:          w.cfg.Models[0],
			PromptBlocks:   []acp.ContentBlock{acp.TextBlock("hi")},
		})
		if err != nil {
			t.Fatal(err)
		}

		w.procMu.Lock()
		w.liveSessions = make(map[string]*liveSessionState)
		w.procMu.Unlock()

		res2, err := w.EnqueueAndRun(context.Background(), RunRequest{
			ConversationID: "conv-load",
			Model:          w.cfg.Models[0],
			IsMultiTurn:    true,
			PromptBlocks:   []acp.ContentBlock{acp.TextBlock("after-restart")},
		})
		if err != nil {
			t.Fatal(err)
		}
		if res2.SessionAction != "load_session" {
			t.Fatalf("expected load_session, got %q", res2.SessionAction)
		}
		if strings.Contains(res2.Content, "REPLAYED_HISTORY") {
			t.Fatalf("replayed history leaked into response: %q", res2.Content)
		}
		if !strings.Contains(res2.Content, "after-restart") {
			t.Fatalf("expected fresh reply, got %q", res2.Content)
		}
		_ = res1
	})
}

func TestWorkerPermissionPolicy(t *testing.T) {
	w, _ := newTestWorker(t, "resume", 0, 5, 2*time.Second, config.DelayRange{Min: 0, Max: 0, Set: true}, "HELPER_ASK_PERM=1")
	res, err := w.EnqueueAndRun(context.Background(), RunRequest{
		ConversationID: "conv-perm",
		Model:          w.cfg.Models[0],
		PromptBlocks:   []acp.ContentBlock{acp.TextBlock("go")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Content, "reply(go;") {
		t.Fatalf("expected permission-approved output, got %q", res.Content)
	}
}

func TestWorkerPermissionRejectAndUnsupportedRestore(t *testing.T) {
	t.Run("reject_policy", func(t *testing.T) {
		w, _ := newTestWorker(t, "none", 0, 5, 2*time.Second, config.DelayRange{Min: 0, Max: 0, Set: true}, "HELPER_ASK_PERM=1")
		w.client.policy = "reject"
		res, err := w.EnqueueAndRun(context.Background(), RunRequest{
			ConversationID: "conv-reject",
			Model:          w.cfg.Models[0],
			PromptBlocks:   []acp.ContentBlock{acp.TextBlock("go")},
		})
		if err != nil {
			t.Fatal(err)
		}
		if res.Content != "PERMISSION_REJECTED" || res.StopReason != acp.StopReasonRefusal {
			t.Fatalf("expected rejection outcome, got content=%q stop=%q", res.Content, res.StopReason)
		}
	})

	t.Run("unsupported_restore_fails", func(t *testing.T) {
		w, _ := newTestWorker(t, "none", 0, 5, 2*time.Second, config.DelayRange{Min: 0, Max: 0, Set: true})
		_, err := w.EnqueueAndRun(context.Background(), RunRequest{
			ConversationID: "conv-none",
			Model:          w.cfg.Models[0],
			PromptBlocks:   []acp.ContentBlock{acp.TextBlock("first")},
		})
		if err != nil {
			t.Fatal(err)
		}

		w.procMu.Lock()
		w.liveSessions = make(map[string]*liveSessionState)
		w.procMu.Unlock()

		_, err = w.EnqueueAndRun(context.Background(), RunRequest{
			ConversationID: "conv-none",
			Model:          w.cfg.Models[0],
			IsMultiTurn:    true,
			PromptBlocks:   []acp.ContentBlock{acp.TextBlock("second")},
		})
		if !errors.Is(err, ErrRestoreFailed) {
			t.Fatalf("expected ErrRestoreFailed, got %v", err)
		}
	})
}

func TestWorkerActiveCancellationAndCrashRestart(t *testing.T) {
	t.Run("cancel_active_prompt", func(t *testing.T) {
		w, _ := newTestWorker(t, "resume", 2000, 5, 3*time.Second, config.DelayRange{Min: 0, Max: 0, Set: true})
		reqCtx, cancel := context.WithCancel(context.Background())
		started := make(chan struct{})
		errCh := make(chan error, 1)
		go func() {
			_, err := w.EnqueueAndRun(reqCtx, RunRequest{
				ConversationID: "conv-cancel",
				Model:          w.cfg.Models[0],
				PromptBlocks:   []acp.ContentBlock{acp.TextBlock("slow")},
				OnStart:        func() { close(started) },
			})
			errCh <- err
		}()
		<-started
		time.Sleep(40 * time.Millisecond)
		cancel()

		select {
		case err := <-errCh:
			if err == nil {
				t.Fatalf("expected cancellation error, got nil")
			}
		case <-time.After(1 * time.Second):
			t.Fatal("timed out waiting for cancelled prompt to return")
		}
	})

	t.Run("auto_restart_after_crash", func(t *testing.T) {
		w, _ := newTestWorker(t, "resume", 0, 5, 5*time.Second, config.DelayRange{Min: 0, Max: 0, Set: true})
		res1, err := w.EnqueueAndRun(context.Background(), RunRequest{
			ConversationID: "conv-crash",
			Model:          w.cfg.Models[0],
			PromptBlocks:   []acp.ContentBlock{acp.TextBlock("before-crash")},
		})
		if err != nil {
			t.Fatal(err)
		}

		w.procMu.Lock()
		proc := w.cmd.Process
		deadCh := w.deadCh
		w.procMu.Unlock()
		if err := proc.Kill(); err != nil {
			t.Fatalf("kill subprocess: %v", err)
		}
		<-deadCh

		// Enqueue immediately after the process dies; waitForConnection blocks until monitorLoop respawns it.
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		res2, err := w.EnqueueAndRun(ctx, RunRequest{
			ConversationID: "conv-crash",
			Model:          w.cfg.Models[0],
			IsMultiTurn:    true,
			PromptBlocks:   []acp.ContentBlock{acp.TextBlock("after-crash")},
		})
		if err != nil {
			t.Fatalf("request after crash failed: %v", err)
		}
		if res2.SessionAction != "resume_session" || res2.SessionID != res1.SessionID {
			t.Fatalf("expected resume_session with %q, got action=%q id=%q", res1.SessionID, res2.SessionAction, res2.SessionID)
		}
	})
}

func TestWorkerDebugSessionOptionsAndDiffSync(t *testing.T) {
	var dbgBuf bytes.Buffer
	dbg := debuglog.NewWithWriter(true, &dbgBuf)

	w, _ := newTestWorkerWithDebug(
		t,
		"resume",
		0,
		5,
		2*time.Second,
		config.DelayRange{Min: 0, Max: 0, Set: true},
		dbg,
		"HELPER_SESSION_OPTIONS=1",
	)

	// 1. Startup debug output should include session/options and allowed values.
	startupDbg := dbgBuf.String()
	for _, want := range []string{"Session 可配置选项", "session/options", `"allowed_values"`, `"m2"`, `"Effort Levels"`, `"fast_mode"`, `"available_modes"`} {
		if !strings.Contains(startupDbg, want) {
			t.Fatalf("expected startup debug output to contain %q, got:\n%s", want, startupDbg)
		}
	}

	// 2. session/new: model is already "m1" (should be skipped), reasoning_effort is "medium" != "high" (should be applied).
	res1, err := w.EnqueueAndRun(context.Background(), RunRequest{
		ConversationID: "conv-diff",
		Model:          w.cfg.Models[0],
		PromptBlocks:   []acp.ContentBlock{acp.TextBlock("turn1")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res1.SkippedOptions) != 1 || res1.SkippedOptions[0] != "model=m1" {
		t.Fatalf("expected model=m1 skipped, got %+v", res1.SkippedOptions)
	}
	if len(res1.AppliedOptions) != 1 || res1.AppliedOptions[0].Key != "reasoning_effort" {
		t.Fatalf("expected only reasoning_effort applied, got %+v", res1.AppliedOptions)
	}
	if !strings.Contains(res1.Content, "opts=reasoning_effort=high") || strings.Contains(res1.Content, "model=m1") {
		t.Fatalf("expected only reasoning_effort=high sent to agent, got %q", res1.Content)
	}

	// 3a. reuse_session with the same model skips all cached options (0 RPCs).
	resSame, err := w.EnqueueAndRun(context.Background(), RunRequest{
		ConversationID: "conv-diff",
		Model:          w.cfg.Models[0],
		IsMultiTurn:    true,
		PromptBlocks:   []acp.ContentBlock{acp.TextBlock("turn2-same")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resSame.SessionAction != "reuse_session" {
		t.Fatalf("expected reuse_session, got %q", resSame.SessionAction)
	}
	if len(resSame.AppliedOptions) != 0 || len(resSame.SkippedOptions) != 2 {
		t.Fatalf("expected 0 applied and 2 skipped on same-model reuse, got applied=%+v skipped=%+v", resSame.AppliedOptions, resSame.SkippedOptions)
	}

	// 3b. reuse_session switching to a different model syncs differing options.
	res2, err := w.EnqueueAndRun(context.Background(), RunRequest{
		ConversationID: "conv-diff",
		Model:          w.cfg.Models[1],
		IsMultiTurn:    true,
		PromptBlocks:   []acp.ContentBlock{acp.TextBlock("turn2")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res2.SessionAction != "reuse_session" {
		t.Fatalf("expected reuse_session, got %q", res2.SessionAction)
	}
	if len(res2.AppliedOptions) != 1 || res2.AppliedOptions[0].Key != "model" || res2.AppliedOptions[0].Value != "m2" {
		t.Fatalf("expected model=m2 applied on reuse_session model switch, got applied=%+v skipped=%+v", res2.AppliedOptions, res2.SkippedOptions)
	}
	if !strings.Contains(res2.Content, "model=m2") {
		t.Fatalf("expected model=m2 sent to agent on reuse_session switch, got %q", res2.Content)
	}

	// 4. session/resume after restart: compares and sets differing option again.
	w.procMu.Lock()
	w.liveSessions = make(map[string]*liveSessionState)
	w.procMu.Unlock()

	res3, err := w.EnqueueAndRun(context.Background(), RunRequest{
		ConversationID: "conv-diff",
		Model:          w.cfg.Models[0],
		IsMultiTurn:    true,
		PromptBlocks:   []acp.ContentBlock{acp.TextBlock("turn3")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res3.SessionAction != "resume_session" {
		t.Fatalf("expected resume_session, got %q", res3.SessionAction)
	}
	if len(res3.SkippedOptions) != 1 || res3.SkippedOptions[0] != "model=m1" {
		t.Fatalf("expected model=m1 skipped on resume, got %+v", res3.SkippedOptions)
	}
	if len(res3.AppliedOptions) != 1 || res3.AppliedOptions[0].Key != "reasoning_effort" {
		t.Fatalf("expected reasoning_effort applied on resume, got %+v", res3.AppliedOptions)
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestConfigureCmdSysProcAttr(t *testing.T) {
	configureCmdSysProcAttr(nil)
	cmd := exec.Command("echo", "ok")
	configureCmdSysProcAttr(cmd)
	assertIsolatedSysProcAttr(t, cmd)
}

func TestManagerParallelCloseNoRestartLog(t *testing.T) {
	t.Setenv("GO_WANT_HELPER_AGENT", "1")
	t.Setenv("HELPER_AGENT_MODE", "resume")
	t.Setenv("HELPER_EXIT_DELAY_MS", "400")

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	cfg := &config.Config{
		QueueSize:    5,
		QueueTimeout: config.Duration{Duration: 2 * time.Second},
		Agents: []config.AgentConfig{
			{
				Name:             "opencode",
				Command:          exe,
				Args:             []string{"-test.run=^$"},
				Cwd:              t.TempDir(),
				PermissionPolicy: "allow",
				Models:           []config.ModelConfig{{Name: "m1"}},
			},
			{
				Name:             "agy",
				Command:          exe,
				Args:             []string{"-test.run=^$"},
				Cwd:              t.TempDir(),
				PermissionPolicy: "allow",
				Models:           []config.ModelConfig{{Name: "m2"}},
			},
		},
	}

	var logBuf syncBuffer
	origOut := log.Writer()
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(origOut) })

	m, err := NewManager(context.Background(), cfg, st, debuglog.New(false))
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	agyWorker, ok := m.Worker("agy")
	if !ok {
		t.Fatal("missing agy worker")
	}
	agyWorker.procMu.Lock()
	agyProc := agyWorker.cmd.Process
	agyWorker.procMu.Unlock()

	start := time.Now()
	closeDone := make(chan error, 1)
	go func() {
		closeDone <- m.Close()
	}()

	// Simulate second agent exiting immediately while first agent is still draining exitDelay.
	time.Sleep(25 * time.Millisecond)
	if err := agyProc.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		t.Fatalf("kill agy subprocess: %v", err)
	}

	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Manager.Close returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Manager.Close timed out")
	}

	if elapsed := time.Since(start); elapsed > 1900*time.Millisecond {
		t.Fatalf("expected parallel close to complete promptly, took %s", elapsed)
	}

	logs := logBuf.String()
	if strings.Contains(logs, "subprocess exited unexpectedly") || strings.Contains(logs, "restarting...") {
		t.Fatalf("unexpected restart log during shutdown:\n%s", logs)
	}
}

func TestWorkerCloseDuringSpawnAndInitNoOrphan(t *testing.T) {
	tmpDir := t.TempDir()
	initMarker := filepath.Join(tmpDir, "init_once")
	respawnMarker := filepath.Join(tmpDir, "respawn_started")

	var logBuf syncBuffer
	origOut := log.Writer()
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(origOut) })

	w, _ := newTestWorker(
		t,
		"resume",
		0,
		5,
		2*time.Second,
		config.DelayRange{Min: 0, Max: 0, Set: true},
		"HELPER_INIT_DELAY_MS=200",
		"HELPER_INIT_MARKER="+initMarker,
		"HELPER_RESPAWN_MARKER="+respawnMarker,
	)

	w.procMu.Lock()
	proc := w.cmd.Process
	deadCh := w.deadCh
	w.procMu.Unlock()
	if err := proc.Kill(); err != nil {
		t.Fatalf("kill subprocess: %v", err)
	}
	<-deadCh

	// Wait deterministically until monitorLoop is inside spawnAndInit's Initialize call.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(respawnMarker); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := os.Stat(respawnMarker); err != nil {
		t.Fatalf("respawn did not enter Initialize in time: %v", err)
	}

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- w.Close()
	}()

	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Close returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close timed out while spawnAndInit was in flight")
	}

	w.procMu.Lock()
	leakedCmd := w.cmd
	w.procMu.Unlock()
	if leakedCmd != nil {
		t.Fatalf("expected w.cmd to remain nil when closed during spawnAndInit, got %+v", leakedCmd)
	}
	if strings.Contains(logBuf.String(), "restart failed") {
		t.Fatalf("unexpected restart failed log during Close:\n%s", logBuf.String())
	}
}

func TestWorkerValidatePreviousAssistantMessage(t *testing.T) {
	w, st := newTestWorker(t, "resume", 0, 5, 2*time.Second, config.DelayRange{Min: 0, Max: 0, Set: true})

	// Multi-turn on a new conversation returns ErrMultiTurnNoSess with the mid-conversation switch hint.
	_, multiErr := w.EnqueueAndRun(context.Background(), RunRequest{
		ConversationID:            "conv-msg-check-missing",
		Model:                     w.cfg.Models[0],
		IsMultiTurn:               true,
		ValidatePreviousAssistant: true,
		PromptBlocks:              []acp.ContentBlock{acp.TextBlock("hi")},
	})
	if !errors.Is(multiErr, ErrMultiTurnNoSess) || multiErr.Error() != "不能在对话中途切换到该模型，请选择其他模型。" {
		t.Fatalf("expected ErrMultiTurnNoSess with exact hint, got %v", multiErr)
	}

	// New conversation with unexpected previous assistant ID fails.
	_, err := w.EnqueueAndRun(context.Background(), RunRequest{
		ConversationID:             "conv-msg-check",
		Model:                      w.cfg.Models[0],
		ValidatePreviousAssistant:  true,
		PreviousAssistantMessageID: "unexpected-prev",
		PromptBlocks:               []acp.ContentBlock{acp.TextBlock("hi")},
	})
	if !errors.Is(err, ErrPrevAssistantUnexpected) || strings.Contains(err.Error(), "不能在对话中途切换到该模型") {
		t.Fatalf("expected ErrPrevAssistantUnexpected without switch hint, got %v", err)
	}

	// Valid first turn succeeds and allows recording message ID.
	_, err = w.EnqueueAndRun(context.Background(), RunRequest{
		ConversationID:            "conv-msg-check",
		Model:                     w.cfg.Models[0],
		ValidatePreviousAssistant: true,
		PromptBlocks:              []acp.ContentBlock{acp.TextBlock("turn1")},
	})
	if err != nil {
		t.Fatalf("turn1 failed: %v", err)
	}
	if err := st.UpdateLastAssistantMessageID(context.Background(), "conv-msg-check", "msg-1"); err != nil {
		t.Fatalf("UpdateLastAssistantMessageID failed: %v", err)
	}

	// Missing previous assistant ID fails.
	_, err = w.EnqueueAndRun(context.Background(), RunRequest{
		ConversationID:            "conv-msg-check",
		Model:                     w.cfg.Models[0],
		IsMultiTurn:               true,
		ValidatePreviousAssistant: true,
		PromptBlocks:              []acp.ContentBlock{acp.TextBlock("turn2-missing")},
	})
	if !errors.Is(err, ErrPrevAssistantMissing) || strings.Contains(err.Error(), "不能在对话中途切换到该模型") {
		t.Fatalf("expected ErrPrevAssistantMissing without switch hint, got %v", err)
	}

	// Mismatched previous assistant ID fails.
	_, err = w.EnqueueAndRun(context.Background(), RunRequest{
		ConversationID:             "conv-msg-check",
		Model:                      w.cfg.Models[0],
		IsMultiTurn:                true,
		ValidatePreviousAssistant:  true,
		PreviousAssistantMessageID: "msg-other-provider",
		PromptBlocks:               []acp.ContentBlock{acp.TextBlock("turn2-mismatch")},
	})
	if !errors.Is(err, ErrPrevAssistantMismatch) || err.Error() != "不能在对话中途切换到该模型，请选择其他模型。" {
		t.Fatalf("expected ErrPrevAssistantMismatch exact hint, got %v", err)
	}

	// Matching previous assistant ID succeeds.
	_, err = w.EnqueueAndRun(context.Background(), RunRequest{
		ConversationID:             "conv-msg-check",
		Model:                      w.cfg.Models[0],
		IsMultiTurn:                true,
		ValidatePreviousAssistant:  true,
		PreviousAssistantMessageID: "msg-1",
		PromptBlocks:               []acp.ContentBlock{acp.TextBlock("turn2-ok")},
	})
	if err != nil {
		t.Fatalf("turn2 with matching previous ID failed: %v", err)
	}
}

func TestWorkerReuseSessionDriftAndSyncFailure(t *testing.T) {
	modelHigh := config.ModelConfig{
		Name: "deepseek-high",
		Options: config.OptionList{
			{Key: "model", Value: "m1"},
			{Key: "reasoning_effort", Value: "high"},
			{Key: "mode", Value: "chat"},
		},
	}
	modelLow := config.ModelConfig{
		Name: "deepseek-low",
		Options: config.OptionList{
			{Key: "model", Value: "m1"},
			{Key: "reasoning_effort", Value: "low"},
			{Key: "mode", Value: "chat"},
		},
	}

	w, st := newTestWorker(
		t,
		"resume",
		0,
		5,
		2*time.Second,
		config.DelayRange{Min: 0, Max: 0, Set: true},
		"HELPER_SESSION_OPTIONS=1",
		"HELPER_FAIL_CONFIG_OPT=reasoning_effort=low",
	)
	w.cfg.Models = []config.ModelConfig{modelHigh, modelLow}

	// 1. Start conversation on deepseek-high (sets reasoning_effort=high, skips model=m1 and mode=chat).
	res1, err := w.EnqueueAndRun(context.Background(), RunRequest{
		ConversationID: "conv-drift",
		Model:          modelHigh,
		PromptBlocks:   []acp.ContentBlock{acp.TextBlock("turn1")},
	})
	if err != nil {
		t.Fatalf("turn1 failed: %v", err)
	}
	if len(res1.AppliedOptions) != 1 || res1.AppliedOptions[0].Key != "reasoning_effort" {
		t.Fatalf("expected reasoning_effort applied, got %+v", res1.AppliedOptions)
	}

	// 2. Switching to deepseek-low fails when SetSessionConfigOption rejects reasoning_effort=low;
	// liveSessions and SQLite must retain deepseek-high.
	_, err = w.EnqueueAndRun(context.Background(), RunRequest{
		ConversationID: "conv-drift",
		Model:          modelLow,
		IsMultiTurn:    true,
		PromptBlocks:   []acp.ContentBlock{acp.TextBlock("turn-fail")},
	})
	if err == nil {
		t.Fatal("expected error when switching to failing option, got nil")
	}
	w.procMu.Lock()
	liveModel := w.liveSessions[res1.SessionID].modelName
	w.procMu.Unlock()
	if liveModel != modelHigh.Name {
		t.Fatalf("expected liveSessions modelName preserved as %q, got %q", modelHigh.Name, liveModel)
	}
	rec, err := st.GetSession(context.Background(), "conv-drift")
	if err != nil || rec.ModelName != modelHigh.Name {
		t.Fatalf("expected SQLite ModelName preserved as %q, got rec=%+v err=%v", modelHigh.Name, rec, err)
	}

	// 3. Trigger ConfigOptionUpdate and CurrentModeUpdate drift during a turn on deepseek-high.
	_, err = w.EnqueueAndRun(context.Background(), RunRequest{
		ConversationID: "conv-drift",
		Model:          modelHigh,
		IsMultiTurn:    true,
		PromptBlocks:   []acp.ContentBlock{acp.TextBlock("DRIFT_EFFORT_TO_LOW DRIFT_MODE_TO_CODE")},
	})
	if err != nil {
		t.Fatalf("drift turn failed: %v", err)
	}

	// 4. Next turn on deepseek-high detects the drifted cache and restores reasoning_effort=high and mode=chat.
	res4, err := w.EnqueueAndRun(context.Background(), RunRequest{
		ConversationID: "conv-drift",
		Model:          modelHigh,
		IsMultiTurn:    true,
		PromptBlocks:   []acp.ContentBlock{acp.TextBlock("after-drift")},
	})
	if err != nil {
		t.Fatalf("post-drift turn failed: %v", err)
	}
	if len(res4.AppliedOptions) != 2 {
		t.Fatalf("expected 2 drifted options restored, got applied=%+v skipped=%+v", res4.AppliedOptions, res4.SkippedOptions)
	}
}

func TestValidateSessionAccess(t *testing.T) {
	t.Parallel()

	const switchHint = "不能在对话中途切换到该模型，请选择其他模型。"

	tests := []struct {
		name      string
		rec       *store.SessionRecord
		agent     string
		req       RunRequest
		wantErr   error
		wantExact string
	}{
		{
			name:  "new conversation first turn",
			rec:   nil,
			agent: "opencode",
			req: RunRequest{
				ValidatePreviousAssistant: true,
			},
			wantErr: nil,
		},
		{
			name:  "new conversation multi-turn rejected with switch hint",
			rec:   nil,
			agent: "opencode",
			req: RunRequest{
				IsMultiTurn:               true,
				ValidatePreviousAssistant: true,
			},
			wantErr:   ErrMultiTurnNoSess,
			wantExact: switchHint,
		},
		{
			name:  "new conversation with unexpected prev assistant id",
			rec:   nil,
			agent: "opencode",
			req: RunRequest{
				ValidatePreviousAssistant:  true,
				PreviousAssistantMessageID: "msg-prev",
			},
			wantErr: ErrPrevAssistantUnexpected,
		},
		{
			name:  "new conversation skips prev check when disabled",
			rec:   nil,
			agent: "opencode",
			req: RunRequest{
				ValidatePreviousAssistant:  false,
				PreviousAssistantMessageID: "msg-prev",
			},
			wantErr: nil,
		},
		{
			name: "existing session belonging to different agent",
			rec: &store.SessionRecord{
				ConversationID:         "c1",
				AgentName:              "opencode",
				SessionID:              "s1",
				LastAssistantMessageID: "msg-1",
			},
			agent: "other",
			req: RunRequest{
				IsMultiTurn:                true,
				ValidatePreviousAssistant:  true,
				PreviousAssistantMessageID: "msg-1",
			},
			wantErr: ErrAgentMismatch,
		},
		{
			name: "existing session without assistant id allows single turn retry",
			rec: &store.SessionRecord{
				ConversationID: "c1",
				AgentName:      "opencode",
				SessionID:      "s1",
			},
			agent: "opencode",
			req: RunRequest{
				ValidatePreviousAssistant: true,
			},
			wantErr: nil,
		},
		{
			name: "existing session without assistant id rejects multi-turn",
			rec: &store.SessionRecord{
				ConversationID: "c1",
				AgentName:      "opencode",
				SessionID:      "s1",
			},
			agent: "opencode",
			req: RunRequest{
				IsMultiTurn:               true,
				ValidatePreviousAssistant: true,
			},
			wantErr: ErrPrevAssistantUnexpected,
		},
		{
			name: "existing session without assistant id rejects unexpected prev id",
			rec: &store.SessionRecord{
				ConversationID: "c1",
				AgentName:      "opencode",
				SessionID:      "s1",
			},
			agent: "opencode",
			req: RunRequest{
				ValidatePreviousAssistant:  true,
				PreviousAssistantMessageID: "msg-prev",
			},
			wantErr: ErrPrevAssistantUnexpected,
		},
		{
			name: "existing session with assistant id skips check when disabled",
			rec: &store.SessionRecord{
				ConversationID:         "c1",
				AgentName:              "opencode",
				SessionID:              "s1",
				LastAssistantMessageID: "msg-1",
			},
			agent: "opencode",
			req: RunRequest{
				IsMultiTurn:               true,
				ValidatePreviousAssistant: false,
			},
			wantErr: nil,
		},
		{
			name: "existing session with assistant id rejects missing prev id",
			rec: &store.SessionRecord{
				ConversationID:         "c1",
				AgentName:              "opencode",
				SessionID:              "s1",
				LastAssistantMessageID: "msg-1",
			},
			agent: "opencode",
			req: RunRequest{
				IsMultiTurn:               true,
				ValidatePreviousAssistant: true,
			},
			wantErr: ErrPrevAssistantMissing,
		},
		{
			name: "existing session with assistant id rejects mismatched prev id with switch hint",
			rec: &store.SessionRecord{
				ConversationID:         "c1",
				AgentName:              "opencode",
				SessionID:              "s1",
				LastAssistantMessageID: "msg-1",
			},
			agent: "opencode",
			req: RunRequest{
				IsMultiTurn:                true,
				ValidatePreviousAssistant:  true,
				PreviousAssistantMessageID: "msg-other",
			},
			wantErr:   ErrPrevAssistantMismatch,
			wantExact: switchHint,
		},
		{
			name: "existing session with matching prev id succeeds",
			rec: &store.SessionRecord{
				ConversationID:         "c1",
				AgentName:              "opencode",
				SessionID:              "s1",
				LastAssistantMessageID: "msg-1",
			},
			agent: "opencode",
			req: RunRequest{
				IsMultiTurn:                true,
				ValidatePreviousAssistant:  true,
				PreviousAssistantMessageID: "msg-1",
			},
			wantErr: nil,
		},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assertValidationResult(t, ValidateSessionAccess(tc.rec, tc.agent, tc.req), tc.wantErr, tc.wantExact)
		})
	}
}

func assertValidationResult(t *testing.T, got, wantErr error, wantExact string) {
	t.Helper()
	if wantErr == nil {
		if got != nil {
			t.Fatalf("ValidateSessionAccess() error = %v, want nil", got)
		}
		return
	}
	if !errors.Is(got, wantErr) {
		t.Fatalf("ValidateSessionAccess() error = %v, want errors.Is(..., %v)", got, wantErr)
	}
	if wantExact != "" && got.Error() != wantExact {
		t.Fatalf("ValidateSessionAccess() error text = %q, want %q", got.Error(), wantExact)
	}
}

func TestWorkerMITMLifecycle(t *testing.T) {
	var dbgBuf bytes.Buffer
	dbg := debuglog.NewWithWriter(false, &dbgBuf)
	dbg.SetMITMEnabled(true)

	w, _ := newTestWorkerWithDebug(t, "resume", 0, 2, 2*time.Second, config.DelayRange{Min: 0, Max: 0, Set: true}, dbg)
	w.procMu.Lock()
	proxy := w.mitm
	w.procMu.Unlock()
	if proxy == nil {
		t.Fatal("expected w.mitm initialized when SetMITMEnabled(true)")
	}
	caPath := proxy.CACertPath()
	if _, err := os.Stat(caPath); err != nil {
		t.Fatalf("expected CA cert to exist while running: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if _, err := os.Stat(caPath); !os.IsNotExist(err) {
		t.Fatalf("expected CA cert removed on Close, got err=%v", err)
	}
}

func TestWorkerPassthroughAutoMITMAndSessionReuse(t *testing.T) {
	t.Setenv("GO_WANT_HELPER_AGENT", "1")
	t.Setenv("HELPER_AGENT_MODE", "resume")
	t.Setenv("HELPER_PROMPT_DELAY_MS", "0")

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// debug-mitm is intentionally false; chat_mode=false must auto-start the MITM proxy.
	dbg := debuglog.NewWithWriter(false, &bytes.Buffer{})
	agCfg := config.AgentConfig{
		Name:             "ptagent",
		Command:          exe,
		Args:             []string{"-test.run=^$"},
		Cwd:              t.TempDir(),
		RequestDelay:     config.DelayRange{Min: 0, Max: 0, Set: true},
		PermissionPolicy: "allow",
		ChatMode:         config.FlexBool{Val: false, Set: true},
		Models:           []config.ModelConfig{{Name: "real-model"}},
	}

	w := NewAgentWorker(agCfg, st, 2, 2*time.Second, dbg)
	if err := w.Start(context.Background()); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer w.Close()

	w.procMu.Lock()
	proxy := w.mitm
	warmupSess := w.passthroughSessionID
	w.procMu.Unlock()
	if proxy == nil {
		t.Fatal("expected MITM proxy auto-started when chat_mode=false")
	}
	if warmupSess == "" {
		t.Fatal("expected passthroughSessionID created and warmed up during Start()")
	}

	// Verify helper agent does not hit /chat/completions -> ErrPassthroughNotIntercepted,
	// AND verify the stale warmed-up session is retried once and replaced with a new session.
	pt1 := mitm.NewPassthrough(context.Background(), []byte(`{"model":"real-model"}`), nil)
	_, err1 := w.EnqueueAndRun(context.Background(), RunRequest{Model: agCfg.Models[0], Passthrough: pt1})
	if !errors.Is(err1, ErrPassthroughNotIntercepted) {
		t.Fatalf("expected ErrPassthroughNotIntercepted on first call, got %v", err1)
	}
	w.procMu.Lock()
	sess1 := w.passthroughSessionID
	w.procMu.Unlock()
	if sess1 == "" || sess1 == warmupSess {
		t.Fatalf("expected stale warmup session %q replaced on retry, got %q", warmupSess, sess1)
	}

	pt2 := mitm.NewPassthrough(context.Background(), []byte(`{"model":"real-model"}`), nil)
	_, err2 := w.EnqueueAndRun(context.Background(), RunRequest{Model: agCfg.Models[0], Passthrough: pt2})
	if !errors.Is(err2, ErrPassthroughNotIntercepted) {
		t.Fatalf("expected ErrPassthroughNotIntercepted on second call, got %v", err2)
	}
	// On the second call, retry cleared sess1 and created a fresh session once since pt2 was not handled.
	w.procMu.Lock()
	sess2 := w.passthroughSessionID
	w.procMu.Unlock()
	if sess2 == "" || sess2 == sess1 {
		t.Fatalf("expected stale session retry to replace %q with a new session, got %q", sess1, sess2)
	}
}
