package acpagent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	acp "github.com/coder/acp-go-sdk"

	"acpchat/internal/config"
	"acpchat/internal/debuglog"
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
	failRestore    bool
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
	ha := &helperAgent{
		supportRes:     mode == "resume",
		supportLoad:    mode == "load",
		supportSessOpt: os.Getenv("HELPER_SESSION_OPTIONS") == "1",
		askPerm:        os.Getenv("HELPER_ASK_PERM") == "1",
		failRestore:    os.Getenv("HELPER_FAIL_RESTORE") == "1",
		promptDelay:    time.Duration(delayMs) * time.Millisecond,
		history:        make(map[string][]string),
		lastOptions:    make(map[string][]string),
	}
	asc := acp.NewAgentSideConnection(ha, os.Stdout, os.Stdin)
	ha.conn = asc
	<-asc.Done()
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
	if params.ValueId != nil {
		sid := string(params.ValueId.SessionId)
		a.lastOptions[sid] = append(a.lastOptions[sid], string(params.ValueId.ConfigId)+"="+string(params.ValueId.Value))
	} else if params.Boolean != nil {
		sid := string(params.Boolean.SessionId)
		a.lastOptions[sid] = append(a.lastOptions[sid], fmt.Sprintf("%s=%v", params.Boolean.ConfigId, params.Boolean.Value))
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

func TestWorkerLIFOAndQueueLimitAndDelay(t *testing.T) {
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

	// 2 queued requests (fills queue_size=2): second, then third (LIFO -> third runs before second!)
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
		!strings.HasPrefix(order[1], "third->") ||
		!strings.HasPrefix(order[2], "second->") {
		t.Fatalf("expected LIFO order [first, third, second], got %v", order)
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
		w.liveSessions = make(map[string]string)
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
		w.liveSessions = make(map[string]string)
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
		w.liveSessions = make(map[string]string)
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

	// 3. reuse_session: even with a different model config, options are NOT changed during reuse_session.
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
	if len(res2.AppliedOptions) != 0 || len(res2.SkippedOptions) != 0 {
		t.Fatalf("expected no option sync on reuse_session, got applied=%+v skipped=%+v", res2.AppliedOptions, res2.SkippedOptions)
	}
	if strings.Contains(res2.Content, "model=m2") {
		t.Fatalf("unexpected model=m2 option RPC on reuse_session: %q", res2.Content)
	}

	// 4. session/resume after restart: compares and sets differing option again.
	w.procMu.Lock()
	w.liveSessions = make(map[string]string)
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
