package openai

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	acp "github.com/coder/acp-go-sdk"

	"acpchat/internal/acpagent"
	"acpchat/internal/config"
	"acpchat/internal/debuglog"
	"acpchat/internal/store"
)

// TestMain lets the compiled test executable act as an ACP agent when GO_WANT_HELPER_AGENT=1.
func TestMain(m *testing.M) {
	if os.Getenv("GO_WANT_HELPER_AGENT") == "1" {
		runHTTPHelperAgent()
		return
	}
	os.Exit(m.Run())
}

type httpHelperAgent struct {
	conn *acp.AgentSideConnection
	mu   sync.Mutex
	seq  int
	opts map[string][]string
}

var _ acp.Agent = (*httpHelperAgent)(nil)

func runHTTPHelperAgent() {
	ag := &httpHelperAgent{opts: make(map[string][]string)}
	asc := acp.NewAgentSideConnection(ag, os.Stdout, os.Stdin)
	ag.conn = asc
	<-asc.Done()
}

func (a *httpHelperAgent) Initialize(_ context.Context, _ acp.InitializeRequest) (acp.InitializeResponse, error) {
	return acp.InitializeResponse{
		ProtocolVersion: acp.ProtocolVersionNumber,
		AgentCapabilities: acp.AgentCapabilities{
			PromptCapabilities: acp.PromptCapabilities{Image: true, Audio: true},
			SessionCapabilities: acp.SessionCapabilities{
				Resume: &acp.SessionResumeCapabilities{},
			},
		},
	}, nil
}

func (a *httpHelperAgent) Authenticate(_ context.Context, _ acp.AuthenticateRequest) (acp.AuthenticateResponse, error) {
	return acp.AuthenticateResponse{}, nil
}
func (a *httpHelperAgent) Logout(_ context.Context, _ acp.LogoutRequest) (acp.LogoutResponse, error) {
	return acp.LogoutResponse{}, nil
}
func (a *httpHelperAgent) Cancel(_ context.Context, _ acp.CancelNotification) error { return nil }
func (a *httpHelperAgent) NewSession(_ context.Context, _ acp.NewSessionRequest) (acp.NewSessionResponse, error) {
	a.mu.Lock()
	a.seq++
	id := fmt.Sprintf("acp-sess-%d", a.seq)
	a.mu.Unlock()
	return acp.NewSessionResponse{SessionId: acp.SessionId(id)}, nil
}
func (a *httpHelperAgent) ResumeSession(_ context.Context, _ acp.ResumeSessionRequest) (acp.ResumeSessionResponse, error) {
	return acp.ResumeSessionResponse{}, nil
}
func (a *httpHelperAgent) CloseSession(_ context.Context, _ acp.CloseSessionRequest) (acp.CloseSessionResponse, error) {
	return acp.CloseSessionResponse{}, nil
}
func (a *httpHelperAgent) DeleteSession(_ context.Context, _ acp.DeleteSessionRequest) (acp.DeleteSessionResponse, error) {
	return acp.DeleteSessionResponse{}, nil
}
func (a *httpHelperAgent) ListSessions(_ context.Context, _ acp.ListSessionsRequest) (acp.ListSessionsResponse, error) {
	return acp.ListSessionsResponse{}, nil
}
func (a *httpHelperAgent) SetSessionMode(_ context.Context, _ acp.SetSessionModeRequest) (acp.SetSessionModeResponse, error) {
	return acp.SetSessionModeResponse{}, nil
}
func (a *httpHelperAgent) SetSessionConfigOption(_ context.Context, p acp.SetSessionConfigOptionRequest) (acp.SetSessionConfigOptionResponse, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if p.ValueId != nil {
		sid := string(p.ValueId.SessionId)
		a.opts[sid] = append(a.opts[sid], string(p.ValueId.ConfigId)+"="+string(p.ValueId.Value))
	}
	return acp.SetSessionConfigOptionResponse{}, nil
}
func (a *httpHelperAgent) Prompt(ctx context.Context, p acp.PromptRequest) (acp.PromptResponse, error) {
	var desc []string
	for _, b := range p.Prompt {
		switch {
		case b.Text != nil:
			desc = append(desc, "txt:"+b.Text.Text)
		case b.Image != nil:
			desc = append(desc, fmt.Sprintf("img:%s:%s", b.Image.MimeType, b.Image.Data))
		case b.Audio != nil:
			desc = append(desc, fmt.Sprintf("aud:%s:%s", b.Audio.MimeType, b.Audio.Data))
		}
	}
	a.mu.Lock()
	opts := append([]string(nil), a.opts[string(p.SessionId)]...)
	a.mu.Unlock()

	if strings.Contains(strings.Join(desc, "|"), "FAIL_PROMPT") {
		return acp.PromptResponse{}, errors.New("simulated prompt failure")
	}

	_ = a.conn.SessionUpdate(ctx, acp.SessionNotification{
		SessionId: p.SessionId,
		Update:    acp.UpdateAgentThoughtText("step1;"),
	})
	_ = a.conn.SessionUpdate(ctx, acp.SessionNotification{
		SessionId: p.SessionId,
		Update:    acp.UpdateAgentMessageText(fmt.Sprintf("sess=%s;opts=%s;blocks=%s", p.SessionId, strings.Join(opts, ","), strings.Join(desc, "|"))),
	})
	return acp.PromptResponse{
		StopReason: acp.StopReasonEndTurn,
		Usage: &acp.Usage{
			InputTokens:      12,
			OutputTokens:     34,
			TotalTokens:      46,
			CachedReadTokens: acp.Ptr[int64](7),
			ThoughtTokens:    acp.Ptr[int64](5),
		},
	}, nil
}

func setupTestServer(t *testing.T) (*httptest.Server, *bytes.Buffer, *store.Store) {
	t.Helper()
	t.Setenv("GO_WANT_HELPER_AGENT", "1")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	dataDir := t.TempDir()
	cfg := &config.Config{
		Listen:       "127.0.0.1:0",
		DataDir:      dataDir,
		APIKeys:      []string{"sk-secret"},
		QueueSize:    5,
		QueueTimeout: config.Duration{Duration: 3 * time.Minute, Set: true},
		Agents: []config.AgentConfig{
			{
				Name:             "opencode",
				Command:          exe,
				Args:             []string{"-test.run=^$"},
				Cwd:              t.TempDir(),
				RequestDelay:     config.DelayRange{Min: 0, Max: 0, Set: true},
				PermissionPolicy: "allow",
				Models: []config.ModelConfig{
					{
						Name: "deepseek-4.1-flash",
						Options: config.OptionList{
							{Key: "model", Value: "deepseek-4.1-flash"},
							{Key: "reasoning_effort", Value: "high"},
						},
					},
					{
						Name: "fast",
						Options: config.OptionList{
							{Key: "model", Value: "fast"},
						},
					},
				},
			},
			{
				Name:             "other",
				Command:          exe,
				Args:             []string{"-test.run=^$"},
				Cwd:              t.TempDir(),
				RequestDelay:     config.DelayRange{Min: 0, Max: 0, Set: true},
				PermissionPolicy: "allow",
				Models: []config.ModelConfig{
					{Name: "m"},
				},
			},
		},
	}

	st, err := store.Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	var debugBuf bytes.Buffer
	dbg := debuglog.NewWithWriter(true, &debugBuf)
	mgr, err := acpagent.NewManager(context.Background(), cfg, st, dbg)
	if err != nil {
		_ = st.Close()
		t.Fatal(err)
	}

	srv := NewServer(cfg, st, mgr, dbg)
	ts := httptest.NewServer(srv.Handler())

	t.Cleanup(func() {
		ts.Close()
		_ = mgr.Close()
		_ = st.Close()
	})
	return ts, &debugBuf, st
}

func doJSONReq(t *testing.T, method, url, key, convID string, body any) *http.Response {
	t.Helper()
	var headers map[string]string
	if convID != "" {
		headers = map[string]string{headerConversationID: convID}
	}
	return doJSONReqWithHeaders(t, method, url, key, headers, body)
}

func doJSONReqWithHeaders(t *testing.T, method, url, key string, headers map[string]string, body any) *http.Response {
	t.Helper()
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, url, r)
	if err != nil {
		t.Fatal(err)
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	for k, v := range headers {
		if v != "" {
			req.Header.Set(k, v)
		}
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestModelsAuthAndRouting(t *testing.T) {
	ts, _, _ := setupTestServer(t)

	// Unauthorized
	resp := doJSONReq(t, http.MethodGet, ts.URL+"/v1/models", "", "", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}

	// Authorized
	resp = doJSONReq(t, http.MethodGet, ts.URL+"/v1/models", "sk-secret", "", nil)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	var models ModelsResponse
	if err := json.NewDecoder(resp.Body).Decode(&models); err != nil {
		t.Fatal(err)
	}
	if len(models.Data) != 3 || models.Data[0].ID != "opencode/deepseek-4.1-flash" {
		t.Fatalf("unexpected models: %+v", models.Data)
	}
}

func TestConversationValidationMultimodalAndStreaming(t *testing.T) {
	ts, debugBuf, _ := setupTestServer(t)

	// Tiny remote PNG server to test http/https image fetch
	pngBytes := []byte("\x89PNG\r\n\x1a\nfakepng")
	mediaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(pngBytes)
	}))
	defer mediaSrv.Close()

	// 1. Missing X-Conversation-Id -> 400
	resp := doJSONReq(t, http.MethodPost, ts.URL+"/v1/chat/completions", "sk-secret", "", map[string]any{
		"model":    "opencode/deepseek-4.1-flash",
		"messages": []map[string]any{{"role": "user", "content": "hi"}},
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing X-Conversation-Id, got %d", resp.StatusCode)
	}

	// 1b. Missing X-Assistant-Message-Id -> 400
	resp = doJSONReq(t, http.MethodPost, ts.URL+"/v1/chat/completions", "sk-secret", "conv-1", map[string]any{
		"model":    "opencode/deepseek-4.1-flash",
		"messages": []map[string]any{{"role": "user", "content": "hi"}},
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing X-Assistant-Message-Id, got %d", resp.StatusCode)
	}

	// 2. Multi-turn without existing session -> 400
	resp = doJSONReqWithHeaders(t, http.MethodPost, ts.URL+"/v1/chat/completions", "sk-secret", map[string]string{
		headerConversationID:     "conv-missing",
		headerAssistantMessageID: "msg-missing-1",
	}, map[string]any{
		"model": "opencode/deepseek-4.1-flash",
		"messages": []map[string]any{
			{"role": "system", "content": "ignore me"},
			{"role": "user", "content": "turn1"},
			{"role": "assistant", "content": "ans1"},
			{"role": "user", "content": "turn2"},
		},
	})
	var multiTurnErr ErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&multiTurnErr)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || multiTurnErr.Error.Message != "不能在对话中途切换到该模型，请选择其他模型。" {
		t.Fatalf("expected 400 with switch-model hint for multi-turn on new conversation, got status=%d err=%+v", resp.StatusCode, multiTurnErr)
	}

	// 3. First turn with system + tools + multimodal (text + data image + http image + input_audio)
	imgDataB64 := base64.StdEncoding.EncodeToString([]byte("img1"))
	audDataB64 := base64.StdEncoding.EncodeToString([]byte("aud1"))
	resp = doJSONReqWithHeaders(t, http.MethodPost, ts.URL+"/v1/chat/completions", "sk-secret", map[string]string{
		headerConversationID:     "conv-1",
		headerAssistantMessageID: "msg-1",
	}, map[string]any{
		"model": "opencode/deepseek-4.1-flash",
		"tools": []map[string]any{{"type": "function", "function": map[string]any{"name": "noop"}}},
		"messages": []map[string]any{
			{"role": "system", "content": "SYSTEM_SHOULD_NOT_BE_SENT"},
			{
				"role": "user",
				"content": []map[string]any{
					{"type": "text", "text": "hello"},
					{"type": "image_url", "image_url": map[string]any{"url": "data:image/jpeg;base64," + imgDataB64}},
					{"type": "image_url", "image_url": map[string]any{"url": mediaSrv.URL + "/pic.png"}},
					{"type": "input_audio", "input_audio": map[string]any{"data": audDataB64, "format": "wav"}},
				},
			},
		},
	})
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, string(b))
	}
	var nonStreamResp ChatCompletionResponse
	if err := json.NewDecoder(resp.Body).Decode(&nonStreamResp); err != nil {
		resp.Body.Close()
		t.Fatal(err)
	}
	resp.Body.Close()

	gotContent := nonStreamResp.Choices[0].Message.Content
	if strings.Contains(gotContent, "SYSTEM_SHOULD_NOT_BE_SENT") {
		t.Fatalf("system prompt leaked: %q", gotContent)
	}
	expectedRemoteB64 := base64.StdEncoding.EncodeToString(pngBytes)
	if !strings.Contains(gotContent, "txt:hello") ||
		!strings.Contains(gotContent, "img:image/jpeg:"+imgDataB64) ||
		!strings.Contains(gotContent, "img:image/png:"+expectedRemoteB64) ||
		!strings.Contains(gotContent, "aud:audio/wav:"+audDataB64) ||
		!strings.Contains(gotContent, "opts=model=deepseek-4.1-flash,reasoning_effort=high") {
		t.Fatalf("unexpected non-stream content: %q", gotContent)
	}
	if nonStreamResp.Choices[0].Message.ReasoningContent != "step1;" {
		t.Fatalf("unexpected reasoning_content: %q", nonStreamResp.Choices[0].Message.ReasoningContent)
	}
	if nonStreamResp.Usage == nil || nonStreamResp.Usage.TotalTokens != 46 {
		t.Fatalf("unexpected usage: %+v", nonStreamResp.Usage)
	}
	if nonStreamResp.Usage.PromptTokensDetails == nil || nonStreamResp.Usage.PromptTokensDetails.CachedTokens == nil || *nonStreamResp.Usage.PromptTokensDetails.CachedTokens != 7 {
		t.Fatalf("expected cached_tokens=7 in non-stream usage, got %+v", nonStreamResp.Usage.PromptTokensDetails)
	}
	if nonStreamResp.Usage.CompletionTokensDetails == nil || nonStreamResp.Usage.CompletionTokensDetails.ReasoningTokens != 5 {
		t.Fatalf("expected reasoning_tokens=5 in non-stream usage, got %+v", nonStreamResp.Usage.CompletionTokensDetails)
	}

	// Verify -debug output has all 4 sections
	dbgText := debugBuf.String()
	for _, marker := range []string{"1. 用户请求内容", "2. 发送给 Agent 的内容", "3. Agent 返回的内容", "4. 返回给用户的内容", headerAssistantMessageID, headerPreviousAssistantMessageID} {
		if !strings.Contains(dbgText, marker) {
			t.Fatalf("expected debug trace to contain %q, got:\n%s", marker, dbgText)
		}
	}

	// 4. Multi-turn streaming follow-up on conv-1 without stream_options: usage (with cached_tokens) is returned by default,
	// and reuse_session syncs updated model options when switching models.
	resp = doJSONReqWithHeaders(t, http.MethodPost, ts.URL+"/v1/chat/completions", "sk-secret", map[string]string{
		headerConversationID:             "conv-1",
		headerAssistantMessageID:         "msg-2",
		headerPreviousAssistantMessageID: "msg-1",
	}, map[string]any{
		"model":  "opencode/fast",
		"stream": true,
		"messages": []map[string]any{
			{"role": "system", "content": "SYS2"},
			{"role": "user", "content": "OLD_TURN_1"},
			{"role": "assistant", "content": "OLD_ANS_1"},
			{"role": "user", "content": "LATEST_TURN"},
		},
	})
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("expected 200 streaming, got %d: %s", resp.StatusCode, string(b))
	}

	var streamContent strings.Builder
	var streamThought strings.Builder
	var sawDone bool
	var sawUsage bool
	var sawCached bool
	scanner := bufio.NewScanner(resp.Body)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		payload := strings.TrimPrefix(line, "data: ")
		if payload == "[DONE]" {
			sawDone = true
			continue
		}
		var chunk ChatCompletionChunk
		if err := json.Unmarshal([]byte(payload), &chunk); err != nil {
			resp.Body.Close()
			t.Fatalf("invalid SSE JSON %q: %v", payload, err)
		}
		if chunk.Usage != nil && chunk.Usage.TotalTokens == 46 {
			sawUsage = true
			if chunk.Usage.PromptTokensDetails != nil && chunk.Usage.PromptTokensDetails.CachedTokens != nil && *chunk.Usage.PromptTokensDetails.CachedTokens == 7 {
				sawCached = true
			}
		}
		for _, ch := range chunk.Choices {
			if ch.Delta.Content != nil {
				streamContent.WriteString(*ch.Delta.Content)
			}
			if ch.Delta.ReasoningContent != nil {
				streamThought.WriteString(*ch.Delta.ReasoningContent)
			}
		}
	}
	resp.Body.Close()
	if !sawDone || !sawUsage || !sawCached {
		t.Fatalf("expected [DONE], usage, and cached_tokens in default stream (sawDone=%v, sawUsage=%v, sawCached=%v)", sawDone, sawUsage, sawCached)
	}
	if streamThought.String() != "step1;" {
		t.Fatalf("unexpected streamed thought: %q", streamThought.String())
	}
	if strings.Contains(streamContent.String(), "OLD_TURN_1") || !strings.Contains(streamContent.String(), "txt:LATEST_TURN") {
		t.Fatalf("expected only LATEST_TURN in streamed content, got %q", streamContent.String())
	}
	if !strings.Contains(streamContent.String(), "sess=acp-sess-1") || !strings.Contains(streamContent.String(), "model=fast") {
		t.Fatalf("expected reused session acp-sess-1 with updated model=fast, got %q", streamContent.String())
	}

	// 4b. Explicit stream_options.include_usage=false suppresses usage in streaming response.
	resp = doJSONReqWithHeaders(t, http.MethodPost, ts.URL+"/v1/chat/completions", "sk-secret", map[string]string{
		headerConversationID:             "conv-1",
		headerAssistantMessageID:         "msg-3",
		headerPreviousAssistantMessageID: "msg-2",
	}, map[string]any{
		"model":  "opencode/deepseek-4.1-flash",
		"stream": true,
		"stream_options": map[string]any{
			"include_usage": false,
		},
		"messages": []map[string]any{
			{"role": "user", "content": "TURN_3"},
		},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 streaming, got %d", resp.StatusCode)
	}
	scanner2 := bufio.NewScanner(resp.Body)
	for scanner2.Scan() {
		line := scanner2.Text()
		if !strings.HasPrefix(line, "data: ") || line == "data: [DONE]" {
			continue
		}
		var chunk ChatCompletionChunk
		if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &chunk); err == nil && chunk.Usage != nil {
			resp.Body.Close()
			t.Fatalf("expected no usage when include_usage=false, got %+v", chunk.Usage)
		}
	}
	resp.Body.Close()

	// 5. Cross-agent switch on existing conv-1 -> 400
	resp = doJSONReqWithHeaders(t, http.MethodPost, ts.URL+"/v1/chat/completions", "sk-secret", map[string]string{
		headerConversationID:             "conv-1",
		headerAssistantMessageID:         "msg-4",
		headerPreviousAssistantMessageID: "msg-3",
	}, map[string]any{
		"model":    "other/m",
		"messages": []map[string]any{{"role": "user", "content": "switch agent"}},
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for cross-agent switch, got %d", resp.StatusCode)
	}
}

func TestAssistantMessageChainValidationAndProviderSwitch(t *testing.T) {
	ts, _, st := setupTestServer(t)

	// 1. CORS preflight advertises the new message ID headers.
	optReq, err := http.NewRequest(http.MethodOptions, ts.URL+"/v1/chat/completions", nil)
	if err != nil {
		t.Fatal(err)
	}
	optResp, err := http.DefaultClient.Do(optReq)
	if err != nil {
		t.Fatal(err)
	}
	optResp.Body.Close()
	allowHeaders := optResp.Header.Get("Access-Control-Allow-Headers")
	if !strings.Contains(allowHeaders, headerAssistantMessageID) || !strings.Contains(allowHeaders, headerPreviousAssistantMessageID) {
		t.Fatalf("expected CORS Allow-Headers to include message ID headers, got %q", allowHeaders)
	}

	const switchModelErrHint = "不能在对话中途切换到该模型，请选择其他模型。"

	// 2. First turn with unexpected X-Previous-Assistant-Message-Id -> 400 (without switch-model hint).
	resp := doJSONReqWithHeaders(t, http.MethodPost, ts.URL+"/v1/chat/completions", "sk-secret", map[string]string{
		headerConversationID:             "conv-chain",
		headerAssistantMessageID:         "msg-1",
		headerPreviousAssistantMessageID: "msg-from-other-provider",
	}, map[string]any{
		"model":    "opencode/deepseek-4.1-flash",
		"messages": []map[string]any{{"role": "user", "content": "turn1"}},
	})
	var errResp2 ErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errResp2)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || strings.Contains(errResp2.Error.Message, "不能在对话中途切换到该模型") {
		t.Fatalf("expected 400 without switch hint on new conversation, got status=%d err=%+v", resp.StatusCode, errResp2)
	}

	// 3. Failed non-stream Turn 1 does not save X-Assistant-Message-Id; retry succeeds.
	resp = doJSONReqWithHeaders(t, http.MethodPost, ts.URL+"/v1/chat/completions", "sk-secret", map[string]string{
		headerConversationID:     "conv-chain",
		headerAssistantMessageID: "msg-fail-1",
	}, map[string]any{
		"model":    "opencode/deepseek-4.1-flash",
		"messages": []map[string]any{{"role": "user", "content": "FAIL_PROMPT"}},
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 on failed prompt, got %d", resp.StatusCode)
	}
	rec, err := st.GetSession(context.Background(), "conv-chain")
	if err != nil {
		t.Fatalf("expected session row to exist after session/new, got %v", err)
	}
	if rec.LastAssistantMessageID != "" {
		t.Fatalf("expected empty LastAssistantMessageID after failed turn 1, got %q", rec.LastAssistantMessageID)
	}

	// Retry Turn 1 succeeds and saves msg-1.
	resp = doJSONReqWithHeaders(t, http.MethodPost, ts.URL+"/v1/chat/completions", "sk-secret", map[string]string{
		headerConversationID:     "conv-chain",
		headerAssistantMessageID: "msg-1",
	}, map[string]any{
		"model":    "opencode/deepseek-4.1-flash",
		"messages": []map[string]any{{"role": "user", "content": "turn1-ok"}},
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on Turn 1 retry, got %d", resp.StatusCode)
	}
	rec, err = st.GetSession(context.Background(), "conv-chain")
	if err != nil || rec.LastAssistantMessageID != "msg-1" {
		t.Fatalf("expected saved msg-1, got rec=%+v err=%v", rec, err)
	}

	// 4. Failed streaming Turn 2 must NOT overwrite msg-1.
	resp = doJSONReqWithHeaders(t, http.MethodPost, ts.URL+"/v1/chat/completions", "sk-secret", map[string]string{
		headerConversationID:             "conv-chain",
		headerAssistantMessageID:         "msg-fail-2",
		headerPreviousAssistantMessageID: "msg-1",
	}, map[string]any{
		"model":  "opencode/deepseek-4.1-flash",
		"stream": true,
		"messages": []map[string]any{
			{"role": "user", "content": "turn1-ok"},
			{"role": "assistant", "content": "ans1"},
			{"role": "user", "content": "FAIL_PROMPT"},
		},
	})
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		t.Fatalf("expected 200 SSE start for mid-stream prompt failure, got %d", resp.StatusCode)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	rec, err = st.GetSession(context.Background(), "conv-chain")
	if err != nil || rec.LastAssistantMessageID != "msg-1" {
		t.Fatalf("expected msg-1 preserved after stream error, got rec=%+v err=%v", rec, err)
	}

	// 5. Missing X-Previous-Assistant-Message-Id on Turn 2 -> 400.
	resp = doJSONReqWithHeaders(t, http.MethodPost, ts.URL+"/v1/chat/completions", "sk-secret", map[string]string{
		headerConversationID:     "conv-chain",
		headerAssistantMessageID: "msg-2",
	}, map[string]any{
		"model": "opencode/deepseek-4.1-flash",
		"messages": []map[string]any{
			{"role": "user", "content": "turn1-ok"},
			{"role": "assistant", "content": "ans1"},
			{"role": "user", "content": "turn2"},
		},
	})
	var errResp5 ErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errResp5)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || strings.Contains(errResp5.Error.Message, "不能在对话中途切换到该模型") {
		t.Fatalf("expected 400 without switch hint when X-Previous-Assistant-Message-Id missing on Turn 2, got status=%d err=%+v", resp.StatusCode, errResp5)
	}

	// 6. Switched to another provider mid-conversation and switched back -> 400.
	resp = doJSONReqWithHeaders(t, http.MethodPost, ts.URL+"/v1/chat/completions", "sk-secret", map[string]string{
		headerConversationID:             "conv-chain",
		headerAssistantMessageID:         "msg-3",
		headerPreviousAssistantMessageID: "msg-other-provider",
	}, map[string]any{
		"model": "opencode/deepseek-4.1-flash",
		"messages": []map[string]any{
			{"role": "user", "content": "turn1-ok"},
			{"role": "assistant", "content": "ans1"},
			{"role": "user", "content": "turn2-other"},
			{"role": "assistant", "content": "ans2-other"},
			{"role": "user", "content": "turn3-back"},
		},
	})
	var errResp ErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errResp)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || errResp.Error.Code != "previous_assistant_message_mismatch" || errResp.Error.Message != switchModelErrHint {
		t.Fatalf("expected 400 previous_assistant_message_mismatch with exact hint %q, got status=%d err=%+v", switchModelErrHint, resp.StatusCode, errResp)
	}

	// 7. Valid streaming Turn 2 saves msg-2 BEFORE [DONE], enabling immediate non-streaming Turn 3 with prev=msg-2.
	resp = doJSONReqWithHeaders(t, http.MethodPost, ts.URL+"/v1/chat/completions", "sk-secret", map[string]string{
		headerConversationID:             "conv-chain",
		headerAssistantMessageID:         "msg-2",
		headerPreviousAssistantMessageID: "msg-1",
	}, map[string]any{
		"model":  "opencode/fast",
		"stream": true,
		"messages": []map[string]any{
			{"role": "user", "content": "turn1-ok"},
			{"role": "assistant", "content": "ans1"},
			{"role": "user", "content": "turn2-ok"},
		},
	})
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		t.Fatalf("expected 200 streaming Turn 2, got %d", resp.StatusCode)
	}
	scanner := bufio.NewScanner(resp.Body)
	for scanner.Scan() {
		if scanner.Text() == "data: [DONE]" {
			recNow, err := st.GetSession(context.Background(), "conv-chain")
			if err != nil || recNow.LastAssistantMessageID != "msg-2" {
				resp.Body.Close()
				t.Fatalf("expected msg-2 persisted before [DONE], got rec=%+v err=%v", recNow, err)
			}
		}
	}
	resp.Body.Close()

	// Turn 3 with valid prev=msg-2 succeeds and updates to msg-3.
	resp = doJSONReqWithHeaders(t, http.MethodPost, ts.URL+"/v1/chat/completions", "sk-secret", map[string]string{
		headerConversationID:             "conv-chain",
		headerAssistantMessageID:         "msg-3",
		headerPreviousAssistantMessageID: "msg-2",
	}, map[string]any{
		"model": "opencode/fast",
		"messages": []map[string]any{
			{"role": "user", "content": "turn1-ok"},
			{"role": "assistant", "content": "ans1"},
			{"role": "user", "content": "turn2-ok"},
			{"role": "assistant", "content": "ans2"},
			{"role": "user", "content": "turn3-ok"},
		},
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 Turn 3, got %d", resp.StatusCode)
	}

	// Reusing stale prev=msg-2 after msg-3 -> 400.
	resp = doJSONReqWithHeaders(t, http.MethodPost, ts.URL+"/v1/chat/completions", "sk-secret", map[string]string{
		headerConversationID:             "conv-chain",
		headerAssistantMessageID:         "msg-4",
		headerPreviousAssistantMessageID: "msg-2",
	}, map[string]any{
		"model":    "opencode/fast",
		"messages": []map[string]any{{"role": "user", "content": "stale"}},
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for stale previous assistant message ID, got %d", resp.StatusCode)
	}
}

func TestPassthroughV2RoutingAndIsolation(t *testing.T) {
	t.Setenv("GO_WANT_HELPER_AGENT", "1")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	dataDir := t.TempDir()
	cfg := &config.Config{
		Listen:       "127.0.0.1:0",
		DataDir:      dataDir,
		APIKeys:      []string{"sk-secret"},
		QueueSize:    5,
		QueueTimeout: config.Duration{Duration: 3 * time.Minute, Set: true},
		Agents: []config.AgentConfig{
			{
				Name:             "chat_ag",
				Command:          exe,
				Args:             []string{"-test.run=^$"},
				Cwd:              t.TempDir(),
				RequestDelay:     config.DelayRange{Min: 0, Max: 0, Set: true},
				PermissionPolicy: "allow",
				Models:           []config.ModelConfig{{Name: "conv-model"}},
			},
			{
				Name:             "pt_ag",
				Command:          exe,
				Args:             []string{"-test.run=^$"},
				Cwd:              t.TempDir(),
				RequestDelay:     config.DelayRange{Min: 0, Max: 0, Set: true},
				PermissionPolicy: "allow",
				ChatMode:         config.FlexBool{Val: false, Set: true},
				Models:           []config.ModelConfig{{Name: "real-pt-model"}},
			},
		},
	}

	st, err := store.Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	dbg := debuglog.NewWithWriter(false, &bytes.Buffer{})
	mgr, err := acpagent.NewManager(context.Background(), cfg, st, dbg)
	if err != nil {
		_ = st.Close()
		t.Fatal(err)
	}
	srv := NewServer(cfg, st, mgr, dbg)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() {
		ts.Close()
		_ = mgr.Close()
		_ = st.Close()
	})

	// 1. /v1/models omits chat_mode=false agents.
	resp := doJSONReqWithHeaders(t, http.MethodGet, ts.URL+"/v1/models", "sk-secret", nil, nil)
	var modelsResp ModelsResponse
	if err := json.NewDecoder(resp.Body).Decode(&modelsResp); err != nil {
		resp.Body.Close()
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(modelsResp.Data) != 1 || modelsResp.Data[0].ID != "chat_ag/conv-model" {
		t.Fatalf("expected only chat_ag/conv-model in /v1/models, got %+v", modelsResp.Data)
	}

	// 2. /v1/chat/completions rejects chat_mode=false model with 400.
	resp = doJSONReqWithHeaders(t, http.MethodPost, ts.URL+"/v1/chat/completions", "sk-secret", map[string]string{
		headerConversationID:     "conv-1",
		headerAssistantMessageID: "msg-1",
	}, map[string]any{
		"model":    "pt_ag/real-pt-model",
		"messages": []map[string]any{{"role": "user", "content": "hi"}},
	})
	bodyBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(bodyBytes), "/v2/chat/completions") {
		t.Fatalf("expected 400 directing to /v2/chat/completions, got %d: %s", resp.StatusCode, bodyBytes)
	}

	// 3. /v2/chat/completions rejects chat_mode=true model (both prefixed and bare name) with 400.
	for _, model := range []string{"chat_ag/conv-model", "conv-model"} {
		resp = doJSONReqWithHeaders(t, http.MethodPost, ts.URL+"/v2/chat/completions", "sk-secret", nil, map[string]any{
			"model":    model,
			"messages": []map[string]any{{"role": "user", "content": "hi"}},
		})
		bodyBytes, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(bodyBytes), "/v1/chat/completions") {
			t.Fatalf("model=%s: expected 400 directing to /v1/chat/completions, got %d: %s", model, resp.StatusCode, bodyBytes)
		}
	}

	// 4. /v2/chat/completions rejects unknown model with 404.
	resp = doJSONReqWithHeaders(t, http.MethodPost, ts.URL+"/v2/chat/completions", "sk-secret", nil, map[string]any{
		"model":    "nonexistent",
		"messages": []map[string]any{{"role": "user", "content": "hi"}},
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown model on /v2, got %d", resp.StatusCode)
	}

	// 5. /v2/chat/completions enforces api_keys auth.
	resp = doJSONReqWithHeaders(t, http.MethodPost, ts.URL+"/v2/chat/completions", "wrong-key", nil, map[string]any{
		"model": "real-pt-model",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on /v2 with invalid key, got %d", resp.StatusCode)
	}

	// 6. /v2/chat/completions routes by exact models[].name without requiring X-Conversation-Id headers.
	resp = doJSONReqWithHeaders(t, http.MethodPost, ts.URL+"/v2/chat/completions", "sk-secret", nil, map[string]any{
		"model":    "real-pt-model",
		"messages": []map[string]any{{"role": "user", "content": "hello"}},
	})
	bodyBytes, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(bodyBytes), "passthrough_not_intercepted") {
		t.Fatalf("expected 502 passthrough_not_intercepted from fake helper agent, got %d: %s", resp.StatusCode, bodyBytes)
	}
}
