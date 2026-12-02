package openai

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	acp "github.com/coder/acp-go-sdk"

	"acpchat/internal/acpagent"
	"acpchat/internal/config"
	"acpchat/internal/debuglog"
	"acpchat/internal/store"
)

const (
	maxRequestBodyBytes = 64 << 20 // 64 MiB

	headerConversationID             = "X-Conversation-Id"
	headerAssistantMessageID         = "X-Assistant-Message-Id"
	headerPreviousAssistantMessageID = "X-Previous-Assistant-Message-Id"
)

// Server provides OpenAI-compatible HTTP endpoints backed by ACP agent workers.
type Server struct {
	cfg        *config.Config
	store      *store.Store
	manager    *acpagent.Manager
	debug      *debuglog.Logger
	httpClient *http.Client
	createdAt  int64
	reqCounter atomic.Uint64
}

// NewServer constructs an HTTP handler implementing /v1/models and /v1/chat/completions.
func NewServer(cfg *config.Config, st *store.Store, manager *acpagent.Manager, dbg *debuglog.Logger) *Server {
	return &Server{
		cfg:        cfg,
		store:      st,
		manager:    manager,
		debug:      dbg,
		httpClient: &http.Client{Timeout: remoteFetchTimeout},
		createdAt:  time.Now().Unix(),
	}
}

// Handler returns the configured http.Handler with CORS and routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealthz)
	mux.HandleFunc("/v1/models", s.withAuth(s.handleModels))
	mux.HandleFunc("/v1/chat/completions", s.withAuth(s.handleChatCompletions))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Conversation-Id, X-Assistant-Message-Id, X-Previous-Assistant-Message-Id")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if len(s.cfg.APIKeys) > 0 {
			token, ok := parseBearerToken(r.Header.Get("Authorization"))
			if !ok || !s.validAPIKey(token) {
				writeOpenAIError(w, http.StatusUnauthorized, "Invalid API key", "authentication_error", "invalid_api_key")
				return
			}
		}
		next(w, r)
	}
}

func parseBearerToken(header string) (string, bool) {
	header = strings.TrimSpace(header)
	if len(header) < len("Bearer ") {
		return "", false
	}
	if !strings.EqualFold(header[:len("Bearer ")], "Bearer ") {
		return "", false
	}
	tok := strings.TrimSpace(header[len("Bearer "):])
	return tok, tok != ""
}

func (s *Server) validAPIKey(token string) bool {
	for _, k := range s.cfg.APIKeys {
		if subtle.ConstantTimeCompare([]byte(token), []byte(k)) == 1 {
			return true
		}
	}
	return false
}

func (s *Server) handleModels(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeOpenAIError(w, http.StatusMethodNotAllowed, "method not allowed", "invalid_request_error", "method_not_allowed")
		return
	}
	entries := make([]ModelEntry, 0)
	for _, ag := range s.cfg.Agents {
		for _, m := range ag.Models {
			entries = append(entries, ModelEntry{
				ID:      ag.Name + "/" + m.Name,
				Object:  "model",
				Created: s.createdAt,
				OwnedBy: ag.Name,
			})
		}
	}
	writeJSON(w, http.StatusOK, ModelsResponse{
		Object: "list",
		Data:   entries,
	})
}

func (s *Server) handleChatCompletions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeOpenAIError(w, http.StatusMethodNotAllowed, "method not allowed", "invalid_request_error", "method_not_allowed")
		return
	}

	reqSeq := s.reqCounter.Add(1)
	reqID := fmt.Sprintf("chatcmpl-%d-%d", time.Now().UnixNano(), reqSeq)
	convID := strings.TrimSpace(r.Header.Get(headerConversationID))
	assistantMsgID := strings.TrimSpace(r.Header.Get(headerAssistantMessageID))
	prevAssistantMsgID := strings.TrimSpace(r.Header.Get(headerPreviousAssistantMessageID))

	bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBodyBytes+1))
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "failed to read request body", "invalid_request_error", "invalid_body")
		return
	}
	if len(bodyBytes) > maxRequestBodyBytes {
		writeOpenAIError(w, http.StatusRequestEntityTooLarge, "request body too large", "invalid_request_error", "body_too_large")
		return
	}

	var req ChatCompletionRequest
	if err := json.Unmarshal(bodyBytes, &req); err != nil {
		s.emitDebugError(reqID, convID, "", bodyBytes, nil, nil, http.StatusBadRequest, "invalid JSON request body: "+err.Error())
		writeOpenAIError(w, http.StatusBadRequest, "invalid JSON request body: "+err.Error(), "invalid_request_error", "invalid_json")
		return
	}

	var userReqDebug any = json.RawMessage(bodyBytes)
	if !json.Valid(bodyBytes) {
		userReqDebug = string(bodyBytes)
	}
	debugUserEnvelope := map[string]any{
		"headers": map[string]string{
			headerConversationID:             convID,
			headerAssistantMessageID:         assistantMsgID,
			headerPreviousAssistantMessageID: prevAssistantMsgID,
		},
		"body": userReqDebug,
	}

	respondErr := func(status int, msg, errType, errCode string, res *acpagent.RunResult) {
		errPayload := ErrorResponse{Error: ErrorDetail{Message: msg, Type: errType, Code: errCode}}
		var sentAgent, agentResp any
		if res != nil {
			sentAgent = buildSentAgentDebug(res)
			agentResp = buildAgentRespDebug(res, errors.New(msg))
		}
		s.debug.PrintTrace(debuglog.Trace{
			RequestID:      reqID,
			ConversationID: convID,
			Model:          req.Model,
			UserRequest:    debugUserEnvelope,
			SentToAgent:    sentAgent,
			AgentResponse:  agentResp,
			ReturnedToUser: map[string]any{"status": status, "body": errPayload},
		})
		writeJSON(w, status, errPayload)
	}

	if convID == "" {
		respondErr(http.StatusBadRequest, "missing required header X-Conversation-Id", "invalid_request_error", "missing_conversation_id", nil)
		return
	}
	if assistantMsgID == "" {
		respondErr(http.StatusBadRequest, "missing required header X-Assistant-Message-Id", "invalid_request_error", "missing_assistant_message_id", nil)
		return
	}

	agCfg, modelCfg, ok := s.cfg.ResolveModel(req.Model)
	if !ok {
		respondErr(http.StatusNotFound, fmt.Sprintf("model %q not found", req.Model), "invalid_request_error", "model_not_found", nil)
		return
	}

	worker, ok := s.manager.Worker(agCfg.Name)
	if !ok {
		respondErr(http.StatusInternalServerError, fmt.Sprintf("agent worker %q unavailable", agCfg.Name), "server_error", "agent_unavailable", nil)
		return
	}

	blocks, isMultiTurn, err := extractPrompt(r.Context(), s.httpClient, req.Messages)
	if err != nil {
		respondErr(http.StatusBadRequest, err.Error(), "invalid_request_error", "invalid_messages", nil)
		return
	}

	// Pre-validate session rules before entering the agent's queue or cooldown.
	existingRec, err := s.store.GetSession(r.Context(), convID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		respondErr(http.StatusInternalServerError, "failed to look up conversation session", "server_error", "store_error", nil)
		return
	}
	if errors.Is(err, store.ErrNotFound) {
		if isMultiTurn {
			respondErr(http.StatusBadRequest, "conversation session does not exist for multi-turn request", "invalid_request_error", "session_not_found", nil)
			return
		}
		if prevAssistantMsgID != "" {
			respondErr(http.StatusBadRequest, fmt.Sprintf("unexpected %s for new conversation %q", headerPreviousAssistantMessageID, convID), "invalid_request_error", "previous_assistant_message_mismatch", nil)
			return
		}
	} else {
		if existingRec.AgentName != agCfg.Name {
			respondErr(http.StatusBadRequest, fmt.Sprintf("conversation %q belongs to agent %q, cannot route to %q", convID, existingRec.AgentName, agCfg.Name), "invalid_request_error", "agent_mismatch", nil)
			return
		}
		if existingRec.LastAssistantMessageID == "" {
			if isMultiTurn {
				respondErr(http.StatusBadRequest, fmt.Sprintf("conversation %q has no recorded previous assistant message from this server", convID), "invalid_request_error", "previous_assistant_message_mismatch", nil)
				return
			}
			if prevAssistantMsgID != "" {
				respondErr(http.StatusBadRequest, fmt.Sprintf("unexpected %s when no previous assistant reply is recorded for conversation %q", headerPreviousAssistantMessageID, convID), "invalid_request_error", "previous_assistant_message_mismatch", nil)
				return
			}
		} else {
			if prevAssistantMsgID == "" {
				respondErr(http.StatusBadRequest, fmt.Sprintf("missing required header %s for continuing conversation %q", headerPreviousAssistantMessageID, convID), "invalid_request_error", "missing_previous_assistant_message_id", nil)
				return
			}
			if prevAssistantMsgID != existingRec.LastAssistantMessageID {
				respondErr(http.StatusBadRequest, "X-Previous-Assistant-Message-Id does not match the last assistant message recorded by this server", "invalid_request_error", "previous_assistant_message_mismatch", nil)
				return
			}
		}
	}

	if !req.Stream {
		res, err := worker.EnqueueAndRun(r.Context(), acpagent.RunRequest{
			ConversationID:             convID,
			Model:                      *modelCfg,
			IsMultiTurn:                isMultiTurn,
			ValidatePreviousAssistant:  true,
			PreviousAssistantMessageID: prevAssistantMsgID,
			PromptBlocks:               blocks,
		})
		if err != nil {
			status, errType, errCode := classifyAgentError(err)
			respondErr(status, err.Error(), errType, errCode, res)
			return
		}
		if err := s.store.UpdateLastAssistantMessageID(r.Context(), convID, assistantMsgID); err != nil {
			respondErr(http.StatusInternalServerError, "failed to persist assistant message id", "server_error", "store_error", res)
			return
		}

		respPayload := ChatCompletionResponse{
			ID:      reqID,
			Object:  "chat.completion",
			Created: time.Now().Unix(),
			Model:   req.Model,
			Choices: []Choice{
				{
					Index: 0,
					Message: ResponseMessage{
						Role:             "assistant",
						Content:          res.Content,
						ReasoningContent: res.ReasoningContent,
					},
					FinishReason: mapStopReason(res.StopReason),
				},
			},
			Usage: mapUsage(res.Usage),
		}

		s.debug.PrintTrace(debuglog.Trace{
			RequestID:      reqID,
			ConversationID: convID,
			Model:          req.Model,
			UserRequest:    debugUserEnvelope,
			SentToAgent:    buildSentAgentDebug(res),
			AgentResponse:  buildAgentRespDebug(res, nil),
			ReturnedToUser: map[string]any{"status": http.StatusOK, "body": respPayload},
		})
		writeJSON(w, http.StatusOK, respPayload)
		return
	}

	s.handleStreaming(w, r, reqID, convID, assistantMsgID, prevAssistantMsgID, req, debugUserEnvelope, worker, *modelCfg, isMultiTurn, blocks)
}

func (s *Server) handleStreaming(
	w http.ResponseWriter,
	r *http.Request,
	reqID string,
	convID string,
	assistantMsgID string,
	prevAssistantMsgID string,
	req ChatCompletionRequest,
	debugUserEnvelope any,
	worker *acpagent.AgentWorker,
	modelCfg config.ModelConfig,
	isMultiTurn bool,
	blocks []acp.ContentBlock,
) {
	type runOutcome struct {
		res *acpagent.RunResult
		err error
	}

	startedCh := make(chan struct{})
	chunkCh := make(chan acpagent.StreamChunk, 256)
	outcomeCh := make(chan runOutcome, 1)

	var startedOnce atomic.Bool
	go func() {
		res, err := worker.EnqueueAndRun(r.Context(), acpagent.RunRequest{
			ConversationID:             convID,
			Model:                      modelCfg,
			IsMultiTurn:                isMultiTurn,
			ValidatePreviousAssistant:  true,
			PreviousAssistantMessageID: prevAssistantMsgID,
			PromptBlocks:               blocks,
			OnStart: func() {
				if startedOnce.CompareAndSwap(false, true) {
					close(startedCh)
				}
			},
			OnChunk: func(c acpagent.StreamChunk) {
				select {
				case chunkCh <- c:
				case <-r.Context().Done():
				}
			},
		})
		close(chunkCh)
		outcomeCh <- runOutcome{res: res, err: err}
	}()

	// Wait until Prompt starts (so pre-prompt queue/session errors still return proper HTTP status codes).
	select {
	case <-startedCh:
	case out := <-outcomeCh:
		status, errType, errCode := classifyAgentError(out.err)
		errPayload := ErrorResponse{Error: ErrorDetail{Message: out.err.Error(), Type: errType, Code: errCode}}
		s.debug.PrintTrace(debuglog.Trace{
			RequestID:      reqID,
			ConversationID: convID,
			Model:          req.Model,
			UserRequest:    debugUserEnvelope,
			SentToAgent:    buildSentAgentDebug(out.res),
			AgentResponse:  buildAgentRespDebug(out.res, out.err),
			ReturnedToUser: map[string]any{"status": status, "body": errPayload},
		})
		writeJSON(w, status, errPayload)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	flusher, _ := w.(http.Flusher)
	created := time.Now().Unix()
	var emittedChunks []any

	sendSSE := func(payload any) {
		raw, err := json.Marshal(payload)
		if err != nil {
			return
		}
		emittedChunks = append(emittedChunks, payload)
		_, _ = fmt.Fprintf(w, "data: %s\n\n", raw)
		if flusher != nil {
			flusher.Flush()
		}
	}

	empty := ""
	sendSSE(ChatCompletionChunk{
		ID:      reqID,
		Object:  "chat.completion.chunk",
		Created: created,
		Model:   req.Model,
		Choices: []ChunkChoice{
			{
				Index: 0,
				Delta: ChunkDelta{Role: "assistant", Content: &empty},
			},
		},
	})

	for chunk := range chunkCh {
		txt := chunk.Text
		var delta ChunkDelta
		switch chunk.Type {
		case acpagent.ChunkThought:
			delta = ChunkDelta{ReasoningContent: &txt}
		default:
			delta = ChunkDelta{Content: &txt}
		}
		sendSSE(ChatCompletionChunk{
			ID:      reqID,
			Object:  "chat.completion.chunk",
			Created: created,
			Model:   req.Model,
			Choices: []ChunkChoice{
				{
					Index: 0,
					Delta: delta,
				},
			},
		})
	}

	out := <-outcomeCh
	if out.err != nil {
		if r.Context().Err() == nil {
			sendSSE(ErrorResponse{
				Error: ErrorDetail{
					Message: out.err.Error(),
					Type:    "server_error",
					Code:    "agent_error",
				},
			})
		}
	} else if r.Context().Err() == nil {
		if saveErr := s.store.UpdateLastAssistantMessageID(r.Context(), convID, assistantMsgID); saveErr != nil {
			out.err = saveErr
			sendSSE(ErrorResponse{
				Error: ErrorDetail{
					Message: "failed to persist assistant message id",
					Type:    "server_error",
					Code:    "store_error",
				},
			})
		} else {
			reason := mapStopReason(out.res.StopReason)
			finalChunk := ChatCompletionChunk{
				ID:      reqID,
				Object:  "chat.completion.chunk",
				Created: created,
				Model:   req.Model,
				Choices: []ChunkChoice{
					{
						Index:        0,
						Delta:        ChunkDelta{},
						FinishReason: &reason,
					},
				},
			}
			includeUsage := req.StreamOptions == nil || req.StreamOptions.IncludeUsage == nil || *req.StreamOptions.IncludeUsage
			if includeUsage && out.res.Usage != nil {
				finalChunk.Usage = mapUsage(out.res.Usage)
			}
			sendSSE(finalChunk)
		}
	}

	_, _ = io.WriteString(w, "data: [DONE]\n\n")
	if flusher != nil {
		flusher.Flush()
	}

	s.debug.PrintTrace(debuglog.Trace{
		RequestID:      reqID,
		ConversationID: convID,
		Model:          req.Model,
		UserRequest:    debugUserEnvelope,
		SentToAgent:    buildSentAgentDebug(out.res),
		AgentResponse:  buildAgentRespDebug(out.res, out.err),
		ReturnedToUser: map[string]any{"status": http.StatusOK, "stream": true, "chunks": emittedChunks},
	})
}

func (s *Server) emitDebugError(reqID, convID, model string, rawBody []byte, sentAgent, agentResp any, status int, msg string) {
	if !s.debug.Enabled() {
		return
	}
	s.debug.PrintTrace(debuglog.Trace{
		RequestID:      reqID,
		ConversationID: convID,
		Model:          model,
		UserRequest:    string(rawBody),
		SentToAgent:    sentAgent,
		AgentResponse:  agentResp,
		ReturnedToUser: map[string]any{"status": status, "error": msg},
	})
}

func buildSentAgentDebug(res *acpagent.RunResult) any {
	if res == nil {
		return nil
	}
	opts := make([]map[string]any, 0, len(res.AppliedOptions))
	for _, o := range res.AppliedOptions {
		opts = append(opts, map[string]any{o.Key: o.Value})
	}
	return map[string]any{
		"session_action":            res.SessionAction,
		"session_id":                res.SessionID,
		"applied_options":           opts,
		"skipped_unchanged_options": res.SkippedOptions,
		"prompt_request":            res.PromptRequest,
	}
}

func buildAgentRespDebug(res *acpagent.RunResult, err error) any {
	out := map[string]any{}
	if res != nil {
		out["notifications"] = res.RawNotifications
		out["prompt_response"] = res.PromptResponse
		out["collected_content"] = res.Content
		out["collected_reasoning_content"] = res.ReasoningContent
	}
	if err != nil {
		out["error"] = err.Error()
	}
	return out
}

func classifyAgentError(err error) (status int, errType string, errCode string) {
	switch {
	case errors.Is(err, acpagent.ErrQueueFull):
		return http.StatusTooManyRequests, "rate_limit_error", "queue_full"
	case errors.Is(err, acpagent.ErrQueueTimeout):
		return http.StatusGatewayTimeout, "timeout_error", "queue_timeout"
	case errors.Is(err, acpagent.ErrMultiTurnNoSess):
		return http.StatusBadRequest, "invalid_request_error", "session_not_found"
	case errors.Is(err, acpagent.ErrAgentMismatch):
		return http.StatusBadRequest, "invalid_request_error", "agent_mismatch"
	case errors.Is(err, acpagent.ErrPrevAssistantMissing):
		return http.StatusBadRequest, "invalid_request_error", "missing_previous_assistant_message_id"
	case errors.Is(err, acpagent.ErrPrevAssistantMismatch):
		return http.StatusBadRequest, "invalid_request_error", "previous_assistant_message_mismatch"
	case errors.Is(err, acpagent.ErrRestoreFailed):
		return http.StatusBadGateway, "server_error", "session_restore_failed"
	case errors.Is(err, acpagent.ErrAgentClosed), errors.Is(err, acpagent.ErrAgentDisconnected):
		return http.StatusServiceUnavailable, "server_error", "agent_unavailable"
	case errors.Is(err, context.Canceled):
		return 499, "invalid_request_error", "request_cancelled"
	default:
		return http.StatusBadGateway, "server_error", "agent_error"
	}
}

func mapStopReason(r acp.StopReason) string {
	switch r {
	case acp.StopReasonMaxTokens:
		return "length"
	case acp.StopReasonRefusal:
		return "content_filter"
	default:
		return "stop"
	}
}

func mapUsage(u *acp.Usage) *Usage {
	if u == nil {
		return nil
	}
	out := &Usage{
		PromptTokens:     u.InputTokens,
		CompletionTokens: u.OutputTokens,
		TotalTokens:      u.TotalTokens,
	}
	if u.CachedReadTokens != nil {
		v := *u.CachedReadTokens
		out.PromptTokensDetails = &PromptTokensDetails{
			CachedTokens: &v,
		}
	}
	if u.ThoughtTokens != nil {
		out.CompletionTokensDetails = &CompletionTokensDetails{
			ReasoningTokens: *u.ThoughtTokens,
		}
	}
	return out
}

func writeOpenAIError(w http.ResponseWriter, status int, msg, errType, code string) {
	writeJSON(w, status, ErrorResponse{
		Error: ErrorDetail{
			Message: msg,
			Type:    errType,
			Code:    code,
		},
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}
