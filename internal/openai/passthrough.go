package openai

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"acpchat/internal/acpagent"
	"acpchat/internal/mitm"
)

func (s *Server) handlePassthroughChatCompletions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeOpenAIError(w, http.StatusMethodNotAllowed, "method not allowed", "invalid_request_error", "method_not_allowed")
		return
	}

	bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBodyBytes+1))
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "failed to read request body", "invalid_request_error", "invalid_body")
		return
	}
	if len(bodyBytes) > maxRequestBodyBytes {
		writeOpenAIError(w, http.StatusRequestEntityTooLarge, "request body too large", "invalid_request_error", "body_too_large")
		return
	}

	var meta struct {
		Model string `json:"model"`
	}
	if err := json.Unmarshal(bodyBytes, &meta); err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid JSON request body: "+err.Error(), "invalid_request_error", "invalid_json")
		return
	}
	if meta.Model == "" {
		writeOpenAIError(w, http.StatusBadRequest, "missing required field model", "invalid_request_error", "missing_model")
		return
	}

	agCfg, modelCfg, ok := s.cfg.ResolvePassthroughModel(meta.Model)
	if !ok {
		if s.isChatModeModel(meta.Model) {
			writeOpenAIError(
				w,
				http.StatusBadRequest,
				fmt.Sprintf("model %q has chat_mode=true; use /v1/chat/completions", meta.Model),
				"invalid_request_error",
				"chat_mode_enabled",
			)
			return
		}
		writeOpenAIError(w, http.StatusNotFound, fmt.Sprintf("model %q not found", meta.Model), "invalid_request_error", "model_not_found")
		return
	}

	worker, ok := s.manager.Worker(agCfg.Name)
	if !ok {
		writeOpenAIError(w, http.StatusInternalServerError, fmt.Sprintf("agent worker %q unavailable", agCfg.Name), "server_error", "agent_unavailable")
		return
	}

	pt := mitm.NewPassthrough(r.Context(), bodyBytes, w)
	_, err = worker.EnqueueAndRun(r.Context(), acpagent.RunRequest{
		Model:       *modelCfg,
		Passthrough: pt,
	})
	if err != nil && !pt.WroteHeader() {
		status, errType, errCode := classifyAgentError(err)
		writeOpenAIError(w, status, err.Error(), errType, errCode)
	}
}

func (s *Server) isChatModeModel(model string) bool {
	if ag, _, ok := s.cfg.ResolveModel(model); ok && ag.ChatModeEnabled() {
		return true
	}
	for _, ag := range s.cfg.Agents {
		if !ag.ChatModeEnabled() {
			continue
		}
		for _, m := range ag.Models {
			if m.Name == model {
				return true
			}
		}
	}
	return false
}
