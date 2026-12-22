package mitm

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Passthrough coordinates a single /v2/chat/completions request hijack inside the MITM proxy.
type Passthrough struct {
	ClientCtx    context.Context
	ClientBody   []byte
	ClientWriter http.ResponseWriter

	claimed     atomic.Bool
	wroteHeader atomic.Bool
	mu          sync.Mutex
	err         error
}

// NewPassthrough creates a one-shot passthrough descriptor for an incoming client request.
func NewPassthrough(clientCtx context.Context, clientBody []byte, clientWriter http.ResponseWriter) *Passthrough {
	return &Passthrough{
		ClientCtx:    clientCtx,
		ClientBody:   clientBody,
		ClientWriter: clientWriter,
	}
}

// TryClaim atomically claims this passthrough so only the first matching outbound POST is hijacked.
func (pt *Passthrough) TryClaim() bool {
	return pt.claimed.CompareAndSwap(false, true)
}

// Handled reports whether a matching outbound request was intercepted for this passthrough.
func (pt *Passthrough) Handled() bool {
	return pt.claimed.Load()
}

// WroteHeader reports whether the HTTP status header has already been written to ClientWriter.
func (pt *Passthrough) WroteHeader() bool {
	return pt.wroteHeader.Load()
}

// Err returns the first error encountered during upstream forwarding or client streaming, if any.
func (pt *Passthrough) Err() error {
	pt.mu.Lock()
	defer pt.mu.Unlock()
	return pt.err
}

func (pt *Passthrough) setError(err error) {
	if err == nil {
		return
	}
	pt.mu.Lock()
	if pt.err == nil {
		pt.err = err
	}
	pt.mu.Unlock()
}

func (pt *Passthrough) markWroteHeader() {
	pt.wroteHeader.Store(true)
}

type agentRequestInfo struct {
	wantsStream bool
	model       string
	isAuxiliary bool
}

type agentReqMessage struct {
	Role    string          `json:"role"`
	Content json.RawMessage `json:"content"`
}

func (m agentReqMessage) contentText() string {
	if len(m.Content) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(m.Content, &s); err == nil {
		return s
	}
	var parts []struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal(m.Content, &parts); err == nil {
		var b strings.Builder
		for _, p := range parts {
			b.WriteString(p.Text)
		}
		return b.String()
	}
	return ""
}

func readAndDrainBody(body io.ReadCloser, maxBytes int) []byte {
	if body == nil || body == http.NoBody {
		return nil
	}
	raw, _ := io.ReadAll(io.LimitReader(body, int64(maxBytes)))
	_, _ = io.Copy(io.Discard, body)
	return raw
}

func isSingleGzipEncoding(contentEncoding string) bool {
	encs := parseContentEncodings(contentEncoding)
	return len(encs) == 1 && (encs[0] == "gzip" || encs[0] == "x-gzip")
}

func compressGzip(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(data); err != nil {
		_ = gw.Close()
		return nil, fmt.Errorf("gzip write: %w", err)
	}
	if err := gw.Close(); err != nil {
		return nil, fmt.Errorf("gzip close: %w", err)
	}
	return buf.Bytes(), nil
}

func inspectAgentRequest(raw []byte, contentEncoding string, maxBytes int) agentRequestInfo {
	info := agentRequestInfo{wantsStream: true}
	if len(raw) == 0 {
		return info
	}
	data := raw
	encs := parseContentEncodings(contentEncoding)
	for i := len(encs) - 1; i >= 0; i-- {
		var (
			r   io.ReadCloser
			err error
		)
		switch encs[i] {
		case "gzip", "x-gzip":
			r, err = gzip.NewReader(bytes.NewReader(data))
		case "deflate":
			r, err = zlib.NewReader(bytes.NewReader(data))
		default:
			return info
		}
		if err != nil {
			return info
		}
		decoded, readErr := io.ReadAll(io.LimitReader(r, int64(maxBytes)+1))
		_ = r.Close()
		if readErr != nil || len(decoded) > maxBytes {
			return info
		}
		data = decoded
	}

	var meta struct {
		Stream   *bool             `json:"stream"`
		Model    string            `json:"model"`
		Tools    []json.RawMessage `json:"tools"`
		Messages []agentReqMessage `json:"messages"`
	}
	if err := json.Unmarshal(data, &meta); err != nil {
		return info
	}
	if meta.Stream != nil {
		info.wantsStream = *meta.Stream
	}
	info.model = meta.Model
	info.isAuxiliary = isAuxiliaryAgentRequest(meta.Messages, meta.Tools)
	return info
}

// isAuxiliaryAgentRequest detects non-primary background calls (such as title generation)
// so they do not consume the active /v2/chat/completions passthrough slot.
func isAuxiliaryAgentRequest(messages []agentReqMessage, tools []json.RawMessage) bool {
	if len(tools) > 0 || len(messages) == 0 {
		return false
	}
	for _, msg := range messages {
		if !strings.EqualFold(msg.Role, "system") {
			continue
		}
		lower := strings.ToLower(msg.contentText())
		if strings.Contains(lower, "title generator") ||
			strings.Contains(lower, "generate a title") ||
			strings.Contains(lower, "short title") ||
			strings.Contains(lower, "concise title") ||
			strings.Contains(lower, "output only the title") {
			return true
		}
	}
	return false
}

func writeSyntheticAgentStop(w http.ResponseWriter, stream bool, model string) {
	if model == "" {
		model = "passthrough"
	}
	created := time.Now().Unix()

	if !stream {
		resp := map[string]any{
			"id":      "chatcmpl-passthrough",
			"object":  "chat.completion",
			"created": created,
			"model":   model,
			"choices": []map[string]any{
				{
					"index": 0,
					"message": map[string]any{
						"role":    "assistant",
						"content": "ok",
					},
					"finish_reason": "stop",
				},
			},
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(resp)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	flusher, _ := w.(http.Flusher)
	first := map[string]any{
		"id":      "chatcmpl-passthrough",
		"object":  "chat.completion.chunk",
		"created": created,
		"model":   model,
		"choices": []map[string]any{
			{
				"index": 0,
				"delta": map[string]any{
					"role":    "assistant",
					"content": "ok",
				},
				"finish_reason": nil,
			},
		},
	}
	final := map[string]any{
		"id":      "chatcmpl-passthrough",
		"object":  "chat.completion.chunk",
		"created": created,
		"model":   model,
		"choices": []map[string]any{
			{
				"index":         0,
				"delta":         map[string]any{},
				"finish_reason": "stop",
			},
		},
	}
	for _, chunk := range []any{first, final} {
		raw, err := json.Marshal(chunk)
		if err != nil {
			continue
		}
		_, _ = fmt.Fprintf(w, "data: %s\n\n", raw)
	}
	_, _ = io.WriteString(w, "data: [DONE]\n\n")
	if flusher != nil {
		flusher.Flush()
	}
}
