package debuglog

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

// Logger prints formatted 4-part request/agent debug traces to an output writer.
type Logger struct {
	enabled bool
	mu      sync.Mutex
	out     io.Writer
}

// New creates a debug logger writing to os.Stdout when enabled.
func New(enabled bool) *Logger {
	return &Logger{
		enabled: enabled,
		out:     os.Stdout,
	}
}

// NewWithWriter creates a debug logger with a custom writer (useful in tests).
func NewWithWriter(enabled bool, w io.Writer) *Logger {
	return &Logger{
		enabled: enabled,
		out:     w,
	}
}

// Enabled reports whether debug tracing is active.
func (l *Logger) Enabled() bool {
	return l != nil && l.enabled
}

// Trace holds the four sections required by -debug for a single API request.
type Trace struct {
	RequestID      string
	ConversationID string
	Model          string
	UserRequest    any
	SentToAgent    any
	AgentResponse  any
	ReturnedToUser any
}

// SessionOptionsInfo describes an agent's session configurable options and allowed values.
type SessionOptionsInfo struct {
	Agent         string `json:"agent"`
	Source        string `json:"source"`
	SessionID     string `json:"session_id,omitempty"`
	ConfigOptions any    `json:"config_options,omitempty"`
	Modes         any    `json:"modes,omitempty"`
	Note          string `json:"note,omitempty"`
}

// PrintSessionOptions prints an agent's configurable session options and allowed values when -debug is enabled.
func (l *Logger) PrintSessionOptions(info SessionOptionsInfo) {
	if !l.Enabled() {
		return
	}
	var b strings.Builder
	ts := time.Now().Format("2006-01-02 15:04:05.000")
	fmt.Fprintf(&b, "\n==================== [DEBUG %s] Agent %q Session 可配置选项 (%s) ====================\n",
		ts, info.Agent, info.Source)
	b.WriteString(formatFriendlyJSON(info))
	b.WriteByte('\n')
	b.WriteString("===========================================================================================\n")

	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = io.WriteString(l.out, b.String())
}

// PrintTrace emits all four parts in friendly indented JSON format under a mutex.
func (l *Logger) PrintTrace(t Trace) {
	if !l.Enabled() {
		return
	}
	var b strings.Builder
	ts := time.Now().Format("2006-01-02 15:04:05.000")
	fmt.Fprintf(&b, "\n==================== [DEBUG %s] req=%s conv=%q model=%q ====================\n",
		ts, t.RequestID, t.ConversationID, t.Model)
	writeSection(&b, "1. 用户请求内容 (User Request)", t.UserRequest)
	writeSection(&b, "2. 发送给 Agent 的内容 (Sent To Agent)", t.SentToAgent)
	writeSection(&b, "3. Agent 返回的内容 (Agent Response)", t.AgentResponse)
	writeSection(&b, "4. 返回给用户的内容 (Returned To User)", t.ReturnedToUser)
	b.WriteString("===========================================================================================\n")

	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = io.WriteString(l.out, b.String())
}

func writeSection(b *strings.Builder, title string, payload any) {
	fmt.Fprintf(b, "--- %s ---\n", title)
	if payload == nil {
		b.WriteString("<nil>\n")
		return
	}
	b.WriteString(formatFriendlyJSON(payload))
	b.WriteByte('\n')
}

func formatFriendlyJSON(v any) string {
	switch val := v.(type) {
	case []byte:
		return indentRawOrString(val)
	case json.RawMessage:
		return indentRawOrString(val)
	case string:
		trimmed := strings.TrimSpace(val)
		if (strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")) && json.Valid([]byte(trimmed)) {
			return indentRawOrString([]byte(trimmed))
		}
		return val
	default:
		raw, err := json.Marshal(v)
		if err != nil {
			return fmt.Sprintf("%+v", v)
		}
		return indentRawOrString(raw)
	}
}

func indentRawOrString(raw []byte) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return "<empty>"
	}
	var parsed any
	if err := json.Unmarshal(trimmed, &parsed); err != nil {
		return string(raw)
	}
	sanitized := redactHugeBase64(parsed)
	out, err := json.MarshalIndent(sanitized, "", "  ")
	if err != nil {
		return string(raw)
	}
	return string(out)
}

// redactHugeBase64 keeps normal payloads intact while keeping terminal logs readable for multi-KB media blobs.
func redactHugeBase64(v any) any {
	switch val := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, item := range val {
			out[k] = redactHugeBase64(item)
		}
		return out
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			out[i] = redactHugeBase64(item)
		}
		return out
	case string:
		if len(val) > 2048 {
			if strings.HasPrefix(val, "data:") {
				if idx := strings.Index(val, ";base64,"); idx > 0 {
					prefix := val[:idx+len(";base64,")]
					restLen := len(val) - len(prefix)
					return fmt.Sprintf("%s<%d base64 chars omitted>", prefix, restLen)
				}
			}
			return fmt.Sprintf("%s...<%d chars total>", val[:128], len(val))
		}
		return val
	default:
		return v
	}
}
