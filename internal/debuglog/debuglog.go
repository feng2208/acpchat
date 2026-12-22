package debuglog

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Logger prints formatted 4-part request/agent debug traces and optional MITM HTTP traces.
type Logger struct {
	enabled     bool
	mitmEnabled bool
	mitmDumpDir string
	mitmDumpSeq uint64
	mu          sync.Mutex
	out         io.Writer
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

// SetMITMEnabled toggles MITM HTTP trace printing independently of -debug.
func (l *Logger) SetMITMEnabled(enabled bool) {
	if l == nil {
		return
	}
	l.mu.Lock()
	l.mitmEnabled = enabled
	l.mu.Unlock()
}

// SetMITMDumpDir configures a directory where untruncated /chat/completions MITM request bodies are saved.
func (l *Logger) SetMITMDumpDir(dir string) error {
	if l == nil {
		return nil
	}
	trimmed := strings.TrimSpace(dir)
	if trimmed != "" {
		if err := os.MkdirAll(trimmed, 0o755); err != nil {
			return fmt.Errorf("create mitm dump dir %q: %w", trimmed, err)
		}
	}
	l.mu.Lock()
	l.mitmDumpDir = trimmed
	l.mu.Unlock()
	return nil
}

// MITMEnabled reports whether MITM HTTP tracing is active.
func (l *Logger) MITMEnabled() bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.mitmEnabled
}

// MITMTrace holds one captured upstream HTTP(S) exchange between an agent subprocess and AI backend.
type MITMTrace struct {
	Timestamp             time.Time
	Agent                 string
	ConversationID        string
	Method                string
	URL                   string
	RequestHeaders        http.Header
	StrippedHeaders       []string
	RequestBody           string
	RequestBodyTruncated  bool
	StatusCode            int
	Status                string
	ResponseHeaders       http.Header
	ResponseBody          string
	ResponseBodyTruncated bool
	Duration              time.Duration
	Error                 string
	IsWebSocket           bool
}

// PrintMITMTrace prints an upstream HTTP(S) request/response pair when -debug-mitm is enabled.
func (l *Logger) PrintMITMTrace(t MITMTrace) {
	if !l.MITMEnabled() {
		return
	}
	ts := t.Timestamp
	if ts.IsZero() {
		ts = time.Now()
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\n==================== [MITM %s] agent=%q conv=%q %s %s (%s) ====================\n",
		ts.Format("2006-01-02 15:04:05.000"), t.Agent, t.ConversationID, t.Method, t.URL, t.Duration.Round(time.Millisecond))
	if t.IsWebSocket {
		b.WriteString("Type: WebSocket upgrade tunnel (frames not decoded)\n")
	}
	if len(t.StrippedHeaders) > 0 {
		fmt.Fprintf(&b, "Stripped Outbound Headers: %s\n", strings.Join(t.StrippedHeaders, ", "))
	}
	writeSection(&b, "1. Agent 发出的 HTTP 请求头 (Request Headers)", t.RequestHeaders)
	if t.RequestBody != "" {
		if dumpPath, dumpErr := l.saveMITMRequestBody(ts, t.Agent, t.RequestBody); dumpErr != nil {
			fmt.Fprintf(&b, "Save raw request body failed: %v\n", dumpErr)
		} else if dumpPath != "" {
			fmt.Fprintf(&b, "Saved raw request body: %s\n", dumpPath)
		}
		writeBodySection(&b, "2. Agent 发出的 HTTP Body (Request Body)", t.RequestBody, t.RequestBodyTruncated)
	}
	if t.StatusCode > 0 || len(t.ResponseHeaders) > 0 {
		statusLine := t.Status
		if statusLine == "" {
			statusLine = fmt.Sprintf("%d", t.StatusCode)
		}
		fmt.Fprintf(&b, "--- 3. 上游 HTTP 响应头 (Response Headers: %s) ---\n", statusLine)
		b.WriteString(formatFriendlyJSON(t.ResponseHeaders))
		b.WriteByte('\n')
	}
	if t.ResponseBody != "" {
		writeBodySection(&b, "4. 上游 HTTP 响应 Body (Response Body)", t.ResponseBody, t.ResponseBodyTruncated)
	}
	if t.Error != "" {
		fmt.Fprintf(&b, "--- Error ---\n%s\n", t.Error)
	}
	b.WriteString("===========================================================================================\n")

	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = io.WriteString(l.out, b.String())
}

func (l *Logger) saveMITMRequestBody(ts time.Time, agent, body string) (string, error) {
	l.mu.Lock()
	dir := l.mitmDumpDir
	var seq uint64
	if dir != "" {
		l.mitmDumpSeq++
		seq = l.mitmDumpSeq
	}
	l.mu.Unlock()
	if dir == "" {
		return "", nil
	}
	safeAgent := sanitizeFilenameToken(agent)
	name := fmt.Sprintf("mitm_req_%s_%04d_%s.json", ts.Format("20060102_150405.000"), seq, safeAgent)
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		return "", err
	}
	return path, nil
}

func sanitizeFilenameToken(s string) string {
	if s == "" {
		return "agent"
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

func writeBodySection(b *strings.Builder, title, body string, truncated bool) {
	if truncated {
		title += " [truncated]"
	}
	fmt.Fprintf(b, "--- %s ---\n", title)
	b.WriteString(formatFriendlyJSON(body))
	b.WriteByte('\n')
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
