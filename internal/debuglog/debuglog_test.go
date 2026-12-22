package debuglog

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestPrintMITMTraceIndependentOfDebugFlag(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	l := NewWithWriter(false, &buf)

	// Disabled by default -> no output.
	l.PrintMITMTrace(MITMTrace{
		Agent:  "opencode",
		Method: http.MethodPost,
		URL:    "https://api.example.com/v1/chat/completions",
	})
	if buf.Len() != 0 {
		t.Fatalf("expected no output when MITM disabled, got %q", buf.String())
	}

	l.SetMITMEnabled(true)
	l.PrintMITMTrace(MITMTrace{
		Timestamp:       time.Now(),
		Agent:           "opencode",
		ConversationID:  "conv-1",
		Method:          http.MethodPost,
		URL:             "https://api.example.com/v1/chat/completions",
		StrippedHeaders: []string{"Accept-Encoding"},
		RequestHeaders:  http.Header{"Authorization": []string{"Bearer [REDACTED]"}},
		RequestBody:     `{"model":"demo"}`,
		StatusCode:      http.StatusOK,
		Status:          "200 OK",
		ResponseHeaders: http.Header{"Content-Type": []string{"application/json"}},
		ResponseBody:    `{"reply":"ok"}`,
		Duration:        120 * time.Millisecond,
	})

	out := buf.String()
	for _, want := range []string{
		"[MITM",
		`agent="opencode"`,
		`conv="conv-1"`,
		"Stripped Outbound Headers: Accept-Encoding",
		"Bearer [REDACTED]",
		`"model": "demo"`,
		"200 OK",
		`"reply": "ok"`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected MITM log to contain %q, got:\n%s", want, out)
		}
	}
}
