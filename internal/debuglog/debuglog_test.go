package debuglog

import (
	"bytes"
	"net/http"
	"os"
	"path/filepath"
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

func TestMITMDumpDirSavesUntruncatedRequestBody(t *testing.T) {
	dumpDir := filepath.Join(t.TempDir(), "dumps")
	var buf bytes.Buffer
	l := NewWithWriter(false, &buf)
	l.SetMITMEnabled(true)
	if err := l.SetMITMDumpDir(dumpDir); err != nil {
		t.Fatalf("SetMITMDumpDir failed: %v", err)
	}

	longSystem := strings.Repeat("S", 3000)
	rawBody := `{"model":"demo","messages":[{"role":"system","content":"` + longSystem + `"},{"role":"user","content":"hi"}]}`
	l.PrintMITMTrace(MITMTrace{
		Timestamp:   time.Date(2026, 12, 22, 8, 0, 0, 123000000, time.UTC),
		Agent:       "opencode/fast",
		Method:      http.MethodPost,
		URL:         "https://api.example.com/v1/chat/completions",
		RequestBody: rawBody,
		StatusCode:  http.StatusOK,
		Status:      "200 OK",
	})

	// Terminal output stays truncated for readability.
	out := buf.String()
	if !strings.Contains(out, `...\u003c3000 chars total\u003e`) {
		t.Fatalf("expected truncated terminal log, got:\n%s", out)
	}
	if !strings.Contains(out, "Saved raw request body: ") {
		t.Fatalf("expected dump file path printed in log, got:\n%s", out)
	}

	// Dumped file must contain the exact untruncated body.
	entries, err := os.ReadDir(dumpDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected 1 dump file, got %d", len(entries))
	}
	if strings.Contains(entries[0].Name(), "/") {
		t.Fatalf("expected sanitized filename, got %q", entries[0].Name())
	}
	got, err := os.ReadFile(filepath.Join(dumpDir, entries[0].Name()))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != rawBody {
		t.Fatalf("dumped body mismatch: len=%d want=%d", len(got), len(rawBody))
	}
}
