package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type chanWriter struct {
	ch chan string
}

func (w chanWriter) Write(p []byte) (int, error) {
	w.ch <- string(p)
	return len(p), nil
}

func TestProxyServerDebugLogsAllThreeSections(t *testing.T) {
	t.Parallel()

	const wantSSE = "data: {\"reply\":\"from-upstream\"}\n\ndata: [DONE]\n\n"
	gzResp, err := compressGzip([]byte(wantSSE))
	if err != nil {
		t.Fatal(err)
	}

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(gzResp)
	}))
	defer upstream.Close()

	cfg := &Config{
		Listen:          "127.0.0.1:0",
		UpstreamURL:     upstream.URL + "/zen/v1/chat/completions",
		UpstreamAPIKey:  "sk-up-debug",
		UserAgent:       defaultUserAgent,
		AcceptEncoding:  defaultAcceptEncoding,
		OpencodeClient:  defaultOpencodeClient,
		OpencodeProject: "0123456789abcdef",
		OpencodeSession: "ses_fixed1234567890",
		OpencodeHeaders: []string{"X-Opencode-Client"},
		ChatCompletions: EndpointRewrite{SystemMsg: "sys-injected"},
	}

	upPool := x509.NewCertPool()
	upPool.AddCert(upstream.Certificate())

	traceCh := make(chan string, 1)
	ps, err := NewProxyServer(cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	defer ps.Close()
	ps.debugOut = chanWriter{ch: traceCh}
	ps.transport.TLSClientConfig = &tls.Config{RootCAs: upPool, MinVersion: tls.VersionTLS12}

	ts := httptest.NewServer(ps.Handler())
	defer ts.Close()

	clientBody := `{"model":"demo","messages":[{"role":"user","content":"client-hello"}]}`
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/chat/completions", strings.NewReader(clientBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Client-Marker", "marker-123")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	var out string
	select {
	case out = <-traceCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for debug trace")
	}
	for _, want := range []string{
		"1. 客户端请求",
		"X-Client-Marker",
		"marker-123",
		"client-hello",
		"2. 发往上游的请求",
		"sys-injected",
		"Bearer sk-up-debug",
		"3. 上游响应",
		"200 OK",
		"from-upstream",
		"data: [DONE]",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("debug output missing %q, got:\n%s", want, out)
		}
	}

	// Verify nothing is written when debug is disabled.
	var quietBuf bytes.Buffer
	psQuiet, err := NewProxyServer(cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	defer psQuiet.Close()
	psQuiet.debugOut = &quietBuf
	psQuiet.transport.TLSClientConfig = &tls.Config{RootCAs: upPool, MinVersion: tls.VersionTLS12}
	tsQuiet := httptest.NewServer(psQuiet.Handler())
	defer tsQuiet.Close()

	req2, _ := http.NewRequest(http.MethodPost, tsQuiet.URL+"/v1/chat/completions", strings.NewReader(clientBody))
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp2.Body)
	resp2.Body.Close()
	if quietBuf.Len() != 0 {
		t.Fatalf("expected empty debug output when debug=false, got:\n%s", quietBuf.String())
	}
}
