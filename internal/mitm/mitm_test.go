package mitm

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRedactHeaders(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		header    string
		value     string
		wantValue string
	}{
		{name: "bearer authorization", header: "Authorization", value: "Bearer sk-live-secret", wantValue: "Bearer [REDACTED]"},
		{name: "basic authorization", header: "Authorization", value: "Basic dXNlcjpwYXNz", wantValue: "Basic [REDACTED]"},
		{name: "raw authorization", header: "Authorization", value: "raw-secret", wantValue: "[REDACTED]"},
		{name: "proxy authorization", header: "Proxy-Authorization", value: "Basic abc", wantValue: "Basic [REDACTED]"},
		{name: "cookie", header: "Cookie", value: "session=secret; theme=dark", wantValue: "[REDACTED]"},
		{name: "set-cookie", header: "Set-Cookie", value: "session=secret; HttpOnly", wantValue: "[REDACTED]"},
		{name: "x-api-key", header: "X-Api-Key", value: "my-key", wantValue: "[REDACTED]"},
		{name: "custom secret header", header: "X-Webhook-Secret", value: "s3cr3t", wantValue: "[REDACTED]"},
		{name: "x-csrf-token", header: "X-Csrf-Token", value: "tok-123", wantValue: "[REDACTED]"},
		{name: "content-type preserved", header: "Content-Type", value: "application/json", wantValue: "application/json"},
		{name: "x-tokens-used preserved", header: "X-Tokens-Used", value: "42", wantValue: "42"},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			src := http.Header{}
			src.Set(tc.header, tc.value)
			got := RedactHeaders(src)
			assertHeaderVal(t, got, tc.header, tc.wantValue)
			assertHeaderVal(t, src, tc.header, tc.value) // original untouched
		})
	}
}

func assertHeaderVal(t *testing.T, h http.Header, key, want string) {
	t.Helper()
	if got := h.Get(key); got != want {
		t.Fatalf("header %q = %q, want %q", key, got, want)
	}
}

func newTestProxyClient(t *testing.T, p *Proxy, upstream *httptest.Server) *http.Client {
	t.Helper()
	upPool := x509.NewCertPool()
	upPool.AddCert(upstream.Certificate())
	p.transport.TLSClientConfig = &tls.Config{RootCAs: upPool, MinVersion: tls.VersionTLS12}

	caPEM, err := os.ReadFile(p.CACertPath())
	if err != nil {
		t.Fatalf("read CA cert: %v", err)
	}
	clientPool := x509.NewCertPool()
	if !clientPool.AppendCertsFromPEM(caPEM) {
		t.Fatal("failed to parse CA PEM")
	}
	proxyURL, err := url.Parse(p.URL())
	if err != nil {
		t.Fatalf("parse proxy URL: %v", err)
	}
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: clientPool, MinVersion: tls.VersionTLS12},
		},
	}
}

func TestProxyHTTPSCaptureStripsAcceptEncoding(t *testing.T) {
	t.Parallel()

	var (
		gotUpstreamAuth   string
		gotUpstreamCookie string
		gotUpstreamAE     string
		gotUpstreamBody   string
	)
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUpstreamAuth = r.Header.Get("Authorization")
		gotUpstreamCookie = r.Header.Get("Cookie")
		gotUpstreamAE = r.Header.Get("Accept-Encoding")
		b, _ := io.ReadAll(r.Body)
		gotUpstreamBody = string(b)

		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Set-Cookie", "sid=upstream-secret; Path=/")
		_, _ = io.WriteString(w, `{"ok":true,"reply":"hello"}`)
	}))
	defer upstream.Close()

	var (
		mu     sync.Mutex
		traces []Trace
	)
	traceCh := make(chan Trace, 1)
	p, err := New(func(tr Trace) {
		mu.Lock()
		traces = append(traces, tr)
		mu.Unlock()
		traceCh <- tr
	})
	if err != nil {
		t.Fatalf("mitm.New failed: %v", err)
	}
	defer p.Close()

	client := newTestProxyClient(t, p, upstream)
	req, err := http.NewRequest(http.MethodPost, upstream.URL+"/v1/chat/completions", strings.NewReader(`{"model":"demo"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer sk-real-secret")
	req.Header.Set("Cookie", "sid=client-secret")
	req.Header.Set("Accept-Encoding", "gzip, br, zstd")

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("proxy request failed: %v", err)
	}
	respBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if gotUpstreamAE != "" {
		t.Fatalf("upstream Accept-Encoding = %q, want empty", gotUpstreamAE)
	}
	if gotUpstreamAuth != "Bearer sk-real-secret" {
		t.Fatalf("upstream Authorization mutated: %q", gotUpstreamAuth)
	}
	if gotUpstreamCookie != "sid=client-secret" {
		t.Fatalf("upstream Cookie mutated: %q", gotUpstreamCookie)
	}
	if gotUpstreamBody != `{"model":"demo"}` {
		t.Fatalf("upstream body = %q", gotUpstreamBody)
	}
	if string(respBytes) != `{"ok":true,"reply":"hello"}` {
		t.Fatalf("client body = %q", string(respBytes))
	}

	var tr Trace
	select {
	case tr = <-traceCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for MITM trace")
	}

	assertHeaderVal(t, tr.RequestHeaders, "Authorization", "Bearer [REDACTED]")
	assertHeaderVal(t, tr.RequestHeaders, "Cookie", "[REDACTED]")
	assertHeaderVal(t, tr.ResponseHeaders, "Set-Cookie", "[REDACTED]")
	if !slices.Contains(tr.StrippedHeaders, "Accept-Encoding") {
		t.Fatalf("expected Accept-Encoding in StrippedHeaders, got %v", tr.StrippedHeaders)
	}
	if tr.RequestBody != `{"model":"demo"}` {
		t.Fatalf("trace request body = %q", tr.RequestBody)
	}
	if tr.ResponseBody != `{"ok":true,"reply":"hello"}` {
		t.Fatalf("trace response body = %q", tr.ResponseBody)
	}
}

func TestProxyHTTPSStreamingSSE(t *testing.T) {
	t.Parallel()

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher, _ := w.(http.Flusher)
		_, _ = fmt.Fprint(w, "data: chunk1\n\n")
		if flusher != nil {
			flusher.Flush()
		}
		time.Sleep(150 * time.Millisecond)
		_, _ = fmt.Fprint(w, "data: chunk2\n\n")
		if flusher != nil {
			flusher.Flush()
		}
	}))
	defer upstream.Close()

	traceCh := make(chan Trace, 1)
	p, err := New(func(tr Trace) { traceCh <- tr })
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	client := newTestProxyClient(t, p, upstream)
	start := time.Now()
	resp, err := client.Get(upstream.URL + "/stream")
	if err != nil {
		t.Fatalf("stream request failed: %v", err)
	}
	defer resp.Body.Close()

	buf := make([]byte, 64)
	n, err := resp.Body.Read(buf)
	if err != nil {
		t.Fatalf("read first SSE chunk: %v", err)
	}
	firstChunk := string(buf[:n])
	firstElapsed := time.Since(start)
	if !strings.Contains(firstChunk, "chunk1") {
		t.Fatalf("expected chunk1 first, got %q", firstChunk)
	}
	if firstElapsed > 130*time.Millisecond {
		t.Fatalf("first SSE chunk looked buffered: elapsed=%s", firstElapsed)
	}

	rest, _ := io.ReadAll(resp.Body)
	full := firstChunk + string(rest)
	if !strings.Contains(full, "chunk2") {
		t.Fatalf("missing chunk2 in stream: %q", full)
	}

	select {
	case tr := <-traceCh:
		if tr.ResponseBody != full {
			t.Fatalf("trace SSE body = %q, want %q", tr.ResponseBody, full)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for SSE trace")
	}
}

func TestProxyEnvOverridesAndCleanup(t *testing.T) {
	t.Parallel()

	p, err := New(nil)
	if err != nil {
		t.Fatal(err)
	}
	caPath := p.CACertPath()
	if _, err := os.Stat(caPath); err != nil {
		t.Fatalf("expected CA file to exist: %v", err)
	}

	base := []string{
		"PATH=/usr/bin",
		"http_proxy=http://old-proxy:8080",
		"HTTPS_PROXY=http://old-https:8080",
		"NODE_EXTRA_CA_CERTS=/old/ca.pem",
	}
	env := p.Env(base)
	var foundPath bool
	counts := map[string]int{}
	for _, entry := range env {
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		counts[strings.ToLower(k)]++
		if k == "PATH" && v == "/usr/bin" {
			foundPath = true
		}
		if strings.EqualFold(k, "HTTPS_PROXY") && v != p.URL() {
			t.Fatalf("HTTPS_PROXY = %q, want %q", v, p.URL())
		}
		if k == "NODE_EXTRA_CA_CERTS" && v != caPath {
			t.Fatalf("NODE_EXTRA_CA_CERTS = %q, want %q", v, caPath)
		}
	}
	if !foundPath {
		t.Fatal("PATH was unexpectedly dropped")
	}
	if counts["node_extra_ca_certs"] != 1 {
		t.Fatalf("expected 1 NODE_EXTRA_CA_CERTS entry, got %d", counts["node_extra_ca_certs"])
	}
	if counts["http_proxy"] != 2 || counts["https_proxy"] != 2 {
		t.Fatalf("expected uppercase+lowercase HTTP_PROXY/HTTPS_PROXY pairs, got counts=%v", counts)
	}

	if err := p.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if _, err := os.Stat(filepath.Dir(caPath)); !os.IsNotExist(err) {
		t.Fatalf("expected temp CA dir removed on Close, stat err=%v", err)
	}
}

func TestLimitedBufferTruncation(t *testing.T) {
	t.Parallel()

	lb := newLimitedBuffer(5)
	_, _ = lb.Write(bytes.Repeat([]byte("a"), 3))
	_, _ = lb.Write(bytes.Repeat([]byte("b"), 4))
	got, trunc := lb.result()
	if got != "aaabb" || !trunc {
		t.Fatalf("got=(%q, %v), want (\"aaabb\", true)", got, trunc)
	}
}
