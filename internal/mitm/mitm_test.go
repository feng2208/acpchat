package mitm

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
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

func TestProxyHTTPSCapturePreservesAcceptEncoding(t *testing.T) {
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
	if gotUpstreamAE != "gzip, br, zstd" {
		t.Fatalf("upstream Accept-Encoding = %q, want verbatim %q", gotUpstreamAE, "gzip, br, zstd")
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
	if len(tr.StrippedHeaders) != 0 {
		t.Fatalf("expected no stripped headers, got %v", tr.StrippedHeaders)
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
	resp, err := client.Get(upstream.URL + "/v1/chat/completions")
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

func gzipCompress(t *testing.T, data string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write([]byte(data)); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func TestProxyFiltersNonChatCompletionsURLs(t *testing.T) {
	t.Parallel()

	var gotModelsAE string
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/models" {
			gotModelsAE = r.Header.Get("Accept-Encoding")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()

	traceCh := make(chan Trace, 4)
	p, err := New(func(tr Trace) { traceCh <- tr })
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	client := newTestProxyClient(t, p, upstream)

	// Non-matching URL must be forwarded untouched without emitting a trace.
	req, err := http.NewRequest(http.MethodGet, upstream.URL+"/v1/models", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept-Encoding", "gzip, br")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("non-matching request failed: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if gotModelsAE != "gzip, br" {
		t.Fatalf("expected Accept-Encoding preserved for non-matching URL, got %q", gotModelsAE)
	}

	// Matching URL should emit a trace right after.
	resp2, err := client.Get(upstream.URL + "/api/v1/chat/completions?stream=false")
	if err != nil {
		t.Fatalf("matching request failed: %v", err)
	}
	_, _ = io.ReadAll(resp2.Body)
	resp2.Body.Close()

	select {
	case tr := <-traceCh:
		if !strings.Contains(tr.URL, "/chat/completions") {
			t.Fatalf("unexpected trace emitted for %q", tr.URL)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for /chat/completions trace")
	}

	select {
	case extra := <-traceCh:
		t.Fatalf("unexpected extra trace: %q", extra.URL)
	default:
	}
}

func TestProxyDecompressesGzipRequestBody(t *testing.T) {
	t.Parallel()

	const wantJSON = `{"model":"deepseek","messages":[{"role":"user","content":"hello gzip"}]}`
	gzBody := gzipCompress(t, wantJSON)

	var (
		gotEncoding string
		gotRawBody  []byte
	)
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotEncoding = r.Header.Get("Content-Encoding")
		gotRawBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()

	traceCh := make(chan Trace, 1)
	p, err := New(func(tr Trace) { traceCh <- tr })
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	client := newTestProxyClient(t, p, upstream)
	req, err := http.NewRequest(http.MethodPost, upstream.URL+"/v1/chat/completions", bytes.NewReader(gzBody))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("gzip request failed: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()

	if gotEncoding != "gzip" {
		t.Fatalf("upstream Content-Encoding = %q, want gzip", gotEncoding)
	}
	if !bytes.Equal(gotRawBody, gzBody) {
		t.Fatal("upstream did not receive original gzip bytes")
	}

	select {
	case tr := <-traceCh:
		if tr.RequestBody != wantJSON || tr.RequestBodyTruncated {
			t.Fatalf("trace RequestBody = (%q, trunc=%v), want (%q, false)", tr.RequestBody, tr.RequestBodyTruncated, wantJSON)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for gzip trace")
	}
}

func TestDecodeBodyForLog(t *testing.T) {
	t.Parallel()

	gzHello := gzipCompress(t, "hello world")
	deflateHello := zlibCompress(t, "hello deflate")
	multiHello := gzipCompressBytes(t, zlibCompress(t, "hello multi"))
	tests := []struct {
		name      string
		raw       []byte
		encoding  string
		truncIn   bool
		maxBytes  int
		wantSub   string
		wantExact string
		wantTrunc bool
	}{
		{name: "plain text", raw: []byte(`{"a":1}`), encoding: "", maxBytes: 100, wantExact: `{"a":1}`},
		{name: "gzip valid", raw: gzHello, encoding: "gzip", maxBytes: 100, wantExact: "hello world"},
		{name: "gzip uppercase", raw: gzHello, encoding: "GZIP", maxBytes: 100, wantExact: "hello world"},
		{name: "deflate valid", raw: deflateHello, encoding: "deflate", maxBytes: 100, wantExact: "hello deflate"},
		{name: "multi encoding deflate then gzip", raw: multiHello, encoding: "deflate, gzip", maxBytes: 100, wantExact: "hello multi"},
		{name: "unsupported br", raw: []byte{0x01, 0x02}, encoding: "br", maxBytes: 100, wantSub: "decompression not supported"},
		{name: "unsupported zstd", raw: []byte{0x28, 0xb5}, encoding: "zstd", maxBytes: 100, wantSub: "decompression not supported"},
		{name: "gzip invalid bytes", raw: []byte("not-gzip"), encoding: "gzip", maxBytes: 100, wantSub: "gzip decompress failed"},
		{name: "gzip truncated input", raw: gzHello[:4], encoding: "gzip", truncIn: true, maxBytes: 100, wantSub: "truncated", wantTrunc: true},
		{name: "gzip exceeds maxBytes", raw: gzHello, encoding: "gzip", maxBytes: 5, wantExact: "hello", wantTrunc: true},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, trunc := decodeBodyForLog(tc.raw, tc.encoding, tc.truncIn, tc.maxBytes)
			if trunc != tc.wantTrunc {
				t.Fatalf("trunc = %v, want %v (got=%q)", trunc, tc.wantTrunc, got)
			}
			if tc.wantExact != "" && got != tc.wantExact {
				t.Fatalf("got = %q, want %q", got, tc.wantExact)
			}
			if tc.wantSub != "" && !strings.Contains(got, tc.wantSub) {
				t.Fatalf("got = %q, want substring %q", got, tc.wantSub)
			}
		})
	}
}

func gzipCompressBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(data); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func zlibCompress(t *testing.T, data string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	if _, err := zw.Write([]byte(data)); err != nil {
		t.Fatalf("zlib write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zlib close: %v", err)
	}
	return buf.Bytes()
}

func TestProxyDecompressesGzipResponseBody(t *testing.T) {
	t.Parallel()

	const wantJSON = `{"id":"resp-1","choices":[{"message":{"content":"hello from gzip response"}}]}`
	gzResp := gzipCompress(t, wantJSON)

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(gzResp)
	}))
	defer upstream.Close()

	traceCh := make(chan Trace, 1)
	p, err := New(func(tr Trace) { traceCh <- tr })
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	client := newTestProxyClient(t, p, upstream)
	req, err := http.NewRequest(http.MethodPost, upstream.URL+"/v1/chat/completions", strings.NewReader(`{"model":"demo"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept-Encoding", "gzip")

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("proxy request failed: %v", err)
	}
	gotClientRaw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("client Content-Encoding = %q, want gzip", resp.Header.Get("Content-Encoding"))
	}
	if !bytes.Equal(gotClientRaw, gzResp) {
		t.Fatal("client did not receive original gzip response bytes")
	}

	select {
	case tr := <-traceCh:
		if tr.ResponseBody != wantJSON || tr.ResponseBodyTruncated {
			t.Fatalf("trace ResponseBody = (%q, trunc=%v), want (%q, false)", tr.ResponseBody, tr.ResponseBodyTruncated, wantJSON)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for gzip response trace")
	}
}

func TestProxyPassthroughGzipStreamAndError(t *testing.T) {
	t.Parallel()

	clientBody := []byte(`{"model":"real-upstream-model","messages":[{"role":"user","content":"client-msg"}],"stream":true}`)
	agentBody := gzipCompress(t, `{"model":"agent-dummy","messages":[{"role":"user","content":"hi"}],"stream":true}`)

	tests := []struct {
		name           string
		upstreamStatus int
		upstreamSSE    string
		upstreamGzip   bool
	}{
		{
			name:           "stream gzip ok",
			upstreamStatus: http.StatusOK,
			upstreamSSE:    "data: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\ndata: [DONE]\n\n",
			upstreamGzip:   true,
		},
		{
			name:           "upstream 500 error still completes agent cleanly",
			upstreamStatus: http.StatusInternalServerError,
			upstreamSSE:    `{"error":{"message":"upstream boom"}}`,
			upstreamGzip:   false,
		},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			wantRespBytes := []byte(tc.upstreamSSE)
			if tc.upstreamGzip {
				wantRespBytes = gzipCompress(t, tc.upstreamSSE)
			}

			var (
				gotUpMethod   string
				gotUpAuth     string
				gotUpEncoding string
				gotUpBody     []byte
				gotUpAccept   string
			)
			upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotUpMethod = r.Method
				gotUpAuth = r.Header.Get("Authorization")
				gotUpEncoding = r.Header.Get("Content-Encoding")
				gotUpAccept = r.Header.Get("Accept-Encoding")
				raw, _ := io.ReadAll(r.Body)
				if gotUpEncoding == "gzip" {
					gr, err := gzip.NewReader(bytes.NewReader(raw))
					if err != nil {
						t.Errorf("upstream gzip reader: %v", err)
						return
					}
					decoded, err := io.ReadAll(gr)
					_ = gr.Close()
					if err != nil {
						t.Errorf("upstream gzip read: %v", err)
						return
					}
					gotUpBody = decoded
				} else {
					gotUpBody = raw
				}
				if tc.upstreamGzip {
					w.Header().Set("Content-Encoding", "gzip")
					w.Header().Set("Content-Type", "text/event-stream")
				} else {
					w.Header().Set("Content-Type", "application/json")
				}
				w.WriteHeader(tc.upstreamStatus)
				_, _ = w.Write(wantRespBytes)
			}))
			defer upstream.Close()

			traceCh := make(chan Trace, 1)
			p, err := New(func(tr Trace) { traceCh <- tr })
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()

			clientRec := httptest.NewRecorder()
			pt := NewPassthrough(t.Context(), clientBody, clientRec)
			p.SetPassthrough(pt)
			defer p.SetPassthrough(nil)

			agentClient := newTestProxyClient(t, p, upstream)
			req, err := http.NewRequest(http.MethodPost, upstream.URL+"/v1/chat/completions", bytes.NewReader(agentBody))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Content-Encoding", "gzip")
			req.Header.Set("Accept-Encoding", "gzip, deflate, br")
			req.Header.Set("Authorization", "Bearer agent-token")

			agentResp, err := agentClient.Do(req)
			if err != nil {
				t.Fatalf("agent proxy request failed: %v", err)
			}
			agentRespBytes, _ := io.ReadAll(agentResp.Body)
			agentResp.Body.Close()

			if !pt.Handled() || pt.Err() != nil {
				t.Fatalf("expected handled=true err=nil, got handled=%v err=%v", pt.Handled(), pt.Err())
			}
			if gotUpMethod != http.MethodPost || gotUpAuth != "Bearer agent-token" || gotUpEncoding != "gzip" || gotUpAccept != "gzip, deflate, br" {
				t.Fatalf("unexpected upstream headers: method=%s auth=%s ce=%s ae=%s", gotUpMethod, gotUpAuth, gotUpEncoding, gotUpAccept)
			}
			if !bytes.Equal(gotUpBody, clientBody) {
				t.Fatalf("upstream received body %q, want %q", gotUpBody, clientBody)
			}

			if clientRec.Code != tc.upstreamStatus {
				t.Fatalf("client status = %d, want %d", clientRec.Code, tc.upstreamStatus)
			}
			if tc.upstreamGzip && clientRec.Header().Get("Content-Encoding") != "gzip" {
				t.Fatalf("expected client Content-Encoding=gzip, got %q", clientRec.Header().Get("Content-Encoding"))
			}
			if !bytes.Equal(clientRec.Body.Bytes(), wantRespBytes) {
				t.Fatalf("client body mismatch: got %q want %q", clientRec.Body.Bytes(), wantRespBytes)
			}

			// Agent must always receive minimal legal 200 SSE stop + [DONE].
			if agentResp.StatusCode != http.StatusOK {
				t.Fatalf("agent status = %d, want 200", agentResp.StatusCode)
			}
			if !strings.Contains(string(agentRespBytes), `"finish_reason":"stop"`) || !strings.Contains(string(agentRespBytes), "data: [DONE]") {
				t.Fatalf("unexpected synthetic agent response: %s", string(agentRespBytes))
			}

			select {
			case tr := <-traceCh:
				if tr.RequestBody != string(clientBody) {
					t.Fatalf("trace RequestBody = %q, want %q", tr.RequestBody, string(clientBody))
				}
				if tr.StatusCode != tc.upstreamStatus {
					t.Fatalf("trace StatusCode = %d, want %d", tr.StatusCode, tc.upstreamStatus)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("timed out waiting for passthrough trace")
			}
		})
	}
}
