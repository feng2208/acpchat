package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func TestResponsesUnconfiguredReturns404(t *testing.T) {
	t.Parallel()
	cfg := &Config{
		Listen:          "127.0.0.1:0",
		UpstreamURL:     "http://127.0.0.1:9/v1/chat/completions",
		APIKeys:         []string{"local-key"},
		UserAgent:       defaultUserAgent,
		AcceptEncoding:  defaultAcceptEncoding,
		OpencodeClient:  defaultOpencodeClient,
		OpencodeProject: "0123456789abcdef0123456789abcdef01234567",
		OpencodeSession: "ses_d5a54bc49ffe42nzZ9dokhzucq",
	}
	ps, err := NewProxyServer(cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	defer ps.Close()

	// Auth still checked first.
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(`{}`))
	rec := httptest.NewRecorder()
	ps.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth status = %d, want 401", rec.Code)
	}

	// Non-POST rejected.
	req = httptest.NewRequest(http.MethodGet, "/v1/responses", nil)
	req.Header.Set("Authorization", "Bearer local-key")
	rec = httptest.NewRecorder()
	ps.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("get status = %d, want 405", rec.Code)
	}

	// Unconfigured upstream_url_responses returns 404.
	req = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(`{"model":"m","input":"hi"}`))
	req.Header.Set("Authorization", "Bearer local-key")
	rec = httptest.NewRecorder()
	ps.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unconfigured status = %d, want 404", rec.Code)
	}
}

func TestResponsesForwardsExactHeadersAndSkipsRewrite(t *testing.T) {
	t.Parallel()
	const wantReqBody = `{"model":"gpt-5","input":"hello responses"}`
	const wantRespSSE = "data: {\"type\":\"response.output_text.delta\",\"delta\":\"hi\"}\n\n"

	var (
		gotHeaders http.Header
		gotDecoded []byte
		gotRawLen  int
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeaders = r.Header.Clone()
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		gotRawLen = len(raw)
		decoded, err := decompressGzip(raw, maxRequestBodyBytes)
		if err != nil {
			http.Error(w, "invalid gzip: "+err.Error(), http.StatusBadRequest)
			return
		}
		gotDecoded = decoded
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, wantRespSSE)
	}))
	defer upstream.Close()

	cfg := &Config{
		Listen:               "127.0.0.1:0",
		UpstreamURL:          upstream.URL + "/chat/completions",
		UpstreamURLResponses: upstream.URL + "/responses",
		UpstreamAPIKey:       "sk-upstream-resp",
		UserAgent:            defaultUserAgent,
		AcceptEncoding:       defaultAcceptEncoding,
		OpencodeClient:       defaultOpencodeClient,
		OpencodeProject:      "3c45a4f74d0123456789abcdef0123456789abcd",
		OpencodeSession:      "ses_d5a54bc49ffe42nzZ9dokhzucq",
		OpencodeHeaders:      []string{"X-Opencode-Client", "X-Opencode-Session"},
		SystemMsg:            "should not be injected",
		ReqBody: ReqBodyRewrite{
			Config: KeyValueList{{Key: "temperature", Value: 0.5}},
		},
		ReqHeaders: HeaderRewriteList{
			{Name: "X-Injected-By-Rewrite", Values: []string{"nope"}},
		},
	}
	ps, err := NewProxyServer(cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	defer ps.Close()

	ts := httptest.NewServer(ps.Handler())
	defer ts.Close()

	// Send plain JSON with custom client headers that must all be ignored.
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/responses", strings.NewReader(wantReqBody))
	req.Header.Set("Authorization", "Bearer sk-client-should-not-forward")
	req.Header.Set("Content-Type", "text/plain")
	req.Header.Set("User-Agent", "custom-client/1.0")
	req.Header.Set("X-Custom-Client", "drop-me")
	req.Header.Set("X-Opencode-Project", "client-project-ignored")
	req.Header.Set("X-Opencode-Session", "ses_client_ignored")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("responses request failed: %v", err)
	}
	respBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%q)", resp.StatusCode, respBody)
	}
	assertEqual(t, "response SSE", string(respBody), wantRespSSE)
	assertEqual(t, "decoded request body", string(gotDecoded), wantReqBody)

	// Verify exact expected headers.
	assertEqual(t, "Accept", gotHeaders.Get("Accept"), "*/*")
	assertEqual(t, "Accept-Encoding", gotHeaders.Get("Accept-Encoding"), defaultAcceptEncoding)
	assertEqual(t, "Authorization", gotHeaders.Get("Authorization"), "Bearer sk-upstream-resp")
	assertEqual(t, "Connection", gotHeaders.Get("Connection"), "keep-alive")
	assertEqual(t, "Content-Encoding", gotHeaders.Get("Content-Encoding"), "gzip")
	assertEqual(t, "Content-Type", gotHeaders.Get("Content-Type"), "application/json")
	assertEqual(t, "Content-Length", gotHeaders.Get("Content-Length"), strconv.Itoa(gotRawLen))
	assertEqual(t, "User-Agent", gotHeaders.Get("User-Agent"), defaultUserAgent)
	assertEqual(t, "X-Opencode-Client", gotHeaders.Get("X-Opencode-Client"), defaultOpencodeClient)
	assertEqual(t, "X-Opencode-Project", gotHeaders.Get("X-Opencode-Project"), cfg.OpencodeProject)
	for _, h := range []string{"X-Opencode-Session", "X-Opencode-Session-Id", "X-Session-Affinity", "X-Session-Id"} {
		assertEqual(t, h, gotHeaders.Get(h), cfg.OpencodeSession)
	}
	assertEqual(t, "client custom header dropped", gotHeaders.Get("X-Custom-Client"), "")
	assertEqual(t, "rewrite header skipped", gotHeaders.Get("X-Injected-By-Rewrite"), "")

	tpParts := strings.Split(gotHeaders.Get("Traceparent"), "-")
	b3Parts := strings.Split(gotHeaders.Get("B3"), "-")
	if len(tpParts) != 4 || len(b3Parts) != 3 || tpParts[1] != b3Parts[0] || tpParts[2] != b3Parts[1] {
		t.Fatalf("traceparent/b3 mismatch: traceparent=%q b3=%q", gotHeaders.Get("Traceparent"), gotHeaders.Get("B3"))
	}

	// Pre-gzipped body without Content-Encoding header must NOT be double-compressed.
	preGzipped, err := compressGzip([]byte(wantReqBody))
	if err != nil {
		t.Fatal(err)
	}
	req2, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/responses", bytes.NewReader(preGzipped))
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("pre-gzipped responses request failed: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("pre-gzipped status = %d, want 200", resp2.StatusCode)
	}
	assertEqual(t, "pre-gzipped decoded body", string(gotDecoded), wantReqBody)
}

func TestEmptyUpstreamAPIKeyNeverForwardsClientAuth(t *testing.T) {
	t.Parallel()
	var gotAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		_, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{}`)
	}))
	defer upstream.Close()

	cfg := &Config{
		Listen:               "127.0.0.1:0",
		UpstreamURL:          upstream.URL + "/chat/completions",
		UpstreamURLResponses: upstream.URL + "/responses",
		UpstreamAPIKey:       "",
		UserAgent:            defaultUserAgent,
		AcceptEncoding:       defaultAcceptEncoding,
		OpencodeClient:       defaultOpencodeClient,
		OpencodeProject:      "3c45a4f74d0123456789abcdef0123456789abcd",
		OpencodeSession:      "ses_d5a54bc49ffe42nzZ9dokhzucq",
	}
	ps, err := NewProxyServer(cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	defer ps.Close()

	ts := httptest.NewServer(ps.Handler())
	defer ts.Close()

	for _, path := range []string{"/v1/chat/completions", "/v1/responses"} {
		gotAuth = "sentinel"
		req, _ := http.NewRequest(http.MethodPost, ts.URL+path, strings.NewReader(`{"model":"m"}`))
		req.Header.Set("Authorization", "Bearer client-secret-must-not-leak")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s request failed: %v", path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s status = %d, want 200", path, resp.StatusCode)
		}
		assertEqual(t, path+" upstream Authorization", gotAuth, "")
	}
}
