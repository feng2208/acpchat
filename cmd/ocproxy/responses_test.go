package main

import (
	"bytes"
	"encoding/json"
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

func TestRewriteResponsesRequestBody(t *testing.T) {
	t.Parallel()
	rw := ResponsesRewrite{
		SystemMsg:      "dev env info",
		PromptCacheKey: "ses_override",
		ReqBody: ReqBodyRewrite{
			Tools: []map[string]any{
				{"type": "function", "name": "read"},
				{"type": "function", "name": "bash"},
			},
			Config: KeyValueList{
				{Key: "store", Value: false},
				{Key: "temperature", Delete: true},
				{Key: "prompt_cache_key", Value: "from-config"},
			},
		},
	}

	cases := []struct {
		name      string
		input     string
		wantInput []map[string]any
		wantTools []string
	}{
		{
			name:  "prepends developer message to array input and deduplicates tools",
			input: `{"model":"gpt-5","prompt_cache_key":"from-client","temperature":0.7,"input":[{"type":"message","role":"user","content":"hi"}],"tools":[{"type":"function","name":"read"}]}`,
			wantInput: []map[string]any{
				{"type": "message", "role": "developer", "content": "dev env info"},
				{"type": "message", "role": "user", "content": "hi"},
			},
			wantTools: []string{"read", "bash"},
		},
		{
			name:  "converts string input to message array",
			input: `{"model":"gpt-5","input":"hello world"}`,
			wantInput: []map[string]any{
				{"type": "message", "role": "developer", "content": "dev env info"},
				{"type": "message", "role": "user", "content": "hello world"},
			},
			wantTools: []string{"read", "bash"},
		},
		{
			name:  "creates input array when missing",
			input: `{"model":"gpt-5"}`,
			wantInput: []map[string]any{
				{"type": "message", "role": "developer", "content": "dev env info"},
			},
			wantTools: []string{"read", "bash"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			out, isGzip, changed, err := rewriteResponsesRequestBody([]byte(tc.input), rw)
			if err != nil {
				t.Fatalf("rewriteResponsesRequestBody failed: %v", err)
			}
			if isGzip || !changed {
				t.Fatalf("unexpected flags: isGzip=%v changed=%v", isGzip, changed)
			}
			var got map[string]any
			if err := json.Unmarshal(out, &got); err != nil {
				t.Fatalf("unmarshal output: %v", err)
			}
			assertEqual(t, "prompt_cache_key", got["prompt_cache_key"].(string), "ses_override")
			if got["store"] != false {
				t.Fatalf("store = %v, want false", got["store"])
			}
			if _, exists := got["temperature"]; exists {
				t.Fatalf("expected temperature deleted, got %v", got["temperature"])
			}
			gotInput := got["input"].([]any)
			if len(gotInput) != len(tc.wantInput) {
				t.Fatalf("len(input) = %d, want %d (%v)", len(gotInput), len(tc.wantInput), gotInput)
			}
			for i, wantMsg := range tc.wantInput {
				gotMsg := gotInput[i].(map[string]any)
				for k, v := range wantMsg {
					assertEqual(t, k, gotMsg[k].(string), v.(string))
				}
			}
			gotTools := got["tools"].([]any)
			if len(gotTools) != len(tc.wantTools) {
				t.Fatalf("len(tools) = %d, want %d", len(gotTools), len(tc.wantTools))
			}
			for i, wantName := range tc.wantTools {
				assertEqual(t, "tool name", extractResponsesToolName(gotTools[i].(map[string]any)), wantName)
			}
		})
	}
}

func TestResponsesRewritesOnlyWhenAllOpencodeHeadersAbsent(t *testing.T) {
	t.Parallel()
	const clientReqBody = `{"model":"gpt-5","prompt_cache_key":"client-key","input":[{"type":"message","role":"user","content":"hello responses"}]}`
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
		Responses: ResponsesRewrite{
			SystemMsg:      "Here is env",
			PromptCacheKey: "ses_d5a54bc49ffe42nzZ9dokhzucq",
			ReqBody: ReqBodyRewrite{
				Tools:  []map[string]any{{"type": "function", "name": "read"}},
				Config: KeyValueList{{Key: "store", Value: false}},
			},
			ReqHeaders: HeaderRewriteList{
				{Name: "X-Injected-By-Rewrite", Values: []string{"yes"}},
			},
		},
	}
	ps, err := NewProxyServer(cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	defer ps.Close()

	ts := httptest.NewServer(ps.Handler())
	defer ts.Close()

	// 1. Non-opencode client (all opencode_headers absent) -> rewrite applied, client headers ignored.
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/responses", strings.NewReader(clientReqBody))
	req.Header.Set("Authorization", "Bearer sk-client-should-not-forward")
	req.Header.Set("Content-Type", "text/plain")
	req.Header.Set("User-Agent", "custom-client/1.0")
	req.Header.Set("X-Custom-Client", "drop-me")
	req.Header.Set("X-Opencode-Project", "client-project-ignored")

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

	// Verify exact expected headers plus responses.req_headers rewrite.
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
	assertEqual(t, "rewrite header applied", gotHeaders.Get("X-Injected-By-Rewrite"), "yes")

	var rewritten map[string]any
	if err := json.Unmarshal(gotDecoded, &rewritten); err != nil {
		t.Fatalf("unmarshal rewritten body: %v", err)
	}
	assertEqual(t, "prompt_cache_key overridden", rewritten["prompt_cache_key"].(string), cfg.OpencodeSession)
	if rewritten["store"] != false {
		t.Fatalf("expected store=false, got %v", rewritten["store"])
	}
	inputArr := rewritten["input"].([]any)
	if len(inputArr) != 2 {
		t.Fatalf("len(input) = %d, want 2", len(inputArr))
	}
	first := inputArr[0].(map[string]any)
	assertEqual(t, "input[0].type", first["type"].(string), "message")
	assertEqual(t, "input[0].role", first["role"].(string), "developer")
	assertEqual(t, "input[0].content", first["content"].(string), "Here is env")

	// 2. Opencode client (at least one opencode_headers present) -> body & rewrite headers untouched.
	preGzipped, err := compressGzip([]byte(clientReqBody))
	if err != nil {
		t.Fatal(err)
	}
	req2, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/responses", bytes.NewReader(preGzipped))
	req2.Header.Set("X-Opencode-Client", "acp")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("opencode responses request failed: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("opencode status = %d, want 200", resp2.StatusCode)
	}
	assertEqual(t, "opencode body untouched", string(gotDecoded), clientReqBody)
	assertEqual(t, "rewrite header skipped", gotHeaders.Get("X-Injected-By-Rewrite"), "")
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
