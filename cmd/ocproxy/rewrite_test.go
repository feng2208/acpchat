package main

import (
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadConfigRewriteRules(t *testing.T) {
	t.Parallel()

	yamlCfg := `
upstream_url: "https://opencode.ai/zen/v1/chat/completions"
opencode_headers:
  - "X-Opencode-Client"
  - "X-Opencode-Session"
system_msg: "you are good ai."
req_body:
  tools:
    - type: function
      function:
        name: read
  config:
    - max_completion_tokens: 32000
    - temperature: 0
    - stream: false
    - remove_empty: ""
    - remove_null: null
req_headers:
  - "Connection": ["keep-alive"]
  - "X-Custom": "v1"
  - "X-Remove-Empty": ""
  - "X-Remove-List": []
  - "X-Remove-Null": null
`
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(yamlCfg), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig failed: %v", err)
	}
	if len(cfg.OpencodeHeaders) != 2 {
		t.Fatalf("expected 2 opencode_headers, got %v", cfg.OpencodeHeaders)
	}
	if cfg.SystemMsg != "you are good ai." {
		t.Fatalf("unexpected system_msg: %q", cfg.SystemMsg)
	}
	if len(cfg.ReqBody.Config) != 5 {
		t.Fatalf("expected 5 config entries, got %+v", cfg.ReqBody.Config)
	}
	if cfg.ReqBody.Config[1].Delete || cfg.ReqBody.Config[2].Delete {
		t.Fatalf("0 and false must not be treated as delete: %+v", cfg.ReqBody.Config)
	}
	if !cfg.ReqBody.Config[3].Delete || !cfg.ReqBody.Config[4].Delete {
		t.Fatalf("empty string and null must be marked delete: %+v", cfg.ReqBody.Config)
	}
	if len(cfg.ReqHeaders) != 5 {
		t.Fatalf("expected 5 req_headers, got %+v", cfg.ReqHeaders)
	}
	if cfg.ReqHeaders[0].Delete || cfg.ReqHeaders[0].Values[0] != "keep-alive" {
		t.Fatalf("unexpected Connection header entry: %+v", cfg.ReqHeaders[0])
	}
	if !cfg.ReqHeaders[2].Delete || !cfg.ReqHeaders[3].Delete || !cfg.ReqHeaders[4].Delete {
		t.Fatalf("empty/list/null headers must be marked delete: %+v", cfg.ReqHeaders)
	}
}

func TestProxyServerRewritesOnlyWhenAllOpencodeHeadersAbsent(t *testing.T) {
	t.Parallel()

	var (
		gotHeaders http.Header
		gotBody    []byte
	)
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeaders = r.Header.Clone()
		raw, _ := io.ReadAll(r.Body)
		if r.Header.Get("Content-Encoding") == "gzip" {
			decoded, err := decompressGzip(raw, maxRequestBodyBytes)
			if err != nil {
				t.Errorf("decompress failed: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			gotBody = decoded
		} else {
			gotBody = raw
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()

	cfg := &Config{
		Listen:          "127.0.0.1:0",
		UpstreamURL:     upstream.URL + "/zen/v1/chat/completions",
		UpstreamAPIKey:  "sk-up",
		UserAgent:       defaultUserAgent,
		AcceptEncoding:  defaultAcceptEncoding,
		OpencodeClient:  defaultOpencodeClient,
		OpencodeProject: "0123456789abcdef",
		OpencodeSession: "ses_fixed1234567890",
		OpencodeHeaders: []string{"X-Opencode-Client", "X-Opencode-Session"},
		SystemMsg:       "you are good ai.",
		ReqBody: ReqBodyRewrite{
			Tools: []map[string]any{
				{"type": "function", "function": map[string]any{"name": "read"}},
				{"type": "function", "function": map[string]any{"name": "bash"}},
			},
			Config: KeyValueList{
				{Key: "max_completion_tokens", Value: 32000},
				{Key: "temperature", Delete: true},
				{Key: "top_p", Value: 0},
			},
		},
		ReqHeaders: HeaderRewriteList{
			{Name: "X-Custom", Values: []string{"added"}},
			{Name: "X-Opencode-Client", Values: []string{"custom-client"}},
			{Name: "Accept", Delete: true},
		},
	}

	ps, err := NewProxyServer(cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	defer ps.Close()
	upPool := x509.NewCertPool()
	upPool.AddCert(upstream.Certificate())
	ps.transport.TLSClientConfig = &tls.Config{RootCAs: upPool, MinVersion: tls.VersionTLS12}

	ts := httptest.NewServer(ps.Handler())
	defer ts.Close()

	clientBody := `{"model":"m","temperature":0.9,"big_id":9007199254740993,"messages":[{"role":"system","content":"orig <tag>"},{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"bash","description":"existing"}}]}`

	// Case 1: Non-opencode client (ALL opencode_headers absent), pre-gzipped body -> rewritten & re-gzipped.
	gzClient, err := compressGzip([]byte(clientBody))
	if err != nil {
		t.Fatal(err)
	}
	req1, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/chat/completions", bytes.NewReader(gzClient))
	req1.Header.Set("Content-Type", "application/json")
	req1.Header.Set("Content-Encoding", "gzip")
	resp1, err := http.DefaultClient.Do(req1)
	if err != nil {
		t.Fatal(err)
	}
	resp1.Body.Close()

	if gotHeaders.Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected gzip to upstream, got %q", gotHeaders.Get("Content-Encoding"))
	}
	assertEqual(t, "X-Custom", gotHeaders.Get("X-Custom"), "added")
	assertEqual(t, "X-Opencode-Client", gotHeaders.Get("X-Opencode-Client"), "custom-client")
	assertEqual(t, "deleted Accept", gotHeaders.Get("Accept"), "")

	var parsed map[string]any
	dec := json.NewDecoder(bytes.NewReader(gotBody))
	dec.UseNumber()
	if err := dec.Decode(&parsed); err != nil {
		t.Fatalf("invalid rewritten JSON: %v (%s)", err, gotBody)
	}
	msgs := parsed["messages"].([]any)
	if len(msgs) != 3 {
		t.Fatalf("expected 3 messages, got %d: %s", len(msgs), gotBody)
	}
	firstMsg := msgs[0].(map[string]any)
	assertEqual(t, "messages[0].role", firstMsg["role"].(string), "system")
	assertEqual(t, "messages[0].content", firstMsg["content"].(string), "you are good ai.")
	secondMsg := msgs[1].(map[string]any)
	assertEqual(t, "messages[1].content", secondMsg["content"].(string), "orig <tag>")

	if _, hasTemp := parsed["temperature"]; hasTemp {
		t.Fatalf("expected temperature deleted, got %v", parsed["temperature"])
	}
	assertEqual(t, "max_completion_tokens", parsed["max_completion_tokens"].(json.Number).String(), "32000")
	assertEqual(t, "top_p", parsed["top_p"].(json.Number).String(), "0")
	assertEqual(t, "big_id precision", parsed["big_id"].(json.Number).String(), "9007199254740993")

	tools := parsed["tools"].([]any)
	if len(tools) != 2 {
		t.Fatalf("expected 2 tools (bash kept, read added, no duplicate bash), got %d: %s", len(tools), gotBody)
	}
	assertEqual(t, "tools[0].name", extractToolFunctionName(tools[0].(map[string]any)), "bash")
	assertEqual(t, "tools[1].name", extractToolFunctionName(tools[1].(map[string]any)), "read")

	// Case 2: Client HAS one opencode header -> NO rewrites applied.
	req2, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/chat/completions", bytes.NewReader([]byte(clientBody)))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("x-opencode-client", "cli")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()

	assertEqual(t, "X-Custom skipped", gotHeaders.Get("X-Custom"), "")
	assertEqual(t, "X-Opencode-Client default", gotHeaders.Get("X-Opencode-Client"), defaultOpencodeClient)
	assertEqual(t, "Accept preserved", gotHeaders.Get("Accept"), "*/*")
	if string(gotBody) != clientBody {
		t.Fatalf("expected untouched body when opencode header present, got %s", gotBody)
	}

	// Case 3: Deleting Content-Encoding via req_headers sends plaintext JSON.
	cfgPlain := *cfg
	cfgPlain.ReqHeaders = HeaderRewriteList{{Name: "Content-Encoding", Delete: true}}
	psPlain, err := NewProxyServer(&cfgPlain, false)
	if err != nil {
		t.Fatal(err)
	}
	defer psPlain.Close()
	psPlain.transport.TLSClientConfig = &tls.Config{RootCAs: upPool, MinVersion: tls.VersionTLS12}
	tsPlain := httptest.NewServer(psPlain.Handler())
	defer tsPlain.Close()

	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	_, _ = gw.Write([]byte(`{"model":"m","messages":[{"role":"user","content":"hi"}]}`))
	_ = gw.Close()
	req3, _ := http.NewRequest(http.MethodPost, tsPlain.URL+"/v1/chat/completions", &buf)
	req3.Header.Set("Content-Type", "application/json")
	req3.Header.Set("Content-Encoding", "gzip")
	resp3, err := http.DefaultClient.Do(req3)
	if err != nil {
		t.Fatal(err)
	}
	resp3.Body.Close()
	assertEqual(t, "plain Content-Encoding", gotHeaders.Get("Content-Encoding"), "")
	if !bytes.HasPrefix(gotBody, []byte("{")) {
		t.Fatalf("expected plaintext JSON when Content-Encoding deleted, got %q", gotBody)
	}
}
