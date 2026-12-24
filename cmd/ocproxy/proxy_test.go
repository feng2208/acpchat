package main

import (
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestLoadConfigDefaultsAndValidation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		yaml    string
		wantErr bool
	}{
		{
			name: "valid minimal config fills defaults",
			yaml: `upstream_url: "https://opencode.ai/zen/v1/chat/completions"`,
		},
		{
			name:    "missing upstream_url",
			yaml:    `listen: "127.0.0.1:9000"`,
			wantErr: true,
		},
		{
			name:    "invalid upstream_url scheme",
			yaml:    `upstream_url: "ftp://example.com/v1/chat/completions"`,
			wantErr: true,
		},
		{
			name: "valid ipv4 upstream_address",
			yaml: `upstream_url: "https://opencode.ai/zen/v1/chat/completions"
upstream_address: "1.2.3.4:443"`,
		},
		{
			name: "valid ipv6 upstream_address",
			yaml: `upstream_url: "https://opencode.ai/zen/v1/chat/completions"
upstream_address: "[::1]:443"`,
		},
		{
			name: "upstream_address missing port",
			yaml: `upstream_url: "https://opencode.ai/zen/v1/chat/completions"
upstream_address: "1.2.3.4"`,
			wantErr: true,
		},
		{
			name: "upstream_address invalid port",
			yaml: `upstream_url: "https://opencode.ai/zen/v1/chat/completions"
upstream_address: "1.2.3.4:99999"`,
			wantErr: true,
		},
		{
			name: "valid upstream_url_responses",
			yaml: `upstream_url: "https://opencode.ai/zen/v1/chat/completions"
upstream_url_responses: "https://opencode.ai/inference/openai/v1/responses"`,
		},
		{
			name: "invalid upstream_url_responses scheme",
			yaml: `upstream_url: "https://opencode.ai/zen/v1/chat/completions"
upstream_url_responses: "ftp://opencode.ai/inference/openai/v1/responses"`,
			wantErr: true,
		},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfgPath := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(cfgPath, []byte(tc.yaml), 0o644); err != nil {
				t.Fatal(err)
			}
			cfg, err := LoadConfig(cfgPath)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("LoadConfig failed: %v", err)
			}
			if cfg.Listen != defaultListen || cfg.UserAgent != defaultUserAgent || cfg.AcceptEncoding != defaultAcceptEncoding || cfg.OpencodeClient != defaultOpencodeClient {
				t.Fatalf("unexpected defaults: %+v", cfg)
			}
			if !isLowerHexLen(cfg.OpencodeProject, 40) {
				t.Fatalf("unexpected generated opencode_project: %q (want 40 lowercase hex chars)", cfg.OpencodeProject)
			}
			body := strings.TrimPrefix(cfg.OpencodeSession, "ses_")
			if !strings.HasPrefix(cfg.OpencodeSession, "ses_") || len(body) != 26 || !isLowerHexLen(body[:12], 12) || !strings.HasSuffix(body[:12], "ffe") || !isAlnumLen(body[12:], 14) {
				t.Fatalf("unexpected generated opencode_session: %q (want ses_ + 12 descending hex ending in ffe + 14 base62)", cfg.OpencodeSession)
			}
		})
	}
}

func TestProxyServerForwardsWithUTLSGzipHeadersAndAuth(t *testing.T) {
	t.Parallel()

	const wantReqBody = `{"model":"deepseek-v4.1-flash-free","messages":[{"role":"user","content":"hi"}],"stream":true}`
	const wantRespSSE = "data: {\"choices\":[{\"delta\":{\"content\":\"hello\"}}]}\n\ndata: [DONE]\n\n"
	gzResp, err := compressGzip([]byte(wantRespSSE))
	if err != nil {
		t.Fatal(err)
	}

	var (
		gotHeaders http.Header
		gotDecoded []byte
		gotRawLen  int
	)
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeaders = r.Header.Clone()
		raw, _ := io.ReadAll(r.Body)
		gotRawLen = len(raw)
		if r.Header.Get("Content-Encoding") == "gzip" {
			gr, err := gzip.NewReader(bytes.NewReader(raw))
			if err != nil {
				t.Errorf("gzip reader: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			decoded, err := io.ReadAll(gr)
			_ = gr.Close()
			if err != nil {
				t.Errorf("gzip read: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			gotDecoded = decoded
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(gzResp)
	}))
	defer upstream.Close()

	cfg := &Config{
		Listen:          "127.0.0.1:0",
		UpstreamURL:     upstream.URL + "/zen/v1/chat/completions",
		UpstreamAPIKey:  "sk-upstream-test",
		APIKeys:         []string{"sk-local"},
		UserAgent:       defaultUserAgent,
		AcceptEncoding:  defaultAcceptEncoding,
		OpencodeClient:  defaultOpencodeClient,
		OpencodeProject: "0123456789abcdef",
		OpencodeSession: "ses_fixed1234567890",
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

	// 1. Unauthorized request rejected.
	unauthReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/chat/completions", strings.NewReader(wantReqBody))
	unauthResp, err := http.DefaultClient.Do(unauthReq)
	if err != nil {
		t.Fatal(err)
	}
	unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", unauthResp.StatusCode)
	}

	// 2. Plain JSON body -> auto-gzipped, headers mimicked, gzip SSE response returned verbatim.
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/chat/completions", strings.NewReader(wantReqBody))
	req.Header.Set("Authorization", "Bearer sk-local")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Conversation-Id", "conv-alpha")
	req.Header.Set("X-Session-Id", "client-session")
	req.Header.Set("X-Opencode-Project", "client-project")
	req.Header.Set("X-Opencode-Session", "ses_client")

	client := &http.Client{Transport: &http.Transport{DisableCompression: true}}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("proxy request failed: %v", err)
	}
	respBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	if resp.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected response Content-Encoding=gzip, got %q", resp.Header.Get("Content-Encoding"))
	}
	if !bytes.Equal(respBytes, gzResp) {
		t.Fatalf("client did not receive verbatim gzip response")
	}

	if string(gotDecoded) != wantReqBody {
		t.Fatalf("upstream decoded body = %q, want %q", gotDecoded, wantReqBody)
	}
	if gotHeaders.Get("Content-Encoding") != "gzip" {
		t.Fatalf("upstream Content-Encoding = %q, want gzip", gotHeaders.Get("Content-Encoding"))
	}
	if gotHeaders.Get("Content-Length") != "" {
		// Go matches Content-Length to compressed body bytes.
		if gotHeaders.Get("Content-Length") != strconv.Itoa(gotRawLen) {
			t.Fatalf("Content-Length = %q, want %d", gotHeaders.Get("Content-Length"), gotRawLen)
		}
	}
	assertEqual(t, "Authorization", gotHeaders.Get("Authorization"), "Bearer sk-upstream-test")
	assertEqual(t, "User-Agent", gotHeaders.Get("User-Agent"), defaultUserAgent)
	assertEqual(t, "Accept-Encoding", gotHeaders.Get("Accept-Encoding"), defaultAcceptEncoding)
	assertEqual(t, "X-Opencode-Client", gotHeaders.Get("X-Opencode-Client"), defaultOpencodeClient)
	assertEqual(t, "X-Opencode-Project", gotHeaders.Get("X-Opencode-Project"), "0123456789abcdef")

	for _, h := range []string{"X-Opencode-Session", "X-Opencode-Session-Id", "X-Session-Affinity", "X-Session-Id"} {
		assertEqual(t, h, gotHeaders.Get(h), cfg.OpencodeSession)
	}

	tp := gotHeaders.Get("Traceparent")
	b3 := gotHeaders.Get("B3")
	tpParts := strings.Split(tp, "-")
	b3Parts := strings.Split(b3, "-")
	if len(tpParts) != 4 || len(b3Parts) != 3 || tpParts[1] != b3Parts[0] || tpParts[2] != b3Parts[1] {
		t.Fatalf("traceparent/b3 mismatch: traceparent=%q b3=%q", tp, b3)
	}

	// 3. Pre-gzipped client body is NOT double-compressed.
	preGzipped, err := compressGzip([]byte(wantReqBody))
	if err != nil {
		t.Fatal(err)
	}
	req2, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/chat/completions", bytes.NewReader(preGzipped))
	req2.Header.Set("Authorization", "Bearer sk-local")
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("Content-Encoding", "gzip")
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatalf("second proxy request failed: %v", err)
	}
	resp2.Body.Close()
	if string(gotDecoded) != wantReqBody {
		t.Fatalf("pre-gzipped body was corrupted/double-compressed: got %q", gotDecoded)
	}
	assertEqual(t, "default session", gotHeaders.Get("X-Opencode-Session"), cfg.OpencodeSession)
}

func assertEqual(t *testing.T, label, got, want string) {
	t.Helper()
	if got != want {
		t.Fatalf("%s = %q, want %q", label, got, want)
	}
}

func TestProxyServerUsesUpstreamAddressPreservingSNIAndHost(t *testing.T) {
	t.Parallel()

	var (
		gotSNI  string
		gotHost string
	)
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			gotSNI = r.TLS.ServerName
		}
		gotHost = r.Host
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()

	cfg := &Config{
		Listen:          "127.0.0.1:0",
		UpstreamURL:     "https://opencode.example.com/zen/v1/chat/completions",
		UpstreamAddress: upstream.Listener.Addr().String(),
		UserAgent:       defaultUserAgent,
		AcceptEncoding:  defaultAcceptEncoding,
		OpencodeClient:  defaultOpencodeClient,
		OpencodeProject: "0123456789abcdef",
		OpencodeSession: "ses_fixed1234567890",
	}
	ps, err := NewProxyServer(cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	defer ps.Close()
	// Test server cert only covers 127.0.0.1; verify SNI & Host explicitly below.
	ps.transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}

	ts := httptest.NewServer(ps.Handler())
	defer ts.Close()

	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/chat/completions", strings.NewReader(`{"model":"m"}`))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("proxy request via upstream_address failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	assertEqual(t, "TLS SNI", gotSNI, "opencode.example.com")
	assertEqual(t, "Host header", gotHost, "opencode.example.com")
}

func isLowerHexLen(s string, wantLen int) bool {
	if len(s) != wantLen {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isAlnumLen(s string, wantLen int) bool {
	if len(s) != wantLen {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
			return false
		}
	}
	return true
}

func TestGenerateOpencodeSessionID(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		ts      string
		counter uint64
		wantHex string
	}{
		{
			name:    "matches captured session 1",
			ts:      "2026-12-23T01:45:54.947Z",
			counter: 1,
			wantHex: "d5f6c6ffcffe",
		},
		{
			name:    "matches captured session 2",
			ts:      "2026-12-24T01:29:54.358Z",
			counter: 1,
			wantHex: "d5a54bc49ffe",
		},
		{
			name:    "matches captured session 3",
			ts:      "2026-12-24T01:34:17.178Z",
			counter: 1,
			wantHex: "d5a50b9a5ffe",
		},
		{
			name:    "higher counter",
			ts:      "2026-12-24T01:34:17.178Z",
			counter: 2,
			wantHex: "d5a50b9a5ffd",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			now, err := time.Parse(time.RFC3339Nano, tc.ts)
			if err != nil {
				t.Fatal(err)
			}
			got, err := generateOpencodeSessionID(now, tc.counter)
			if err != nil {
				t.Fatalf("generateOpencodeSessionID failed: %v", err)
			}
			if len(got) != 30 || !strings.HasPrefix(got, "ses_") {
				t.Fatalf("unexpected format: %q", got)
			}
			if gotHex := got[4:16]; gotHex != tc.wantHex {
				t.Fatalf("hex prefix = %q, want %q", gotHex, tc.wantHex)
			}
			if !isAlnumLen(got[16:], 14) {
				t.Fatalf("random suffix = %q, want 14 base62 chars", got[16:])
			}
		})
	}
}
