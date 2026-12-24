package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFilterFreeModels(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		input     string
		wantIDs   []string
		wantTotal int
		wantErr   bool
	}{
		{
			name: "keeps only explicit zero input price",
			input: `{
				"object": "list",
				"data": [
					{"id": "free-int", "name": "Free & Fast", "cost": {"text": {"input": {"price": 0}, "output": {"price": 0}}}},
					{"id": "free-float", "cost": {"text": {"input": {"price": 0.0}}}},
					{"id": "paid-int", "cost": {"text": {"input": {"price": 2}}}},
					{"id": "paid-float", "cost": {"text": {"input": {"price": 0.1}}}},
					{"id": "missing-cost"},
					{"id": "missing-text", "cost": {}},
					{"id": "missing-input", "cost": {"text": {}}},
					{"id": "missing-price", "cost": {"text": {"input": {}}}},
					{"id": "null-price", "cost": {"text": {"input": {"price": null}}}}
				]
			}`,
			wantIDs:   []string{"free-int", "free-float"},
			wantTotal: 9,
		},
		{
			name:      "empty list encodes as array not null",
			input:     `{"data":[{"id":"paid","cost":{"text":{"input":{"price":1}}}}]}`,
			wantIDs:   []string{},
			wantTotal: 1,
		},
		{
			name:    "invalid json returns error",
			input:   `{not json`,
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			gotBytes, gotFree, gotTotal, err := filterFreeModels([]byte(tc.input))
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("filterFreeModels failed: %v", err)
			}
			if gotFree != len(tc.wantIDs) {
				t.Fatalf("free count = %d, want %d", gotFree, len(tc.wantIDs))
			}
			if gotTotal != tc.wantTotal {
				t.Fatalf("total count = %d, want %d", gotTotal, tc.wantTotal)
			}
			if strings.Contains(string(gotBytes), `\u0026`) {
				t.Fatalf("expected unescaped HTML characters, got %s", gotBytes)
			}
			var decoded struct {
				Object string `json:"object"`
				Data   []struct {
					ID   string `json:"id"`
					Name string `json:"name"`
				} `json:"data"`
			}
			if err := json.Unmarshal(gotBytes, &decoded); err != nil {
				t.Fatalf("unmarshal filtered output: %v", err)
			}
			if decoded.Object != "list" {
				t.Fatalf("object = %q, want %q", decoded.Object, "list")
			}
			if decoded.Data == nil {
				t.Fatal("expected non-nil data slice")
			}
			if len(decoded.Data) != len(tc.wantIDs) {
				t.Fatalf("len(data) = %d, want %d", len(decoded.Data), len(tc.wantIDs))
			}
			for i, wantID := range tc.wantIDs {
				if decoded.Data[i].ID != wantID {
					t.Fatalf("data[%d].id = %q, want %q", i, decoded.Data[i].ID, wantID)
				}
			}
			if tc.name == "keeps only explicit zero input price" && decoded.Data[0].Name != "Free & Fast" {
				t.Fatalf("expected extra field preserved, got name=%q", decoded.Data[0].Name)
			}
		})
	}
}

func TestModelsEndpointAsyncFetchAndAuth(t *testing.T) {
	t.Parallel()
	const payload = `{"object":"list","data":[
		{"id":"big-pickle","object":"model","cost":{"text":{"input":{"price":0},"output":{"price":0}}}},
		{"id":"paid-model","object":"model","cost":{"text":{"input":{"price":3},"output":{"price":15}}}},
		{"id":"no-price-model","object":"model"}
	]}`
	gzPayload, err := compressGzip([]byte(payload))
	if err != nil {
		t.Fatal(err)
	}

	var gotUA, gotAccept, gotAcceptEnc string
	modelsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		gotAccept = r.Header.Get("Accept")
		gotAcceptEnc = r.Header.Get("Accept-Encoding")
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(gzPayload)
	}))
	defer modelsSrv.Close()

	cfg := &Config{
		Listen:          "127.0.0.1:0",
		UpstreamURL:     "https://opencode.example.com/inference/openai/v1/chat/completions",
		UpstreamAddress: "127.0.0.1:9", // unrelated host ensures models fetch doesn't reuse wrong override
		APIKeys:         []string{"local-secret"},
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
	ps.modelsURL = modelsSrv.URL

	handler := ps.Handler()

	// Unauthenticated request rejected.
	req := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}

	// Non-GET rejected.
	req = httptest.NewRequest(http.MethodPost, "/v1/models", nil)
	req.Header.Set("Authorization", "Bearer local-secret")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("post status = %d, want %d", rec.Code, http.StatusMethodNotAllowed)
	}

	// Before fetch completes -> 503.
	req = httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	req.Header.Set("Authorization", "Bearer local-secret")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("before fetch status = %d, want %d", rec.Code, http.StatusServiceUnavailable)
	}

	// Run async fetch and wait for completion.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ps.StartModelsFetch(ctx)
	ps.Wait()

	assertEqual(t, "models UA", gotUA, defaultUserAgent)
	assertEqual(t, "models Accept", gotAccept, "application/json")
	assertEqual(t, "models Accept-Encoding", gotAcceptEnc, "gzip")

	req = httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	req.Header.Set("Authorization", "Bearer local-secret")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("after fetch status = %d, want %d", rec.Code, http.StatusOK)
	}

	var resp struct {
		Object string `json:"object"`
		Data   []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	assertEqual(t, "object", resp.Object, "list")
	if len(resp.Data) != 1 {
		t.Fatalf("filtered count = %d, want 1", len(resp.Data))
	}
	assertEqual(t, "filtered id", resp.Data[0].ID, "big-pickle")
}

func TestModelsFetchFailureKeepsCacheUnavailable(t *testing.T) {
	t.Parallel()
	modelsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "upstream down", http.StatusBadGateway)
	}))
	defer modelsSrv.Close()

	cfg := &Config{
		Listen:          "127.0.0.1:0",
		UpstreamURL:     "http://127.0.0.1:9/v1/chat/completions",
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
	ps.modelsURL = modelsSrv.URL

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ps.StartModelsFetch(ctx)
	ps.Wait()

	req := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	rec := httptest.NewRecorder()
	ps.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status after failure = %d, want %d", rec.Code, http.StatusServiceUnavailable)
	}
}
