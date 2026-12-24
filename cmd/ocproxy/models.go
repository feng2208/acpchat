package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	defaultModelsURL   = "https://opencode.ai/inference/v1/models"
	modelsFetchTimeout = 30 * time.Second
	maxModelsBodyBytes = 16 << 20 // 16 MiB
)

type modelsSnapshot struct {
	body  []byte
	count int
}

// StartModelsFetch launches a single bounded background fetch for upstream model metadata.
func (ps *ProxyServer) StartModelsFetch(ctx context.Context) {
	ps.wg.Add(1)
	go func() {
		defer ps.wg.Done()
		fetchCtx, cancel := context.WithTimeout(ctx, modelsFetchTimeout)
		defer cancel()
		if err := ps.fetchAndStoreModels(fetchCtx); err != nil {
			log.Printf("[ocproxy] fetch models from %s failed: %v", ps.modelsURL, err)
		}
	}()
}

// Wait blocks until background goroutines started by ProxyServer exit.
func (ps *ProxyServer) Wait() {
	ps.wg.Wait()
}

func (ps *ProxyServer) fetchAndStoreModels(ctx context.Context) error {
	parsedURL, err := url.Parse(ps.modelsURL)
	if err != nil || parsedURL.Host == "" {
		return fmt.Errorf("invalid models url %q", ps.modelsURL)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ps.modelsURL, nil)
	if err != nil {
		return fmt.Errorf("build models request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Encoding", "gzip")
	req.Header.Set("User-Agent", ps.cfg.UserAgent)

	rt := http.RoundTripper(ps.transport)
	if ps.cfg.UpstreamAddress != "" && !strings.EqualFold(parsedURL.Hostname(), ps.upstreamURL.Hostname()) {
		rt = http.DefaultTransport
	}

	resp, err := rt.RoundTrip(req)
	if err != nil {
		return fmt.Errorf("request models: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxModelsBodyBytes+1))
	if err != nil {
		return fmt.Errorf("read models response: %w", err)
	}
	if len(raw) > maxModelsBodyBytes {
		return fmt.Errorf("models response exceeded %d bytes", maxModelsBodyBytes)
	}
	if isSingleGzipEncoding(resp.Header.Get("Content-Encoding")) {
		decoded, decErr := decompressGzip(raw, maxModelsBodyBytes)
		if decErr != nil {
			return fmt.Errorf("decompress models response: %w", decErr)
		}
		raw = decoded
	}

	filtered, freeCount, totalCount, err := filterFreeModels(raw)
	if err != nil {
		return fmt.Errorf("filter models: %w", err)
	}
	ps.models.Store(&modelsSnapshot{
		body:  filtered,
		count: freeCount,
	})
	log.Printf("[ocproxy] loaded %d/%d free models from %s", freeCount, totalCount, ps.modelsURL)
	return nil
}

func filterFreeModels(raw []byte) ([]byte, int, int, error) {
	var doc struct {
		Object string            `json:"object"`
		Data   []json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, 0, 0, fmt.Errorf("decode models json: %w", err)
	}
	if doc.Object == "" {
		doc.Object = "list"
	}

	free := make([]json.RawMessage, 0, len(doc.Data))
	for i, item := range doc.Data {
		var meta struct {
			Cost *struct {
				Text *struct {
					Input *struct {
						Price *float64 `json:"price"`
					} `json:"input"`
				} `json:"text"`
			} `json:"cost"`
		}
		if err := json.Unmarshal(item, &meta); err != nil {
			return nil, 0, 0, fmt.Errorf("decode data[%d]: %w", i, err)
		}
		if meta.Cost != nil &&
			meta.Cost.Text != nil &&
			meta.Cost.Text.Input != nil &&
			meta.Cost.Text.Input.Price != nil &&
			*meta.Cost.Text.Input.Price == 0 {
			free = append(free, item)
		}
	}

	out := struct {
		Object string            `json:"object"`
		Data   []json.RawMessage `json:"data"`
	}{
		Object: doc.Object,
		Data:   free,
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(out); err != nil {
		return nil, 0, 0, fmt.Errorf("encode filtered models: %w", err)
	}
	return buf.Bytes(), len(free), len(doc.Data), nil
}

func (ps *ProxyServer) handleModels(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed", "invalid_request_error", "method_not_allowed")
		return
	}
	start := time.Now()
	snap := ps.models.Load()
	if snap == nil {
		dur := time.Since(start).Round(time.Millisecond)
		log.Printf("[ocproxy] %s %s %s status=503 models=0 dur=%s err=models_unavailable",
			r.RemoteAddr, r.Method, r.URL.RequestURI(), dur)
		writeError(w, http.StatusServiceUnavailable, "models list is not ready yet", "server_error", "models_unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(snap.body); err != nil {
		log.Printf("[ocproxy] write /v1/models response: %v", err)
	}
	dur := time.Since(start).Round(time.Millisecond)
	log.Printf("[ocproxy] %s %s %s status=200 models=%d dur=%s",
		r.RemoteAddr, r.Method, r.URL.RequestURI(), snap.count, dur)
}
