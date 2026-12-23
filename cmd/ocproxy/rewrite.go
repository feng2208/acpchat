package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

func hasAnyOpencodeHeader(h http.Header, configured []string) bool {
	for _, name := range configured {
		for _, v := range h.Values(name) {
			if strings.TrimSpace(v) != "" {
				return true
			}
		}
	}
	return false
}

func hasAnyBodyRewrite(cfg *Config) bool {
	return cfg.SystemMsg != "" || len(cfg.ReqBody.Config) > 0 || len(cfg.ReqBody.Tools) > 0
}

func decompressGzip(data []byte, maxBytes int) ([]byte, error) {
	gr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("gzip reader: %w", err)
	}
	defer gr.Close()
	decoded, err := io.ReadAll(io.LimitReader(gr, int64(maxBytes)+1))
	if err != nil {
		return nil, fmt.Errorf("gzip read: %w", err)
	}
	if len(decoded) > maxBytes {
		return nil, fmt.Errorf("decompressed body exceeds %d bytes", maxBytes)
	}
	return decoded, nil
}

func rewriteRequestBody(raw []byte, contentEncoding string, cfg *Config) (out []byte, isGzip bool, changed bool, err error) {
	origGzip := isSingleGzipEncoding(contentEncoding)
	plain := raw
	if origGzip {
		decoded, decErr := decompressGzip(raw, maxRequestBodyBytes)
		if decErr != nil {
			return raw, true, false, decErr
		}
		plain = decoded
	} else if strings.TrimSpace(contentEncoding) != "" && !strings.EqualFold(strings.TrimSpace(contentEncoding), "identity") {
		return raw, false, false, nil
	}

	var obj map[string]any
	dec := json.NewDecoder(bytes.NewReader(plain))
	dec.UseNumber()
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return raw, origGzip, false, nil
	}

	if cfg.SystemMsg != "" {
		sysMsg := map[string]any{
			"role":    "system",
			"content": cfg.SystemMsg,
		}
		existing, ok := obj["messages"].([]any)
		if !ok {
			obj["messages"] = []any{sysMsg}
		} else {
			updated := make([]any, 0, len(existing)+1)
			updated = append(updated, sysMsg)
			updated = append(updated, existing...)
			obj["messages"] = updated
		}
		changed = true
	}

	for _, entry := range cfg.ReqBody.Config {
		if entry.Delete {
			delete(obj, entry.Key)
		} else {
			obj[entry.Key] = entry.Value
		}
		changed = true
	}

	if len(cfg.ReqBody.Tools) > 0 {
		existingTools, ok := obj["tools"].([]any)
		if !ok {
			existingTools = nil
		}
		seenNames := make(map[string]struct{}, len(existingTools))
		for _, item := range existingTools {
			if m, ok := item.(map[string]any); ok {
				if name := extractToolFunctionName(m); name != "" {
					seenNames[name] = struct{}{}
				}
			}
		}
		for _, tool := range cfg.ReqBody.Tools {
			name := extractToolFunctionName(tool)
			if name != "" {
				if _, exists := seenNames[name]; exists {
					continue
				}
				seenNames[name] = struct{}{}
			}
			existingTools = append(existingTools, tool)
			changed = true
		}
		obj["tools"] = existingTools
	}

	if !changed {
		return raw, origGzip, false, nil
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(obj); err != nil {
		return raw, origGzip, false, fmt.Errorf("encode rewritten body: %w", err)
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), false, true, nil
}

func extractToolFunctionName(tool map[string]any) string {
	fn, ok := tool["function"].(map[string]any)
	if !ok {
		return ""
	}
	name, ok := fn["name"].(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(name)
}

func applyHeaderRewrites(h http.Header, rules HeaderRewriteList) {
	for _, rule := range rules {
		if strings.EqualFold(rule.Name, "Content-Length") || strings.EqualFold(rule.Name, "Host") {
			continue
		}
		if rule.Delete {
			h.Del(rule.Name)
			continue
		}
		h.Del(rule.Name)
		for _, v := range rule.Values {
			h.Add(rule.Name, v)
		}
	}
}
