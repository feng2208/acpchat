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

func hasAnyChatBodyRewrite(rw EndpointRewrite) bool {
	return rw.SystemMsg != "" || len(rw.ReqBody.Config) > 0 || len(rw.ReqBody.Tools) > 0
}

func hasAnyResponsesBodyRewrite(rw ResponsesRewrite) bool {
	return rw.SystemMsg != "" || rw.PromptCacheKey != "" || len(rw.ReqBody.Config) > 0 || len(rw.ReqBody.Tools) > 0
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

func decodeRewriteJSON(raw []byte, contentEncoding string, detectGzipMagic bool) (map[string]any, bool, bool, error) {
	origGzip := isSingleGzipEncoding(contentEncoding) || (detectGzipMagic && hasGzipMagic(raw))
	plain := raw
	if origGzip {
		decoded, decErr := decompressGzip(raw, maxRequestBodyBytes)
		if decErr != nil {
			return nil, true, false, decErr
		}
		plain = decoded
	} else if !detectGzipMagic && strings.TrimSpace(contentEncoding) != "" && !strings.EqualFold(strings.TrimSpace(contentEncoding), "identity") {
		return nil, false, false, nil
	}

	var obj map[string]any
	dec := json.NewDecoder(bytes.NewReader(plain))
	dec.UseNumber()
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return nil, origGzip, false, nil
	}
	return obj, origGzip, true, nil
}

func encodeRewrittenJSON(obj map[string]any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(obj); err != nil {
		return nil, fmt.Errorf("encode rewritten body: %w", err)
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func applyConfigAndTools(obj map[string]any, body ReqBodyRewrite, nameFn func(map[string]any) string) bool {
	changed := false
	for _, entry := range body.Config {
		if entry.Delete {
			delete(obj, entry.Key)
		} else {
			obj[entry.Key] = entry.Value
		}
		changed = true
	}

	if len(body.Tools) > 0 {
		existingTools, ok := obj["tools"].([]any)
		if !ok {
			existingTools = nil
		}
		seenNames := make(map[string]struct{}, len(existingTools))
		for _, item := range existingTools {
			if m, ok := item.(map[string]any); ok {
				if name := nameFn(m); name != "" {
					seenNames[name] = struct{}{}
				}
			}
		}
		for _, tool := range body.Tools {
			name := nameFn(tool)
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
	return changed
}

func rewriteChatRequestBody(raw []byte, contentEncoding string, rw EndpointRewrite) (out []byte, isGzip bool, changed bool, err error) {
	obj, origGzip, ok, err := decodeRewriteJSON(raw, contentEncoding, false)
	if err != nil || !ok {
		return raw, origGzip, false, err
	}

	if rw.SystemMsg != "" {
		sysMsg := map[string]any{
			"role":    "system",
			"content": rw.SystemMsg,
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

	if applyConfigAndTools(obj, rw.ReqBody, extractToolFunctionName) {
		changed = true
	}

	if !changed {
		return raw, origGzip, false, nil
	}

	encoded, err := encodeRewrittenJSON(obj)
	if err != nil {
		return raw, origGzip, false, err
	}
	return encoded, false, true, nil
}

func rewriteResponsesRequestBody(raw []byte, rw ResponsesRewrite) (out []byte, isGzip bool, changed bool, err error) {
	obj, origGzip, ok, err := decodeRewriteJSON(raw, "", true)
	if err != nil || !ok {
		return raw, origGzip, false, err
	}

	if rw.SystemMsg != "" {
		devMsg := map[string]any{
			"type":    "message",
			"role":    "developer",
			"content": rw.SystemMsg,
		}
		switch existing := obj["input"].(type) {
		case []any:
			updated := make([]any, 0, len(existing)+1)
			updated = append(updated, devMsg)
			updated = append(updated, existing...)
			obj["input"] = updated
		case string:
			obj["input"] = []any{
				devMsg,
				map[string]any{
					"type":    "message",
					"role":    "user",
					"content": existing,
				},
			}
		default:
			obj["input"] = []any{devMsg}
		}
		changed = true
	}

	if applyConfigAndTools(obj, rw.ReqBody, extractResponsesToolName) {
		changed = true
	}

	// Apply prompt_cache_key after req_body.config so it always overrides the request body.
	if rw.PromptCacheKey != "" {
		obj["prompt_cache_key"] = rw.PromptCacheKey
		changed = true
	}

	if !changed {
		return raw, origGzip, false, nil
	}

	encoded, err := encodeRewrittenJSON(obj)
	if err != nil {
		return raw, origGzip, false, err
	}
	return encoded, false, true, nil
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

func extractResponsesToolName(tool map[string]any) string {
	if name, ok := tool["name"].(string); ok {
		if trimmed := strings.TrimSpace(name); trimmed != "" {
			return trimmed
		}
	}
	return extractToolFunctionName(tool)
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
