package main

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const defaultMaxDebugBodyBytes = 4 << 20 // 4 MiB per logged section

type debugTrace struct {
	Timestamp time.Time
	Duration  time.Duration
	Rewritten bool
	Err       string

	ClientMethod  string
	ClientURI     string
	ClientHeaders http.Header
	ClientBody    []byte

	UpstreamMethod  string
	UpstreamURL     string
	UpstreamHeaders http.Header
	UpstreamBody    []byte

	RespStatus        string
	RespStatusCode    int
	RespHeaders       http.Header
	RespBody          []byte
	RespBodyTruncated bool
}

func (ps *ProxyServer) emitDebugTrace(tr debugTrace) {
	if !ps.debug {
		return
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\n==================== [OCPROXY DEBUG %s] rewritten=%v (%s) ====================\n",
		tr.Timestamp.Format("2006-01-02 15:04:05.000"), tr.Rewritten, tr.Duration.Round(time.Millisecond))

	fmt.Fprintf(&b, "--- 1. 客户端请求 (Client Request: %s %s) ---\n", tr.ClientMethod, tr.ClientURI)
	writeDebugHeaders(&b, tr.ClientHeaders)
	writeDebugBody(&b, tr.ClientBody, tr.ClientHeaders.Get("Content-Encoding"), false)

	fmt.Fprintf(&b, "--- 2. 发往上游的请求 (Upstream Request: %s %s) ---\n", tr.UpstreamMethod, tr.UpstreamURL)
	writeDebugHeaders(&b, tr.UpstreamHeaders)
	writeDebugBody(&b, tr.UpstreamBody, tr.UpstreamHeaders.Get("Content-Encoding"), false)

	if tr.RespStatusCode > 0 || len(tr.RespHeaders) > 0 || len(tr.RespBody) > 0 {
		statusLine := tr.RespStatus
		if statusLine == "" {
			statusLine = fmt.Sprintf("%d", tr.RespStatusCode)
		}
		fmt.Fprintf(&b, "--- 3. 上游响应 (Upstream Response: %s) ---\n", statusLine)
		writeDebugHeaders(&b, tr.RespHeaders)
		writeDebugBody(&b, tr.RespBody, tr.RespHeaders.Get("Content-Encoding"), tr.RespBodyTruncated)
	}
	if tr.Err != "" {
		fmt.Fprintf(&b, "--- Error ---\n%s\n", tr.Err)
	}
	b.WriteString("===========================================================================================\n")

	ps.debugMu.Lock()
	_, _ = io.WriteString(ps.debugOut, b.String())
	ps.debugMu.Unlock()
}

func writeDebugHeaders(b *strings.Builder, h http.Header) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(h); err != nil {
		fmt.Fprintf(b, "%v\n", h)
		return
	}
	b.Write(buf.Bytes())
}

func writeDebugBody(b *strings.Builder, raw []byte, contentEncoding string, truncated bool) {
	if len(raw) == 0 {
		b.WriteString("<empty>\n")
		return
	}
	if truncated {
		b.WriteString("[truncated]\n")
	}
	text := decodeBodyForDebug(raw, contentEncoding, truncated, defaultMaxDebugBodyBytes)
	trimmed := strings.TrimSpace(text)
	if (strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")) && json.Valid([]byte(trimmed)) {
		var parsed any
		dec := json.NewDecoder(strings.NewReader(trimmed))
		dec.UseNumber()
		if err := dec.Decode(&parsed); err == nil {
			var buf bytes.Buffer
			enc := json.NewEncoder(&buf)
			enc.SetEscapeHTML(false)
			enc.SetIndent("", "  ")
			if err := enc.Encode(parsed); err == nil {
				b.Write(buf.Bytes())
				return
			}
		}
	}
	b.WriteString(text)
	if !strings.HasSuffix(text, "\n") {
		b.WriteByte('\n')
	}
}

func decodeBodyForDebug(raw []byte, contentEncoding string, capturedTrunc bool, maxBytes int) string {
	encs := parseEncodings(contentEncoding)
	if len(encs) == 0 || len(raw) == 0 {
		return string(raw)
	}
	label := strings.Join(encs, ", ")
	if capturedTrunc {
		return fmt.Sprintf("[%s body truncated at %d bytes; cannot decompress]", label, len(raw))
	}
	data := raw
	for i := len(encs) - 1; i >= 0; i-- {
		var (
			r   io.ReadCloser
			err error
		)
		switch encs[i] {
		case "gzip", "x-gzip":
			r, err = gzip.NewReader(bytes.NewReader(data))
		case "deflate":
			r, err = zlib.NewReader(bytes.NewReader(data))
		default:
			return fmt.Sprintf("[compressed body (%s, %d bytes); decompression not supported]", label, len(raw))
		}
		if err != nil {
			return fmt.Sprintf("[%s decompress failed: %v]", encs[i], err)
		}
		decoded, readErr := io.ReadAll(io.LimitReader(r, int64(maxBytes)+1))
		_ = r.Close()
		if readErr != nil {
			return fmt.Sprintf("[%s decompress failed: %v]", encs[i], readErr)
		}
		if len(decoded) > maxBytes {
			return string(decoded[:maxBytes]) + "\n[truncated]"
		}
		data = decoded
	}
	return string(data)
}

func parseEncodings(contentEncoding string) []string {
	parts := strings.Split(contentEncoding, ",")
	var encs []string
	for _, p := range parts {
		enc := strings.ToLower(strings.TrimSpace(p))
		if enc == "" || enc == "identity" {
			continue
		}
		encs = append(encs, enc)
	}
	return encs
}

type limitedDebugBuffer struct {
	max       int
	buf       bytes.Buffer
	truncated bool
}

func (b *limitedDebugBuffer) Write(p []byte) {
	if b.max <= 0 {
		if len(p) > 0 {
			b.truncated = true
		}
		return
	}
	remaining := b.max - b.buf.Len()
	if remaining <= 0 {
		if len(p) > 0 {
			b.truncated = true
		}
		return
	}
	if len(p) > remaining {
		_, _ = b.buf.Write(p[:remaining])
		b.truncated = true
		return
	}
	_, _ = b.buf.Write(p)
}
