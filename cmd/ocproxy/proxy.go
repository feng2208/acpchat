package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/subtle"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"

	"acpchat/internal/mitm"
)

const maxRequestBodyBytes = 64 << 20 // 64 MiB

// ProxyServer forwards /v1/chat/completions to the configured upstream using opencode's TLS fingerprint and headers.
type ProxyServer struct {
	cfg          *Config
	upstreamURL  *url.URL
	responsesURL *url.URL
	dialer       *net.Dialer
	transport    *http.Transport
	debug        bool
	debugMu      sync.Mutex
	debugOut     io.Writer
	modelsURL    string
	models       atomic.Pointer[modelsSnapshot]
	wg           sync.WaitGroup
}

// NewProxyServer builds a ProxyServer configured to mimic opencode 2.6.6 over HTTP/1.1 with uTLS.
func NewProxyServer(cfg *Config, debug bool) (*ProxyServer, error) {
	parsed, err := url.Parse(cfg.UpstreamURL)
	if err != nil || parsed.Host == "" {
		return nil, fmt.Errorf("invalid upstream_url %q", cfg.UpstreamURL)
	}
	var parsedResponses *url.URL
	if strings.TrimSpace(cfg.UpstreamURLResponses) != "" {
		parsedResponses, err = url.Parse(strings.TrimSpace(cfg.UpstreamURLResponses))
		if err != nil || parsedResponses.Host == "" {
			return nil, fmt.Errorf("invalid upstream_url_responses %q", cfg.UpstreamURLResponses)
		}
	}
	dialer := &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	transport := &http.Transport{
		ForceAttemptHTTP2:     false, // Match opencode HTTP/1.1 ALPN.
		DisableCompression:    true,  // Preserve Accept-Encoding and Content-Encoding verbatim.
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 120 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
	ps := &ProxyServer{
		cfg:          cfg,
		upstreamURL:  parsed,
		responsesURL: parsedResponses,
		dialer:       dialer,
		transport:    transport,
		debug:        debug,
		debugOut:     os.Stdout,
		modelsURL:    defaultModelsURL,
	}
	transport.DialContext = ps.dialContext
	transport.DialTLSContext = ps.dialTLSWithFingerprint
	return ps, nil
}

// Close releases idle upstream connections.
func (ps *ProxyServer) Close() {
	ps.transport.CloseIdleConnections()
}

// Handler returns the HTTP handler serving /healthz, /v1/models, /v1/chat/completions, and /v1/responses.
func (ps *ProxyServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("/v1/models", ps.withAuth(ps.handleModels))
	mux.HandleFunc("/v1/chat/completions", ps.withAuth(ps.handleChatCompletions))
	mux.HandleFunc("/v1/responses", ps.withAuth(ps.handleResponses))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Content-Encoding, X-Conversation-Id, X-Session-Id")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (ps *ProxyServer) dialTarget(addr string) string {
	if ps.cfg.UpstreamAddress != "" {
		return ps.cfg.UpstreamAddress
	}
	return addr
}

func (ps *ProxyServer) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return ps.dialer.DialContext(ctx, network, ps.dialTarget(addr))
}

func (ps *ProxyServer) dialTLSWithFingerprint(ctx context.Context, network, addr string) (net.Conn, error) {
	rawConn, err := ps.dialer.DialContext(ctx, network, ps.dialTarget(addr))
	if err != nil {
		return nil, err
	}

	var (
		rootCAs      *x509.CertPool
		insecureSkip bool
	)
	if ps.transport.TLSClientConfig != nil {
		rootCAs = ps.transport.TLSClientConfig.RootCAs
		insecureSkip = ps.transport.TLSClientConfig.InsecureSkipVerify
	}

	host := addr
	if h, _, splitErr := net.SplitHostPort(addr); splitErr == nil {
		host = h
	}
	ucfg := &utls.Config{
		ServerName:         host,
		RootCAs:            rootCAs,
		InsecureSkipVerify: insecureSkip,
		MinVersion:         utls.VersionTLS12,
		NextProtos:         []string{"http/1.1"},
	}

	uconn := utls.UClient(rawConn, ucfg, utls.HelloCustom)
	if err := uconn.ApplyPreset(mitm.NewOpencodeClientHelloSpec()); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("apply utls preset: %w", err)
	}
	if err := uconn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	return uconn, nil
}

func (ps *ProxyServer) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if len(ps.cfg.APIKeys) > 0 {
			tok, ok := parseBearerToken(r.Header.Get("Authorization"))
			if !ok || !ps.validAPIKey(tok) {
				writeError(w, http.StatusUnauthorized, "Invalid API key", "authentication_error", "invalid_api_key")
				return
			}
		}
		next(w, r)
	}
}

func (ps *ProxyServer) validAPIKey(token string) bool {
	for _, k := range ps.cfg.APIKeys {
		if subtle.ConstantTimeCompare([]byte(token), []byte(k)) == 1 {
			return true
		}
	}
	return false
}

func (ps *ProxyServer) handleChatCompletions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed", "invalid_request_error", "method_not_allowed")
		return
	}
	start := time.Now()
	rawBody, ok := readClientRequestBody(w, r)
	if !ok {
		return
	}

	shouldRewrite := !hasAnyOpencodeHeader(r.Header, ps.cfg.OpencodeHeaders)
	sendBody := rawBody
	bodyIsGzip := isSingleGzipEncoding(r.Header.Get("Content-Encoding"))
	rewritten := false
	if shouldRewrite && hasAnyChatBodyRewrite(ps.cfg.ChatCompletions) {
		nextBody, nextGzip, changed, rwErr := rewriteChatRequestBody(rawBody, r.Header.Get("Content-Encoding"), ps.cfg.ChatCompletions)
		if rwErr != nil && ps.debug {
			log.Printf("[ocproxy] chat body rewrite skipped: %v", rwErr)
		} else if changed {
			sendBody = nextBody
			bodyIsGzip = nextGzip
			rewritten = true
		}
	}

	contentType := strings.TrimSpace(r.Header.Get("Content-Type"))
	if contentType == "" {
		contentType = "application/json"
	}

	var headerRewrites HeaderRewriteList
	if shouldRewrite {
		headerRewrites = ps.cfg.ChatCompletions.ReqHeaders
	}

	ps.forwardUpstream(w, r, upstreamForwardParams{
		start:          start,
		targetURL:      ps.upstreamURL,
		rawBody:        rawBody,
		sendBody:       sendBody,
		bodyIsGzip:     bodyIsGzip,
		contentType:    contentType,
		rewritten:      rewritten,
		headerRewrites: headerRewrites,
	})
}

func (ps *ProxyServer) handleResponses(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed", "invalid_request_error", "method_not_allowed")
		return
	}
	if ps.responsesURL == nil {
		writeError(w, http.StatusNotFound, "upstream_url_responses is not configured", "invalid_request_error", "not_found")
		return
	}
	start := time.Now()
	rawBody, ok := readClientRequestBody(w, r)
	if !ok {
		return
	}

	shouldRewrite := !hasAnyOpencodeHeader(r.Header, ps.cfg.OpencodeHeaders)
	sendBody := rawBody
	bodyIsGzip := hasGzipMagic(rawBody)
	rewritten := false
	if shouldRewrite && hasAnyResponsesBodyRewrite(ps.cfg.Responses) {
		nextBody, nextGzip, changed, rwErr := rewriteResponsesRequestBody(rawBody, ps.cfg.Responses)
		if rwErr != nil && ps.debug {
			log.Printf("[ocproxy] responses body rewrite skipped: %v", rwErr)
		} else if changed {
			sendBody = nextBody
			bodyIsGzip = nextGzip
			rewritten = true
		}
	}

	var headerRewrites HeaderRewriteList
	if shouldRewrite {
		headerRewrites = ps.cfg.Responses.ReqHeaders
	}

	ps.forwardUpstream(w, r, upstreamForwardParams{
		start:          start,
		targetURL:      ps.responsesURL,
		rawBody:        rawBody,
		sendBody:       sendBody,
		bodyIsGzip:     bodyIsGzip,
		contentType:    "application/json",
		rewritten:      rewritten,
		setKeepAlive:   true,
		headerRewrites: headerRewrites,
	})
}

type upstreamForwardParams struct {
	start          time.Time
	targetURL      *url.URL
	rawBody        []byte
	sendBody       []byte
	bodyIsGzip     bool
	contentType    string
	rewritten      bool
	setKeepAlive   bool
	headerRewrites HeaderRewriteList
}

func readClientRequestBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBodyBytes+1))
	if err != nil {
		writeError(w, http.StatusBadRequest, "failed to read request body", "invalid_request_error", "invalid_body")
		return nil, false
	}
	if len(rawBody) > maxRequestBodyBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "request body too large", "invalid_request_error", "body_too_large")
		return nil, false
	}
	return rawBody, true
}

func hasGzipMagic(data []byte) bool {
	return len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b
}

func (ps *ProxyServer) forwardUpstream(w http.ResponseWriter, r *http.Request, p upstreamForwardParams) {
	traceID, err := randomHex(16)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate trace id", "server_error", "rand_error")
		return
	}
	spanID, err := randomHex(8)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate span id", "server_error", "rand_error")
		return
	}
	sessionID := ps.cfg.OpencodeSession

	outReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, p.targetURL.String(), nil)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to build upstream request", "server_error", "request_build_error")
		return
	}
	outReq.Host = p.targetURL.Host
	outReq.Header.Set("Accept", "*/*")
	outReq.Header.Set("Accept-Encoding", ps.cfg.AcceptEncoding)
	outReq.Header.Set("Content-Type", p.contentType)
	outReq.Header.Set("Content-Encoding", "gzip")
	if p.setKeepAlive {
		outReq.Header.Set("Connection", "keep-alive")
	}
	outReq.Header.Set("User-Agent", ps.cfg.UserAgent)
	outReq.Header.Set("X-Opencode-Client", ps.cfg.OpencodeClient)
	outReq.Header.Set("X-Opencode-Project", ps.cfg.OpencodeProject)
	outReq.Header.Set("X-Opencode-Session", sessionID)
	outReq.Header.Set("X-Opencode-Session-Id", sessionID)
	outReq.Header.Set("X-Session-Affinity", sessionID)
	outReq.Header.Set("X-Session-Id", sessionID)
	outReq.Header.Set("Traceparent", fmt.Sprintf("00-%s-%s-01", traceID, spanID))
	outReq.Header.Set("B3", fmt.Sprintf("%s-%s-1", traceID, spanID))

	if ps.cfg.UpstreamAPIKey != "" {
		outReq.Header.Set("Authorization", "Bearer "+ps.cfg.UpstreamAPIKey)
	}

	if len(p.headerRewrites) > 0 {
		applyHeaderRewrites(outReq.Header, p.headerRewrites)
	}

	sendBody := p.sendBody
	bodyIsGzip := p.bodyIsGzip
	wantGzip := isSingleGzipEncoding(outReq.Header.Get("Content-Encoding"))
	if wantGzip && !bodyIsGzip {
		compressed, gzErr := compressGzip(sendBody)
		if gzErr != nil {
			writeError(w, http.StatusInternalServerError, "failed to compress request body", "server_error", "gzip_error")
			return
		}
		sendBody = compressed
		bodyIsGzip = true
	} else if !wantGzip && bodyIsGzip && strings.TrimSpace(outReq.Header.Get("Content-Encoding")) == "" {
		decoded, decErr := decompressGzip(sendBody, maxRequestBodyBytes)
		if decErr != nil {
			writeError(w, http.StatusInternalServerError, "failed to decompress request body", "server_error", "gzip_error")
			return
		}
		sendBody = decoded
		bodyIsGzip = false
	}

	outReq.Body = io.NopCloser(bytes.NewReader(sendBody))
	outReq.ContentLength = int64(len(sendBody))
	outReq.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(sendBody)), nil
	}
	outReq.Header.Set("Content-Length", strconv.Itoa(len(sendBody)))

	var model string
	if !ps.debug {
		model = extractRequestModel(sendBody, outReq.Header.Get("Content-Encoding"))
	}
	resp, err := ps.transport.RoundTrip(outReq)
	if err != nil {
		dur := time.Since(p.start).Round(time.Millisecond)
		if ps.debug {
			ps.emitDebugTrace(debugTrace{
				Timestamp:       p.start,
				Duration:        dur,
				Rewritten:       p.rewritten,
				Err:             fmt.Sprintf("upstream roundtrip: %v", err),
				ClientMethod:    r.Method,
				ClientURI:       r.URL.RequestURI(),
				ClientHeaders:   r.Header,
				ClientBody:      p.rawBody,
				UpstreamMethod:  outReq.Method,
				UpstreamURL:     p.targetURL.String(),
				UpstreamHeaders: outReq.Header,
				UpstreamBody:    sendBody,
			})
		} else {
			log.Printf("[ocproxy] %s %s %s model=%q status=502 rewritten=%v req=%dB dur=%s err=%v",
				r.RemoteAddr, r.Method, r.URL.RequestURI(), model, p.rewritten, len(p.rawBody), dur, err)
		}
		writeError(w, http.StatusBadGateway, fmt.Sprintf("upstream roundtrip: %v", err), "server_error", "upstream_error")
		return
	}
	defer resp.Body.Close()

	copyResponseHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)

	flusher, _ := w.(http.Flusher)
	buf := make([]byte, 32*1024)
	var (
		respBuf   limitedDebugBuffer
		respBytes int64
		traceErr  string
	)
	if ps.debug {
		respBuf.max = defaultMaxDebugBodyBytes
	}
	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			respBytes += int64(n)
			if ps.debug {
				respBuf.Write(buf[:n])
			}
			if _, writeErr := w.Write(buf[:n]); writeErr != nil {
				if ps.debug {
					traceErr = fmt.Sprintf("write response to client: %v", writeErr)
				}
				break
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if readErr != nil {
			if !errors.Is(readErr, io.EOF) && ps.debug {
				traceErr = fmt.Sprintf("read upstream response: %v", readErr)
			}
			break
		}
	}

	dur := time.Since(p.start).Round(time.Millisecond)
	if ps.debug {
		ps.emitDebugTrace(debugTrace{
			Timestamp:         p.start,
			Duration:          dur,
			Rewritten:         p.rewritten,
			Err:               traceErr,
			ClientMethod:      r.Method,
			ClientURI:         r.URL.RequestURI(),
			ClientHeaders:     r.Header,
			ClientBody:        p.rawBody,
			UpstreamMethod:    outReq.Method,
			UpstreamURL:       p.targetURL.String(),
			UpstreamHeaders:   outReq.Header,
			UpstreamBody:      sendBody,
			RespStatus:        resp.Status,
			RespStatusCode:    resp.StatusCode,
			RespHeaders:       resp.Header,
			RespBody:          respBuf.buf.Bytes(),
			RespBodyTruncated: respBuf.truncated,
		})
	} else {
		log.Printf("[ocproxy] %s %s %s model=%q status=%d rewritten=%v req=%dB resp=%dB dur=%s",
			r.RemoteAddr, r.Method, r.URL.RequestURI(), model, resp.StatusCode, p.rewritten, len(p.rawBody), respBytes, dur)
	}
}

func extractRequestModel(body []byte, contentEncoding string) string {
	plain := body
	if isSingleGzipEncoding(contentEncoding) {
		decoded, err := decompressGzip(body, maxRequestBodyBytes)
		if err != nil {
			return ""
		}
		plain = decoded
	}
	var meta struct {
		Model string `json:"model"`
	}
	if err := json.Unmarshal(plain, &meta); err != nil {
		return ""
	}
	return meta.Model
}

func isSingleGzipEncoding(contentEncoding string) bool {
	encs := parseEncodings(contentEncoding)
	return len(encs) == 1 && (encs[0] == "gzip" || encs[0] == "x-gzip")
}

func compressGzip(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(data); err != nil {
		_ = gw.Close()
		return nil, err
	}
	if err := gw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

var hopByHopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Proxy-Connection",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

func copyResponseHeaders(dst, src http.Header) {
	cleaned := src.Clone()
	for _, connVal := range cleaned.Values("Connection") {
		for _, tok := range strings.Split(connVal, ",") {
			if name := strings.TrimSpace(tok); name != "" {
				cleaned.Del(name)
			}
		}
	}
	for _, h := range hopByHopHeaders {
		cleaned.Del(h)
	}
	for k, vals := range cleaned {
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func parseBearerToken(header string) (string, bool) {
	header = strings.TrimSpace(header)
	if len(header) < len("Bearer ") || !strings.EqualFold(header[:len("Bearer ")], "Bearer ") {
		return "", false
	}
	tok := strings.TrimSpace(header[len("Bearer "):])
	return tok, tok != ""
}

func writeError(w http.ResponseWriter, status int, msg, errType, code string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]any{
			"message": msg,
			"type":    errType,
			"code":    code,
		},
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}
