package mitm

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultMaxCaptureBytes = 4 << 20 // 4 MiB per request/response body log
	tlsHandshakeTimeout    = 10 * time.Second
	traceURLSubstring      = "/chat/completions"
	responsesURLSubstring  = "/v1/responses"
)

type targetHostKey struct{}

// Trace holds one captured HTTP(S) exchange forwarded through the local MITM proxy.
type Trace struct {
	Timestamp             time.Time
	Method                string
	URL                   string
	RequestHeaders        http.Header
	StrippedHeaders       []string
	RequestBody           string
	RequestBodyTruncated  bool
	StatusCode            int
	Status                string
	ResponseHeaders       http.Header
	ResponseBody          string
	ResponseBodyTruncated bool
	Duration              time.Duration
	Error                 string
	IsWebSocket           bool
}

// Proxy is a loopback-only HTTP/HTTPS MITM forward proxy that logs redacted requests and plaintext responses.
type Proxy struct {
	ca              *ephemCA
	listener        net.Listener
	mitmListener    *chanListener
	proxyServer     *http.Server
	mitmServer      *http.Server
	transport       *http.Transport
	dialer          *net.Dialer
	onTrace         func(Trace)
	maxCaptureBytes int

	ptMu            sync.RWMutex
	activePT        *Passthrough
	blockUnhijacked atomic.Bool
	shutdownCtx     context.Context
	shutdownCancel  context.CancelFunc

	closing atomic.Bool
	once    sync.Once
	wg      sync.WaitGroup
}

// New starts a loopback MITM proxy on 127.0.0.1 with an ephemeral in-memory root CA.
// Outbound requests preserve Accept-Encoding verbatim (with DisableCompression enabled) and decode gzip/deflate only for trace logging.
func New(onTrace func(Trace)) (*Proxy, error) {
	ca, err := newEphemCA()
	if err != nil {
		return nil, err
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = ca.Close()
		return nil, fmt.Errorf("listen loopback mitm proxy: %w", err)
	}

	dialer := &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	transport := &http.Transport{
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     false, // Match opencode HTTP/1.1 ALPN.
		DisableCompression:    true,  // Preserve Accept-Encoding verbatim and avoid altering response headers.
		MaxIdleConns:          32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: time.Second,
	}

	shutdownCtx, shutdownCancel := context.WithCancel(context.Background())
	p := &Proxy{
		ca:              ca,
		listener:        ln,
		mitmListener:    newChanListener(ln.Addr()),
		transport:       transport,
		dialer:          dialer,
		onTrace:         onTrace,
		maxCaptureBytes: defaultMaxCaptureBytes,
		shutdownCtx:     shutdownCtx,
		shutdownCancel:  shutdownCancel,
	}
	transport.DialTLSContext = p.dialTLSWithFingerprint

	p.proxyServer = &http.Server{
		Handler:           http.HandlerFunc(p.handleProxy),
		ReadHeaderTimeout: 15 * time.Second,
	}
	p.mitmServer = &http.Server{
		Handler:           http.HandlerFunc(p.handleMITMRequest),
		ReadHeaderTimeout: 15 * time.Second,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if mc, ok := c.(*mitmConn); ok {
				return context.WithValue(ctx, targetHostKey{}, mc.targetHost)
			}
			return ctx
		},
	}

	p.wg.Add(2)
	go func() {
		defer p.wg.Done()
		_ = p.proxyServer.Serve(p.listener)
	}()
	go func() {
		defer p.wg.Done()
		_ = p.mitmServer.Serve(p.mitmListener)
	}()

	return p, nil
}

// URL returns the loopback proxy URL (e.g. http://127.0.0.1:54321).
func (p *Proxy) URL() string {
	return "http://" + p.listener.Addr().String()
}

// CACertPath returns the filesystem path of the temporary public root CA certificate PEM.
func (p *Proxy) CACertPath() string {
	return p.ca.certPEM
}

// Env returns a copy of base configured to route HTTP/HTTPS traffic through this proxy and trust its CA.
func (p *Proxy) Env(base []string) []string {
	proxyURL := p.URL()
	caPath := p.CACertPath()
	overrides := []envPair{
		{"HTTP_PROXY", proxyURL},
		{"http_proxy", proxyURL},
		{"HTTPS_PROXY", proxyURL},
		{"https_proxy", proxyURL},
		{"ALL_PROXY", proxyURL},
		{"all_proxy", proxyURL},
		{"NO_PROXY", "localhost,127.0.0.1,::1"},
		{"no_proxy", "localhost,127.0.0.1,::1"},
		{"NODE_EXTRA_CA_CERTS", caPath},
		{"SSL_CERT_FILE", caPath},
		{"REQUESTS_CA_BUNDLE", caPath},
		{"CURL_CA_BUNDLE", caPath},
		{"DENO_CERT", caPath},
	}
	return mergeEnv(base, overrides)
}

// SetPassthrough installs or clears the active one-shot /v2/chat/completions passthrough descriptor.
func (p *Proxy) SetPassthrough(pt *Passthrough) {
	p.ptMu.Lock()
	p.activePT = pt
	p.ptMu.Unlock()
}

func (p *Proxy) getPassthrough() *Passthrough {
	p.ptMu.RLock()
	pt := p.activePT
	p.ptMu.RUnlock()
	return pt
}

// SetBlockUnhijacked controls whether unhijacked POST /chat/completions requests are
// short-circuited locally with a synthetic empty stop instead of being forwarded upstream.
func (p *Proxy) SetBlockUnhijacked(block bool) {
	p.blockUnhijacked.Store(block)
}

// Close shuts down the proxy listeners, idle connections, and removes the temporary CA certificate file.
func (p *Proxy) Close() error {
	var closeErr error
	p.once.Do(func() {
		p.closing.Store(true)
		p.shutdownCancel()
		_ = p.mitmListener.Close()
		_ = p.proxyServer.Close()
		_ = p.mitmServer.Close()
		p.transport.CloseIdleConnections()
		p.wg.Wait()
		if err := p.ca.Close(); err != nil {
			closeErr = err
		}
	})
	return closeErr
}

func (p *Proxy) handleProxy(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.forwardHTTP(w, r, r.URL.Scheme, r.URL.Host)
}

func (p *Proxy) handleMITMRequest(w http.ResponseWriter, r *http.Request) {
	targetHost, _ := r.Context().Value(targetHostKey{}).(string)
	if targetHost == "" {
		targetHost = r.Host
	}
	if isWebSocketUpgrade(r) {
		p.handleWebSocketTunnel(w, r, targetHost)
		return
	}
	p.forwardHTTP(w, r, "https", targetHost)
}

func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	clientConn, bufRW, err := hijacker.Hijack()
	if err != nil {
		return
	}

	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = clientConn.Close()
		return
	}

	var baseConn net.Conn = clientConn
	if bufRW != nil && bufRW.Reader.Buffered() > 0 {
		baseConn = &bufferedConn{Conn: clientConn, r: io.MultiReader(bufRW.Reader, clientConn)}
	}

	targetHost := r.Host
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			name := hello.ServerName
			if name == "" {
				name = targetHost
			}
			return p.ca.leafCertificate(name)
		},
	}

	tlsConn := tls.Server(baseConn, tlsCfg)
	hsCtx, cancel := context.WithTimeout(r.Context(), tlsHandshakeTimeout)
	err = tlsConn.HandshakeContext(hsCtx)
	cancel()
	if err != nil {
		_ = tlsConn.Close()
		return
	}

	wrapped := &mitmConn{Conn: tlsConn, targetHost: targetHost}
	if !p.mitmListener.enqueue(wrapped) {
		_ = wrapped.Close()
	}
}

func (p *Proxy) handleWebSocketTunnel(w http.ResponseWriter, r *http.Request, targetHost string) {
	start := time.Now()
	fullURL := "https://" + targetHost + r.URL.RequestURI()
	shouldTrace := shouldTraceURL(fullURL)
	var trace Trace
	if shouldTrace {
		trace = Trace{
			Timestamp:      start,
			Method:         r.Method,
			URL:            fullURL,
			RequestHeaders: RedactHeadersKeepAuth(r.Header),
			IsWebSocket:    true,
		}
	}

	dialAddr := ensurePort(targetHost, "443")
	upConn, err := p.dialTLSWithFingerprint(r.Context(), "tcp", dialAddr)
	if err != nil {
		msg := fmt.Sprintf("dial websocket upstream %s: %v", dialAddr, err)
		if shouldTrace {
			trace.Duration = time.Since(start)
			trace.Error = msg
			p.emit(trace)
		}
		http.Error(w, msg, http.StatusBadGateway)
		return
	}
	defer upConn.Close()

	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	if err := outReq.Write(upConn); err != nil {
		msg := fmt.Sprintf("write websocket upgrade: %v", err)
		if shouldTrace {
			trace.Duration = time.Since(start)
			trace.Error = msg
			p.emit(trace)
		}
		http.Error(w, msg, http.StatusBadGateway)
		return
	}

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		msg := "hijacking not supported for websocket"
		if shouldTrace {
			trace.Duration = time.Since(start)
			trace.Error = msg
			p.emit(trace)
		}
		http.Error(w, msg, http.StatusInternalServerError)
		return
	}
	clientConn, bufRW, err := hijacker.Hijack()
	if err != nil {
		if shouldTrace {
			trace.Duration = time.Since(start)
			trace.Error = fmt.Sprintf("hijack websocket client: %v", err)
			p.emit(trace)
		}
		return
	}
	defer clientConn.Close()

	var clientReader io.Reader = clientConn
	if bufRW != nil && bufRW.Reader.Buffered() > 0 {
		clientReader = io.MultiReader(bufRW.Reader, clientConn)
	}

	if shouldTrace {
		trace.Duration = time.Since(start)
		p.emit(trace)
	}

	var wsWG sync.WaitGroup
	wsWG.Add(2)
	go func() {
		defer wsWG.Done()
		_, _ = io.Copy(upConn, clientReader)
		if tc, ok := upConn.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wsWG.Done()
		_, _ = io.Copy(clientConn, upConn)
		if tc, ok := clientConn.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		}
	}()
	wsWG.Wait()
}

func (p *Proxy) forwardHTTP(w http.ResponseWriter, r *http.Request, scheme, host string) {
	start := time.Now()
	outURL := *r.URL
	if scheme != "" {
		outURL.Scheme = scheme
	}
	if outURL.Scheme == "" {
		outURL.Scheme = "http"
	}
	if host != "" {
		outURL.Host = host
	}
	if outURL.Host == "" {
		outURL.Host = r.Host
	}

	fullURL := outURL.String()
	isChatURL := isChatCompletionsURL(fullURL)
	if isChatURL && r.Method == http.MethodPost {
		pt := p.getPassthrough()
		block := p.blockUnhijacked.Load()
		if pt != nil || block {
			origReqBody := readAndDrainBody(r.Body, p.maxCaptureBytes)
			agentInfo := inspectAgentRequest(origReqBody, r.Header.Get("Content-Encoding"), p.maxCaptureBytes)
			if pt != nil && !agentInfo.isAuxiliary && pt.TryClaim() {
				p.handlePassthrough(w, r, pt, fullURL, start, agentInfo)
				return
			}
			if block {
				p.handleBlockedChatRequest(w, r, fullURL, start, origReqBody, agentInfo)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(origReqBody))
			r.ContentLength = int64(len(origReqBody))
		}
	}
	shouldTrace := shouldTraceURL(fullURL) && p.onTrace != nil

	var trace Trace
	if shouldTrace {
		trace = Trace{
			Timestamp:      start,
			Method:         r.Method,
			URL:            fullURL,
			RequestHeaders: RedactHeadersKeepAuth(r.Header),
		}
	}

	outHeader := cloneAndStripHopByHop(r.Header)

	var reqCap *captureReadCloser
	outBody := r.Body
	if shouldTrace && r.Body != nil && r.Body != http.NoBody {
		reqCap = newCaptureReadCloser(r.Body, p.maxCaptureBytes)
		outBody = reqCap
	}

	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, fullURL, outBody)
	if err != nil {
		msg := fmt.Sprintf("build upstream request: %v", err)
		if shouldTrace {
			trace.Duration = time.Since(start)
			trace.Error = msg
			p.emit(trace)
		}
		http.Error(w, msg, http.StatusBadGateway)
		return
	}
	outReq.Header = outHeader
	outReq.Host = r.Host
	outReq.ContentLength = r.ContentLength

	resp, err := p.transport.RoundTrip(outReq)
	if reqCap != nil {
		rawReq, reqTrunc := reqCap.capturedBytes()
		trace.RequestBody, trace.RequestBodyTruncated = decodeBodyForLog(
			rawReq,
			r.Header.Get("Content-Encoding"),
			reqTrunc,
			p.maxCaptureBytes,
		)
	}
	if err != nil {
		msg := fmt.Sprintf("upstream roundtrip: %v", err)
		if shouldTrace {
			trace.Duration = time.Since(start)
			trace.Error = msg
			p.emit(trace)
		}
		http.Error(w, msg, http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	if shouldTrace {
		trace.StatusCode = resp.StatusCode
		trace.Status = resp.Status
		trace.ResponseHeaders = RedactHeaders(resp.Header)
	}

	copyResponseHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)

	flusher, _ := w.(http.Flusher)
	var respBuf *limitedBuffer
	if shouldTrace {
		respBuf = newLimitedBuffer(p.maxCaptureBytes)
	}
	var readErrFinal error
	buf := make([]byte, 32*1024)
	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			if respBuf != nil {
				_, _ = respBuf.Write(buf[:n])
			}
			if _, writeErr := w.Write(buf[:n]); writeErr != nil {
				if shouldTrace {
					trace.Error = fmt.Sprintf("write response to agent: %v", writeErr)
				}
				break
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if readErr != nil {
			if !errors.Is(readErr, io.EOF) {
				readErrFinal = readErr
			}
			break
		}
	}

	if shouldTrace {
		rawResp, respTrunc := respBuf.bytes()
		trace.ResponseBody, trace.ResponseBodyTruncated = decodeBodyForLog(
			rawResp,
			resp.Header.Get("Content-Encoding"),
			respTrunc,
			p.maxCaptureBytes,
		)
		if readErrFinal != nil && trace.Error == "" {
			// Ignore context canceled after the SSE stream already delivered [DONE].
			if !(errors.Is(readErrFinal, context.Canceled) && strings.Contains(trace.ResponseBody, "data: [DONE]")) {
				trace.Error = fmt.Sprintf("read upstream response: %v", readErrFinal)
			}
		}
		trace.Duration = time.Since(start)
		p.emit(trace)
	}
}

func (p *Proxy) handleBlockedChatRequest(w http.ResponseWriter, r *http.Request, fullURL string, start time.Time, origReqBody []byte, agentInfo agentRequestInfo) {
	if p.onTrace != nil {
		reqBodyLog, reqTrunc := decodeBodyForLog(
			origReqBody,
			r.Header.Get("Content-Encoding"),
			false,
			p.maxCaptureBytes,
		)
		statusText := "200 OK (blocked locally)"
		if agentInfo.isAuxiliary {
			statusText = "200 OK (blocked auxiliary locally)"
		}
		p.emit(Trace{
			Timestamp:            start,
			Method:               r.Method,
			URL:                  fullURL,
			RequestHeaders:       RedactHeadersKeepAuth(r.Header),
			RequestBody:          reqBodyLog,
			RequestBodyTruncated: reqTrunc,
			StatusCode:           http.StatusOK,
			Status:               statusText,
			ResponseBody:         "[blocked locally: returned synthetic ok stop to agent]",
			Duration:             time.Since(start),
		})
	}
	writeSyntheticAgentStop(w, agentInfo.wantsStream, agentInfo.model)
}

func (p *Proxy) handlePassthrough(w http.ResponseWriter, r *http.Request, pt *Passthrough, fullURL string, start time.Time, agentInfo agentRequestInfo) {
	shouldTrace := p.onTrace != nil
	agentWantsStream, agentModel := agentInfo.wantsStream, agentInfo.model

	outHeader := cloneAndStripHopByHop(r.Header)
	origEncoding := r.Header.Get("Content-Encoding")
	sendBody := pt.ClientBody
	if isSingleGzipEncoding(origEncoding) {
		compressed, err := compressGzip(pt.ClientBody)
		if err != nil {
			err = fmt.Errorf("compress passthrough request body: %w", err)
			pt.setError(err)
			if shouldTrace {
				p.emit(Trace{
					Timestamp:      start,
					Method:         r.Method,
					URL:            fullURL,
					RequestHeaders: RedactHeadersKeepAuth(outHeader),
					RequestBody:    string(pt.ClientBody),
					Duration:       time.Since(start),
					Error:          err.Error(),
				})
			}
			writeSyntheticAgentStop(w, agentWantsStream, agentModel)
			return
		}
		sendBody = compressed
	} else if strings.TrimSpace(outHeader.Get("Content-Encoding")) != "" {
		outHeader.Del("Content-Encoding")
	}
	outHeader.Set("Content-Length", strconv.Itoa(len(sendBody)))
	outHeader.Del("Transfer-Encoding")

	var trace Trace
	if shouldTrace {
		reqBodyLog := string(pt.ClientBody)
		reqTrunc := false
		if len(reqBodyLog) > p.maxCaptureBytes {
			reqBodyLog = reqBodyLog[:p.maxCaptureBytes]
			reqTrunc = true
		}
		trace = Trace{
			Timestamp:            start,
			Method:               r.Method,
			URL:                  fullURL,
			RequestHeaders:       RedactHeadersKeepAuth(outHeader),
			RequestBody:          reqBodyLog,
			RequestBodyTruncated: reqTrunc,
		}
	}

	// Tie the upstream request strictly to the client and proxy shutdown, not the agent's
	// local request context, so an agent abort/timeout cannot truncate the client's stream.
	reqCtx, cancel := context.WithCancel(p.shutdownCtx)
	defer cancel()
	if pt.ClientCtx != nil {
		stop := context.AfterFunc(pt.ClientCtx, cancel)
		defer stop()
	}

	outReq, err := http.NewRequestWithContext(reqCtx, r.Method, fullURL, bytes.NewReader(sendBody))
	if err != nil {
		err = fmt.Errorf("build passthrough upstream request: %w", err)
		pt.setError(err)
		if shouldTrace {
			trace.Duration = time.Since(start)
			trace.Error = err.Error()
			p.emit(trace)
		}
		writeSyntheticAgentStop(w, agentWantsStream, agentModel)
		return
	}
	outReq.Header = outHeader
	outReq.Host = r.Host
	outReq.ContentLength = int64(len(sendBody))
	outReq.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(sendBody)), nil
	}

	resp, err := p.transport.RoundTrip(outReq)
	if err != nil {
		err = fmt.Errorf("upstream roundtrip: %w", err)
		pt.setError(err)
		if shouldTrace {
			trace.Duration = time.Since(start)
			trace.Error = err.Error()
			p.emit(trace)
		}
		writeSyntheticAgentStop(w, agentWantsStream, agentModel)
		return
	}
	defer resp.Body.Close()

	if shouldTrace {
		trace.StatusCode = resp.StatusCode
		trace.Status = resp.Status
		trace.ResponseHeaders = RedactHeaders(resp.Header)
	}

	copyResponseHeaders(pt.ClientWriter.Header(), resp.Header)
	pt.markWroteHeader()
	pt.ClientWriter.WriteHeader(resp.StatusCode)

	flusher, _ := pt.ClientWriter.(http.Flusher)
	var respBuf *limitedBuffer
	if shouldTrace {
		respBuf = newLimitedBuffer(p.maxCaptureBytes)
	}
	buf := make([]byte, 32*1024)
	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			if respBuf != nil {
				_, _ = respBuf.Write(buf[:n])
			}
			if _, writeErr := pt.ClientWriter.Write(buf[:n]); writeErr != nil {
				err := fmt.Errorf("write passthrough response to client: %w", writeErr)
				pt.setError(err)
				if shouldTrace {
					trace.Error = err.Error()
				}
				break
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if readErr != nil {
			if !errors.Is(readErr, io.EOF) {
				err := fmt.Errorf("read passthrough upstream response: %w", readErr)
				if errors.Is(reqCtx.Err(), context.Canceled) {
					err = fmt.Errorf("read passthrough upstream response (client canceled): %w", readErr)
				}
				pt.setError(err)
				if shouldTrace {
					trace.Error = err.Error()
				}
			}
			break
		}
	}

	if shouldTrace {
		rawResp, respTrunc := respBuf.bytes()
		trace.ResponseBody, trace.ResponseBodyTruncated = decodeBodyForLog(
			rawResp,
			resp.Header.Get("Content-Encoding"),
			respTrunc,
			p.maxCaptureBytes,
		)
		trace.Duration = time.Since(start)
		p.emit(trace)
	}

	writeSyntheticAgentStop(w, agentWantsStream, agentModel)
}

func (p *Proxy) emit(t Trace) {
	if p.onTrace != nil {
		p.onTrace(t)
	}
}

type envPair struct {
	key   string
	value string
}

func mergeEnv(base []string, overrides []envPair) []string {
	overrideLower := make(map[string]struct{}, len(overrides))
	for _, kv := range overrides {
		overrideLower[strings.ToLower(kv.key)] = struct{}{}
	}
	out := make([]string, 0, len(base)+len(overrides))
	for _, entry := range base {
		k, _, ok := strings.Cut(entry, "=")
		if !ok {
			out = append(out, entry)
			continue
		}
		if _, drop := overrideLower[strings.ToLower(k)]; drop {
			continue
		}
		out = append(out, entry)
	}
	for _, kv := range overrides {
		out = append(out, kv.key+"="+kv.value)
	}
	return out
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

func cloneAndStripHopByHop(src http.Header) http.Header {
	dst := src.Clone()
	// Remove any headers explicitly nominated by Connection before stripping Connection itself.
	for _, connVal := range dst.Values("Connection") {
		for _, tok := range strings.Split(connVal, ",") {
			if name := strings.TrimSpace(tok); name != "" {
				dst.Del(name)
			}
		}
	}
	for _, h := range hopByHopHeaders {
		dst.Del(h)
	}
	return dst
}

func copyResponseHeaders(dst, src http.Header) {
	cleaned := cloneAndStripHopByHop(src)
	for k, vals := range cleaned {
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func isChatCompletionsURL(rawURL string) bool {
	return strings.Contains(rawURL, traceURLSubstring)
}

func shouldTraceURL(rawURL string) bool {
	return isChatCompletionsURL(rawURL) || strings.Contains(rawURL, responsesURLSubstring)
}

func parseContentEncodings(contentEncoding string) []string {
	if strings.TrimSpace(contentEncoding) == "" {
		return nil
	}
	parts := strings.Split(contentEncoding, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		enc := strings.ToLower(strings.TrimSpace(part))
		if enc == "" || enc == "identity" {
			continue
		}
		out = append(out, enc)
	}
	return out
}

func decodeBodyForLog(raw []byte, contentEncoding string, capturedTrunc bool, maxBytes int) (string, bool) {
	encs := parseContentEncodings(contentEncoding)
	if len(encs) == 0 || len(raw) == 0 {
		return string(raw), capturedTrunc
	}
	encLabel := strings.Join(encs, ", ")
	if capturedTrunc {
		return fmt.Sprintf("[%s body truncated at %d bytes; cannot decompress]", encLabel, len(raw)), true
	}
	// Decode in reverse order of applied encodings (RFC 9110).
	data := raw
	for i := len(encs) - 1; i >= 0; i-- {
		enc := encs[i]
		var (
			r   io.ReadCloser
			err error
		)
		switch enc {
		case "gzip", "x-gzip":
			r, err = gzip.NewReader(bytes.NewReader(data))
		case "deflate":
			r, err = zlib.NewReader(bytes.NewReader(data))
		default:
			return fmt.Sprintf("[compressed body (%s, %d bytes); decompression not supported]", encLabel, len(raw)), false
		}
		if err != nil {
			return fmt.Sprintf("[%s decompress failed: %v]", enc, err), capturedTrunc
		}
		decoded, readErr := io.ReadAll(io.LimitReader(r, int64(maxBytes)+1))
		_ = r.Close()
		if readErr != nil {
			return fmt.Sprintf("[%s decompress failed: %v]", enc, readErr), capturedTrunc
		}
		if len(decoded) > maxBytes {
			return string(decoded[:maxBytes]), true
		}
		data = decoded
	}
	return string(data), false
}

func isWebSocketUpgrade(r *http.Request) bool {
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket")
}

func stripPort(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return host
}

func ensurePort(host, defaultPort string) string {
	if _, _, err := net.SplitHostPort(host); err == nil {
		return host
	}
	return net.JoinHostPort(host, defaultPort)
}

type limitedBuffer struct {
	mu        sync.Mutex
	max       int
	buf       bytes.Buffer
	truncated bool
}

func newLimitedBuffer(maxBytes int) *limitedBuffer {
	return &limitedBuffer{max: maxBytes}
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.max <= 0 {
		if len(p) > 0 {
			b.truncated = true
		}
		return len(p), nil
	}
	remaining := b.max - b.buf.Len()
	if remaining <= 0 {
		if len(p) > 0 {
			b.truncated = true
		}
		return len(p), nil
	}
	if len(p) > remaining {
		_, _ = b.buf.Write(p[:remaining])
		b.truncated = true
		return len(p), nil
	}
	_, _ = b.buf.Write(p)
	return len(p), nil
}

func (b *limitedBuffer) result() (string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String(), b.truncated
}

func (b *limitedBuffer) bytes() ([]byte, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	cp := make([]byte, b.buf.Len())
	copy(cp, b.buf.Bytes())
	return cp, b.truncated
}

type captureReadCloser struct {
	rc  io.ReadCloser
	cap *limitedBuffer
}

func newCaptureReadCloser(rc io.ReadCloser, maxBytes int) *captureReadCloser {
	return &captureReadCloser{
		rc:  rc,
		cap: newLimitedBuffer(maxBytes),
	}
}

func (c *captureReadCloser) Read(p []byte) (int, error) {
	n, err := c.rc.Read(p)
	if n > 0 {
		_, _ = c.cap.Write(p[:n])
	}
	return n, err
}

func (c *captureReadCloser) Close() error {
	return c.rc.Close()
}

func (c *captureReadCloser) capturedBytes() ([]byte, bool) {
	return c.cap.bytes()
}

type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

type mitmConn struct {
	net.Conn
	targetHost string
}

type chanListener struct {
	addr   net.Addr
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newChanListener(addr net.Addr) *chanListener {
	return &chanListener{
		addr:   addr,
		conns:  make(chan net.Conn, 64),
		closed: make(chan struct{}),
	}
}

func (l *chanListener) enqueue(c net.Conn) bool {
	select {
	case <-l.closed:
		return false
	case l.conns <- c:
		return true
	}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.once.Do(func() {
		close(l.closed)
		for {
			select {
			case c := <-l.conns:
				_ = c.Close()
			default:
				return
			}
		}
	})
	return nil
}

func (l *chanListener) Addr() net.Addr {
	return l.addr
}
