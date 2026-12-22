package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"acpchat/internal/mitm"
)

// ProbeEvent represents one captured client TLS + HTTP(1/2) connection fingerprint.
type ProbeEvent struct {
	Timestamp  time.Time       `json:"timestamp"`
	Mode       string          `json:"mode"` // "proxy_connect" or "direct_tls"
	RemoteAddr string          `json:"remote_addr"`
	TargetHost string          `json:"target_host,omitempty"`
	TLS        *TLSFingerprint `json:"tls"`
	HTTP2      *H2Fingerprint  `json:"http2,omitempty"`
	HTTP1      *H1Fingerprint  `json:"http1,omitempty"`
	Error      string          `json:"error,omitempty"`
}

type probeServer struct {
	ca        *mitm.CA
	ln        net.Listener
	outMu     sync.Mutex
	outFile   *os.File
	maxEvents int64
	count     atomic.Int64
	doneCh    chan struct{}
	doneOnce  sync.Once
	wg        sync.WaitGroup
}

func main() {
	listenAddr := flag.String("listen", "127.0.0.1:8899", "loopback listen address for proxy CONNECT or direct TLS")
	outPath := flag.String("out", "", "optional path to append JSONL fingerprint events")
	maxEvents := flag.Int64("max-events", 0, "stop after capturing N connections (0 = unlimited)")
	flag.Parse()

	host, _, err := net.SplitHostPort(*listenAddr)
	if err != nil {
		log.Fatalf("invalid -listen address %q: %v", *listenAddr, err)
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		log.Fatalf("-listen must bind to a loopback address (e.g. 127.0.0.1:8899), got %q", *listenAddr)
	}

	ca, err := mitm.NewCA()
	if err != nil {
		log.Fatalf("create ephemeral CA: %v", err)
	}
	defer func() {
		if err := ca.Close(); err != nil {
			log.Printf("cleanup CA dir: %v", err)
		}
	}()

	var outFile *os.File
	if *outPath != "" {
		f, err := os.OpenFile(*outPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			log.Fatalf("open -out file: %v", err)
		}
		outFile = f
		defer outFile.Close()
	}

	ln, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		log.Fatalf("listen %s: %v", *listenAddr, err)
	}

	srv := &probeServer{
		ca:        ca,
		ln:        ln,
		outFile:   outFile,
		maxEvents: *maxEvents,
		doneCh:    make(chan struct{}),
	}

	proxyURL := "http://" + ln.Addr().String()
	printStartupBanner(proxyURL, ca.CertPath())

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go srv.serve()

	subArgs := flag.Args()
	if len(subArgs) > 0 {
		if err := runSubprocess(ctx, subArgs, proxyURL, ca.CertPath()); err != nil {
			log.Printf("subprocess exited with error: %v", err)
		}
		srv.close()
		return
	}

	select {
	case <-ctx.Done():
	case <-srv.doneCh:
	}
	srv.close()
}

func printStartupBanner(proxyURL, caPath string) {
	fmt.Printf("=== fpprobe listening on %s (ephemeral CA: %s) ===\n", proxyURL, caPath)
	fmt.Println("Supports both HTTP CONNECT proxy mode (HTTPS_PROXY) and direct TLS mode.")
	fmt.Println("\n[PowerShell]")
	fmt.Printf("$env:HTTPS_PROXY=%q; $env:HTTP_PROXY=%q; $env:ALL_PROXY=%q; $env:NO_PROXY=\"localhost,127.0.0.1,::1\"; $env:NODE_EXTRA_CA_CERTS=%q; $env:SSL_CERT_FILE=%q; $env:REQUESTS_CA_BUNDLE=%q; $env:CURL_CA_BUNDLE=%q; $env:DENO_CERT=%q\n",
		proxyURL, proxyURL, proxyURL, caPath, caPath, caPath, caPath, caPath)
	fmt.Println("\n[CMD]")
	fmt.Printf("set HTTPS_PROXY=%s && set HTTP_PROXY=%s && set ALL_PROXY=%s && set NO_PROXY=localhost,127.0.0.1,::1 && set NODE_EXTRA_CA_CERTS=%s && set SSL_CERT_FILE=%s && set REQUESTS_CA_BUNDLE=%s && set CURL_CA_BUNDLE=%s && set DENO_CERT=%s\n",
		proxyURL, proxyURL, proxyURL, caPath, caPath, caPath, caPath, caPath)
	fmt.Println("\n[bash]")
	fmt.Printf("HTTPS_PROXY=%s HTTP_PROXY=%s ALL_PROXY=%s NO_PROXY=localhost,127.0.0.1,::1 NODE_EXTRA_CA_CERTS=%s SSL_CERT_FILE=%s REQUESTS_CA_BUNDLE=%s CURL_CA_BUNDLE=%s DENO_CERT=%s <your-command>\n",
		proxyURL, proxyURL, proxyURL, caPath, caPath, caPath, caPath, caPath)
	fmt.Println("\nWaiting for incoming TLS connections (Ctrl+C to stop)...")
}

func runSubprocess(ctx context.Context, args []string, proxyURL, caPath string) error {
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	overrides := [][2]string{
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
	drop := make(map[string]struct{}, len(overrides))
	for _, kv := range overrides {
		drop[strings.ToLower(kv[0])] = struct{}{}
	}
	base := os.Environ()
	env := make([]string, 0, len(base)+len(overrides))
	for _, entry := range base {
		if k, _, ok := strings.Cut(entry, "="); ok {
			if _, exists := drop[strings.ToLower(k)]; exists {
				continue
			}
		}
		env = append(env, entry)
	}
	for _, kv := range overrides {
		env = append(env, kv[0]+"="+kv[1])
	}
	cmd.Env = env
	return cmd.Run()
}

func (s *probeServer) serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			s.handleConn(c)
		}(conn)
	}
}

func (s *probeServer) close() {
	_ = s.ln.Close()
	s.wg.Wait()
}

func (s *probeServer) handleConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	br := bufio.NewReader(conn)
	first, err := br.Peek(1)
	if err != nil {
		return
	}

	event := ProbeEvent{
		Timestamp:  time.Now(),
		RemoteAddr: conn.RemoteAddr().String(),
	}

	var clientReader io.Reader = br
	if first[0] == 0x16 {
		event.Mode = "direct_tls"
	} else {
		reqLine, err := br.ReadString('\n')
		if err != nil {
			return
		}
		// Drain proxy headers until blank line.
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			if strings.TrimRight(line, "\r\n") == "" {
				break
			}
		}
		fields := strings.Fields(reqLine)
		if len(fields) < 2 || fields[0] != "CONNECT" {
			body := "fpprobe expects CONNECT proxy tunnel or direct TLS\n"
			_, _ = fmt.Fprintf(conn, "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
			return
		}
		event.Mode = "proxy_connect"
		event.TargetHost = fields[1]
		if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
	}

	rawHello, tlsFP, err := readTLSClientHello(clientReader)
	if err != nil {
		event.Error = fmt.Sprintf("read ClientHello: %v", err)
		s.emit(event)
		return
	}
	event.TLS = tlsFP

	fallbackHost := event.TargetHost
	if fallbackHost == "" {
		fallbackHost = tlsFP.SNI
	}
	if fallbackHost == "" {
		fallbackHost = "localhost"
	}

	replayConn := &replayNetConn{
		Conn: conn,
		r:    io.MultiReader(bytes.NewReader(rawHello), clientReader),
	}
	tlsConn := tls.Server(replayConn, &tls.Config{
		MinVersion: tls.VersionTLS10,
		NextProtos: []string{"h2", "http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			name := hello.ServerName
			if name == "" {
				name = fallbackHost
			}
			return s.ca.LeafCertificate(name)
		},
	})
	defer tlsConn.Close()

	hsCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	err = tlsConn.HandshakeContext(hsCtx)
	cancel()
	if err != nil {
		event.Error = fmt.Sprintf("tls handshake: %v", err)
		s.emit(event)
		return
	}

	proto := tlsConn.ConnectionState().NegotiatedProtocol
	event.TLS.NegotiatedALPN = proto

	switch proto {
	case "h2":
		h2FP, err := probeHTTP2(tlsConn, func(h2 *H2Fingerprint) any {
			cp := event
			cp.HTTP2 = h2
			return cp
		})
		event.HTTP2 = h2FP
		if err != nil {
			event.Error = fmt.Sprintf("http2 probe: %v", err)
		}
	default:
		h1FP, err := probeHTTP1(tlsConn, func(h1 *H1Fingerprint) any {
			cp := event
			cp.HTTP1 = h1
			return cp
		})
		event.HTTP1 = h1FP
		if err != nil {
			event.Error = fmt.Sprintf("http1 probe: %v", err)
		}
	}

	s.emit(event)
}

func (s *probeServer) emit(ev ProbeEvent) {
	raw, err := json.MarshalIndent(ev, "", "  ")
	if err != nil {
		return
	}
	s.outMu.Lock()
	fmt.Printf("\n==================== [FPPROBE %s] mode=%s target=%q ====================\n",
		ev.Timestamp.Format("2006-01-02 15:04:05.000"), ev.Mode, ev.TargetHost)
	fmt.Println(string(raw))
	fmt.Println("==========================================================================")
	if s.outFile != nil {
		if compact, err := json.Marshal(ev); err == nil {
			_, _ = s.outFile.Write(append(compact, '\n'))
		}
	}
	s.outMu.Unlock()

	if s.maxEvents > 0 && s.count.Add(1) >= s.maxEvents {
		s.doneOnce.Do(func() { close(s.doneCh) })
	}
}

type replayNetConn struct {
	net.Conn
	r io.Reader
}

func (c *replayNetConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}
