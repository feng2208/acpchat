package main

import (
	"bufio"
	"bytes"
	"crypto/md5"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"

	"acpchat/internal/mitm"
)

func TestGREASEAndJA4Helpers(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		val  uint16
		want bool
	}{
		{name: "0x0a0a", val: 0x0a0a, want: true},
		{name: "0x2a2a", val: 0x2a2a, want: true},
		{name: "0xfafa", val: 0xfafa, want: true},
		{name: "non-matching bytes", val: 0x0a1a, want: false},
		{name: "normal cipher", val: 0x1301, want: false},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := isGREASE(tc.val); got != tc.want {
				t.Fatalf("isGREASE(0x%04x) = %v, want %v", tc.val, got, tc.want)
			}
		})
	}

	if got := ja4ALPN("h2"); got != "h2" {
		t.Fatalf("ja4ALPN(h2) = %q, want h2", got)
	}
	if got := ja4ALPN("http/1.1"); got != "h1" {
		t.Fatalf("ja4ALPN(http/1.1) = %q, want h1", got)
	}
}

func TestComputeJA3AndJA4(t *testing.T) {
	t.Parallel()

	ch := &parsedClientHello{
		recordVersion: 0x0301,
		legacyVersion: 0x0303,
		ciphers:       []uint16{0x0a0a, 0x1302, 0x1301, 0xc02f},
		extensions:    []uint16{0x2a2a, 0, 10, 11, 13, 16, 43},
		groups:        []uint16{0x1a1a, 29, 23},
		pointFormats:  []uint8{0},
		sigAlgs:       []uint16{0x0403, 0x0804},
		supportedVers: []uint16{0x3a3a, 0x0304, 0x0303},
		sni:           "api.example.com",
		alpn:          []string{"h2", "http/1.1"},
	}

	ja3, ja3Hash := computeJA3(ch)
	wantJA3 := "771,4866-4865-49199,0-10-11-13-16-43,29-23,0"
	if ja3 != wantJA3 {
		t.Fatalf("ja3 = %q, want %q", ja3, wantJA3)
	}
	sum := md5.Sum([]byte(wantJA3))
	if ja3Hash != hex.EncodeToString(sum[:]) {
		t.Fatalf("ja3Hash = %q, want %q", ja3Hash, hex.EncodeToString(sum[:]))
	}

	ja4 := computeJA4(ch)
	parts := strings.Split(ja4, "_")
	if len(parts) != 3 {
		t.Fatalf("ja4 = %q, want 3 underscore-separated segments", ja4)
	}
	if parts[0] != "t13d0306h2" {
		t.Fatalf("ja4[0] = %q, want t13d0306h2", parts[0])
	}
	if len(parts[1]) != 12 || len(parts[2]) != 12 {
		t.Fatalf("ja4 hash segments length invalid: %q", ja4)
	}
}

func TestReadTLSClientHelloFragmented(t *testing.T) {
	t.Parallel()

	// Build a minimal ClientHello handshake message.
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, uint16(0x0303))
	body.Write(make([]byte, 32)) // random
	body.WriteByte(0)            // session_id len
	_ = binary.Write(&body, binary.BigEndian, uint16(2))
	_ = binary.Write(&body, binary.BigEndian, uint16(0x1301))
	body.WriteByte(1) // compression methods len
	body.WriteByte(0) // null compression

	var ext bytes.Buffer
	// server_name: "ex.com"
	name := []byte("ex.com")
	_ = binary.Write(&ext, binary.BigEndian, uint16(0))
	_ = binary.Write(&ext, binary.BigEndian, uint16(2+1+2+len(name)))
	_ = binary.Write(&ext, binary.BigEndian, uint16(1+2+len(name)))
	ext.WriteByte(0)
	_ = binary.Write(&ext, binary.BigEndian, uint16(len(name)))
	ext.Write(name)

	_ = binary.Write(&body, binary.BigEndian, uint16(ext.Len()))
	body.Write(ext.Bytes())

	var hs bytes.Buffer
	hs.WriteByte(0x01)
	l := body.Len()
	hs.Write([]byte{byte(l >> 16), byte(l >> 8), byte(l)})
	hs.Write(body.Bytes())

	hsBytes := hs.Bytes()
	mid := len(hsBytes) / 2
	var wire bytes.Buffer
	writeRec := func(chunk []byte) {
		wire.WriteByte(0x16)
		_ = binary.Write(&wire, binary.BigEndian, uint16(0x0301))
		_ = binary.Write(&wire, binary.BigEndian, uint16(len(chunk)))
		wire.Write(chunk)
	}
	writeRec(hsBytes[:mid])
	writeRec(hsBytes[mid:])

	wantLen := wire.Len()
	raw, fp, err := readTLSClientHello(&wire)
	if err != nil {
		t.Fatalf("readTLSClientHello failed: %v", err)
	}
	if len(raw) != wantLen {
		t.Fatalf("raw len = %d, want %d", len(raw), wantLen)
	}
	if fp.SNI != "ex.com" {
		t.Fatalf("SNI = %q, want ex.com", fp.SNI)
	}
	if len(fp.CipherSuites) != 1 || fp.CipherSuites[0] != "0x1301" {
		t.Fatalf("unexpected CipherSuites: %v", fp.CipherSuites)
	}
}

func startTestProbe(t *testing.T) (*probeServer, *x509.CertPool) {
	t.Helper()
	ca, err := mitm.NewCA()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = ca.Close()
		t.Fatal(err)
	}
	srv := &probeServer{
		ca:     ca,
		ln:     ln,
		doneCh: make(chan struct{}),
	}
	go srv.serve()
	t.Cleanup(func() {
		srv.close()
		_ = ca.Close()
	})

	pemBytes, err := os.ReadFile(ca.CertPath())
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		t.Fatal("failed to parse CA PEM")
	}
	return srv, pool
}

func TestProbeServerEndToEndHTTP2(t *testing.T) {
	t.Parallel()

	srv, pool := startTestProbe(t)
	proxyURL, err := url.Parse("http://" + srv.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(proxyURL),
			ForceAttemptHTTP2: true,
			TLSClientConfig:   &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		},
	}

	req, err := http.NewRequest(http.MethodPost, "https://api.example.com/v1/chat/completions", strings.NewReader(`{"hi":1}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer super-secret-key")
	req.Header.Set("X-Custom-Header", "hello")

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("h2 probe request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body = %s", resp.StatusCode, string(body))
	}

	var ev ProbeEvent
	if err := json.Unmarshal(body, &ev); err != nil {
		t.Fatalf("invalid probe JSON: %v\n%s", err, string(body))
	}
	if ev.Mode != "proxy_connect" {
		t.Fatalf("mode = %q, want proxy_connect", ev.Mode)
	}
	if ev.TLS == nil || ev.TLS.NegotiatedALPN != "h2" {
		t.Fatalf("expected negotiated h2, got TLS=%+v", ev.TLS)
	}
	if len(ev.TLS.JA3Hash) != 32 || !strings.HasPrefix(ev.TLS.JA4, "t1") {
		t.Fatalf("unexpected JA3/JA4: ja3=%q ja4=%q", ev.TLS.JA3Hash, ev.TLS.JA4)
	}
	if ev.HTTP2 == nil || len(ev.HTTP2.Settings) == 0 || len(ev.HTTP2.PseudoHeaderOrder) == 0 {
		t.Fatalf("incomplete HTTP/2 fingerprint: %+v", ev.HTTP2)
	}
	if !strings.Contains(string(body), "Bearer [REDACTED]") || strings.Contains(string(body), "super-secret-key") {
		t.Fatalf("expected Authorization redacted in probe output:\n%s", string(body))
	}
}

func TestProbeServerEndToEndHTTP1(t *testing.T) {
	t.Parallel()

	srv, pool := startTestProbe(t)
	proxyURL, err := url.Parse("http://" + srv.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{
				RootCAs:    pool,
				MinVersion: tls.VersionTLS12,
				NextProtos: []string{"http/1.1"},
			},
		},
	}

	req, err := http.NewRequest(http.MethodGet, "https://api.example.com/v1/models", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer top-secret")
	req.Header.Set("Cookie", "sid=secret-cookie")

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("h1 probe request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	var ev ProbeEvent
	if err := json.Unmarshal(body, &ev); err != nil {
		t.Fatalf("invalid probe JSON: %v\n%s", err, string(body))
	}
	if ev.HTTP1 == nil || len(ev.HTTP1.Headers) == 0 {
		t.Fatalf("expected HTTP/1.1 headers captured, got %+v", ev.HTTP1)
	}
	if strings.Contains(string(body), "top-secret") || strings.Contains(string(body), "secret-cookie") {
		t.Fatalf("expected secrets redacted in HTTP/1.1 probe output:\n%s", string(body))
	}
}

func TestOpencodeUTLSFingerprintExactMatch(t *testing.T) {
	t.Parallel()

	srv, pool := startTestProbe(t)
	rawConn, err := net.DialTimeout("tcp", srv.ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer rawConn.Close()

	uconn := utls.UClient(rawConn, &utls.Config{
		ServerName: "opencode.ai",
		RootCAs:    pool,
		MinVersion: utls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
	}, utls.HelloCustom)
	if err := uconn.ApplyPreset(mitm.NewOpencodeClientHelloSpec()); err != nil {
		t.Fatalf("ApplyPreset failed: %v", err)
	}
	if err := uconn.Handshake(); err != nil {
		t.Fatalf("utls Handshake failed: %v", err)
	}
	defer uconn.Close()

	_, _ = io.WriteString(uconn, "GET / HTTP/1.1\r\nHost: opencode.ai\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(newBufReader(uconn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	var ev ProbeEvent
	if err := json.Unmarshal(body, &ev); err != nil {
		t.Fatalf("invalid probe JSON: %v\n%s", err, string(body))
	}

	const (
		wantJA3     = "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49161-49171-49162-49172-156-157-47-53,0-23-65281-10-11-35-16-5-13-18-51-45-43,4588-29-23-24,0"
		wantJA3Hash = "1523504b38f0fae0d881d4b6554aac1b"
		wantJA4     = "t13d1713h1_5b57614c22b0_7f527383e249"
	)
	if ev.TLS == nil {
		t.Fatal("missing TLS fingerprint in probe event")
	}
	if ev.TLS.JA3 != wantJA3 {
		t.Fatalf("JA3 mismatch:\ngot:  %s\nwant: %s", ev.TLS.JA3, wantJA3)
	}
	if ev.TLS.JA3Hash != wantJA3Hash {
		t.Fatalf("JA3Hash = %q, want %q", ev.TLS.JA3Hash, wantJA3Hash)
	}
	if ev.TLS.JA4 != wantJA4 {
		t.Fatalf("JA4 = %q, want %q", ev.TLS.JA4, wantJA4)
	}
	if ev.TLS.NegotiatedALPN != "http/1.1" {
		t.Fatalf("NegotiatedALPN = %q, want http/1.1", ev.TLS.NegotiatedALPN)
	}
}

func newBufReader(r io.Reader) *bufio.Reader {
	return bufio.NewReader(r)
}
