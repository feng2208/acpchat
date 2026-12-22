package mitm

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const maxCachedCerts = 512

// ephemCA holds an in-memory root CA key and certificate.
// Only the public certificate PEM is written to disk so the private key never leaves memory.
type ephemCA struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	dir     string
	certPEM string

	mu    sync.Mutex
	cache map[string]*tls.Certificate
}

func newEphemCA() (*ephemCA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate mitm ca key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "acpchat Local MITM CA",
			Organization: []string{"acpchat-debug"},
		},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(10 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("create mitm ca cert: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse mitm ca cert: %w", err)
	}

	dir, err := os.MkdirTemp("", "acpchat-mitm-*")
	if err != nil {
		return nil, fmt.Errorf("create mitm temp dir: %w", err)
	}
	certPath := filepath.Join(dir, "mitm-ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(certPath, pemBytes, 0o600); err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("write mitm ca cert: %w", err)
	}

	return &ephemCA{
		cert:    cert,
		key:     key,
		dir:     dir,
		certPEM: certPath,
		cache:   make(map[string]*tls.Certificate),
	}, nil
}

func (c *ephemCA) Close() error {
	if c.dir == "" {
		return nil
	}
	return os.RemoveAll(c.dir)
}

func (c *ephemCA) leafCertificate(host string) (*tls.Certificate, error) {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if host == "" {
		host = "localhost"
	}

	c.mu.Lock()
	if cached, ok := c.cache[host]; ok {
		c.mu.Unlock()
		return cached, nil
	}
	c.mu.Unlock()

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate leaf key for %q: %w", host, err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(48 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &leafKey.PublicKey, c.key)
	if err != nil {
		return nil, fmt.Errorf("sign leaf cert for %q: %w", host, err)
	}
	tlsCert := &tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  leafKey,
	}

	c.mu.Lock()
	if len(c.cache) >= maxCachedCerts {
		clear(c.cache)
	}
	c.cache[host] = tlsCert
	c.mu.Unlock()

	return tlsCert, nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("generate cert serial: %w", err)
	}
	return serial, nil
}

// CA exposes an in-memory ephemeral root CA and temporary public PEM certificate path.
type CA struct {
	inner *ephemCA
}

// NewCA creates a new ephemeral root CA whose private key stays strictly in memory.
func NewCA() (*CA, error) {
	inner, err := newEphemCA()
	if err != nil {
		return nil, err
	}
	return &CA{inner: inner}, nil
}

// CertPath returns the path to the temporary public CA certificate PEM file.
func (c *CA) CertPath() string {
	return c.inner.certPEM
}

// LeafCertificate returns a cached or newly signed TLS certificate for host.
func (c *CA) LeafCertificate(host string) (*tls.Certificate, error) {
	return c.inner.leafCertificate(host)
}

// Close removes the temporary CA certificate directory.
func (c *CA) Close() error {
	return c.inner.Close()
}
