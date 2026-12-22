package mitm

import (
	"context"
	"crypto/x509"
	"fmt"
	"net"

	utls "github.com/refraction-networking/utls"
)

// NewOpencodeClientHelloSpec builds a uTLS ClientHelloSpec matching opencode 2.6.6:
//   - JA3:      771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49161-49171-49162-49172-156-157-47-53,0-23-65281-10-11-35-16-5-13-18-51-45-43,4588-29-23-24,0
//   - JA3 Hash: 1523504b38f0fae0d881d4b6554aac1b
//   - JA4:      t13d1713h1_5b57614c22b0_7f527383e249
func NewOpencodeClientHelloSpec() *utls.ClientHelloSpec {
	return &utls.ClientHelloSpec{
		TLSVersMin: utls.VersionTLS12,
		TLSVersMax: utls.VersionTLS13,
		CipherSuites: []uint16{
			0x1301, 0x1302, 0x1303,
			0xc02b, 0xc02f, 0xc02c, 0xc030,
			0xcca9, 0xcca8,
			0xc009, 0xc013, 0xc00a, 0xc014,
			0x009c, 0x009d, 0x002f, 0x0035,
		},
		CompressionMethods: []byte{0x00},
		Extensions: []utls.TLSExtension{
			&utls.SNIExtension{},
			&utls.ExtendedMasterSecretExtension{},
			&utls.RenegotiationInfoExtension{Renegotiation: utls.RenegotiateOnceAsClient},
			&utls.SupportedCurvesExtension{Curves: []utls.CurveID{
				utls.X25519MLKEM768, // 0x11ec (4588)
				utls.X25519,         // 0x001d (29)
				utls.CurveP256,      // 0x0017 (23)
				utls.CurveP384,      // 0x0018 (24)
			}},
			&utls.SupportedPointsExtension{SupportedPoints: []byte{0x00}},
			&utls.SessionTicketExtension{},
			&utls.ALPNExtension{AlpnProtocols: []string{"http/1.1"}},
			&utls.StatusRequestExtension{},
			&utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{
				0x0403, // ECDSAWithP256AndSHA256
				0x0804, // PSSWithSHA256
				0x0401, // PKCS1WithSHA256
				0x0503, // ECDSAWithP384AndSHA384
				0x0805, // PSSWithSHA384
				0x0501, // PKCS1WithSHA384
				0x0806, // PSSWithSHA512
				0x0601, // PKCS1WithSHA512
				0x0807, // Ed25519
				0x0603, // ECDSAWithP521AndSHA512
				0x0201, // PKCS1WithSHA1
			}},
			&utls.SCTExtension{},
			&utls.KeyShareExtension{KeyShares: []utls.KeyShare{
				{Group: utls.X25519MLKEM768},
				{Group: utls.X25519},
			}},
			&utls.PSKKeyExchangeModesExtension{Modes: []uint8{utls.PskModeDHE}},
			&utls.SupportedVersionsExtension{Versions: []uint16{
				utls.VersionTLS13,
				utls.VersionTLS12,
			}},
		},
	}
}

func (p *Proxy) dialTLSWithFingerprint(ctx context.Context, network, addr string) (net.Conn, error) {
	rawConn, err := p.dialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}

	var (
		rootCAs      *x509.CertPool
		insecureSkip bool
	)
	if p.transport != nil && p.transport.TLSClientConfig != nil {
		rootCAs = p.transport.TLSClientConfig.RootCAs
		insecureSkip = p.transport.TLSClientConfig.InsecureSkipVerify
	}

	ucfg := &utls.Config{
		ServerName:         stripPort(addr),
		RootCAs:            rootCAs,
		InsecureSkipVerify: insecureSkip,
		MinVersion:         utls.VersionTLS12,
		NextProtos:         []string{"http/1.1"},
	}

	uconn := utls.UClient(rawConn, ucfg, utls.HelloCustom)
	if err := uconn.ApplyPreset(NewOpencodeClientHelloSpec()); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("apply utls preset: %w", err)
	}
	if err := uconn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	return uconn, nil
}
