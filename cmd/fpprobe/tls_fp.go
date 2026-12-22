package main

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
)

// TLSFingerprint summarizes a captured raw TLS ClientHello message.
type TLSFingerprint struct {
	RecordVersion       string   `json:"record_version"`
	LegacyVersion       string   `json:"legacy_version"`
	NegotiatedALPN      string   `json:"negotiated_alpn,omitempty"`
	SNI                 string   `json:"sni,omitempty"`
	ALPN                []string `json:"alpn,omitempty"`
	SupportedVersions   []string `json:"supported_versions,omitempty"`
	CipherSuites        []string `json:"cipher_suites"`
	Extensions          []string `json:"extensions"`
	SupportedGroups     []string `json:"supported_groups,omitempty"`
	ECPointFormats      []int    `json:"ec_point_formats,omitempty"`
	SignatureAlgorithms []string `json:"signature_algorithms,omitempty"`
	KeyShareGroups      []string `json:"key_share_groups,omitempty"`
	CompressCertAlgos   []uint16 `json:"compress_cert_algos,omitempty"`
	JA3                 string   `json:"ja3"`
	JA3Hash             string   `json:"ja3_hash"`
	JA4                 string   `json:"ja4"`
}

type parsedClientHello struct {
	recordVersion uint16
	legacyVersion uint16
	ciphers       []uint16
	extensions    []uint16
	groups        []uint16
	pointFormats  []uint8
	sigAlgs       []uint16
	supportedVers []uint16
	keyShareGrps  []uint16
	compressAlgos []uint16
	sni           string
	alpn          []string
}

// readTLSClientHello reads one or more TLS Handshake records containing a complete ClientHello
// and returns the exact raw record bytes (for replay into tls.Server) alongside parsed fingerprints.
func readTLSClientHello(r io.Reader) ([]byte, *TLSFingerprint, error) {
	var (
		raw        []byte
		handshake  []byte
		recordVer  uint16
		neededLen  = -1
		maxRecords = 16
	)

	for i := 0; i < maxRecords; i++ {
		var hdr [5]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return nil, nil, fmt.Errorf("read tls record header: %w", err)
		}
		contentType := hdr[0]
		if contentType != 0x16 {
			return nil, nil, fmt.Errorf("expected tls handshake record (0x16), got 0x%02x", contentType)
		}
		if i == 0 {
			recordVer = binary.BigEndian.Uint16(hdr[1:3])
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen <= 0 || recLen > 16384+2048 {
			return nil, nil, fmt.Errorf("invalid tls record length: %d", recLen)
		}
		payload := make([]byte, recLen)
		if _, err := io.ReadFull(r, payload); err != nil {
			return nil, nil, fmt.Errorf("read tls record payload: %w", err)
		}

		raw = append(raw, hdr[:]...)
		raw = append(raw, payload...)
		handshake = append(handshake, payload...)

		if neededLen < 0 && len(handshake) >= 4 {
			if handshake[0] != 0x01 {
				return nil, nil, fmt.Errorf("expected ClientHello handshake (0x01), got 0x%02x", handshake[0])
			}
			msgLen := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
			if msgLen <= 0 || msgLen > 65536 {
				return nil, nil, fmt.Errorf("invalid ClientHello length: %d", msgLen)
			}
			neededLen = 4 + msgLen
		}
		if neededLen >= 0 && len(handshake) >= neededLen {
			ch, err := parseClientHelloBody(recordVer, handshake[4:neededLen])
			if err != nil {
				return nil, nil, err
			}
			return raw, buildTLSFingerprint(ch), nil
		}
	}

	return nil, nil, errors.New("ClientHello spanned too many TLS records")
}

func parseClientHelloBody(recordVer uint16, b []byte) (*parsedClientHello, error) {
	ch := &parsedClientHello{recordVersion: recordVer}
	pos := 0
	if len(b) < 2+32+1 {
		return nil, errors.New("truncated ClientHello header")
	}
	ch.legacyVersion = binary.BigEndian.Uint16(b[pos : pos+2])
	pos += 2 + 32 // version + random

	sessIDLen := int(b[pos])
	pos++
	if pos+sessIDLen > len(b) {
		return nil, errors.New("truncated ClientHello session_id")
	}
	pos += sessIDLen

	if pos+2 > len(b) {
		return nil, errors.New("truncated ClientHello cipher_suites length")
	}
	csLen := int(binary.BigEndian.Uint16(b[pos : pos+2]))
	pos += 2
	if csLen%2 != 0 || pos+csLen > len(b) {
		return nil, errors.New("invalid ClientHello cipher_suites")
	}
	ch.ciphers = make([]uint16, 0, csLen/2)
	for i := 0; i < csLen; i += 2 {
		ch.ciphers = append(ch.ciphers, binary.BigEndian.Uint16(b[pos+i:pos+i+2]))
	}
	pos += csLen

	if pos+1 > len(b) {
		return nil, errors.New("truncated ClientHello compression_methods length")
	}
	compLen := int(b[pos])
	pos++
	if pos+compLen > len(b) {
		return nil, errors.New("truncated ClientHello compression_methods")
	}
	pos += compLen

	if pos == len(b) {
		return ch, nil // No extensions.
	}
	if pos+2 > len(b) {
		return nil, errors.New("truncated ClientHello extensions length")
	}
	extTotal := int(binary.BigEndian.Uint16(b[pos : pos+2]))
	pos += 2
	if pos+extTotal > len(b) {
		return nil, errors.New("truncated ClientHello extensions")
	}
	extEnd := pos + extTotal

	for pos < extEnd {
		if pos+4 > extEnd {
			return nil, errors.New("truncated TLS extension header")
		}
		extType := binary.BigEndian.Uint16(b[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(b[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			return nil, fmt.Errorf("truncated TLS extension 0x%04x", extType)
		}
		extData := b[pos : pos+extLen]
		pos += extLen

		ch.extensions = append(ch.extensions, extType)
		parseTLSExtension(ch, extType, extData)
	}

	return ch, nil
}

func parseTLSExtension(ch *parsedClientHello, extType uint16, d []byte) {
	switch extType {
	case 0: // server_name
		if len(d) < 2 {
			return
		}
		listLen := int(binary.BigEndian.Uint16(d[0:2]))
		if 2+listLen > len(d) {
			return
		}
		p := 2
		for p+3 <= 2+listLen {
			nameType := d[p]
			nameLen := int(binary.BigEndian.Uint16(d[p+1 : p+3]))
			p += 3
			if p+nameLen > 2+listLen {
				return
			}
			if nameType == 0 && ch.sni == "" {
				ch.sni = string(d[p : p+nameLen])
			}
			p += nameLen
		}
	case 10: // supported_groups
		ch.groups = readUint16Vec(d)
	case 11: // ec_point_formats
		if len(d) < 1 {
			return
		}
		n := int(d[0])
		if 1+n > len(d) {
			return
		}
		ch.pointFormats = append(ch.pointFormats, d[1:1+n]...)
	case 13: // signature_algorithms
		ch.sigAlgs = readUint16Vec(d)
	case 16: // ALPN
		if len(d) < 2 {
			return
		}
		listLen := int(binary.BigEndian.Uint16(d[0:2]))
		if 2+listLen > len(d) {
			return
		}
		p := 2
		for p < 2+listLen {
			protoLen := int(d[p])
			p++
			if p+protoLen > 2+listLen {
				return
			}
			ch.alpn = append(ch.alpn, string(d[p:p+protoLen]))
			p += protoLen
		}
	case 27: // compress_certificate
		if len(d) < 1 {
			return
		}
		n := int(d[0])
		if n%2 != 0 || 1+n > len(d) {
			return
		}
		for i := 0; i < n; i += 2 {
			ch.compressAlgos = append(ch.compressAlgos, binary.BigEndian.Uint16(d[1+i:1+i+2]))
		}
	case 43: // supported_versions
		if len(d) < 1 {
			return
		}
		n := int(d[0])
		if n%2 != 0 || 1+n > len(d) {
			return
		}
		for i := 0; i < n; i += 2 {
			ch.supportedVers = append(ch.supportedVers, binary.BigEndian.Uint16(d[1+i:1+i+2]))
		}
	case 51: // key_share
		if len(d) < 2 {
			return
		}
		listLen := int(binary.BigEndian.Uint16(d[0:2]))
		if 2+listLen > len(d) {
			return
		}
		p := 2
		for p+4 <= 2+listLen {
			grp := binary.BigEndian.Uint16(d[p : p+2])
			klen := int(binary.BigEndian.Uint16(d[p+2 : p+4]))
			p += 4 + klen
			if p > 2+listLen {
				return
			}
			ch.keyShareGrps = append(ch.keyShareGrps, grp)
		}
	}
}

func readUint16Vec(d []byte) []uint16 {
	if len(d) < 2 {
		return nil
	}
	n := int(binary.BigEndian.Uint16(d[0:2]))
	if n%2 != 0 || 2+n > len(d) {
		return nil
	}
	out := make([]uint16, 0, n/2)
	for i := 0; i < n; i += 2 {
		out = append(out, binary.BigEndian.Uint16(d[2+i:2+i+2]))
	}
	return out
}

func buildTLSFingerprint(ch *parsedClientHello) *TLSFingerprint {
	ja3Str, ja3Hash := computeJA3(ch)
	ja4Str := computeJA4(ch)

	fp := &TLSFingerprint{
		RecordVersion:       formatTLSVersion(ch.recordVersion),
		LegacyVersion:       formatTLSVersion(ch.legacyVersion),
		SNI:                 ch.sni,
		ALPN:                ch.alpn,
		SupportedVersions:   formatUint16Versions(ch.supportedVers),
		CipherSuites:        formatUint16HexList(ch.ciphers),
		Extensions:          formatExtensions(ch.extensions),
		SupportedGroups:     formatUint16HexList(ch.groups),
		ECPointFormats:      uint8ToInts(ch.pointFormats),
		SignatureAlgorithms: formatUint16HexList(ch.sigAlgs),
		KeyShareGroups:      formatUint16HexList(ch.keyShareGrps),
		CompressCertAlgos:   ch.compressAlgos,
		JA3:                 ja3Str,
		JA3Hash:             ja3Hash,
		JA4:                 ja4Str,
	}
	return fp
}

func computeJA3(ch *parsedClientHello) (string, string) {
	parts := []string{
		strconv.Itoa(int(ch.legacyVersion)),
		joinDecNoGREASE(ch.ciphers),
		joinDecNoGREASE(ch.extensions),
		joinDecNoGREASE(ch.groups),
		joinUint8Dec(ch.pointFormats),
	}
	s := strings.Join(parts, ",")
	sum := md5.Sum([]byte(s))
	return s, hex.EncodeToString(sum[:])
}

func computeJA4(ch *parsedClientHello) string {
	ver := ja4Version(ch)
	sniFlag := "i"
	if ch.sni != "" && net.ParseIP(ch.sni) == nil {
		sniFlag = "d"
	}

	ciphers := filterNoGREASE(ch.ciphers)
	extsAll := filterNoGREASE(ch.extensions)
	cipherCnt := min(len(ciphers), 99)
	extCnt := min(len(extsAll), 99)

	alpnTag := "00"
	if len(ch.alpn) > 0 && len(ch.alpn[0]) > 0 {
		alpnTag = ja4ALPN(ch.alpn[0])
	}

	a := fmt.Sprintf("t%s%s%02d%02d%s", ver, sniFlag, cipherCnt, extCnt, alpnTag)

	b := "000000000000"
	if len(ciphers) > 0 {
		sortedCiphers := slices.Clone(ciphers)
		slices.Sort(sortedCiphers)
		sum := sha256.Sum256([]byte(joinHex4(sortedCiphers)))
		b = hex.EncodeToString(sum[:])[:12]
	}

	var extsNoSNIALPN []uint16
	for _, e := range extsAll {
		if e == 0 || e == 16 {
			continue
		}
		extsNoSNIALPN = append(extsNoSNIALPN, e)
	}
	c := "000000000000"
	if len(extsNoSNIALPN) > 0 || len(ch.sigAlgs) > 0 {
		slices.Sort(extsNoSNIALPN)
		cInput := joinHex4(extsNoSNIALPN)
		if sigs := filterNoGREASE(ch.sigAlgs); len(sigs) > 0 {
			cInput += "_" + joinHex4(sigs)
		}
		sum := sha256.Sum256([]byte(cInput))
		c = hex.EncodeToString(sum[:])[:12]
	}

	return a + "_" + b + "_" + c
}

func ja4Version(ch *parsedClientHello) string {
	var best uint16
	for _, v := range ch.supportedVers {
		if isGREASE(v) {
			continue
		}
		if v > best {
			best = v
		}
	}
	if best == 0 {
		best = ch.legacyVersion
	}
	switch best {
	case 0x0304:
		return "13"
	case 0x0303:
		return "12"
	case 0x0302:
		return "11"
	case 0x0301:
		return "10"
	case 0x0300:
		return "s3"
	default:
		return "00"
	}
}

func ja4ALPN(first string) string {
	if len(first) == 0 {
		return "00"
	}
	start := first[0]
	end := first[len(first)-1]
	if !isAlnumASCII(start) || !isAlnumASCII(end) {
		hx := hex.EncodeToString([]byte{start, end})
		return string([]byte{hx[0], hx[len(hx)-1]})
	}
	return string([]byte{start, end})
}

func isAlnumASCII(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isGREASE(v uint16) bool {
	return (v&0x0f0f) == 0x0a0a && (v>>8) == (v&0xff)
}

func filterNoGREASE(vals []uint16) []uint16 {
	var out []uint16
	for _, v := range vals {
		if !isGREASE(v) {
			out = append(out, v)
		}
	}
	return out
}

func joinDecNoGREASE(vals []uint16) string {
	parts := make([]string, 0, len(vals))
	for _, v := range vals {
		if !isGREASE(v) {
			parts = append(parts, strconv.Itoa(int(v)))
		}
	}
	return strings.Join(parts, "-")
}

func joinUint8Dec(vals []uint8) string {
	parts := make([]string, 0, len(vals))
	for _, v := range vals {
		parts = append(parts, strconv.Itoa(int(v)))
	}
	return strings.Join(parts, "-")
}

func joinHex4(vals []uint16) string {
	parts := make([]string, len(vals))
	for i, v := range vals {
		parts[i] = fmt.Sprintf("%04x", v)
	}
	return strings.Join(parts, ",")
}

func formatUint16HexList(vals []uint16) []string {
	if len(vals) == 0 {
		return nil
	}
	out := make([]string, len(vals))
	for i, v := range vals {
		if isGREASE(v) {
			out[i] = fmt.Sprintf("0x%04x(GREASE)", v)
		} else {
			out[i] = fmt.Sprintf("0x%04x", v)
		}
	}
	return out
}

func formatUint16Versions(vals []uint16) []string {
	if len(vals) == 0 {
		return nil
	}
	out := make([]string, len(vals))
	for i, v := range vals {
		out[i] = formatTLSVersion(v)
	}
	return out
}

func formatTLSVersion(v uint16) string {
	if isGREASE(v) {
		return fmt.Sprintf("0x%04x(GREASE)", v)
	}
	switch v {
	case 0x0304:
		return "TLS1.3(0x0304)"
	case 0x0303:
		return "TLS1.2(0x0303)"
	case 0x0302:
		return "TLS1.1(0x0302)"
	case 0x0301:
		return "TLS1.0(0x0301)"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

var tlsExtNames = map[uint16]string{
	0:     "server_name",
	5:     "status_request",
	10:    "supported_groups",
	11:    "ec_point_formats",
	13:    "signature_algorithms",
	16:    "alpn",
	18:    "signed_certificate_timestamp",
	23:    "extended_master_secret",
	27:    "compress_certificate",
	35:    "session_ticket",
	41:    "pre_shared_key",
	43:    "supported_versions",
	45:    "psk_key_exchange_modes",
	50:    "signature_algorithms_cert",
	51:    "key_share",
	17513: "application_settings",
	17613: "application_settings_new",
	65037: "encrypted_client_hello",
	65281: "renegotiation_info",
}

func formatExtensions(exts []uint16) []string {
	if len(exts) == 0 {
		return nil
	}
	out := make([]string, len(exts))
	for i, e := range exts {
		if isGREASE(e) {
			out[i] = fmt.Sprintf("0x%04x(GREASE)", e)
			continue
		}
		if name, ok := tlsExtNames[e]; ok {
			out[i] = fmt.Sprintf("%d(%s)", e, name)
		} else {
			out[i] = strconv.Itoa(int(e))
		}
	}
	return out
}

func uint8ToInts(vals []uint8) []int {
	if len(vals) == 0 {
		return nil
	}
	out := make([]int, len(vals))
	for i, v := range vals {
		out[i] = int(v)
	}
	return out
}
