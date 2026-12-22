package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/http2/hpack"

	"acpchat/internal/mitm"
)

const (
	h2ClientPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

	h2FrameData         = 0x00
	h2FrameHeaders      = 0x01
	h2FramePriority     = 0x02
	h2FrameSettings     = 0x04
	h2FrameWindowUpdate = 0x08
	h2FrameContinuation = 0x09

	h2FlagEndStream  = 0x01
	h2FlagAck        = 0x01
	h2FlagEndHeaders = 0x04
	h2FlagPadded     = 0x08
	h2FlagPriority   = 0x20
)

// OrderedHeader preserves the exact header name, casing, and wire order.
type OrderedHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// H2Setting records one HTTP/2 SETTINGS parameter in wire order.
type H2Setting struct {
	ID    uint16 `json:"id"`
	Name  string `json:"name"`
	Value uint32 `json:"value"`
}

// H2Priority records one HTTP/2 PRIORITY frame sent before initial headers.
type H2Priority struct {
	StreamID  uint32 `json:"stream_id"`
	Exclusive uint8  `json:"exclusive"`
	DependsOn uint32 `json:"depends_on"`
	Weight    uint16 `json:"weight"`
}

// H2Fingerprint captures HTTP/2 framing and ordered headers from the first request.
type H2Fingerprint struct {
	AkamaiFingerprint string          `json:"akamai_fingerprint"`
	Settings          []H2Setting     `json:"settings"`
	WindowUpdate      uint32          `json:"window_update"`
	Priorities        []H2Priority    `json:"priorities,omitempty"`
	PseudoHeaderOrder []string        `json:"pseudo_header_order"`
	Headers           []OrderedHeader `json:"headers"`
}

// H1Fingerprint captures raw HTTP/1.1 request line and exact header casing/order.
type H1Fingerprint struct {
	RequestLine string          `json:"request_line"`
	Headers     []OrderedHeader `json:"headers"`
}

var h2SettingNames = map[uint16]string{
	1: "HEADER_TABLE_SIZE",
	2: "ENABLE_PUSH",
	3: "MAX_CONCURRENT_STREAMS",
	4: "INITIAL_WINDOW_SIZE",
	5: "MAX_FRAME_SIZE",
	6: "MAX_HEADER_LIST_SIZE",
	8: "ENABLE_CONNECT_PROTOCOL",
	9: "NO_RFC7540_PRIORITIES",
}

func probeHTTP2(conn net.Conn, buildResp func(h2 *H2Fingerprint) any) (*H2Fingerprint, error) {
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	var preface [len(h2ClientPreface)]byte
	if _, err := io.ReadFull(conn, preface[:]); err != nil {
		return nil, fmt.Errorf("read h2 preface: %w", err)
	}
	if string(preface[:]) != h2ClientPreface {
		return nil, fmt.Errorf("invalid h2 preface: %q", string(preface[:]))
	}

	// Send an empty SETTINGS frame so the client finishes its initial preface exchange cleanly.
	if err := writeH2Frame(conn, h2FrameSettings, 0, 0, nil); err != nil {
		return nil, fmt.Errorf("write server SETTINGS: %w", err)
	}

	fp := &H2Fingerprint{}
	var (
		headerStreamID uint32
		headerBlock    []byte
		inHeaders      bool
		gotSettings    bool
	)

	for i := 0; i < 64; i++ {
		fType, fFlags, streamID, payload, err := readH2Frame(conn)
		if err != nil {
			if inHeaders || gotSettings {
				break
			}
			return nil, err
		}

		switch fType {
		case h2FrameSettings:
			if fFlags&h2FlagAck != 0 {
				continue
			}
			if !gotSettings && len(payload)%6 == 0 {
				gotSettings = true
				for off := 0; off+6 <= len(payload); off += 6 {
					id := binary.BigEndian.Uint16(payload[off : off+2])
					val := binary.BigEndian.Uint32(payload[off+2 : off+6])
					name := h2SettingNames[id]
					if name == "" {
						name = fmt.Sprintf("UNKNOWN_%d", id)
					}
					fp.Settings = append(fp.Settings, H2Setting{ID: id, Name: name, Value: val})
				}
			}
			_ = writeH2Frame(conn, h2FrameSettings, h2FlagAck, 0, nil)

		case h2FrameWindowUpdate:
			if streamID == 0 && len(payload) == 4 && fp.WindowUpdate == 0 {
				fp.WindowUpdate = binary.BigEndian.Uint32(payload) & 0x7fffffff
			}

		case h2FramePriority:
			if len(payload) == 5 && !inHeaders {
				rawDep := binary.BigEndian.Uint32(payload[0:4])
				excl := uint8((rawDep >> 31) & 1)
				dep := rawDep & 0x7fffffff
				weight := uint16(payload[4]) + 1
				fp.Priorities = append(fp.Priorities, H2Priority{
					StreamID:  streamID,
					Exclusive: excl,
					DependsOn: dep,
					Weight:    weight,
				})
			}

		case h2FrameHeaders:
			frag := payload
			if fFlags&h2FlagPadded != 0 {
				if len(frag) < 1 {
					return nil, errors.New("invalid padded HEADERS frame")
				}
				padLen := int(frag[0])
				frag = frag[1:]
				if padLen > len(frag) {
					return nil, errors.New("invalid HEADERS padding length")
				}
				frag = frag[:len(frag)-padLen]
			}
			if fFlags&h2FlagPriority != 0 {
				if len(frag) < 5 {
					return nil, errors.New("invalid HEADERS priority block")
				}
				rawDep := binary.BigEndian.Uint32(frag[0:4])
				excl := uint8((rawDep >> 31) & 1)
				dep := rawDep & 0x7fffffff
				weight := uint16(frag[4]) + 1
				fp.Priorities = append(fp.Priorities, H2Priority{
					StreamID:  streamID,
					Exclusive: excl,
					DependsOn: dep,
					Weight:    weight,
				})
				frag = frag[5:]
			}
			headerStreamID = streamID
			headerBlock = append(headerBlock, frag...)
			inHeaders = true
			if fFlags&h2FlagEndHeaders != 0 {
				if err := decodeH2Headers(fp, headerBlock); err != nil {
					return fp, err
				}
				fp.AkamaiFingerprint = buildAkamaiFingerprint(fp)
				body, _ := json.MarshalIndent(buildResp(fp), "", "  ")
				_ = writeH2JSONResponse(conn, headerStreamID, body)
				return fp, nil
			}

		case h2FrameContinuation:
			if inHeaders && streamID == headerStreamID {
				headerBlock = append(headerBlock, payload...)
				if fFlags&h2FlagEndHeaders != 0 {
					if err := decodeH2Headers(fp, headerBlock); err != nil {
						return fp, err
					}
					fp.AkamaiFingerprint = buildAkamaiFingerprint(fp)
					body, _ := json.MarshalIndent(buildResp(fp), "", "  ")
					_ = writeH2JSONResponse(conn, headerStreamID, body)
					return fp, nil
				}
			}
		}
	}

	if gotSettings {
		fp.AkamaiFingerprint = buildAkamaiFingerprint(fp)
		return fp, nil
	}
	return nil, errors.New("no HTTP/2 SETTINGS or HEADERS received")
}

func decodeH2Headers(fp *H2Fingerprint, block []byte) error {
	dec := hpack.NewDecoder(4096, func(hf hpack.HeaderField) {
		if strings.HasPrefix(hf.Name, ":") {
			fp.PseudoHeaderOrder = append(fp.PseudoHeaderOrder, hf.Name)
		}
		val := redactSingleHeader(hf.Name, hf.Value)
		fp.Headers = append(fp.Headers, OrderedHeader{Name: hf.Name, Value: val})
	})
	if _, err := dec.Write(block); err != nil {
		return fmt.Errorf("decode hpack headers: %w", err)
	}
	if err := dec.Close(); err != nil {
		return fmt.Errorf("close hpack decoder: %w", err)
	}
	return nil
}

func buildAkamaiFingerprint(fp *H2Fingerprint) string {
	settingsParts := make([]string, 0, len(fp.Settings))
	for _, s := range fp.Settings {
		settingsParts = append(settingsParts, fmt.Sprintf("%d:%d", s.ID, s.Value))
	}
	wu := "00"
	if fp.WindowUpdate > 0 {
		wu = strconv.FormatUint(uint64(fp.WindowUpdate), 10)
	}
	prio := "0"
	if len(fp.Priorities) > 0 {
		parts := make([]string, 0, len(fp.Priorities))
		for _, p := range fp.Priorities {
			parts = append(parts, fmt.Sprintf("%d:%d:%d:%d", p.StreamID, p.Exclusive, p.DependsOn, p.Weight))
		}
		prio = strings.Join(parts, ",")
	}
	pseudoLetters := make([]string, 0, len(fp.PseudoHeaderOrder))
	for _, ph := range fp.PseudoHeaderOrder {
		switch ph {
		case ":method":
			pseudoLetters = append(pseudoLetters, "m")
		case ":authority":
			pseudoLetters = append(pseudoLetters, "a")
		case ":scheme":
			pseudoLetters = append(pseudoLetters, "s")
		case ":path":
			pseudoLetters = append(pseudoLetters, "p")
		default:
			trimmed := strings.TrimPrefix(ph, ":")
			if len(trimmed) > 0 {
				pseudoLetters = append(pseudoLetters, trimmed[:1])
			}
		}
	}
	return fmt.Sprintf("%s|%s|%s|%s",
		strings.Join(settingsParts, ";"),
		wu,
		prio,
		strings.Join(pseudoLetters, ","),
	)
}

func readH2Frame(r io.Reader) (fType, fFlags byte, streamID uint32, payload []byte, err error) {
	var hdr [9]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, 0, 0, nil, err
	}
	length := int(hdr[0])<<16 | int(hdr[1])<<8 | int(hdr[2])
	fType = hdr[3]
	fFlags = hdr[4]
	streamID = binary.BigEndian.Uint32(hdr[5:9]) & 0x7fffffff
	if length > 1<<20 {
		return 0, 0, 0, nil, fmt.Errorf("h2 frame too large: %d", length)
	}
	if length > 0 {
		payload = make([]byte, length)
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, 0, 0, nil, err
		}
	}
	return fType, fFlags, streamID, payload, nil
}

func writeH2Frame(w io.Writer, fType, fFlags byte, streamID uint32, payload []byte) error {
	var hdr [9]byte
	n := len(payload)
	hdr[0] = byte(n >> 16)
	hdr[1] = byte(n >> 8)
	hdr[2] = byte(n)
	hdr[3] = fType
	hdr[4] = fFlags
	binary.BigEndian.PutUint32(hdr[5:9], streamID&0x7fffffff)
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		_, err := w.Write(payload)
		return err
	}
	return nil
}

func writeH2JSONResponse(w io.Writer, streamID uint32, body []byte) error {
	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	for _, hf := range []hpack.HeaderField{
		{Name: ":status", Value: "200"},
		{Name: "content-type", Value: "application/json"},
		{Name: "content-length", Value: strconv.Itoa(len(body))},
	} {
		if err := enc.WriteField(hf); err != nil {
			return err
		}
	}
	if err := writeH2Frame(w, h2FrameHeaders, h2FlagEndHeaders, streamID, buf.Bytes()); err != nil {
		return err
	}
	return writeH2Frame(w, h2FrameData, h2FlagEndStream, streamID, body)
}

func probeHTTP1(conn net.Conn, buildResp func(h1 *H1Fingerprint) any) (*H1Fingerprint, error) {
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(conn)
	reqLine, err := br.ReadString('\n')
	if err != nil {
		return nil, fmt.Errorf("read h1 request line: %w", err)
	}
	fp := &H1Fingerprint{
		RequestLine: strings.TrimRight(reqLine, "\r\n"),
	}
	for i := 0; i < 200; i++ {
		line, err := br.ReadString('\n')
		if err != nil {
			return fp, fmt.Errorf("read h1 header line: %w", err)
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			break
		}
		name, val, ok := strings.Cut(trimmed, ":")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		fp.Headers = append(fp.Headers, OrderedHeader{
			Name:  name,
			Value: redactSingleHeader(name, val),
		})
	}
	body, _ := json.MarshalIndent(buildResp(fp), "", "  ")
	resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
	_, _ = io.WriteString(conn, resp)
	return fp, nil
}

func redactSingleHeader(name, value string) string {
	if strings.HasPrefix(name, ":") {
		return value
	}
	h := http.Header{}
	h.Set(name, value)
	return mitm.RedactHeaders(h).Get(name)
}
