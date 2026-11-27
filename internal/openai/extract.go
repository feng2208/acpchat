package openai

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	acp "github.com/coder/acp-go-sdk"
)

const (
	maxRemoteMediaBytes = 20 << 20 // 20 MiB
	remoteFetchTimeout  = 30 * time.Second
)

// extractPrompt validates conversation turns (ignoring system/developer) and converts only the last user turn to ACP blocks.
func extractPrompt(ctx context.Context, httpClient *http.Client, messages []ChatMessage) (blocks []acp.ContentBlock, isMultiTurn bool, err error) {
	if len(messages) == 0 {
		return nil, false, errors.New("messages must not be empty")
	}

	var nonSystem []ChatMessage
	for _, m := range messages {
		role := strings.ToLower(strings.TrimSpace(m.Role))
		if role == "system" || role == "developer" {
			continue
		}
		nonSystem = append(nonSystem, m)
	}

	if len(nonSystem) == 0 {
		return nil, false, errors.New("messages must contain at least one user message")
	}

	lastMsg := nonSystem[len(nonSystem)-1]
	if strings.ToLower(strings.TrimSpace(lastMsg.Role)) != "user" {
		return nil, false, fmt.Errorf("last non-system message must have role 'user', got %q", lastMsg.Role)
	}
	if strings.ToLower(strings.TrimSpace(messages[len(messages)-1].Role)) != "user" {
		return nil, false, fmt.Errorf("last message must have role 'user', got %q", messages[len(messages)-1].Role)
	}

	isMultiTurn = len(nonSystem) > 1
	blocks, err = parseMessageContent(ctx, httpClient, lastMsg.Content)
	if err != nil {
		return nil, isMultiTurn, err
	}
	return blocks, isMultiTurn, nil
}

func parseMessageContent(ctx context.Context, httpClient *http.Client, raw json.RawMessage) ([]acp.ContentBlock, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil, errors.New("user message content is required")
	}

	if strings.HasPrefix(trimmed, `"`) {
		var text string
		if err := json.Unmarshal(raw, &text); err != nil {
			return nil, fmt.Errorf("invalid string content: %w", err)
		}
		if text == "" {
			return nil, errors.New("user message text content must not be empty")
		}
		return []acp.ContentBlock{acp.TextBlock(text)}, nil
	}

	if !strings.HasPrefix(trimmed, "[") {
		return nil, errors.New("user message content must be a string or an array of content parts")
	}

	var parts []ContentPart
	if err := json.Unmarshal(raw, &parts); err != nil {
		return nil, fmt.Errorf("invalid content parts array: %w", err)
	}
	if len(parts) == 0 {
		return nil, errors.New("user message content parts must not be empty")
	}

	blocks := make([]acp.ContentBlock, 0, len(parts))
	for i, part := range parts {
		switch part.Type {
		case "text", "input_text":
			blocks = append(blocks, acp.TextBlock(part.Text))
		case "image_url":
			if part.ImageURL == nil || strings.TrimSpace(part.ImageURL.URL) == "" {
				return nil, fmt.Errorf("content[%d]: image_url.url is required", i)
			}
			b64, mimeType, err := resolveMediaURL(ctx, httpClient, part.ImageURL.URL, "image/")
			if err != nil {
				return nil, fmt.Errorf("content[%d] image_url: %w", i, err)
			}
			blocks = append(blocks, acp.ImageBlock(b64, mimeType))
		case "input_audio":
			if part.InputAudio == nil || strings.TrimSpace(part.InputAudio.Data) == "" {
				return nil, fmt.Errorf("content[%d]: input_audio.data is required", i)
			}
			b64, err := normalizeBase64(part.InputAudio.Data)
			if err != nil {
				return nil, fmt.Errorf("content[%d] input_audio.data: %w", i, err)
			}
			mimeType := audioFormatToMIME(part.InputAudio.Format)
			blocks = append(blocks, acp.AudioBlock(b64, mimeType))
		case "audio_url":
			if part.AudioURL == nil || strings.TrimSpace(part.AudioURL.URL) == "" {
				return nil, fmt.Errorf("content[%d]: audio_url.url is required", i)
			}
			b64, mimeType, err := resolveMediaURL(ctx, httpClient, part.AudioURL.URL, "audio/")
			if err != nil {
				return nil, fmt.Errorf("content[%d] audio_url: %w", i, err)
			}
			blocks = append(blocks, acp.AudioBlock(b64, mimeType))
		default:
			return nil, fmt.Errorf("content[%d]: unsupported part type %q", i, part.Type)
		}
	}
	return blocks, nil
}

func resolveMediaURL(ctx context.Context, httpClient *http.Client, rawURL string, expectedPrefix string) (string, string, error) {
	rawURL = strings.TrimSpace(rawURL)
	if strings.HasPrefix(rawURL, "data:") {
		return parseDataURI(rawURL, expectedPrefix)
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return "", "", fmt.Errorf("unsupported URL scheme (expected data:, http://, or https://)")
	}
	return fetchRemoteMedia(ctx, httpClient, rawURL, expectedPrefix)
}

func parseDataURI(uri string, expectedPrefix string) (string, string, error) {
	rest := strings.TrimPrefix(uri, "data:")
	commaIdx := strings.IndexByte(rest, ',')
	if commaIdx < 0 {
		return "", "", errors.New("malformed data URI: missing comma")
	}
	meta := rest[:commaIdx]
	payload := rest[commaIdx+1:]

	metaParts := strings.Split(meta, ";")
	mimeType := strings.TrimSpace(metaParts[0])
	isBase64 := false
	for _, p := range metaParts[1:] {
		if strings.EqualFold(strings.TrimSpace(p), "base64") {
			isBase64 = true
		}
	}
	if !isBase64 {
		return "", "", errors.New("data URI must be base64-encoded")
	}
	if mimeType == "" {
		if expectedPrefix == "image/" {
			mimeType = "image/png"
		} else {
			mimeType = "audio/wav"
		}
	}
	if expectedPrefix != "" && !strings.HasPrefix(strings.ToLower(mimeType), expectedPrefix) {
		return "", "", fmt.Errorf("unexpected media MIME type %q (expected %s*)", mimeType, expectedPrefix)
	}
	b64, err := normalizeBase64(payload)
	if err != nil {
		return "", "", fmt.Errorf("invalid base64 payload: %w", err)
	}
	return b64, mimeType, nil
}

func fetchRemoteMedia(ctx context.Context, httpClient *http.Client, targetURL string, expectedPrefix string) (string, string, error) {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: remoteFetchTimeout}
	}
	reqCtx, cancel := context.WithTimeout(ctx, remoteFetchTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return "", "", err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("fetch %s: %w", targetURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", fmt.Errorf("fetch %s returned HTTP %d", targetURL, resp.StatusCode)
	}

	limited := io.LimitReader(resp.Body, maxRemoteMediaBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return "", "", fmt.Errorf("read %s: %w", targetURL, err)
	}
	if len(data) > maxRemoteMediaBytes {
		return "", "", fmt.Errorf("remote media exceeds max size of %d bytes", maxRemoteMediaBytes)
	}

	mimeType := ""
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		if mediaType, _, err := mime.ParseMediaType(ct); err == nil {
			mimeType = mediaType
		}
	}
	if mimeType == "" || mimeType == "application/octet-stream" {
		detected := http.DetectContentType(data)
		if strings.HasPrefix(detected, expectedPrefix) {
			mimeType = detected
		} else if parsed, err := url.Parse(targetURL); err == nil {
			if extMime := mime.TypeByExtension(path.Ext(parsed.Path)); extMime != "" {
				if mt, _, err := mime.ParseMediaType(extMime); err == nil {
					mimeType = mt
				}
			}
		}
	}
	if expectedPrefix != "" && !strings.HasPrefix(strings.ToLower(mimeType), expectedPrefix) {
		return "", "", fmt.Errorf("fetched resource has MIME type %q (expected %s*)", mimeType, expectedPrefix)
	}

	return base64.StdEncoding.EncodeToString(data), mimeType, nil
}

func normalizeBase64(raw string) (string, error) {
	cleaned := strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, raw)
	if cleaned == "" {
		return "", errors.New("empty base64 string")
	}
	decoded, err := base64.StdEncoding.DecodeString(cleaned)
	if err != nil {
		// Accept unpadded or URL-safe base64 from clients and re-encode canonically.
		if decoded2, err2 := base64.RawStdEncoding.DecodeString(cleaned); err2 == nil {
			return base64.StdEncoding.EncodeToString(decoded2), nil
		}
		if decoded3, err3 := base64.URLEncoding.DecodeString(cleaned); err3 == nil {
			return base64.StdEncoding.EncodeToString(decoded3), nil
		}
		return "", err
	}
	return base64.StdEncoding.EncodeToString(decoded), nil
}

func audioFormatToMIME(format string) string {
	f := strings.ToLower(strings.TrimSpace(format))
	if f == "" {
		return "audio/wav"
	}
	if strings.HasPrefix(f, "audio/") {
		return f
	}
	switch f {
	case "wav", "wave":
		return "audio/wav"
	case "mp3", "mpeg":
		return "audio/mpeg"
	case "ogg":
		return "audio/ogg"
	case "opus":
		return "audio/opus"
	case "flac":
		return "audio/flac"
	case "aac":
		return "audio/aac"
	case "m4a", "mp4":
		return "audio/mp4"
	case "webm":
		return "audio/webm"
	case "pcm", "pcm16":
		return "audio/pcm"
	default:
		return "audio/" + f
	}
}
