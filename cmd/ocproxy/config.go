package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	defaultListen               = "127.0.0.1:8088"
	defaultUserAgent            = "opencode/latest/2.6.6/acp"
	defaultAcceptEncoding       = "gzip, deflate, br, zstd"
	defaultOpencodeClient       = "acp"
	opencodeProjectBytes        = 20 // 40 lowercase hex characters
	opencodeSessionHexMask      = 0xffffffffffff
	opencodeSessionCounter      = 1  // inverted low 12 bits => "ffe"
	opencodeSessionRandomLength = 14 // "ses_" + 12 descending-hex + 14 base62 (30 total)
	base62Alphabet              = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
)

// Config holds runtime settings for ocproxy.
type Config struct {
	Listen               string           `yaml:"listen"`
	UpstreamURL          string           `yaml:"upstream_url"`
	UpstreamURLResponses string           `yaml:"upstream_url_responses"`
	UpstreamAddress      string           `yaml:"upstream_address"`
	UpstreamAPIKey       string           `yaml:"upstream_api_key"`
	APIKeys              []string         `yaml:"api_keys"`
	UserAgent            string           `yaml:"user_agent"`
	AcceptEncoding       string           `yaml:"accept_encoding"`
	OpencodeClient       string           `yaml:"opencode_client"`
	OpencodeProject      string           `yaml:"opencode_project"`
	OpencodeSession      string           `yaml:"opencode_session"`
	OpencodeHeaders      []string         `yaml:"opencode_headers"`
	ChatCompletions      EndpointRewrite  `yaml:"chat_completions"`
	Responses            ResponsesRewrite `yaml:"responses"`
}

// EndpointRewrite configures request mutations applied to non-opencode client requests.
type EndpointRewrite struct {
	SystemMsg  string            `yaml:"system_msg"`
	ReqBody    ReqBodyRewrite    `yaml:"req_body"`
	ReqHeaders HeaderRewriteList `yaml:"req_headers"`
}

// ResponsesRewrite configures request mutations applied to non-opencode /v1/responses requests.
type ResponsesRewrite struct {
	SystemMsg      string            `yaml:"system_msg"`
	PromptCacheKey string            `yaml:"prompt_cache_key"`
	ReqBody        ReqBodyRewrite    `yaml:"req_body"`
	ReqHeaders     HeaderRewriteList `yaml:"req_headers"`
}

// ReqBodyRewrite configures JSON body mutations applied to non-opencode client requests.
type ReqBodyRewrite struct {
	Tools  []map[string]any `yaml:"tools"`
	Config KeyValueList     `yaml:"config"`
}

// KeyValueEntry represents one top-level JSON field upsert or deletion.
type KeyValueEntry struct {
	Key    string
	Value  any
	Delete bool
}

// KeyValueList accepts either a YAML sequence of single-key maps or a plain YAML mapping.
type KeyValueList []KeyValueEntry

// UnmarshalYAML parses key/value config rules; null or empty string marks the key for deletion.
func (l *KeyValueList) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.SequenceNode:
		entries := make([]KeyValueEntry, 0, len(value.Content))
		for i, item := range value.Content {
			if item.Kind != yaml.MappingNode || len(item.Content) != 2 {
				return fmt.Errorf("req_body.config[%d] must be a single-key mapping", i)
			}
			entry, err := parseKeyValueNode(item.Content[0], item.Content[1])
			if err != nil {
				return fmt.Errorf("req_body.config[%d]: %w", i, err)
			}
			entries = append(entries, entry)
		}
		*l = entries
		return nil
	case yaml.MappingNode:
		entries := make([]KeyValueEntry, 0, len(value.Content)/2)
		for i := 0; i < len(value.Content); i += 2 {
			entry, err := parseKeyValueNode(value.Content[i], value.Content[i+1])
			if err != nil {
				return fmt.Errorf("req_body.config: %w", err)
			}
			entries = append(entries, entry)
		}
		*l = entries
		return nil
	default:
		return fmt.Errorf("req_body.config must be a mapping or list of single-key mappings")
	}
}

func parseKeyValueNode(keyNode, valNode *yaml.Node) (KeyValueEntry, error) {
	var key string
	if err := keyNode.Decode(&key); err != nil {
		return KeyValueEntry{}, fmt.Errorf("invalid key: %w", err)
	}
	key = strings.TrimSpace(key)
	if key == "" {
		return KeyValueEntry{}, fmt.Errorf("key must not be empty")
	}
	if valNode.Tag == "!!null" {
		return KeyValueEntry{Key: key, Delete: true}, nil
	}
	var val any
	if err := valNode.Decode(&val); err != nil {
		return KeyValueEntry{}, fmt.Errorf("key %q invalid value: %w", key, err)
	}
	if val == nil {
		return KeyValueEntry{Key: key, Delete: true}, nil
	}
	if s, ok := val.(string); ok && s == "" {
		return KeyValueEntry{Key: key, Delete: true}, nil
	}
	return KeyValueEntry{Key: key, Value: val}, nil
}

// HeaderRewriteEntry represents one HTTP header upsert or deletion.
type HeaderRewriteEntry struct {
	Name   string
	Values []string
	Delete bool
}

// HeaderRewriteList accepts either a YAML sequence of single-key maps or a plain YAML mapping.
type HeaderRewriteList []HeaderRewriteEntry

// UnmarshalYAML parses header rewrite rules; null, "", or [] marks the header for deletion.
func (l *HeaderRewriteList) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.SequenceNode:
		entries := make([]HeaderRewriteEntry, 0, len(value.Content))
		for i, item := range value.Content {
			if item.Kind != yaml.MappingNode || len(item.Content) != 2 {
				return fmt.Errorf("req_headers[%d] must be a single-key mapping", i)
			}
			entry, err := parseHeaderNode(item.Content[0], item.Content[1])
			if err != nil {
				return fmt.Errorf("req_headers[%d]: %w", i, err)
			}
			entries = append(entries, entry)
		}
		*l = entries
		return nil
	case yaml.MappingNode:
		entries := make([]HeaderRewriteEntry, 0, len(value.Content)/2)
		for i := 0; i < len(value.Content); i += 2 {
			entry, err := parseHeaderNode(value.Content[i], value.Content[i+1])
			if err != nil {
				return fmt.Errorf("req_headers: %w", err)
			}
			entries = append(entries, entry)
		}
		*l = entries
		return nil
	default:
		return fmt.Errorf("req_headers must be a mapping or list of single-key mappings")
	}
}

func parseHeaderNode(keyNode, valNode *yaml.Node) (HeaderRewriteEntry, error) {
	var name string
	if err := keyNode.Decode(&name); err != nil {
		return HeaderRewriteEntry{}, fmt.Errorf("invalid header name: %w", err)
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return HeaderRewriteEntry{}, fmt.Errorf("header name must not be empty")
	}
	if valNode.Tag == "!!null" {
		return HeaderRewriteEntry{Name: name, Delete: true}, nil
	}
	switch valNode.Kind {
	case yaml.SequenceNode:
		var rawVals []any
		if err := valNode.Decode(&rawVals); err != nil {
			return HeaderRewriteEntry{}, fmt.Errorf("header %q invalid list value: %w", name, err)
		}
		vals := make([]string, 0, len(rawVals))
		for _, item := range rawVals {
			if item == nil {
				continue
			}
			s := fmt.Sprint(item)
			if s != "" {
				vals = append(vals, s)
			}
		}
		if len(vals) == 0 {
			return HeaderRewriteEntry{Name: name, Delete: true}, nil
		}
		return HeaderRewriteEntry{Name: name, Values: vals}, nil
	case yaml.ScalarNode:
		var raw any
		if err := valNode.Decode(&raw); err != nil {
			return HeaderRewriteEntry{}, fmt.Errorf("header %q invalid value: %w", name, err)
		}
		if raw == nil {
			return HeaderRewriteEntry{Name: name, Delete: true}, nil
		}
		s := fmt.Sprint(raw)
		if s == "" {
			return HeaderRewriteEntry{Name: name, Delete: true}, nil
		}
		return HeaderRewriteEntry{Name: name, Values: []string{s}}, nil
	default:
		return HeaderRewriteEntry{}, fmt.Errorf("header %q value must be a scalar, list, or null", name)
	}
}

// LoadConfig reads, defaults, and validates a YAML config file.
func LoadConfig(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	var cfg Config
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}
	if err := cfg.applyDefaultsAndValidate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) applyDefaultsAndValidate() error {
	c.Listen = strings.TrimSpace(c.Listen)
	if c.Listen == "" {
		c.Listen = defaultListen
	}
	c.UpstreamURL = strings.TrimSpace(c.UpstreamURL)
	if c.UpstreamURL == "" {
		return fmt.Errorf("upstream_url is required")
	}
	if err := validateHTTPURL("upstream_url", c.UpstreamURL); err != nil {
		return err
	}
	c.UpstreamURLResponses = strings.TrimSpace(c.UpstreamURLResponses)
	if c.UpstreamURLResponses != "" {
		if err := validateHTTPURL("upstream_url_responses", c.UpstreamURLResponses); err != nil {
			return err
		}
	}

	c.UpstreamAddress = strings.TrimSpace(c.UpstreamAddress)
	if c.UpstreamAddress != "" {
		host, portStr, err := net.SplitHostPort(c.UpstreamAddress)
		if err != nil || strings.TrimSpace(host) == "" {
			return fmt.Errorf("invalid upstream_address %q (expected <ip>:<port>)", c.UpstreamAddress)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return fmt.Errorf("invalid upstream_address port in %q (expected 1-65535)", c.UpstreamAddress)
		}
	}

	c.UpstreamAPIKey = strings.TrimSpace(c.UpstreamAPIKey)
	cleanedKeys := make([]string, 0, len(c.APIKeys))
	for _, k := range c.APIKeys {
		if trimmed := strings.TrimSpace(k); trimmed != "" {
			cleanedKeys = append(cleanedKeys, trimmed)
		}
	}
	c.APIKeys = cleanedKeys

	cleanedOCHeaders := make([]string, 0, len(c.OpencodeHeaders))
	for _, h := range c.OpencodeHeaders {
		if trimmed := strings.TrimSpace(h); trimmed != "" {
			cleanedOCHeaders = append(cleanedOCHeaders, trimmed)
		}
	}
	c.OpencodeHeaders = cleanedOCHeaders

	for i, tool := range c.ChatCompletions.ReqBody.Tools {
		if tool == nil {
			return fmt.Errorf("chat_completions.req_body.tools[%d] must not be null", i)
		}
		if extractToolFunctionName(tool) == "" {
			return fmt.Errorf("chat_completions.req_body.tools[%d] missing function.name", i)
		}
	}
	for i, tool := range c.Responses.ReqBody.Tools {
		if tool == nil {
			return fmt.Errorf("responses.req_body.tools[%d] must not be null", i)
		}
		if extractResponsesToolName(tool) == "" {
			return fmt.Errorf("responses.req_body.tools[%d] missing name", i)
		}
	}

	c.UserAgent = strings.TrimSpace(c.UserAgent)
	if c.UserAgent == "" {
		c.UserAgent = defaultUserAgent
	}
	c.AcceptEncoding = strings.TrimSpace(c.AcceptEncoding)
	if c.AcceptEncoding == "" {
		c.AcceptEncoding = defaultAcceptEncoding
	}
	c.OpencodeClient = strings.TrimSpace(c.OpencodeClient)
	if c.OpencodeClient == "" {
		c.OpencodeClient = defaultOpencodeClient
	}

	c.OpencodeProject = strings.TrimSpace(c.OpencodeProject)
	if c.OpencodeProject == "" {
		id, err := randomHex(opencodeProjectBytes)
		if err != nil {
			return fmt.Errorf("generate opencode_project: %w", err)
		}
		c.OpencodeProject = id
	}
	c.OpencodeSession = strings.TrimSpace(c.OpencodeSession)
	if c.OpencodeSession == "" {
		id, err := generateOpencodeSessionID(time.Now(), opencodeSessionCounter)
		if err != nil {
			return fmt.Errorf("generate opencode_session: %w", err)
		}
		c.OpencodeSession = id
	}
	c.Responses.PromptCacheKey = strings.TrimSpace(c.Responses.PromptCacheKey)
	if c.Responses.PromptCacheKey == "" {
		c.Responses.PromptCacheKey = c.OpencodeSession
	}
	return nil
}

func randomHex(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func randomBase62(length int) (string, error) {
	limit := big.NewInt(int64(len(base62Alphabet)))
	out := make([]byte, length)
	for i := range out {
		n, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return "", err
		}
		out[i] = base62Alphabet[n.Int64()]
	}
	return string(out), nil
}

func generateOpencodeSessionID(now time.Time, counter uint64) (string, error) {
	ts := uint64(now.UnixMilli())
	val := (^((ts << 12) | (counter & 0xfff))) & opencodeSessionHexMask
	suffix, err := randomBase62(opencodeSessionRandomLength)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("ses_%012x%s", val, suffix), nil
}

func validateHTTPURL(field, raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return fmt.Errorf("invalid %s %q (expected http:// or https:// URL)", field, raw)
	}
	return nil
}
