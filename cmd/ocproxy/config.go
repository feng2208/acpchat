package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	defaultListen         = "127.0.0.1:8088"
	defaultUserAgent      = "opencode/latest/2.6.6/acp"
	defaultAcceptEncoding = "gzip, deflate, br, zstd"
	defaultOpencodeClient = "acp"
)

// Config holds runtime settings for ocproxy.
type Config struct {
	Listen          string   `yaml:"listen"`
	UpstreamURL     string   `yaml:"upstream_url"`
	UpstreamAddress string   `yaml:"upstream_address"`
	UpstreamAPIKey  string   `yaml:"upstream_api_key"`
	APIKeys         []string `yaml:"api_keys"`
	UserAgent       string   `yaml:"user_agent"`
	AcceptEncoding  string   `yaml:"accept_encoding"`
	OpencodeClient  string   `yaml:"opencode_client"`
	OpencodeProject string   `yaml:"opencode_project"`
	OpencodeSession string   `yaml:"opencode_session"`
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
	parsed, err := url.Parse(c.UpstreamURL)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return fmt.Errorf("invalid upstream_url %q (expected http:// or https:// URL)", c.UpstreamURL)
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
		id, err := randomHex(8)
		if err != nil {
			return fmt.Errorf("generate opencode_project: %w", err)
		}
		c.OpencodeProject = id
	}
	c.OpencodeSession = strings.TrimSpace(c.OpencodeSession)
	if c.OpencodeSession == "" {
		id, err := randomHex(8)
		if err != nil {
			return fmt.Errorf("generate opencode_session: %w", err)
		}
		c.OpencodeSession = "ses_" + id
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
