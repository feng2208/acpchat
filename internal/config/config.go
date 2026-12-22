package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	DefaultListen           = "0.0.0.0:3002"
	DefaultDataDir          = "data"
	DefaultQueueSize        = 5
	DefaultQueueTimeout     = 3 * time.Minute
	DefaultDelayMin         = 15 * time.Second
	DefaultDelayMax         = 20 * time.Second
	DefaultPermissionPolicy = "allow"
)

// Config holds the full application configuration loaded from YAML.
type Config struct {
	Listen       string        `yaml:"listen"`
	DataDir      string        `yaml:"data_dir"`
	APIKeys      []string      `yaml:"api_keys"`
	QueueSize    int           `yaml:"queue_size"`
	QueueTimeout Duration      `yaml:"queue_timeout"`
	Agents       []AgentConfig `yaml:"agents"`
}

// AgentConfig defines an ACP subprocess agent and its exposed models.
type AgentConfig struct {
	Name             string        `yaml:"name"`
	Command          string        `yaml:"command"`
	Args             []string      `yaml:"args"`
	Cwd              string        `yaml:"cwd"`
	RequestDelay     DelayRange    `yaml:"request_delay"`
	QueueSize        *int          `yaml:"queue_size,omitempty"`
	QueueTimeout     *Duration     `yaml:"queue_timeout,omitempty"`
	PermissionPolicy string        `yaml:"permission_policy,omitempty"`
	ChatMode         FlexBool      `yaml:"chat_mode,omitempty"`
	Models           []ModelConfig `yaml:"models"`
}

// ModelConfig defines a selectable model exposed via /v1/models and its ACP session options.
type ModelConfig struct {
	Name    string     `yaml:"name"`
	Options OptionList `yaml:"options"`
}

// ConfigOption represents an ordered key/value session configuration entry.
type ConfigOption struct {
	Key   string
	Value any
}

// OptionList preserves order of options written as YAML list-of-maps or a YAML mapping.
type OptionList []ConfigOption

// UnmarshalYAML decodes either a sequence of maps (e.g. `- model: "x"`) or a map.
func (o *OptionList) UnmarshalYAML(value *yaml.Node) error {
	var opts []ConfigOption
	switch value.Kind {
	case yaml.SequenceNode:
		for _, item := range value.Content {
			if item.Kind != yaml.MappingNode {
				return fmt.Errorf("option item must be a mapping")
			}
			parsed, err := decodeMappingOptions(item)
			if err != nil {
				return err
			}
			opts = append(opts, parsed...)
		}
	case yaml.MappingNode:
		parsed, err := decodeMappingOptions(value)
		if err != nil {
			return err
		}
		opts = append(opts, parsed...)
	case 0:
		return nil
	default:
		return fmt.Errorf("options must be a sequence or mapping")
	}
	*o = opts
	return nil
}

func decodeMappingOptions(node *yaml.Node) ([]ConfigOption, error) {
	if len(node.Content)%2 != 0 {
		return nil, fmt.Errorf("invalid yaml mapping node")
	}
	out := make([]ConfigOption, 0, len(node.Content)/2)
	for i := 0; i < len(node.Content); i += 2 {
		keyNode := node.Content[i]
		valNode := node.Content[i+1]

		var key string
		if err := keyNode.Decode(&key); err != nil {
			return nil, fmt.Errorf("decode option key: %w", err)
		}
		var val any
		switch valNode.Tag {
		case "!!bool":
			var b bool
			if err := valNode.Decode(&b); err != nil {
				return nil, fmt.Errorf("decode boolean option %q: %w", key, err)
			}
			val = b
		default:
			var s string
			if err := valNode.Decode(&s); err != nil {
				var raw any
				if err2 := valNode.Decode(&raw); err2 != nil {
					return nil, fmt.Errorf("decode option %q: %w", key, err)
				}
				s = fmt.Sprint(raw)
			}
			val = s
		}
		out = append(out, ConfigOption{Key: key, Value: val})
	}
	return out, nil
}

// Duration wraps time.Duration for clean YAML unmarshaling (supports Go durations or seconds).
type Duration struct {
	time.Duration
	Set bool
}

// UnmarshalYAML parses duration strings like "3m", "180s", or integer seconds.
func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	var raw string
	if err := value.Decode(&raw); err != nil {
		return err
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	if secs, err := strconv.ParseFloat(raw, 64); err == nil {
		d.Duration = time.Duration(secs * float64(time.Second))
		d.Set = true
		return nil
	}
	parsed, err := time.ParseDuration(raw)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", raw, err)
	}
	d.Duration = parsed
	d.Set = true
	return nil
}

// DelayRange represents a min-max delay range in seconds (e.g. "15-20").
type DelayRange struct {
	Min time.Duration
	Max time.Duration
	Set bool
}

// UnmarshalYAML parses delay ranges like "15-20" or single numbers like "15".
func (r *DelayRange) UnmarshalYAML(value *yaml.Node) error {
	var raw string
	if err := value.Decode(&raw); err != nil {
		return err
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, "-")
	switch len(parts) {
	case 1:
		v, err := parseSeconds(parts[0])
		if err != nil {
			return fmt.Errorf("invalid request_delay %q: %w", raw, err)
		}
		r.Min = v
		r.Max = v
		r.Set = true
	case 2:
		minV, err := parseSeconds(parts[0])
		if err != nil {
			return fmt.Errorf("invalid request_delay min in %q: %w", raw, err)
		}
		maxV, err := parseSeconds(parts[1])
		if err != nil {
			return fmt.Errorf("invalid request_delay max in %q: %w", raw, err)
		}
		if maxV < minV {
			return fmt.Errorf("invalid request_delay %q: max must be >= min", raw)
		}
		r.Min = minV
		r.Max = maxV
		r.Set = true
	default:
		return fmt.Errorf("invalid request_delay format %q (expected min-max seconds, e.g. 15-20)", raw)
	}
	return nil
}

func parseSeconds(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0, err
	}
	if v < 0 {
		return 0, fmt.Errorf("duration cannot be negative")
	}
	return time.Duration(v * float64(time.Second)), nil
}

// EffectiveQueueSize returns the queue capacity for this agent.
func (a *AgentConfig) EffectiveQueueSize(global int) int {
	if a.QueueSize != nil {
		return *a.QueueSize
	}
	return global
}

// FlexBool accepts YAML booleans (true/false) as well as quoted strings ("true"/"false").
type FlexBool struct {
	Val bool
	Set bool
}

// UnmarshalYAML parses bool or string boolean values.
func (b *FlexBool) UnmarshalYAML(value *yaml.Node) error {
	if value.Tag == "!!bool" {
		var v bool
		if err := value.Decode(&v); err != nil {
			return err
		}
		b.Val = v
		b.Set = true
		return nil
	}
	var raw string
	if err := value.Decode(&raw); err != nil {
		return fmt.Errorf("invalid boolean value: %w", err)
	}
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	switch trimmed {
	case "":
		return nil
	case "true":
		b.Val = true
		b.Set = true
		return nil
	case "false":
		b.Val = false
		b.Set = true
		return nil
	default:
		return fmt.Errorf("invalid chat_mode %q (expected true or false)", raw)
	}
}

// ChatModeEnabled reports whether this agent serves conversational /v1/chat/completions (defaults to true).
func (a *AgentConfig) ChatModeEnabled() bool {
	if !a.ChatMode.Set {
		return true
	}
	return a.ChatMode.Val
}

// EffectiveQueueTimeout returns the queue wait timeout for this agent.
func (a *AgentConfig) EffectiveQueueTimeout(global time.Duration) time.Duration {
	if a.QueueTimeout != nil && a.QueueTimeout.Set {
		return a.QueueTimeout.Duration
	}
	return global
}

// Load reads and validates configuration from path.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}
	if err := cfg.applyDefaultsAndValidate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) applyDefaultsAndValidate() error {
	if strings.TrimSpace(c.Listen) == "" {
		c.Listen = DefaultListen
	}
	if strings.TrimSpace(c.DataDir) == "" {
		c.DataDir = DefaultDataDir
	}
	if c.QueueSize == 0 {
		c.QueueSize = DefaultQueueSize
	}
	if c.QueueSize < 0 {
		return fmt.Errorf("queue_size must be positive, got %d", c.QueueSize)
	}
	if !c.QueueTimeout.Set {
		c.QueueTimeout = Duration{Duration: DefaultQueueTimeout, Set: true}
	}
	if c.QueueTimeout.Duration <= 0 {
		return fmt.Errorf("queue_timeout must be positive, got %s", c.QueueTimeout.Duration)
	}
	if len(c.Agents) == 0 {
		return fmt.Errorf("at least one agent must be configured")
	}

	seenAgents := make(map[string]struct{}, len(c.Agents))
	seenModels := make(map[string]struct{})
	seenPassthroughModels := make(map[string]struct{})
	for i := range c.Agents {
		ag := &c.Agents[i]
		ag.Name = strings.TrimSpace(ag.Name)
		if ag.Name == "" {
			return fmt.Errorf("agents[%d].name is required", i)
		}
		if _, dup := seenAgents[ag.Name]; dup {
			return fmt.Errorf("duplicate agent name %q", ag.Name)
		}
		seenAgents[ag.Name] = struct{}{}

		if strings.TrimSpace(ag.Command) == "" {
			return fmt.Errorf("agents[%d] (%s): command is required", i, ag.Name)
		}
		if strings.TrimSpace(ag.Cwd) == "" {
			wd, err := os.Getwd()
			if err != nil {
				return fmt.Errorf("agents[%d] (%s): resolve default cwd: %w", i, ag.Name, err)
			}
			ag.Cwd = wd
		} else {
			absCwd, err := filepath.Abs(ag.Cwd)
			if err != nil {
				return fmt.Errorf("agents[%d] (%s): resolve cwd %q: %w", i, ag.Name, ag.Cwd, err)
			}
			ag.Cwd = absCwd
		}

		if !ag.RequestDelay.Set {
			ag.RequestDelay = DelayRange{Min: DefaultDelayMin, Max: DefaultDelayMax, Set: true}
		}
		if ag.QueueSize != nil && *ag.QueueSize <= 0 {
			return fmt.Errorf("agents[%d] (%s): queue_size must be positive, got %d", i, ag.Name, *ag.QueueSize)
		}
		if ag.QueueTimeout != nil && ag.QueueTimeout.Set && ag.QueueTimeout.Duration <= 0 {
			return fmt.Errorf("agents[%d] (%s): queue_timeout must be positive, got %s", i, ag.Name, ag.QueueTimeout.Duration)
		}

		ag.PermissionPolicy = strings.ToLower(strings.TrimSpace(ag.PermissionPolicy))
		if ag.PermissionPolicy == "" {
			ag.PermissionPolicy = DefaultPermissionPolicy
		}
		if ag.PermissionPolicy != "allow" && ag.PermissionPolicy != "reject" {
			return fmt.Errorf("agents[%d] (%s): permission_policy must be 'allow' or 'reject', got %q", i, ag.Name, ag.PermissionPolicy)
		}

		if len(ag.Models) == 0 {
			return fmt.Errorf("agents[%d] (%s): at least one model is required", i, ag.Name)
		}
		for j := range ag.Models {
			m := &ag.Models[j]
			m.Name = strings.TrimSpace(m.Name)
			if m.Name == "" {
				return fmt.Errorf("agents[%d] (%s).models[%d].name is required", i, ag.Name, j)
			}
			fullID := ag.Name + "/" + m.Name
			if _, dup := seenModels[fullID]; dup {
				return fmt.Errorf("duplicate model identifier %q", fullID)
			}
			seenModels[fullID] = struct{}{}
			if !ag.ChatModeEnabled() {
				if _, dup := seenPassthroughModels[m.Name]; dup {
					return fmt.Errorf("duplicate passthrough model name %q across chat_mode=false agents", m.Name)
				}
				seenPassthroughModels[m.Name] = struct{}{}
			}
		}
	}
	return nil
}

// ResolveModel looks up an agent and model by "<agent>/<model>" identifier.
func (c *Config) ResolveModel(modelID string) (*AgentConfig, *ModelConfig, bool) {
	for i := range c.Agents {
		ag := &c.Agents[i]
		prefix := ag.Name + "/"
		if !strings.HasPrefix(modelID, prefix) {
			continue
		}
		modelName := strings.TrimPrefix(modelID, prefix)
		for j := range ag.Models {
			if ag.Models[j].Name == modelName {
				return ag, &ag.Models[j], true
			}
		}
	}
	return nil, nil, false
}

// ResolvePassthroughModel looks up a chat_mode=false agent and model by exact models[].name.
func (c *Config) ResolvePassthroughModel(modelName string) (*AgentConfig, *ModelConfig, bool) {
	for i := range c.Agents {
		ag := &c.Agents[i]
		if ag.ChatModeEnabled() {
			continue
		}
		for j := range ag.Models {
			if ag.Models[j].Name == modelName {
				return ag, &ag.Models[j], true
			}
		}
	}
	return nil, nil, false
}

// ModelIDs returns configured model identifiers ("<agent>/<model>" for chat_mode=true, "<model>" for chat_mode=false).
func (c *Config) ModelIDs() []string {
	var ids []string
	for _, ag := range c.Agents {
		for _, m := range ag.Models {
			if ag.ChatModeEnabled() {
				ids = append(ids, ag.Name+"/"+m.Name)
			} else {
				ids = append(ids, m.Name)
			}
		}
	}
	return ids
}
