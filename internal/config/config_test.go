package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoadConfigAndDefaults(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	content := `
api_keys:
  - "sk-test-1"
agents:
  - name: "opencode"
    command: "opencode.exe"
    args: ["acp"]
    cwd: "."
    request_delay: 15-20
    models:
      - name: "deepseek-4.1-flash"
        options:
          - model: "deepseek-4.1-flash"
          - reasoning_effort: "high"
          - auto_compact: true
`
	if err := os.WriteFile(cfgPath, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.Listen != DefaultListen {
		t.Fatalf("expected listen %q, got %q", DefaultListen, cfg.Listen)
	}
	if cfg.DataDir != DefaultDataDir {
		t.Fatalf("expected data_dir %q, got %q", DefaultDataDir, cfg.DataDir)
	}
	if cfg.QueueSize != DefaultQueueSize {
		t.Fatalf("expected queue_size %d, got %d", DefaultQueueSize, cfg.QueueSize)
	}
	if cfg.QueueTimeout.Duration != DefaultQueueTimeout {
		t.Fatalf("expected queue_timeout %v, got %v", DefaultQueueTimeout, cfg.QueueTimeout.Duration)
	}
	ag := cfg.Agents[0]
	if !filepath.IsAbs(ag.Cwd) {
		t.Fatalf("expected absolute cwd, got %q", ag.Cwd)
	}
	if ag.RequestDelay.Min != 15*time.Second || ag.RequestDelay.Max != 20*time.Second {
		t.Fatalf("unexpected request_delay: %+v", ag.RequestDelay)
	}
	if ag.PermissionPolicy != "allow" {
		t.Fatalf("expected default permission_policy allow, got %q", ag.PermissionPolicy)
	}

	resolvedAg, resolvedModel, ok := cfg.ResolveModel("opencode/deepseek-4.1-flash")
	if !ok || resolvedAg.Name != "opencode" || resolvedModel.Name != "deepseek-4.1-flash" {
		t.Fatalf("ResolveModel failed: ok=%v ag=%v model=%v", ok, resolvedAg, resolvedModel)
	}
	if len(resolvedModel.Options) != 3 {
		t.Fatalf("expected 3 options, got %d", len(resolvedModel.Options))
	}
	if resolvedModel.Options[0].Key != "model" || resolvedModel.Options[0].Value != "deepseek-4.1-flash" {
		t.Fatalf("unexpected option[0]: %+v", resolvedModel.Options[0])
	}
	if resolvedModel.Options[2].Key != "auto_compact" || resolvedModel.Options[2].Value != true {
		t.Fatalf("unexpected option[2]: %+v", resolvedModel.Options[2])
	}
}

func TestPerAgentQueueOverridesAndValidation(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	content := `
listen: "127.0.0.1:4000"
data_dir: "custom_data"
queue_size: 7
queue_timeout: "2m"
agents:
  - name: "agent1"
    command: "echo"
    queue_size: 3
    queue_timeout: "45s"
    request_delay: "0"
    permission_policy: "reject"
    models:
      - name: "m1/sub"
`
	if err := os.WriteFile(cfgPath, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	ag := cfg.Agents[0]
	if ag.EffectiveQueueSize(cfg.QueueSize) != 3 {
		t.Fatalf("expected effective queue_size 3, got %d", ag.EffectiveQueueSize(cfg.QueueSize))
	}
	if ag.EffectiveQueueTimeout(cfg.QueueTimeout.Duration) != 45*time.Second {
		t.Fatalf("expected effective queue_timeout 45s, got %v", ag.EffectiveQueueTimeout(cfg.QueueTimeout.Duration))
	}
	if ag.RequestDelay.Min != 0 || ag.RequestDelay.Max != 0 {
		t.Fatalf("expected zero delay, got %+v", ag.RequestDelay)
	}
	if _, m, ok := cfg.ResolveModel("agent1/m1/sub"); !ok || m.Name != "m1/sub" {
		t.Fatalf("expected slash in model name to resolve cleanly")
	}
}

func TestChatModeConfigAndValidation(t *testing.T) {
	tests := []struct {
		name        string
		yaml        string
		wantErr     bool
		wantEnabled []bool
		wantIDs     []string
	}{
		{
			name: "default true and bool/string false/true",
			yaml: `
agents:
  - name: "def"
    command: "echo"
    models:
      - name: "m0"
  - name: "str_true"
    command: "echo"
    chat_mode: "true"
    models:
      - name: "m1"
  - name: "bool_false"
    command: "echo"
    chat_mode: false
    models:
      - name: "real-model-a"
  - name: "str_false"
    command: "echo"
    chat_mode: "false"
    models:
      - name: "real-model-b"
`,
			wantEnabled: []bool{true, true, false, false},
			wantIDs:     []string{"def/m0", "str_true/m1", "real-model-a", "real-model-b"},
		},
		{
			name: "invalid chat_mode string",
			yaml: `
agents:
  - name: "bad"
    command: "echo"
    chat_mode: "maybe"
    models:
      - name: "m1"
`,
			wantErr: true,
		},
		{
			name: "duplicate passthrough model across chat_mode=false agents",
			yaml: `
agents:
  - name: "a1"
    command: "echo"
    chat_mode: "false"
    models:
      - name: "shared-model"
  - name: "a2"
    command: "echo"
    chat_mode: false
    models:
      - name: "shared-model"
`,
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(cfgPath, []byte(tc.yaml), 0o644); err != nil {
				t.Fatal(err)
			}
			cfg, err := Load(cfgPath)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("Load failed: %v", err)
			}
			if len(cfg.Agents) != len(tc.wantEnabled) {
				t.Fatalf("got %d agents, want %d", len(cfg.Agents), len(tc.wantEnabled))
			}
			for i, want := range tc.wantEnabled {
				if got := cfg.Agents[i].ChatModeEnabled(); got != want {
					t.Fatalf("agent[%d] (%s) ChatModeEnabled() = %v, want %v", i, cfg.Agents[i].Name, got, want)
				}
			}
			gotIDs := cfg.ModelIDs()
			if len(gotIDs) != len(tc.wantIDs) {
				t.Fatalf("ModelIDs() = %v, want %v", gotIDs, tc.wantIDs)
			}
			for i := range gotIDs {
				if gotIDs[i] != tc.wantIDs[i] {
					t.Fatalf("ModelIDs()[%d] = %q, want %q", i, gotIDs[i], tc.wantIDs[i])
				}
			}

			if ag, m, ok := cfg.ResolvePassthroughModel("real-model-a"); !ok || ag.Name != "bool_false" || m.Name != "real-model-a" {
				t.Fatalf("ResolvePassthroughModel(real-model-a) failed: ok=%v ag=%v m=%v", ok, ag, m)
			}
			if ag, m, ok := cfg.ResolvePassthroughModel("real-model-b"); !ok || ag.Name != "str_false" || m.Name != "real-model-b" {
				t.Fatalf("ResolvePassthroughModel(real-model-b) failed: ok=%v ag=%v m=%v", ok, ag, m)
			}
			if _, _, ok := cfg.ResolvePassthroughModel("m0"); ok {
				t.Fatal("ResolvePassthroughModel should not match chat_mode=true models")
			}
		})
	}
}
