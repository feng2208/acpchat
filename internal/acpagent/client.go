package acpagent

import (
	"context"
	"sync"

	acp "github.com/coder/acp-go-sdk"
)

// UpdateSink handles live session updates during an active Prompt turn.
type UpdateSink func(acp.SessionNotification)

// acpClient implements acp.Client for headless server-side ACP agent execution.
type acpClient struct {
	policy string

	mu            sync.Mutex
	sinks         map[string]UpdateSink
	suppressed    map[string]bool
	onStateUpdate UpdateSink
}

var _ acp.Client = (*acpClient)(nil)

func newACPClient(permissionPolicy string) *acpClient {
	return &acpClient{
		policy:     permissionPolicy,
		sinks:      make(map[string]UpdateSink),
		suppressed: make(map[string]bool),
	}
}

func (c *acpClient) SetSessionStateObserver(observer UpdateSink) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.onStateUpdate = observer
}

func (c *acpClient) SetPromptSink(sessionID string, sink UpdateSink) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sinks[sessionID] = sink
}

func (c *acpClient) ClearPromptSink(sessionID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.sinks, sessionID)
}

func (c *acpClient) BeginReplaySuppression(sessionID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.suppressed[sessionID] = true
}

func (c *acpClient) EndReplaySuppression(sessionID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.suppressed, sessionID)
}

// RequestPermission approves or rejects agent permission prompts according to policy.
func (c *acpClient) RequestPermission(_ context.Context, params acp.RequestPermissionRequest) (acp.RequestPermissionResponse, error) {
	if c.policy == "reject" {
		if id, ok := pickOptionByKinds(params.Options,
			acp.PermissionOptionKindRejectOnce,
			acp.PermissionOptionKindRejectAlways,
		); ok {
			return acp.RequestPermissionResponse{
				Outcome: acp.NewRequestPermissionOutcomeSelected(id),
			}, nil
		}
		return acp.RequestPermissionResponse{
			Outcome: acp.NewRequestPermissionOutcomeCancelled(),
		}, nil
	}

	if id, ok := pickOptionByKinds(params.Options,
		acp.PermissionOptionKindAllowAlways,
		acp.PermissionOptionKindAllowOnce,
	); ok {
		return acp.RequestPermissionResponse{
			Outcome: acp.NewRequestPermissionOutcomeSelected(id),
		}, nil
	}
	return acp.RequestPermissionResponse{
		Outcome: acp.NewRequestPermissionOutcomeCancelled(),
	}, nil
}

func pickOptionByKinds(options []acp.PermissionOption, preferred ...acp.PermissionOptionKind) (acp.PermissionOptionId, bool) {
	for _, want := range preferred {
		for _, opt := range options {
			if opt.Kind == want {
				return opt.OptionId, true
			}
		}
	}
	return "", false
}

// SessionUpdate routes agent notifications to the active prompt sink unless replay is suppressed.
func (c *acpClient) SessionUpdate(_ context.Context, params acp.SessionNotification) error {
	sid := string(params.SessionId)
	c.mu.Lock()
	if c.suppressed[sid] {
		c.mu.Unlock()
		return nil
	}
	sink := c.sinks[sid]
	observer := c.onStateUpdate
	c.mu.Unlock()

	if observer != nil && (params.Update.ConfigOptionUpdate != nil || params.Update.CurrentModeUpdate != nil) {
		observer(params)
	}
	if sink != nil {
		sink(params)
	}
	return nil
}

func (c *acpClient) ReadTextFile(_ context.Context, _ acp.ReadTextFileRequest) (acp.ReadTextFileResponse, error) {
	return acp.ReadTextFileResponse{}, acp.NewMethodNotFound(acp.ClientMethodFsReadTextFile)
}

func (c *acpClient) WriteTextFile(_ context.Context, _ acp.WriteTextFileRequest) (acp.WriteTextFileResponse, error) {
	return acp.WriteTextFileResponse{}, acp.NewMethodNotFound(acp.ClientMethodFsWriteTextFile)
}

func (c *acpClient) CreateTerminal(_ context.Context, _ acp.CreateTerminalRequest) (acp.CreateTerminalResponse, error) {
	return acp.CreateTerminalResponse{}, acp.NewMethodNotFound(acp.ClientMethodTerminalCreate)
}

func (c *acpClient) KillTerminal(_ context.Context, _ acp.KillTerminalRequest) (acp.KillTerminalResponse, error) {
	return acp.KillTerminalResponse{}, acp.NewMethodNotFound(acp.ClientMethodTerminalKill)
}

func (c *acpClient) ReleaseTerminal(_ context.Context, _ acp.ReleaseTerminalRequest) (acp.ReleaseTerminalResponse, error) {
	return acp.ReleaseTerminalResponse{}, acp.NewMethodNotFound(acp.ClientMethodTerminalRelease)
}

func (c *acpClient) TerminalOutput(_ context.Context, _ acp.TerminalOutputRequest) (acp.TerminalOutputResponse, error) {
	return acp.TerminalOutputResponse{}, acp.NewMethodNotFound(acp.ClientMethodTerminalOutput)
}

func (c *acpClient) WaitForTerminalExit(_ context.Context, _ acp.WaitForTerminalExitRequest) (acp.WaitForTerminalExitResponse, error) {
	return acp.WaitForTerminalExitResponse{}, acp.NewMethodNotFound(acp.ClientMethodTerminalWaitForExit)
}

func (c *acpClient) CreateElicitation(_ context.Context, _ acp.CreateElicitationRequest) (acp.CreateElicitationResponse, error) {
	return acp.CreateElicitationResponse{}, acp.NewMethodNotFound(acp.ClientMethodElicitationCreate)
}

func (c *acpClient) CompleteElicitation(_ context.Context, _ acp.CompleteElicitationNotification) error {
	return nil
}
