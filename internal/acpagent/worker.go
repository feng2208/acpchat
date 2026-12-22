package acpagent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	acp "github.com/coder/acp-go-sdk"

	"acpchat/internal/config"
	"acpchat/internal/debuglog"
	"acpchat/internal/mitm"
	"acpchat/internal/store"
)

var (
	ErrQueueFull                 = errors.New("agent request queue is full")
	ErrQueueTimeout              = errors.New("timed out waiting in agent request queue")
	ErrAgentClosed               = errors.New("agent worker is shutting down")
	ErrAgentDisconnected         = errors.New("agent process is not connected")
	ErrMultiTurnNoSess           = errors.New("不能在对话中途切换到该模型，请选择其他模型。")
	ErrAgentMismatch             = errors.New("conversation belongs to a different agent")
	ErrRestoreFailed             = errors.New("failed to restore persisted agent session")
	ErrPrevAssistantMissing      = errors.New("missing required header X-Previous-Assistant-Message-Id")
	ErrPrevAssistantUnexpected   = errors.New("unexpected X-Previous-Assistant-Message-Id")
	ErrPrevAssistantMismatch     = errors.New("不能在对话中途切换到该模型，请选择其他模型。")
	ErrPassthroughNotIntercepted = errors.New("agent completed without issuing a /chat/completions request")
)

// ChunkType classifies streamed text pieces produced by an ACP agent turn.
type ChunkType string

const (
	ChunkContent ChunkType = "content"
	ChunkThought ChunkType = "thought"
)

// StreamChunk represents a single incremental text delta emitted during Prompt execution.
type StreamChunk struct {
	Type ChunkType
	Text string
}

// RunRequest describes one chat completion execution targeting a specific agent.
type RunRequest struct {
	ConversationID             string
	Model                      config.ModelConfig
	IsMultiTurn                bool
	ValidatePreviousAssistant  bool
	PreviousAssistantMessageID string
	PromptBlocks               []acp.ContentBlock

	// OnStart is invoked once session setup completes and Prompt is about to execute.
	// Stream handlers use this to delay HTTP 200 SSE header flush until queue/session errors are ruled out.
	OnStart func()
	// OnChunk receives incremental agent message and thought text chunks.
	OnChunk func(StreamChunk)

	// Passthrough, when non-nil, executes a /v2/chat/completions MITM passthrough turn.
	Passthrough *mitm.Passthrough
}

// RunResult captures the final outcome and debug metadata for one execution.
type RunResult struct {
	SessionAction    string
	SessionID        string
	AppliedOptions   []config.ConfigOption
	SkippedOptions   []string
	PromptRequest    acp.PromptRequest
	RawNotifications []acp.SessionNotification
	PromptResponse   acp.PromptResponse
	Content          string
	ReasoningContent string
	StopReason       acp.StopReason
	Usage            *acp.Usage
}

// AgentWorker manages one ACP subprocess, its FIFO request queue, cooldown delay, and session lifecycle.
type AgentWorker struct {
	cfg          config.AgentConfig
	store        *store.Store
	debug        *debuglog.Logger
	maxQueueSize int
	queueTimeout time.Duration

	mu            sync.Mutex
	queue         []*queuedJob
	notifyCh      chan struct{}
	nextAllowedAt time.Time
	rng           *rand.Rand

	procMu               sync.Mutex
	cmd                  *exec.Cmd
	stdin                io.WriteCloser
	conn                 *acp.ClientSideConnection
	client               *acpClient
	caps                 acp.AgentCapabilities
	liveSessions         map[string]*liveSessionState // sessionID -> cached live session state
	passthroughSessionID string
	deadCh               chan struct{}
	restartedCh          chan struct{}
	mitm                 *mitm.Proxy

	activeConvID atomic.Pointer[string]
	closing      atomic.Bool
	beginOnce    sync.Once
	closeOnce    sync.Once
	stopCh       chan struct{}
	stopCtx      context.Context
	stopCancel   context.CancelFunc
	wg           sync.WaitGroup
}

type liveSessionState struct {
	modelName     string
	configOptions []acp.SessionConfigOption
	modes         *acp.SessionModeState
	appliedValues map[string]string
}

// NewAgentWorker creates a worker for cfg (call Start to spawn the subprocess and background loops).
func NewAgentWorker(cfg config.AgentConfig, st *store.Store, globalQueueSize int, globalQueueTimeout time.Duration, dbg *debuglog.Logger) *AgentWorker {
	stopCtx, stopCancel := context.WithCancel(context.Background())
	w := &AgentWorker{
		cfg:          cfg,
		store:        st,
		debug:        dbg,
		maxQueueSize: cfg.EffectiveQueueSize(globalQueueSize),
		queueTimeout: cfg.EffectiveQueueTimeout(globalQueueTimeout),
		notifyCh:     make(chan struct{}, 1),
		rng:          rand.New(rand.NewPCG(uint64(time.Now().UnixNano()), uint64(len(cfg.Name)+1))),
		client:       newACPClient(cfg.PermissionPolicy),
		liveSessions: make(map[string]*liveSessionState),
		restartedCh:  make(chan struct{}),
		stopCh:       make(chan struct{}),
		stopCtx:      stopCtx,
		stopCancel:   stopCancel,
	}
	w.client.SetSessionStateObserver(w.handleSessionStateUpdate)
	return w
}

// Start spawns the agent process, completes ACP Initialize, and starts the FIFO worker and monitor loops.
func (w *AgentWorker) Start(ctx context.Context) error {
	if w.debug.MITMEnabled() || !w.cfg.ChatModeEnabled() {
		var onTrace func(mitm.Trace)
		if w.debug.MITMEnabled() {
			onTrace = w.emitMITMTrace
		}
		proxy, err := mitm.New(onTrace)
		if err != nil {
			return fmt.Errorf("start mitm proxy for agent %q: %w", w.cfg.Name, err)
		}
		if !w.cfg.ChatModeEnabled() {
			proxy.SetBlockUnhijacked(true)
		}
		w.procMu.Lock()
		w.mitm = proxy
		w.procMu.Unlock()
		if w.debug.MITMEnabled() {
			log.Printf("[agent:%s] mitm debug proxy enabled at %s (ca=%s)", w.cfg.Name, proxy.URL(), proxy.CACertPath())
		} else {
			log.Printf("[agent:%s] mitm passthrough proxy enabled at %s (ca=%s)", w.cfg.Name, proxy.URL(), proxy.CACertPath())
		}
	}
	if err := w.spawnAndInit(ctx); err != nil {
		w.closeMITM()
		return err
	}
	w.wg.Add(2)
	go w.monitorLoop()
	go w.workerLoop()
	return nil
}

func (w *AgentWorker) closeMITM() {
	w.procMu.Lock()
	proxy := w.mitm
	w.mitm = nil
	w.procMu.Unlock()
	if proxy != nil {
		if err := proxy.Close(); err != nil {
			log.Printf("[agent:%s] close mitm proxy: %v", w.cfg.Name, err)
		}
	}
}

func (w *AgentWorker) emitMITMTrace(t mitm.Trace) {
	w.debug.PrintMITMTrace(debuglog.MITMTrace{
		Timestamp:             t.Timestamp,
		Agent:                 w.cfg.Name,
		ConversationID:        w.currentConversationID(),
		Method:                t.Method,
		URL:                   t.URL,
		RequestHeaders:        t.RequestHeaders,
		StrippedHeaders:       t.StrippedHeaders,
		RequestBody:           t.RequestBody,
		RequestBodyTruncated:  t.RequestBodyTruncated,
		StatusCode:            t.StatusCode,
		Status:                t.Status,
		ResponseHeaders:       t.ResponseHeaders,
		ResponseBody:          t.ResponseBody,
		ResponseBodyTruncated: t.ResponseBodyTruncated,
		Duration:              t.Duration,
		Error:                 t.Error,
		IsWebSocket:           t.IsWebSocket,
	})
}

func (w *AgentWorker) currentConversationID() string {
	if p := w.activeConvID.Load(); p != nil {
		return *p
	}
	return ""
}

func (w *AgentWorker) beginClose() {
	w.beginOnce.Do(func() {
		w.closing.Store(true)
		w.stopCancel()
		close(w.stopCh)

		w.mu.Lock()
		for _, job := range w.queue {
			job.aborted = true
			job.err = ErrAgentClosed
			close(job.doneCh)
		}
		w.queue = nil
		w.mu.Unlock()
	})
}

// Close shuts down the queue loops and terminates the underlying agent subprocess.
func (w *AgentWorker) Close() error {
	w.beginClose()
	w.closeOnce.Do(func() {
		w.procMu.Lock()
		cmd := w.cmd
		stdin := w.stdin
		deadCh := w.deadCh
		w.procMu.Unlock()

		if stdin != nil {
			_ = stdin.Close()
		}
		if deadCh != nil {
			select {
			case <-deadCh:
			case <-time.After(2 * time.Second):
				killProcessGroup(cmd)
				<-deadCh
			}
		} else if cmd != nil && cmd.Process != nil {
			killProcessGroup(cmd)
		}

		w.wg.Wait()
		w.closeMITM()
	})
	return nil
}

// ValidateSessionAccess checks whether req is allowed to use or create a session on targetAgent
// given the persisted session record (nil when no session exists yet).
func ValidateSessionAccess(rec *store.SessionRecord, targetAgent string, req RunRequest) error {
	if rec == nil {
		if req.IsMultiTurn {
			return ErrMultiTurnNoSess
		}
		if req.ValidatePreviousAssistant && req.PreviousAssistantMessageID != "" {
			return fmt.Errorf("%w: unexpected value for new conversation", ErrPrevAssistantUnexpected)
		}
		return nil
	}

	if rec.AgentName != targetAgent {
		return fmt.Errorf("%w: expected %q, got %q", ErrAgentMismatch, rec.AgentName, targetAgent)
	}

	if !req.ValidatePreviousAssistant {
		return nil
	}

	if rec.LastAssistantMessageID == "" {
		if req.IsMultiTurn {
			return fmt.Errorf("%w: conversation has no recorded previous assistant message", ErrPrevAssistantUnexpected)
		}
		if req.PreviousAssistantMessageID != "" {
			return fmt.Errorf("%w: no previous assistant message is recorded", ErrPrevAssistantUnexpected)
		}
		return nil
	}

	if req.PreviousAssistantMessageID == "" {
		return ErrPrevAssistantMissing
	}
	if req.PreviousAssistantMessageID != rec.LastAssistantMessageID {
		return ErrPrevAssistantMismatch
	}
	return nil
}

func (w *AgentWorker) executeJob(ctx context.Context, req RunRequest) (*RunResult, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if req.Passthrough != nil {
		return w.executePassthroughJob(ctx, req.Passthrough)
	}
	convID := req.ConversationID
	w.activeConvID.Store(&convID)
	defer w.activeConvID.Store(nil)
	conn, caps, err := w.waitForConnection(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("%w: %v", ErrAgentDisconnected, err)
	}

	res := &RunResult{}
	sessionID, ranAgent, err := w.prepareSession(ctx, conn, caps, req, res)
	if err != nil {
		return nil, ranAgent, err
	}

	if err := w.runPrompt(ctx, conn, sessionID, req, res); err != nil {
		return res, true, err
	}
	return res, true, nil
}

func (w *AgentWorker) executePassthroughJob(ctx context.Context, pt *mitm.Passthrough) (*RunResult, bool, error) {
	conn, _, err := w.waitForConnection(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("%w: %v", ErrAgentDisconnected, err)
	}

	w.procMu.Lock()
	proxy := w.mitm
	w.procMu.Unlock()
	if proxy == nil {
		return nil, false, fmt.Errorf("mitm proxy is not running for agent %q", w.cfg.Name)
	}

	proxy.SetPassthrough(pt)
	defer proxy.SetPassthrough(nil)

	for attempt := 0; attempt < 2; attempt++ {
		w.procMu.Lock()
		sessionID := w.passthroughSessionID
		w.procMu.Unlock()

		reused := sessionID != ""
		action := "reuse_passthrough_session"
		if !reused {
			newResp, newErr := conn.NewSession(ctx, acp.NewSessionRequest{
				Cwd:        w.cfg.Cwd,
				McpServers: []acp.McpServer{},
			})
			if newErr != nil {
				return nil, true, fmt.Errorf("acp session/new: %w", newErr)
			}
			sessionID = string(newResp.SessionId)
			action = "new_passthrough_session"
			w.procMu.Lock()
			w.passthroughSessionID = sessionID
			w.procMu.Unlock()
		}

		_, promptErr := conn.Prompt(ctx, acp.PromptRequest{
			SessionId: acp.SessionId(sessionID),
			Prompt:    []acp.ContentBlock{acp.TextBlock("hi")},
		})
		if pt.Handled() {
			return &RunResult{SessionID: sessionID, SessionAction: action}, true, pt.Err()
		}
		if reused && attempt == 0 && ctx.Err() == nil {
			w.procMu.Lock()
			if w.passthroughSessionID == sessionID {
				w.passthroughSessionID = ""
			}
			w.procMu.Unlock()
			conn, _, err = w.waitForConnection(ctx)
			if err != nil {
				return nil, true, fmt.Errorf("%w: %v", ErrAgentDisconnected, err)
			}
			continue
		}
		if promptErr != nil {
			return nil, true, fmt.Errorf("acp session/prompt: %w", promptErr)
		}
		return nil, true, ErrPassthroughNotIntercepted
	}
	return nil, true, ErrPassthroughNotIntercepted
}

func (w *AgentWorker) prepareSession(
	ctx context.Context,
	conn *acp.ClientSideConnection,
	caps acp.AgentCapabilities,
	req RunRequest,
	res *RunResult,
) (string, bool, error) {
	rec, err := w.store.GetSession(ctx, req.ConversationID)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			return "", false, err
		}
		rec = nil
	}

	if err := ValidateSessionAccess(rec, w.cfg.Name, req); err != nil {
		return "", false, err
	}

	var (
		sessionID      string
		configOptions  []acp.SessionConfigOption
		modes          *acp.SessionModeState
		appliedValues  = make(map[string]string)
		prevModelName  string
		isLive         bool
		createdNewSess bool
	)

	if rec == nil {
		newResp, err := conn.NewSession(ctx, acp.NewSessionRequest{
			Cwd:        w.cfg.Cwd,
			McpServers: []acp.McpServer{},
		})
		if err != nil {
			return "", true, fmt.Errorf("acp session/new: %w", err)
		}
		sessionID = string(newResp.SessionId)
		configOptions = cloneConfigOptions(newResp.ConfigOptions)
		modes = cloneModes(newResp.Modes)
		syncAppliedValuesFromConfigOptions(appliedValues, configOptions)
		if modes != nil {
			appliedValues["mode"] = string(modes.CurrentModeId)
		}
		createdNewSess = true
		res.SessionAction = "new_session"
	} else {
		sessionID = rec.SessionID

		w.procMu.Lock()
		liveState, ok := w.liveSessions[sessionID]
		if ok && liveState != nil {
			isLive = true
			prevModelName = liveState.modelName
			configOptions = cloneConfigOptions(liveState.configOptions)
			modes = cloneModes(liveState.modes)
			appliedValues = cloneStringMap(liveState.appliedValues)
		}
		w.procMu.Unlock()

		if !isLive {
			switch {
			case caps.SessionCapabilities.Resume != nil:
				resumeResp, err := conn.ResumeSession(ctx, acp.ResumeSessionRequest{
					SessionId:  acp.SessionId(sessionID),
					Cwd:        w.cfg.Cwd,
					McpServers: []acp.McpServer{},
				})
				if err != nil {
					return "", true, fmt.Errorf("%w (session/resume): %v", ErrRestoreFailed, err)
				}
				configOptions = cloneConfigOptions(resumeResp.ConfigOptions)
				modes = cloneModes(resumeResp.Modes)
				res.SessionAction = "resume_session"
			case caps.LoadSession:
				w.client.BeginReplaySuppression(sessionID)
				loadResp, err := conn.LoadSession(ctx, acp.LoadSessionRequest{
					SessionId:  acp.SessionId(sessionID),
					Cwd:        w.cfg.Cwd,
					McpServers: []acp.McpServer{},
				})
				w.client.EndReplaySuppression(sessionID)
				if err != nil {
					return "", true, fmt.Errorf("%w (session/load): %v", ErrRestoreFailed, err)
				}
				configOptions = cloneConfigOptions(loadResp.ConfigOptions)
				modes = cloneModes(loadResp.Modes)
				res.SessionAction = "load_session"
			default:
				return "", false, fmt.Errorf("%w: agent %q supports neither session/resume nor session/load", ErrRestoreFailed, w.cfg.Name)
			}
			syncAppliedValuesFromConfigOptions(appliedValues, configOptions)
			if modes != nil {
				appliedValues["mode"] = string(modes.CurrentModeId)
			}
		} else {
			res.SessionAction = "reuse_session"
		}
	}

	res.SessionID = sessionID

	if !isLive && w.debug.Enabled() && (len(configOptions) > 0 || modes != nil) {
		w.debug.PrintSessionOptions(debuglog.SessionOptionsInfo{
			Agent:         w.cfg.Name,
			Source:        res.SessionAction,
			SessionID:     sessionID,
			ConfigOptions: formatDebugConfigOptions(configOptions),
			Modes:         formatDebugModes(modes),
		})
	}

	if len(req.Model.Options) > 0 {
		var (
			applied []config.ConfigOption
			skipped []string
			syncErr error
		)
		configOptions, modes, appliedValues, applied, skipped, syncErr = syncSessionOptions(
			ctx, conn, sessionID, configOptions, modes, appliedValues, req.Model.Options,
		)
		if syncErr != nil {
			if isLive {
				w.procMu.Lock()
				if w.liveSessions != nil {
					w.liveSessions[sessionID] = &liveSessionState{
						modelName:     prevModelName,
						configOptions: cloneConfigOptions(configOptions),
						modes:         cloneModes(modes),
						appliedValues: cloneStringMap(appliedValues),
					}
				}
				w.procMu.Unlock()
			}
			return "", true, syncErr
		}
		res.AppliedOptions = applied
		res.SkippedOptions = skipped
	}

	w.procMu.Lock()
	if w.liveSessions != nil {
		w.liveSessions[sessionID] = &liveSessionState{
			modelName:     req.Model.Name,
			configOptions: cloneConfigOptions(configOptions),
			modes:         cloneModes(modes),
			appliedValues: cloneStringMap(appliedValues),
		}
	}
	w.procMu.Unlock()

	if createdNewSess || (rec != nil && rec.ModelName != req.Model.Name) {
		if err := w.store.UpsertSession(ctx, store.SessionRecord{
			ConversationID: req.ConversationID,
			AgentName:      w.cfg.Name,
			SessionID:      sessionID,
			ModelName:      req.Model.Name,
		}); err != nil {
			return "", true, err
		}
	}

	return sessionID, true, nil
}

func (w *AgentWorker) runPrompt(
	ctx context.Context,
	conn *acp.ClientSideConnection,
	sessionID string,
	req RunRequest,
	res *RunResult,
) error {
	promptReq := acp.PromptRequest{
		SessionId: acp.SessionId(sessionID),
		Prompt:    req.PromptBlocks,
	}
	res.PromptRequest = promptReq

	if req.OnStart != nil {
		req.OnStart()
	}

	var (
		sinkMu  sync.Mutex
		content strings.Builder
		thought strings.Builder
	)

	w.client.SetPromptSink(sessionID, func(n acp.SessionNotification) {
		sinkMu.Lock()
		res.RawNotifications = append(res.RawNotifications, n)
		sinkMu.Unlock()

		u := n.Update
		switch {
		case u.AgentMessageChunk != nil && u.AgentMessageChunk.Content.Text != nil:
			txt := u.AgentMessageChunk.Content.Text.Text
			if txt != "" {
				sinkMu.Lock()
				content.WriteString(txt)
				sinkMu.Unlock()
				if req.OnChunk != nil {
					req.OnChunk(StreamChunk{Type: ChunkContent, Text: txt})
				}
			}
		case u.AgentThoughtChunk != nil && u.AgentThoughtChunk.Content.Text != nil:
			txt := u.AgentThoughtChunk.Content.Text.Text
			if txt != "" {
				sinkMu.Lock()
				thought.WriteString(txt)
				sinkMu.Unlock()
				if req.OnChunk != nil {
					req.OnChunk(StreamChunk{Type: ChunkThought, Text: txt})
				}
			}
		case u.ConfigOptionUpdate != nil && w.debug.Enabled():
			w.debug.PrintSessionOptions(debuglog.SessionOptionsInfo{
				Agent:         w.cfg.Name,
				Source:        "config_option_update",
				SessionID:     sessionID,
				ConfigOptions: formatDebugConfigOptions(u.ConfigOptionUpdate.ConfigOptions),
			})
		}
	})
	defer w.client.ClearPromptSink(sessionID)

	promptResp, err := conn.Prompt(ctx, promptReq)

	sinkMu.Lock()
	res.Content = content.String()
	res.ReasoningContent = thought.String()
	sinkMu.Unlock()
	res.PromptResponse = promptResp
	res.StopReason = promptResp.StopReason
	res.Usage = promptResp.Usage

	if err != nil {
		return fmt.Errorf("acp session/prompt: %w", err)
	}
	return nil
}
