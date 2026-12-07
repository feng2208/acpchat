package acpagent

import (
	"bufio"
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
	"acpchat/internal/store"
)

var (
	ErrQueueFull               = errors.New("agent request queue is full")
	ErrQueueTimeout            = errors.New("timed out waiting in agent request queue")
	ErrAgentClosed             = errors.New("agent worker is shutting down")
	ErrAgentDisconnected       = errors.New("agent process is not connected")
	ErrMultiTurnNoSess         = errors.New("session does not exist for multi-turn conversation")
	ErrAgentMismatch           = errors.New("conversation belongs to a different agent")
	ErrRestoreFailed           = errors.New("failed to restore persisted agent session")
	ErrPrevAssistantMissing    = errors.New("missing required header X-Previous-Assistant-Message-Id")
	ErrPrevAssistantUnexpected = errors.New("unexpected X-Previous-Assistant-Message-Id")
	ErrPrevAssistantMismatch   = errors.New("不能在对话中途切换到该模型，请选择其他模型。")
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

type queuedJob struct {
	req       RunRequest
	execCtx   context.Context
	startedCh chan struct{}
	doneCh    chan struct{}

	started bool
	aborted bool
	res     *RunResult
	err     error
}

// AgentWorker manages one ACP subprocess, its LIFO request queue, cooldown delay, and session lifecycle.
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

	procMu       sync.Mutex
	cmd          *exec.Cmd
	stdin        io.WriteCloser
	conn         *acp.ClientSideConnection
	client       *acpClient
	caps         acp.AgentCapabilities
	liveSessions map[string]*liveSessionState // sessionID -> cached live session state
	deadCh       chan struct{}
	restartedCh  chan struct{}

	closing    atomic.Bool
	beginOnce  sync.Once
	closeOnce  sync.Once
	stopCh     chan struct{}
	stopCtx    context.Context
	stopCancel context.CancelFunc
	wg         sync.WaitGroup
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

func (w *AgentWorker) handleSessionStateUpdate(n acp.SessionNotification) {
	u := n.Update
	if u.ConfigOptionUpdate == nil && u.CurrentModeUpdate == nil {
		return
	}
	sid := string(n.SessionId)
	w.procMu.Lock()
	defer w.procMu.Unlock()

	state := w.liveSessions[sid]
	if state == nil {
		return
	}
	if state.appliedValues == nil {
		state.appliedValues = make(map[string]string)
	}
	if u.ConfigOptionUpdate != nil {
		state.configOptions = cloneConfigOptions(u.ConfigOptionUpdate.ConfigOptions)
		syncAppliedValuesFromConfigOptions(state.appliedValues, state.configOptions)
	}
	if u.CurrentModeUpdate != nil {
		if state.modes == nil {
			state.modes = &acp.SessionModeState{}
		}
		state.modes.CurrentModeId = u.CurrentModeUpdate.CurrentModeId
		state.appliedValues["mode"] = string(u.CurrentModeUpdate.CurrentModeId)
	}
}

// Start spawns the agent process, completes ACP Initialize, and starts the LIFO worker and monitor loops.
func (w *AgentWorker) Start(ctx context.Context) error {
	if err := w.spawnAndInit(ctx); err != nil {
		return err
	}
	w.wg.Add(2)
	go w.monitorLoop()
	go w.workerLoop()
	return nil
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
	})
	return nil
}

// EnqueueAndRun places a request on the agent's LIFO stack and waits for execution or timeout.
func (w *AgentWorker) EnqueueAndRun(ctx context.Context, req RunRequest) (*RunResult, error) {
	if w.closing.Load() {
		return nil, ErrAgentClosed
	}

	job := &queuedJob{
		req:       req,
		execCtx:   ctx,
		startedCh: make(chan struct{}),
		doneCh:    make(chan struct{}),
	}

	w.mu.Lock()
	if w.closing.Load() {
		w.mu.Unlock()
		return nil, ErrAgentClosed
	}
	if len(w.queue) >= w.maxQueueSize {
		w.mu.Unlock()
		return nil, ErrQueueFull
	}
	w.queue = append(w.queue, job)
	w.signalWorker()
	w.mu.Unlock()

	timer := time.NewTimer(w.queueTimeout)
	defer timer.Stop()

	select {
	case <-job.startedCh:
		<-job.doneCh
		return job.res, job.err
	case <-job.doneCh:
		return job.res, job.err
	case <-timer.C:
		if w.abortQueuedJob(job, ErrQueueTimeout) {
			return nil, ErrQueueTimeout
		}
		<-job.doneCh
		return job.res, job.err
	case <-ctx.Done():
		if w.abortQueuedJob(job, ctx.Err()) {
			return nil, ctx.Err()
		}
		<-job.doneCh
		return job.res, job.err
	}
}

func (w *AgentWorker) abortQueuedJob(target *queuedJob, err error) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if target.started {
		return false
	}
	if target.aborted {
		return true
	}
	target.aborted = true
	target.err = err
	for i := len(w.queue) - 1; i >= 0; i-- {
		if w.queue[i] == target {
			w.queue = append(w.queue[:i], w.queue[i+1:]...)
			break
		}
	}
	close(target.doneCh)
	return true
}

func (w *AgentWorker) signalWorker() {
	select {
	case w.notifyCh <- struct{}{}:
	default:
	}
}

func (w *AgentWorker) workerLoop() {
	defer w.wg.Done()
	for {
		w.mu.Lock()
		for len(w.queue) == 0 {
			w.mu.Unlock()
			select {
			case <-w.stopCh:
				return
			case <-w.notifyCh:
			}
			w.mu.Lock()
		}
		waitDur := time.Until(w.nextAllowedAt)
		w.mu.Unlock()

		if waitDur > 0 {
			timer := time.NewTimer(waitDur)
			select {
			case <-w.stopCh:
				timer.Stop()
				return
			case <-timer.C:
			}
		}

		// Re-check queue under lock after cooldown: LIFO pops the most recently pushed job.
		w.mu.Lock()
		if len(w.queue) == 0 {
			w.mu.Unlock()
			continue
		}
		idx := len(w.queue) - 1
		job := w.queue[idx]
		w.queue = w.queue[:idx]
		job.started = true
		close(job.startedCh)
		w.mu.Unlock()

		res, ranAgent, err := w.executeJob(job.execCtx, job.req)
		if ranAgent {
			w.mu.Lock()
			w.nextAllowedAt = time.Now().Add(w.pickRandomDelayLocked())
			w.mu.Unlock()
		}

		job.res = res
		job.err = err
		close(job.doneCh)
	}
}

func (w *AgentWorker) pickRandomDelayLocked() time.Duration {
	minD := w.cfg.RequestDelay.Min
	maxD := w.cfg.RequestDelay.Max
	if maxD <= minD {
		return minD
	}
	span := maxD - minD
	return minD + time.Duration(w.rng.Int64N(int64(span)+1))
}

func (w *AgentWorker) spawnAndInit(ctx context.Context) error {
	if w.closing.Load() || ctx.Err() != nil {
		return ErrAgentClosed
	}
	cmd := exec.Command(w.cfg.Command, w.cfg.Args...)
	cmd.Dir = w.cfg.Cwd
	configureCmdSysProcAttr(cmd)

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("agent %q stdin pipe: %w", w.cfg.Name, err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("agent %q stdout pipe: %w", w.cfg.Name, err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return fmt.Errorf("agent %q stderr pipe: %w", w.cfg.Name, err)
	}

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start agent %q (%s): %w", w.cfg.Name, w.cfg.Command, err)
	}

	go drainStderr(w.cfg.Name, stderr)

	conn := acp.NewClientSideConnection(w.client, stdin, stdout)

	initCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	initResp, err := conn.Initialize(initCtx, acp.InitializeRequest{
		ProtocolVersion: acp.ProtocolVersionNumber,
		ClientInfo: &acp.Implementation{
			Name:    "acpchat",
			Version: "1.0.0",
		},
		ClientCapabilities: acp.ClientCapabilities{
			Session: &acp.ClientSessionCapabilities{
				ConfigOptions: &acp.SessionConfigOptionsCapabilities{
					Boolean: &acp.BooleanConfigOptionCapabilities{},
				},
			},
		},
	})
	if err != nil {
		_ = stdin.Close()
		killProcessGroup(cmd)
		<-conn.Done()
		_ = cmd.Wait()
		return fmt.Errorf("initialize agent %q: %w", w.cfg.Name, err)
	}

	if w.debug.Enabled() {
		w.inspectAndPrintStartupOptions(initCtx, conn, initResp.AgentCapabilities)
	}

	w.procMu.Lock()
	if w.closing.Load() || ctx.Err() != nil {
		w.procMu.Unlock()
		_ = stdin.Close()
		killProcessGroup(cmd)
		<-conn.Done()
		_ = cmd.Wait()
		return ErrAgentClosed
	}
	deadCh := make(chan struct{})
	go func() {
		<-conn.Done()
		_ = cmd.Wait()
		close(deadCh)
	}()
	w.cmd = cmd
	w.stdin = stdin
	w.conn = conn
	w.caps = initResp.AgentCapabilities
	w.liveSessions = make(map[string]*liveSessionState)
	w.deadCh = deadCh
	close(w.restartedCh)
	w.restartedCh = make(chan struct{})
	w.procMu.Unlock()

	log.Printf("[agent:%s] started and initialized (loadSession=%v, resume=%v, image=%v, audio=%v)",
		w.cfg.Name,
		initResp.AgentCapabilities.LoadSession,
		initResp.AgentCapabilities.SessionCapabilities.Resume != nil,
		initResp.AgentCapabilities.PromptCapabilities.Image,
		initResp.AgentCapabilities.PromptCapabilities.Audio,
	)
	return nil
}

func drainStderr(name string, r io.Reader) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 16*1024), 512*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" {
			log.Printf("[agent:%s stderr] %s", name, line)
		}
	}
}

func (w *AgentWorker) monitorLoop() {
	defer w.wg.Done()
	for {
		if w.closing.Load() {
			return
		}
		w.procMu.Lock()
		deadCh := w.deadCh
		w.procMu.Unlock()

		if deadCh != nil {
			select {
			case <-w.stopCh:
				return
			case <-deadCh:
			}
		}
		if w.closing.Load() {
			return
		}

		log.Printf("[agent:%s] subprocess exited unexpectedly; restarting...", w.cfg.Name)
		w.procMu.Lock()
		w.conn = nil
		w.cmd = nil
		w.stdin = nil
		w.deadCh = nil
		w.liveSessions = make(map[string]*liveSessionState)
		w.procMu.Unlock()

		backoff := time.Second
		for {
			if w.closing.Load() {
				return
			}
			err := w.spawnAndInit(w.stopCtx)
			if err == nil {
				break
			}
			if w.closing.Load() || errors.Is(err, ErrAgentClosed) {
				return
			}
			log.Printf("[agent:%s] restart failed: %v (retrying in %s)", w.cfg.Name, err, backoff)
			timer := time.NewTimer(backoff)
			select {
			case <-w.stopCh:
				timer.Stop()
				return
			case <-timer.C:
			}
			if backoff < 30*time.Second {
				backoff *= 2
				if backoff > 30*time.Second {
					backoff = 30 * time.Second
				}
			}
		}
	}
}

func (w *AgentWorker) waitForConnection(ctx context.Context) (*acp.ClientSideConnection, acp.AgentCapabilities, error) {
	for {
		w.procMu.Lock()
		conn := w.conn
		caps := w.caps
		restartedCh := w.restartedCh
		w.procMu.Unlock()

		if conn != nil {
			select {
			case <-conn.Done():
				// Connection already closed; wait for monitorLoop to spawn a fresh one.
			default:
				return conn, caps, nil
			}
		}
		if w.closing.Load() {
			return nil, acp.AgentCapabilities{}, ErrAgentClosed
		}

		select {
		case <-w.stopCh:
			return nil, acp.AgentCapabilities{}, ErrAgentClosed
		case <-ctx.Done():
			return nil, acp.AgentCapabilities{}, ctx.Err()
		case <-restartedCh:
		}
	}
}

func (w *AgentWorker) executeJob(ctx context.Context, req RunRequest) (*RunResult, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	conn, caps, err := w.waitForConnection(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("%w: %v", ErrAgentDisconnected, err)
	}

	res := &RunResult{}

	rec, err := w.store.GetSession(ctx, req.ConversationID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, false, err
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

	if errors.Is(err, store.ErrNotFound) {
		if req.IsMultiTurn {
			return nil, false, ErrMultiTurnNoSess
		}
		if req.ValidatePreviousAssistant && req.PreviousAssistantMessageID != "" {
			return nil, false, fmt.Errorf("%w: unexpected value for new conversation", ErrPrevAssistantUnexpected)
		}
		newResp, err := conn.NewSession(ctx, acp.NewSessionRequest{
			Cwd:        w.cfg.Cwd,
			McpServers: []acp.McpServer{},
		})
		if err != nil {
			return nil, true, fmt.Errorf("acp session/new: %w", err)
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
		if rec.AgentName != w.cfg.Name {
			return nil, false, fmt.Errorf("%w: expected %q, got %q", ErrAgentMismatch, rec.AgentName, w.cfg.Name)
		}
		if req.ValidatePreviousAssistant {
			if rec.LastAssistantMessageID == "" {
				if req.IsMultiTurn {
					return nil, false, fmt.Errorf("%w: conversation has no recorded previous assistant message", ErrPrevAssistantUnexpected)
				}
				if req.PreviousAssistantMessageID != "" {
					return nil, false, fmt.Errorf("%w: no previous assistant message is recorded", ErrPrevAssistantUnexpected)
				}
			} else {
				if req.PreviousAssistantMessageID == "" {
					return nil, false, ErrPrevAssistantMissing
				}
				if req.PreviousAssistantMessageID != rec.LastAssistantMessageID {
					return nil, false, ErrPrevAssistantMismatch
				}
			}
		}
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
					return nil, true, fmt.Errorf("%w (session/resume): %v", ErrRestoreFailed, err)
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
					return nil, true, fmt.Errorf("%w (session/load): %v", ErrRestoreFailed, err)
				}
				configOptions = cloneConfigOptions(loadResp.ConfigOptions)
				modes = cloneModes(loadResp.Modes)
				res.SessionAction = "load_session"
			default:
				return nil, false, fmt.Errorf("%w: agent %q supports neither session/resume nor session/load", ErrRestoreFailed, w.cfg.Name)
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
			return nil, true, syncErr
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
			return nil, true, err
		}
	}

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
		return res, true, fmt.Errorf("acp session/prompt: %w", err)
	}
	return res, true, nil
}

func (w *AgentWorker) inspectAndPrintStartupOptions(ctx context.Context, conn *acp.ClientSideConnection, caps acp.AgentCapabilities) {
	if caps.SessionCapabilities.Options == nil {
		w.debug.PrintSessionOptions(debuglog.SessionOptionsInfo{
			Agent:  w.cfg.Name,
			Source: "initialize",
			Note:   "agent does not advertise sessionCapabilities.options; options will be printed on session/new, session/resume, or session/load",
		})
		return
	}
	optResp, err := conn.UnstableSessionOptions(ctx, acp.UnstableSessionOptionsRequest{
		Cwd: w.cfg.Cwd,
	})
	if err != nil {
		w.debug.PrintSessionOptions(debuglog.SessionOptionsInfo{
			Agent:  w.cfg.Name,
			Source: "session/options",
			Note:   fmt.Sprintf("failed to query session/options: %v", err),
		})
		return
	}
	w.debug.PrintSessionOptions(debuglog.SessionOptionsInfo{
		Agent:         w.cfg.Name,
		Source:        "session/options",
		ConfigOptions: formatDebugConfigOptions(optResp.ConfigOptions),
		Modes:         formatDebugModes(optResp.Modes),
	})
}

type debugSelectValue struct {
	Value       string `json:"value"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Group       string `json:"group,omitempty"`
}

type debugConfigOption struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Type          string `json:"type"`
	Category      string `json:"category,omitempty"`
	Description   string `json:"description,omitempty"`
	CurrentValue  any    `json:"current_value"`
	AllowedValues any    `json:"allowed_values"`
}

type debugModesInfo struct {
	CurrentModeID  string           `json:"current_mode_id"`
	AvailableModes []debugModeEntry `json:"available_modes"`
}

type debugModeEntry struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

func formatDebugConfigOptions(opts []acp.SessionConfigOption) []debugConfigOption {
	if len(opts) == 0 {
		return nil
	}
	out := make([]debugConfigOption, 0, len(opts))
	for _, opt := range opts {
		switch {
		case opt.Select != nil:
			s := opt.Select
			out = append(out, debugConfigOption{
				ID:            string(s.Id),
				Name:          s.Name,
				Type:          "select",
				Category:      categoryToString(s.Category),
				Description:   derefString(s.Description),
				CurrentValue:  string(s.CurrentValue),
				AllowedValues: extractAllowedSelectValues(s.Options),
			})
		case opt.Boolean != nil:
			b := opt.Boolean
			out = append(out, debugConfigOption{
				ID:            string(b.Id),
				Name:          b.Name,
				Type:          "boolean",
				Category:      categoryToString(b.Category),
				Description:   derefString(b.Description),
				CurrentValue:  b.CurrentValue,
				AllowedValues: []bool{true, false},
			})
		}
	}
	return out
}

func extractAllowedSelectValues(opts acp.SessionConfigSelectOptions) []debugSelectValue {
	var vals []debugSelectValue
	if opts.Ungrouped != nil {
		for _, item := range *opts.Ungrouped {
			vals = append(vals, debugSelectValue{
				Value:       string(item.Value),
				Name:        item.Name,
				Description: derefString(item.Description),
			})
		}
	}
	if opts.Grouped != nil {
		for _, grp := range *opts.Grouped {
			groupLabel := grp.Name
			if groupLabel == "" {
				groupLabel = string(grp.Group)
			}
			for _, item := range grp.Options {
				vals = append(vals, debugSelectValue{
					Value:       string(item.Value),
					Name:        item.Name,
					Description: derefString(item.Description),
					Group:       groupLabel,
				})
			}
		}
	}
	return vals
}

func formatDebugModes(modes *acp.SessionModeState) *debugModesInfo {
	if modes == nil {
		return nil
	}
	avail := make([]debugModeEntry, 0, len(modes.AvailableModes))
	for _, m := range modes.AvailableModes {
		avail = append(avail, debugModeEntry{
			ID:          string(m.Id),
			Name:        m.Name,
			Description: derefString(m.Description),
		})
	}
	return &debugModesInfo{
		CurrentModeID:  string(modes.CurrentModeId),
		AvailableModes: avail,
	}
}

func categoryToString(cat *acp.SessionConfigOptionCategory) string {
	if cat == nil {
		return ""
	}
	return string(*cat)
}

func derefString(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func syncSessionOptions(
	ctx context.Context,
	conn *acp.ClientSideConnection,
	sessionID string,
	configOptions []acp.SessionConfigOption,
	modes *acp.SessionModeState,
	appliedValues map[string]string,
	options []config.ConfigOption,
) (
	nextConfigOptions []acp.SessionConfigOption,
	nextModes *acp.SessionModeState,
	nextAppliedValues map[string]string,
	applied []config.ConfigOption,
	skipped []string,
	err error,
) {
	if appliedValues == nil {
		appliedValues = make(map[string]string)
	}
	for _, opt := range options {
		curOpt, found := findConfigOption(configOptions, opt.Key)
		if !found && opt.Key == "mode" && modes != nil {
			valStr := fmt.Sprint(opt.Value)
			if string(modes.CurrentModeId) == valStr {
				appliedValues["mode"] = valStr
				skipped = append(skipped, fmt.Sprintf("%s=%s", opt.Key, valStr))
				continue
			}
			if _, err := conn.SetSessionMode(ctx, acp.SetSessionModeRequest{
				SessionId: acp.SessionId(sessionID),
				ModeId:    acp.SessionModeId(valStr),
			}); err != nil {
				return configOptions, modes, appliedValues, applied, skipped, fmt.Errorf("set session mode %q: %w", valStr, err)
			}
			modes.CurrentModeId = acp.SessionModeId(valStr)
			appliedValues["mode"] = valStr
			applied = append(applied, opt)
			continue
		}

		var desiredVal any = fmt.Sprint(opt.Value)
		if found && curOpt.Select != nil {
			want := fmt.Sprint(opt.Value)
			if string(curOpt.Select.CurrentValue) == want {
				appliedValues[opt.Key] = want
				skipped = append(skipped, fmt.Sprintf("%s=%s", opt.Key, want))
				continue
			}
			desiredVal = want
		} else if found && curOpt.Boolean != nil {
			wantBool, ok := parseOptionBool(opt.Value)
			if !ok {
				return configOptions, modes, appliedValues, applied, skipped, fmt.Errorf("set boolean session option %q: invalid boolean value %v", opt.Key, opt.Value)
			}
			if curOpt.Boolean.CurrentValue == wantBool {
				appliedValues[opt.Key] = fmt.Sprint(wantBool)
				skipped = append(skipped, fmt.Sprintf("%s=%v", opt.Key, wantBool))
				continue
			}
			desiredVal = wantBool
		} else {
			if b, ok := opt.Value.(bool); ok {
				desiredVal = b
			}
			wantStr := fmt.Sprint(desiredVal)
			if prevVal, ok := appliedValues[opt.Key]; ok && prevVal == wantStr {
				skipped = append(skipped, fmt.Sprintf("%s=%s", opt.Key, wantStr))
				continue
			}
		}

		updated, err := applySingleConfigOption(ctx, conn, sessionID, opt.Key, desiredVal)
		if err != nil {
			return configOptions, modes, appliedValues, applied, skipped, err
		}
		if len(updated) > 0 {
			configOptions = cloneConfigOptions(updated)
			syncAppliedValuesFromConfigOptions(appliedValues, configOptions)
		} else if found {
			updateCachedConfigOptionValue(configOptions, opt.Key, desiredVal)
		}
		appliedValues[opt.Key] = fmt.Sprint(desiredVal)
		applied = append(applied, opt)
	}
	return configOptions, modes, appliedValues, applied, skipped, nil
}

func cloneConfigOptions(opts []acp.SessionConfigOption) []acp.SessionConfigOption {
	if len(opts) == 0 {
		return nil
	}
	out := make([]acp.SessionConfigOption, len(opts))
	for i, opt := range opts {
		if opt.Select != nil {
			cp := *opt.Select
			out[i].Select = &cp
		}
		if opt.Boolean != nil {
			cp := *opt.Boolean
			out[i].Boolean = &cp
		}
	}
	return out
}

func cloneModes(modes *acp.SessionModeState) *acp.SessionModeState {
	if modes == nil {
		return nil
	}
	cp := *modes
	if len(modes.AvailableModes) > 0 {
		cp.AvailableModes = append([]acp.SessionMode(nil), modes.AvailableModes...)
	}
	return &cp
}

func cloneStringMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func syncAppliedValuesFromConfigOptions(applied map[string]string, configOptions []acp.SessionConfigOption) {
	if applied == nil {
		return
	}
	for _, opt := range configOptions {
		if opt.Select != nil {
			applied[string(opt.Select.Id)] = string(opt.Select.CurrentValue)
		} else if opt.Boolean != nil {
			applied[string(opt.Boolean.Id)] = fmt.Sprint(opt.Boolean.CurrentValue)
		}
	}
}

func updateCachedConfigOptionValue(configOptions []acp.SessionConfigOption, key string, val any) {
	for _, opt := range configOptions {
		if opt.Select != nil && string(opt.Select.Id) == key {
			opt.Select.CurrentValue = acp.SessionConfigValueId(fmt.Sprint(val))
			return
		}
		if opt.Boolean != nil && string(opt.Boolean.Id) == key {
			if b, ok := val.(bool); ok {
				opt.Boolean.CurrentValue = b
			}
			return
		}
	}
}

func applySingleConfigOption(ctx context.Context, conn *acp.ClientSideConnection, sessionID, key string, val any) ([]acp.SessionConfigOption, error) {
	var req acp.SetSessionConfigOptionRequest
	switch v := val.(type) {
	case bool:
		req = acp.SetSessionConfigOptionRequest{
			Boolean: &acp.SetSessionConfigOptionBoolean{
				ConfigId:  acp.SessionConfigId(key),
				SessionId: acp.SessionId(sessionID),
				Type:      "boolean",
				Value:     v,
			},
		}
	default:
		valStr := fmt.Sprint(v)
		req = acp.SetSessionConfigOptionRequest{
			ValueId: &acp.SetSessionConfigOptionValueId{
				ConfigId:  acp.SessionConfigId(key),
				SessionId: acp.SessionId(sessionID),
				Value:     acp.SessionConfigValueId(valStr),
			},
		}
	}
	resp, err := conn.SetSessionConfigOption(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("set session option %q=%v: %w", key, val, err)
	}
	return resp.ConfigOptions, nil
}

func findConfigOption(configOptions []acp.SessionConfigOption, id string) (acp.SessionConfigOption, bool) {
	for _, opt := range configOptions {
		if opt.Select != nil && string(opt.Select.Id) == id {
			return opt, true
		}
		if opt.Boolean != nil && string(opt.Boolean.Id) == id {
			return opt, true
		}
	}
	return acp.SessionConfigOption{}, false
}

func parseOptionBool(v any) (bool, bool) {
	switch val := v.(type) {
	case bool:
		return val, true
	case string:
		if strings.EqualFold(strings.TrimSpace(val), "true") {
			return true, true
		}
		if strings.EqualFold(strings.TrimSpace(val), "false") {
			return false, true
		}
		return false, false
	default:
		return false, false
	}
}
