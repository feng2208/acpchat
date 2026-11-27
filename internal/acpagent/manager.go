package acpagent

import (
	"context"
	"fmt"
	"sync"

	"acpchat/internal/config"
	"acpchat/internal/debuglog"
	"acpchat/internal/store"
)

// Manager owns and coordinates all configured ACP agent workers.
type Manager struct {
	workers map[string]*AgentWorker
	order   []*AgentWorker
}

// NewManager creates workers for all configured agents and starts them immediately.
// If any agent fails to start or initialize, previously started workers are closed and an error is returned.
func NewManager(ctx context.Context, cfg *config.Config, st *store.Store, dbg *debuglog.Logger) (*Manager, error) {
	m := &Manager{
		workers: make(map[string]*AgentWorker, len(cfg.Agents)),
		order:   make([]*AgentWorker, 0, len(cfg.Agents)),
	}
	for _, agCfg := range cfg.Agents {
		w := NewAgentWorker(agCfg, st, cfg.QueueSize, cfg.QueueTimeout.Duration, dbg)
		if err := w.Start(ctx); err != nil {
			_ = m.Close()
			return nil, fmt.Errorf("startup agent %q: %w", agCfg.Name, err)
		}
		m.workers[agCfg.Name] = w
		m.order = append(m.order, w)
	}
	return m, nil
}

// Worker returns the AgentWorker registered under agentName.
func (m *Manager) Worker(agentName string) (*AgentWorker, bool) {
	w, ok := m.workers[agentName]
	return w, ok
}

// Close gracefully terminates all managed agent workers in parallel.
// It marks every worker as closing synchronously before waiting for subprocesses to exit,
// preventing one worker's exit from triggering a restart loop while another is shutting down.
func (m *Manager) Close() error {
	for _, w := range m.order {
		w.beginClose()
	}

	var (
		wg       sync.WaitGroup
		errMu    sync.Mutex
		firstErr error
	)
	for _, w := range m.order {
		wg.Add(1)
		go func(w *AgentWorker) {
			defer wg.Done()
			if err := w.Close(); err != nil {
				errMu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				errMu.Unlock()
			}
		}(w)
	}
	wg.Wait()
	return firstErr
}
