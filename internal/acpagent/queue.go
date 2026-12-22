package acpagent

import (
	"context"
	"time"
)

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

// EnqueueAndRun places a request on the agent's FIFO queue and waits for execution or timeout.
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

		// Re-check queue under lock after cooldown: FIFO pops the oldest queued job.
		w.mu.Lock()
		if len(w.queue) == 0 {
			w.mu.Unlock()
			continue
		}
		job := w.queue[0]
		w.queue[0] = nil
		w.queue = w.queue[1:]
		if len(w.queue) == 0 {
			w.queue = w.queue[:0]
		}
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
