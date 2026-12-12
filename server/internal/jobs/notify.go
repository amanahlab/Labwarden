package jobs

// Notification jobs: notify_flush drains the alert outbox every coalescing
// window, op_check alerts on stale/failing hosts, outdated vulnerable images
// and DB update failures, and digest posts the daily/weekly summary. All
// no-op when notifications are off.

import (
	"context"
	"time"

	"github.com/riverqueue/river"
)

// NotifyFlushArgs delivers the alerts queued since the last window.
type NotifyFlushArgs struct{}

func (NotifyFlushArgs) Kind() string { return "notify_flush" }

func (NotifyFlushArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: QueueMaint, MaxAttempts: 3,
		UniqueOpts: river.UniqueOpts{ByArgs: true, ByState: pendingStates}}
}

type notifyFlushWorker struct {
	river.WorkerDefaults[NotifyFlushArgs]
	q *Queue
}

func (w *notifyFlushWorker) Timeout(*river.Job[NotifyFlushArgs]) time.Duration { return 2 * time.Minute }

func (w *notifyFlushWorker) Work(ctx context.Context, _ *river.Job[NotifyFlushArgs]) error {
	if w.q.cfg.Notifier == nil {
		return nil
	}
	_, err := w.q.cfg.Notifier.FlushPending(ctx)
	return err
}

// OpCheckArgs runs the operational checks.
type OpCheckArgs struct{}

func (OpCheckArgs) Kind() string { return "op_check" }

func (OpCheckArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: QueueMaint, MaxAttempts: 2,
		UniqueOpts: river.UniqueOpts{ByArgs: true, ByState: pendingStates}}
}

type opCheckWorker struct {
	river.WorkerDefaults[OpCheckArgs]
	q *Queue
}

func (w *opCheckWorker) Timeout(*river.Job[OpCheckArgs]) time.Duration { return 5 * time.Minute }

func (w *opCheckWorker) Work(ctx context.Context, _ *river.Job[OpCheckArgs]) error {
	if w.q.cfg.Notifier == nil {
		return nil
	}
	_, err := w.q.cfg.Notifier.CheckOperational(ctx)
	return err
}

// DigestArgs posts the periodic summary.
type DigestArgs struct{}

func (DigestArgs) Kind() string { return "digest" }

func (DigestArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: QueueMaint, MaxAttempts: 2,
		UniqueOpts: river.UniqueOpts{ByArgs: true, ByState: pendingStates}}
}

type digestWorker struct {
	river.WorkerDefaults[DigestArgs]
	q *Queue
}

func (w *digestWorker) Timeout(*river.Job[DigestArgs]) time.Duration { return 2 * time.Minute }

func (w *digestWorker) Work(ctx context.Context, _ *river.Job[DigestArgs]) error {
	if w.q.cfg.Notifier == nil {
		return nil
	}
	return w.q.cfg.Notifier.SendDigest(ctx)
}
