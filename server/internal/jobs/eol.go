package jobs

import (
	"context"
	"time"

	"github.com/riverqueue/river"

	"github.com/amanahlab/labwarden/server/internal/store"
)

type EOLUpdateArgs struct{}

func (EOLUpdateArgs) Kind() string { return "eol_update" }

func (EOLUpdateArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: QueueDB, MaxAttempts: 1,
		UniqueOpts: river.UniqueOpts{ByArgs: true, ByState: pendingStates}}
}

type eolUpdateWorker struct {
	river.WorkerDefaults[EOLUpdateArgs]
	q *Queue
}

func (q *Queue) EOLCheckEnabled() bool { return q.cfg.FetchEOL != nil }

func (*eolUpdateWorker) Timeout(*river.Job[EOLUpdateArgs]) time.Duration { return 5 * time.Minute }

func (w *eolUpdateWorker) Work(ctx context.Context, _ *river.Job[EOLUpdateArgs]) error {
	// A durable job may predate a restart with outbound checks disabled.
	if !w.q.EOLCheckEnabled() {
		return nil
	}
	cycles, err := w.q.cfg.FetchEOL(ctx)
	if err == nil {
		err = w.q.st.UpsertEOLCycles(ctx, cycles)
	}
	if err != nil {
		w.q.event(ctx, "warn", store.IngestMeta{}, "EOL refresh failed; keeping the last good dataset: "+err.Error())
	}
	return err
}
