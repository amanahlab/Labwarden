package jobs

import (
	"context"
	"errors"
	"fmt"

	"github.com/riverqueue/river"

	"github.com/amanahlab/labwarden/server/internal/packages"
	"github.com/amanahlab/labwarden/server/internal/store"
)

type IndexPackagesArgs struct {
	TargetID int64  `json:"target_id" river:"unique"`
	SHA256   string `json:"sha256" river:"unique"`
}

func (IndexPackagesArgs) Kind() string { return "index_packages" }

func (IndexPackagesArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: QueueIndex, MaxAttempts: 3,
		UniqueOpts: river.UniqueOpts{ByArgs: true, ByState: pendingStates}}
}

// EnqueueIndexPackages is best-effort: the backfill picks up missed inserts
// without making either kind of scan run again.
func (q *Queue) EnqueueIndexPackages(ctx context.Context, targetID int64, sha string) {
	if _, err := q.client.Insert(ctx, IndexPackagesArgs{TargetID: targetID, SHA256: sha}, nil); err != nil {
		q.log.Warn("queue package index", "target_id", targetID, "err", err)
	}
}

type indexPackagesWorker struct {
	river.WorkerDefaults[IndexPackagesArgs]
	q *Queue
}

func (w *indexPackagesWorker) Work(ctx context.Context, job *river.Job[IndexPackagesArgs]) error {
	q, a := w.q, job.Args
	if q.sboms == nil {
		return errors.New("sbom storage is not configured")
	}
	mb := q.cfg.MaxReportMB
	if mb <= 0 {
		mb = 256
	}
	r, err := q.sboms.Open(a.SHA256, mb*4<<20)
	if err != nil {
		// A permanently unreadable file must not monopolize a backfill slot.
		if job.JobRow != nil && job.Attempt >= job.MaxAttempts {
			q.event(ctx, "warn", store.IngestMeta{}, fmt.Sprintf("package indexing failed for target #%d: cannot open stored SBOM", a.TargetID))
			return q.st.MarkTargetPackagesFailed(ctx, a.TargetID, a.SHA256, "cannot open stored SBOM")
		}
		return err
	}
	pkgs, err := packages.Parse(r)
	r.Close()
	if err != nil {
		q.event(ctx, "warn", store.IngestMeta{}, fmt.Sprintf("package indexing failed for target #%d: %s", a.TargetID, err.Error()))
		return q.st.MarkTargetPackagesFailed(ctx, a.TargetID, a.SHA256, err.Error())
	}
	_, err = q.st.ReplaceTargetPackages(ctx, a.TargetID, a.SHA256, pkgs)
	return err
}

type PackageBackfillArgs struct{}

func (PackageBackfillArgs) Kind() string { return "package_backfill" }

func (PackageBackfillArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: QueueMaint, MaxAttempts: 1,
		UniqueOpts: river.UniqueOpts{ByArgs: true, ByState: pendingStates}}
}

type packageBackfillWorker struct {
	river.WorkerDefaults[PackageBackfillArgs]
	q *Queue
}

func (w *packageBackfillWorker) Work(ctx context.Context, _ *river.Job[PackageBackfillArgs]) error {
	targets, err := w.q.st.PendingPackageTargets(ctx, 25)
	if err != nil {
		return err
	}
	for _, t := range targets {
		w.q.EnqueueIndexPackages(ctx, t.TargetID, t.SHA256)
	}
	return nil
}
