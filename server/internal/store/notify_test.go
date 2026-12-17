package store

import (
	"context"
	"testing"
)

func TestPendingAlertsQueueListAndDrop(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	rep := fixture(t, "app-dir.json")
	if _, err := s.IngestReport(ctx, IngestMeta{Host: "vm-1", Group: "prod"}, rep); err != nil {
		t.Fatal(err)
	}
	rows, err := s.ListPendingAlerts(ctx, 5000)
	if err != nil || len(rows) == 0 {
		t.Fatalf("ListPendingAlerts = %d rows, %v", len(rows), err)
	}
	if rows[0].Kind != "scan" || rows[0].Group != "prod" || rows[0].Host != "vm-1" || rows[0].FixState == "" {
		t.Fatalf("row = %+v", rows[0])
	}
	if _, err := s.IngestReport(ctx, IngestMeta{Host: "vm-1", Rematch: true}, rep); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ListPendingAlerts(ctx, 5000); len(got) != len(rows) {
		t.Fatalf("rematch queued duplicates: %d -> %d", len(rows), len(got))
	}
	// Attempts bump: after 2 bumps with max 2 the rows are gone.
	ids := []int64{rows[0].ID}
	if n, err := s.BumpPendingAlertAttempts(ctx, ids, 2); err != nil || n != 0 {
		t.Fatalf("bump = %d dropped, %v", n, err)
	}
	if n, err := s.BumpPendingAlertAttempts(ctx, ids, 2); err != nil || n != 1 {
		t.Fatalf("second bump = %d dropped, %v; want 1", n, err)
	}
	if err := s.DeletePendingAlerts(ctx, []int64{rows[1].ID}); err != nil {
		t.Fatal(err)
	}
}

func TestOpStateRoundTrip(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	if _, ok, err := s.GetOpState(ctx, "host", "vm-1"); err != nil || ok {
		t.Fatalf("empty state: ok=%v err=%v", ok, err)
	}
	if err := s.SetOpState(ctx, "host", "vm-1", "stale"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetOpState(ctx, "host", "vm-2", "failing"); err != nil {
		t.Fatal(err)
	}
	if st, ok, _ := s.GetOpState(ctx, "host", "vm-1"); !ok || st != "stale" {
		t.Fatalf("state = %q %v", st, ok)
	}
	m, err := s.ListOpState(ctx, "host")
	if err != nil || len(m) != 2 {
		t.Fatalf("ListOpState = %v, %v", m, err)
	}
	if err := s.DeleteOpState(ctx, "host", "vm-1"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.GetOpState(ctx, "host", "vm-1"); ok {
		t.Fatal("state not deleted")
	}
}

func TestExpiredTriageDoesNotSuppress(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	rep := fixture(t, "app-dir.json")
	res, err := s.IngestReport(ctx, IngestMeta{Host: "vm-1"}, rep)
	if err != nil {
		t.Fatal(err)
	}
	vid := res.NewFindings[0].VulnID
	// Insert an already-expired ignore rule directly: the API rejects past
	// expiries, but a rule expires on its own while it sits in the table.
	if _, err := s.w.ExecContext(ctx, `INSERT INTO triage_rules(vuln_id, scope, target_id, host_id, grp, status, expires_at, created_at, updated_at)
		VALUES (?, 'target', ?, 0, '', 'ignored', '2000-01-01T00:00:00Z', '2000-01-01T00:00:00Z', '2000-01-01T00:00:00Z')`,
		vid, res.TargetID); err != nil {
		t.Fatal(err)
	}
	sup, err := s.SuppressedVulnsForTarget(ctx, res.HostID, res.TargetID)
	if err != nil {
		t.Fatal(err)
	}
	if sup[vid] {
		t.Fatal("expired rule still suppresses")
	}
}

func TestDigestAndHostStatuses(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	rep := fixture(t, "app-dir.json")
	if _, err := s.IngestReport(ctx, IngestMeta{Host: "vm-1"}, rep); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CompleteRun(ctx, IngestMeta{Host: "vm-1"}, "error", nil); err != nil {
		t.Fatal(err)
	}
	hs, err := s.HostStatuses(ctx)
	if err != nil || len(hs) != 1 || hs[0].Status != "failing" {
		t.Fatalf("HostStatuses = %+v, %v", hs, err)
	}
	d, err := s.DigestSummary(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	if d.Days != 1 || d.OpenCritical < 1 || d.FailingHosts != 1 || d.StaleHosts != 0 {
		t.Fatalf("DigestSummary = %+v", d)
	}
}

func TestPendingAlertsLargeBatchExceedsSQLiteVarLimit(t *testing.T) {
	ctx := t.Context()
	s := openTest(t)
	ids := make([]int64, 35000)
	for i := range ids {
		ids[i] = int64(i + 1)
	}
	if _, err := s.BumpPendingAlertAttempts(ctx, ids, 3); err != nil {
		t.Fatalf("BumpPendingAlertAttempts(%d ids): %v", len(ids), err)
	}
	if err := s.DeletePendingAlerts(ctx, ids); err != nil {
		t.Fatalf("DeletePendingAlerts(%d ids): %v", len(ids), err)
	}
}

func TestNotifyPendingSkippedWhenDisabled(t *testing.T) {
	ctx := t.Context()
	s := openTest(t)
	s.SetNotificationsEnabled(false)

	res, err := s.IngestReport(ctx, IngestMeta{Host: "vm-off"}, fixture(t, "app-dir.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.NewFindings) == 0 {
		t.Fatalf("expected IngestResult.NewFindings populated even when notifications are disabled")
	}
	pending, err := s.ListPendingAlerts(ctx, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 0 {
		t.Fatalf("notify_pending rows with notifications disabled = %d, want 0", len(pending))
	}

	// Re-enabling restores pending alert queueing.
	s.SetNotificationsEnabled(true)
	if _, err := s.IngestReport(ctx, IngestMeta{Host: "vm-on"}, fixture(t, "app-dir.json")); err != nil {
		t.Fatal(err)
	}
	pending, err = s.ListPendingAlerts(ctx, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != len(res.NewFindings) {
		t.Fatalf("notify_pending rows with notifications enabled = %d, want %d", len(pending), len(res.NewFindings))
	}
}
