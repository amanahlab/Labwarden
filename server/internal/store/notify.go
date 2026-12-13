package store

// Notification persistence: notify_pending is the outbox every fresh finding
// lands in (written by IngestReport, drained by the notifier's flush job) and
// notify_op_state remembers which operational alerts were already sent so a
// stale host or a failed DB update alerts once, not every check.

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"github.com/amanahlab/labwarden/server/internal/registry"
)

// PendingAlert is one queued notification row, with the host's current group
// joined in so group filtering sees regroupings done after ingest.
type PendingAlert struct {
	ID         int64
	HostID     int64
	Host       string
	Group      string
	TargetID   int64
	Target     string
	Kind       string // scan | rematch
	VulnID     string
	Severity   string
	KEV        bool
	PkgName    string
	PkgVersion string
	FixState   string
	FixVersions string
	Attempts   int
	CreatedAt  string
}

// ListPendingAlerts returns the oldest pending alert rows, up to limit.
func (s *Store) ListPendingAlerts(ctx context.Context, limit int) ([]PendingAlert, error) {
	if limit <= 0 {
		limit = 5000
	}
	rows, err := s.r.QueryContext(ctx, `SELECT p.id, p.host_id, p.host, h.grp, p.target_id, p.target, p.kind,
		p.vuln_id, p.severity, p.kev, p.pkg_name, p.pkg_version, p.fix_state, p.fix_versions, p.attempts, p.created_at
		FROM notify_pending p JOIN hosts h ON h.id = p.host_id ORDER BY p.id LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PendingAlert{}
	for rows.Next() {
		var a PendingAlert
		var kev int
		if err := rows.Scan(&a.ID, &a.HostID, &a.Host, &a.Group, &a.TargetID, &a.Target, &a.Kind,
			&a.VulnID, &a.Severity, &kev, &a.PkgName, &a.PkgVersion, &a.FixState, &a.FixVersions,
			&a.Attempts, &a.CreatedAt); err != nil {
			return nil, err
		}
		a.KEV = kev != 0
		out = append(out, a)
	}
	return out, rows.Err()
}

// DeletePendingAlerts drops rows by id (delivered, filtered out, deduplicated
// or discarded because notifications are off).
func (s *Store) DeletePendingAlerts(ctx context.Context, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := s.w.ExecContext(ctx, `DELETE FROM notify_pending WHERE id IN (`+
		strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")+`)`, int64s(ids)...)
	return err
}

// BumpPendingAlertAttempts records a failed delivery on every listed row and
// deletes the ones that reached maxAttempts; dropped is how many were deleted.
func (s *Store) BumpPendingAlertAttempts(ctx context.Context, ids []int64, maxAttempts int) (dropped int64, err error) {
	if len(ids) == 0 {
		return 0, nil
	}
	ph := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE notify_pending SET attempts=attempts+1 WHERE id IN (`+ph+`)`, int64s(ids)...); err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM notify_pending WHERE attempts>=? AND id IN (`+ph+`)`,
		append([]any{maxAttempts}, int64s(ids)...)...)
	if err != nil {
		return 0, err
	}
	dropped, _ = res.RowsAffected()
	return dropped, tx.Commit()
}

func int64s(ids []int64) []any {
	out := make([]any, len(ids))
	for i, id := range ids {
		out[i] = id
	}
	return out
}

// GetOpState returns the recorded state of an operational alert subject
// (e.g. kind "host", subject the host name); ok is false when none exists.
func (s *Store) GetOpState(ctx context.Context, kind, subject string) (state string, ok bool, err error) {
	err = s.r.QueryRowContext(ctx, `SELECT state FROM notify_op_state WHERE kind=? AND subject=?`, kind, subject).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return state, true, nil
}

// SetOpState records that an operational alert was sent for subject.
func (s *Store) SetOpState(ctx context.Context, kind, subject, state string) error {
	_, err := s.w.ExecContext(ctx, `INSERT INTO notify_op_state(kind, subject, state, alerted_at) VALUES (?,?,?,?)
		ON CONFLICT(kind, subject) DO UPDATE SET state=excluded.state, alerted_at=excluded.alerted_at`,
		kind, subject, state, now())
	return err
}

// DeleteOpState forgets an alert's state so a future occurrence alerts again.
func (s *Store) DeleteOpState(ctx context.Context, kind, subject string) error {
	_, err := s.w.ExecContext(ctx, `DELETE FROM notify_op_state WHERE kind=? AND subject=?`, kind, subject)
	return err
}

// ListOpState returns every recorded state of one kind (subject -> state).
func (s *Store) ListOpState(ctx context.Context, kind string) (map[string]string, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT subject, state FROM notify_op_state WHERE kind=?`, kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var sub, st string
		if err := rows.Scan(&sub, &st); err != nil {
			return nil, err
		}
		out[sub] = st
	}
	return out, rows.Err()
}

// HostHealth is a host's name, group and computed status for operational
// alerts.
type HostHealth struct {
	ID     int64
	Name   string
	Group  string
	Status string // ok | stale | failing (same classification as the hosts page)
}

// HostStatuses classifies every host with the same rule as ListHosts.
func (s *Store) HostStatuses(ctx context.Context) ([]HostHealth, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT h.id, h.name, h.grp, `+hostStatusSQL+` FROM hosts h ORDER BY h.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []HostHealth{}
	for rows.Next() {
		var h HostHealth
		if err := rows.Scan(&h.ID, &h.Name, &h.Group, &h.Status); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// OutdatedVulnImage is a running image that is both outdated upstream and
// has serious active findings: worth an operational alert.
type OutdatedVulnImage struct {
	Repository     string
	Tag            string
	Name           string // short form, as on the Images page
	UpstreamDigest string
	NewestTag      string
	Critical       int
	KEV            int
	Hosts          []string
}

// outdatedImagesSQL is the image query of ListImages limited to outdated
// images, shared by the operational check and the digest count.
var outdatedImagesSQL = ` FROM (` + strings.Replace(imageGroupSQL, "%s", "", 1) + `) g
	LEFT JOIN (` + strings.Replace(imageVulnSQL, "%s", "", 1) + `) v ON v.repository = g.repository
	  AND v.tag = g.tag AND v.pinned_digest = g.pinned_digest
	  AND v.gkey = CASE WHEN g.digest = '' THEN g.image_id ELSE g.digest END
	LEFT JOIN image_upstream u ON u.repository = g.repository AND u.tag = g.tag
	WHERE ` + imageStatusSQL + ` = 'outdated' AND (u.digest <> '' OR u.newest_tag <> '')`

// OutdatedVulnerableImages lists outdated running images that have critical
// or known-exploited active findings.
func (s *Store) OutdatedVulnerableImages(ctx context.Context) ([]OutdatedVulnImage, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT g.repository, g.tag, COALESCE(u.digest,''), COALESCE(u.newest_tag,''),
		COALESCE(v.c,0), COALESCE(v.kev,0), g.members`+outdatedImagesSQL+
		` AND (COALESCE(v.c,0) > 0 OR COALESCE(v.kev,0) > 0) ORDER BY g.repository, g.tag`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []OutdatedVulnImage{}
	for rows.Next() {
		var im OutdatedVulnImage
		var members string
		if err := rows.Scan(&im.Repository, &im.Tag, &im.UpstreamDigest, &im.NewestTag, &im.Critical, &im.KEV, &members); err != nil {
			return nil, err
		}
		hosts, err := imageHosts(members)
		if err != nil {
			return nil, err
		}
		for _, h := range hosts {
			im.Hosts = append(im.Hosts, h.Name)
		}
		if im.Repository == "" {
			im.Name = im.Tag
		} else {
			im.Name = registry.ShortName(im.Repository)
		}
		out = append(out, im)
	}
	return out, rows.Err()
}

// DigestStats backs the daily/weekly digest: what changed in the period plus
// the current exposure.
type DigestStats struct {
	Days           int
	NewFindings    int
	FixedFindings  int
	OpenCritical   int
	OpenHigh       int
	OpenKEV        int
	OutdatedImages int
	StaleHosts     int
	FailingHosts   int
	EOLHosts       int
	EOLTargets     int
	EOLUnavailable bool
}

// DigestSummary counts new and fixed findings over the last days days and the
// current open exposure, host health and outdated-image count.
func (s *Store) DigestSummary(ctx context.Context, days int) (*DigestStats, error) {
	if days < 1 {
		days = 1
	}
	out := &DigestStats{Days: days}
	since := "-" + itoa(days) + " days"
	err := s.r.QueryRowContext(ctx, `SELECT
		(SELECT COALESCE(SUM(new_count),0) FROM scans WHERE received_at >= strftime('%Y-%m-%dT%H:%M:%SZ','now',?)),
		(SELECT COALESCE(SUM(fixed_count),0) FROM scans WHERE received_at >= strftime('%Y-%m-%dT%H:%M:%SZ','now',?)),
		(SELECT COALESCE(SUM(severity='Critical'),0) FROM `+activeCF+`),
		(SELECT COALESCE(SUM(severity='High'),0) FROM `+activeCF+`),
		(SELECT COUNT(DISTINCT vuln_id) FROM `+activeCF+` AND kev=1),
		(SELECT COUNT(*) FROM (SELECT 1`+outdatedImagesSQL+`)),
		(SELECT COALESCE(SUM(`+hostStatusSQL+`='stale'),0) FROM hosts h),
		(SELECT COALESCE(SUM(`+hostStatusSQL+`='failing'),0) FROM hosts h)`,
		since, since).Scan(&out.NewFindings, &out.FixedFindings, &out.OpenCritical, &out.OpenHigh,
		&out.OpenKEV, &out.OutdatedImages, &out.StaleHosts, &out.FailingHosts)
	if err != nil {
		return nil, err
	}
	lifecycle, err := s.EOLOverview(ctx)
	if err != nil {
		out.EOLUnavailable = true
		return out, nil
	}
	out.EOLHosts, out.EOLTargets = lifecycle.expired()
	return out, nil
}
