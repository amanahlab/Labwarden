package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"

	"github.com/coronas2k/labwarden/server/internal/packages"
)

type PackageEntry = packages.Package

// ReplaceTargetPackages checks the pointer in the same write transaction as
// the replacement. A slow job can never overwrite a newer SBOM's inventory.
func (s *Store) ReplaceTargetPackages(ctx context.Context, targetID int64, expectedSHA string, pkgs []PackageEntry) (bool, error) {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var current, alreadyIndexed bool
	err = tx.QueryRowContext(ctx, `SELECT t.retired_at IS NULL AND ts.sha256=?,
		  ts.pkgs_status='indexed' AND ts.pkgs_sha=?
		FROM targets t JOIN target_sboms ts ON ts.target_id=t.id WHERE t.id=?`,
		expectedSHA, expectedSHA, targetID).Scan(&current, &alreadyIndexed)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && (!current || alreadyIndexed)) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM target_packages WHERE target_id=?`, targetID); err != nil {
		return false, err
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO target_packages(target_id,seq,name,version,type,purl,location)
		VALUES(?,?,?,?,?,?,?)`)
	if err != nil {
		return false, err
	}
	defer stmt.Close()
	for i, p := range pkgs {
		if _, err := stmt.ExecContext(ctx, targetID, i+1, p.Name, p.Version, p.Type, p.PURL, p.Location); err != nil {
			return false, err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE target_sboms SET pkgs_sha=?, pkgs_status='indexed', pkgs_error=''
		WHERE target_id=?`, expectedSHA, targetID); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Store) MarkTargetPackagesFailed(ctx context.Context, targetID int64, expectedSHA, errMsg string) error {
	_, err := s.w.ExecContext(ctx, `UPDATE target_sboms SET pkgs_status='failed', pkgs_error=?
		WHERE target_id=? AND sha256=? AND NOT (pkgs_status='indexed' AND pkgs_sha=sha256)`, errMsg, targetID, expectedSHA)
	return err
}

type pendingPackageTarget = struct {
	TargetID int64
	SHA256   string
}

const packagePending = `(ts.pkgs_status='pending' OR (ts.pkgs_sha<>ts.sha256 AND ts.pkgs_status<>'failed'))`

func (s *Store) PendingPackageTargets(ctx context.Context, limit int) ([]pendingPackageTarget, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT ts.target_id, ts.sha256
		FROM target_sboms ts JOIN targets t ON t.id=ts.target_id
		WHERE t.retired_at IS NULL AND `+packagePending+` ORDER BY ts.target_id LIMIT ?`, max(0, limit))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []pendingPackageTarget
	for rows.Next() {
		var p pendingPackageTarget
		if err := rows.Scan(&p.TargetID, &p.SHA256); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

type PackageIndexStats struct {
	Indexed int `json:"indexed"`
	Pending int `json:"pending"`
	Failed  int `json:"failed"`
}

const packageStatusSQL = `SELECT
	COUNT(*) FILTER (WHERE ts.pkgs_status='indexed' AND ts.pkgs_sha=ts.sha256),
	COUNT(*) FILTER (WHERE ` + packagePending + `),
	COUNT(*) FILTER (WHERE ts.pkgs_status='failed')
	FROM target_sboms ts JOIN targets t ON t.id=ts.target_id WHERE t.retired_at IS NULL`

func (s *Store) PackageIndexStatus(ctx context.Context) (PackageIndexStats, error) {
	var stats PackageIndexStats
	err := s.r.QueryRowContext(ctx, packageStatusSQL).Scan(&stats.Indexed, &stats.Pending, &stats.Failed)
	return stats, err
}

type PackageFilter struct {
	Q, Name, Version, PkgType, Group string
	HostID, TargetID                 int64
	Vulnerable                       bool
}

type PackageTarget struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	HostID   int64  `json:"host_id"`
	HostName string `json:"host_name"`
	Group    string `json:"group"`
	Location string `json:"location"`
}

type PackageInventoryRow struct {
	Name    string          `json:"name"`
	Version string          `json:"version"`
	PkgType string          `json:"pkg_type"`
	PURL    string          `json:"purl"`
	Hosts   int             `json:"hosts"`
	Targets []PackageTarget `json:"targets"`
	Vulns   int             `json:"vulns"`
	KEV     int             `json:"kev"`
	Counts
}

type PackageList struct {
	Items       []PackageInventoryRow `json:"items"`
	Total       int                   `json:"total"`
	Page        int                   `json:"page"`
	Size        int                   `json:"size"`
	IndexStatus PackageIndexStats     `json:"index_status"`
}

func (f PackageFilter) inventorySQL() (string, []any) {
	var w where
	if f.Name != "" {
		w.add("tp.name=?", f.Name)
	}
	if f.Version != "" {
		w.add("tp.version=?", f.Version)
	}
	if f.PkgType != "" {
		w.add("tp.type=?", f.PkgType)
	}
	if f.HostID > 0 {
		w.add("t.host_id=?", f.HostID)
	}
	if f.TargetID > 0 {
		w.add("tp.target_id=?", f.TargetID)
	}
	if f.Group != "" {
		w.add("h.grp=?", f.Group)
	}
	if f.Q != "" {
		q := like(f.Q)
		w.add(`(tp.name LIKE ? ESCAPE '\' OR tp.version LIKE ? ESCAPE '\' OR tp.purl LIKE ? ESCAPE '\'
			OR h.name LIKE ? ESCAPE '\' OR t.name LIKE ? ESCAPE '\')`, q, q, q, q, q)
	}
	return `WITH inventory AS NOT MATERIALIZED (
		SELECT tp.name, tp.version, tp.type, tp.purl, tp.target_id, tp.location,
		       t.name target_name, h.id host_id, h.name host_name, h.grp
		FROM target_packages tp
		JOIN targets t ON t.id=tp.target_id AND t.retired_at IS NULL
		JOIN target_sboms ts ON ts.target_id=tp.target_id AND ts.pkgs_status='indexed' AND ts.pkgs_sha=ts.sha256
		JOIN hosts h ON h.id=t.host_id` + w.sql() + `)`, w.args
}

// Match findings to the filtered inventory without multiplying them by
// installation paths. Count each active CVE once across all matching targets,
// taking the highest reported severity, as on the Images page.
const packageCountsSQL = `,
	active AS (
		SELECT cf.pkg_name name, cf.pkg_version version, cf.pkg_type type, cf.vuln_id,
		       MAX(cf.sev_rank) sev, MAX(cf.kev) kev, MAX(cf.fix_state='fixed') fixable
		FROM current_findings cf
		WHERE cf.status IN ('open','acknowledged') AND EXISTS (
			SELECT 1 FROM inventory i WHERE i.target_id=cf.target_id
			AND i.name=cf.pkg_name AND i.version=cf.pkg_version AND i.type=cf.pkg_type)
		GROUP BY cf.pkg_name, cf.pkg_version, cf.pkg_type, cf.vuln_id
	), counts AS (
		SELECT name, version, type, COUNT(*) vulns, SUM(kev) kev, SUM(fixable) fixable,
		       SUM(sev=5) critical, SUM(sev=4) high, SUM(sev=3) medium,
		       SUM(sev=2) low, SUM(sev=1) negligible, SUM(sev=0) unknown
		FROM active GROUP BY name, version, type
	)`

var packageSorts = map[string]string{
	"name": "i.name", "version": "i.version", "type": "i.type", "hosts": "hosts", "vulns": "vulns",
}

func (s *Store) ListPackages(ctx context.Context, f PackageFilter, p Page) (*PackageList, error) {
	if p.Order == "" {
		p.Order = "asc"
	}
	p.norm()
	out := &PackageList{Items: []PackageInventoryRow{}, Page: p.Page, Size: p.Size}
	tx, err := s.r.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	stats := &out.IndexStatus
	if err := tx.QueryRowContext(ctx, packageStatusSQL).Scan(&stats.Indexed, &stats.Pending, &stats.Failed); err != nil {
		return nil, err
	}
	inventory, args := f.inventorySQL()
	count := ` SELECT COUNT(*) FROM (SELECT 1 FROM inventory GROUP BY name, version, type)`
	join := ` LEFT JOIN counts c USING(name,version,type)`
	if f.Vulnerable {
		count = packageCountsSQL + ` SELECT COUNT(*) FROM counts`
		join = ` JOIN counts c USING(name,version,type)`
	}
	if err := tx.QueryRowContext(ctx, inventory+count, args...).Scan(&out.Total); err != nil {
		return nil, err
	}
	if out.Total == 0 {
		return out, nil
	}
	orderBy := p.orderBy(packageSorts, "name", "i.name,i.version,i.type")
	queryArgs := append([]any{}, args...)
	hasQSort := f.Q != "" && (p.Sort == "" || p.Sort == "name")
	if hasQSort {
		orderBy = ` ORDER BY CASE WHEN LOWER(i.name)=LOWER(?) THEN 0 WHEN LOWER(i.version)=LOWER(?) THEN 1 ELSE 2 END, ` +
			strings.TrimPrefix(orderBy, " ORDER BY ")
		queryArgs = append(queryArgs, f.Q, f.Q)
	}
	var q string
	if !f.Vulnerable && p.Sort != "vulns" {
		// Paginate first so vulnerability counts are computed only for the rows
		// on the requested page rather than the entire package inventory.
		// orderBy appears twice (page CTE + outer SELECT), so duplicate Q sort args.
		if hasQSort {
			queryArgs = append(queryArgs, f.Q, f.Q)
		}
		q = inventory + `,
			page AS (
				SELECT i.name, i.version, i.type, MAX(i.purl) purl, COUNT(DISTINCT i.host_id) hosts,
				       json_group_array(json_object('id',i.target_id,'name',i.target_name,'host_id',i.host_id,
				         'host_name',i.host_name,'group',i.grp,'location',i.location) ORDER BY i.host_name,i.target_name,i.location) targets
				FROM inventory i GROUP BY i.name, i.version, i.type` + orderBy + p.limit() + `
			), active AS (
				SELECT cf.pkg_name name, cf.pkg_version version, cf.pkg_type type, cf.vuln_id,
				       MAX(cf.sev_rank) sev, MAX(cf.kev) kev, MAX(cf.fix_state='fixed') fixable
				FROM current_findings cf
				WHERE cf.status IN ('open','acknowledged') AND EXISTS (
					SELECT 1 FROM page p WHERE p.name=cf.pkg_name AND p.version=cf.pkg_version AND p.type=cf.pkg_type
				) AND EXISTS (
					SELECT 1 FROM inventory i WHERE i.target_id=cf.target_id
					AND i.name=cf.pkg_name AND i.version=cf.pkg_version AND i.type=cf.pkg_type
				)
				GROUP BY cf.pkg_name, cf.pkg_version, cf.pkg_type, cf.vuln_id
			), counts AS (
				SELECT name, version, type, COUNT(*) vulns, SUM(kev) kev, SUM(fixable) fixable,
				       SUM(sev=5) critical, SUM(sev=4) high, SUM(sev=3) medium,
				       SUM(sev=2) low, SUM(sev=1) negligible, SUM(sev=0) unknown
				FROM active GROUP BY name, version, type
			)
			SELECT i.name, i.version, i.type, i.purl, i.hosts, i.targets,
			       COALESCE(c.vulns,0) vulns, COALESCE(c.kev,0), COALESCE(c.critical,0), COALESCE(c.high,0),
			       COALESCE(c.medium,0), COALESCE(c.low,0), COALESCE(c.negligible,0), COALESCE(c.unknown,0), COALESCE(c.fixable,0)
			FROM page i LEFT JOIN counts c USING(name,version,type)` + orderBy
	} else {
		q = inventory + packageCountsSQL + `
			SELECT i.name, i.version, i.type, MAX(i.purl), COUNT(DISTINCT i.host_id) hosts,
			       json_group_array(json_object('id',i.target_id,'name',i.target_name,'host_id',i.host_id,
			         'host_name',i.host_name,'group',i.grp,'location',i.location) ORDER BY i.host_name,i.target_name,i.location),
			       COALESCE(c.vulns,0) vulns, COALESCE(c.kev,0), COALESCE(c.critical,0), COALESCE(c.high,0),
			       COALESCE(c.medium,0), COALESCE(c.low,0), COALESCE(c.negligible,0), COALESCE(c.unknown,0), COALESCE(c.fixable,0)
			FROM inventory i` + join + ` GROUP BY i.name,i.version,i.type` +
			orderBy + p.limit()
	}
	rows, err := tx.QueryContext(ctx, q, queryArgs...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r PackageInventoryRow
		var targets []byte
		if err := rows.Scan(&r.Name, &r.Version, &r.PkgType, &r.PURL, &r.Hosts, &targets, &r.Vulns, &r.KEV,
			&r.Critical, &r.High, &r.Medium, &r.Low, &r.Negligible, &r.Unknown, &r.Fixable); err != nil {
			return nil, err
		}
		r.Total = r.Vulns
		if err := json.Unmarshal(targets, &r.Targets); err != nil {
			return nil, err
		}
		out.Items = append(out.Items, r)
	}
	return out, rows.Err()
}

func (s *Store) PackageEcosystems(ctx context.Context) ([]string, error) {
	return s.strings(ctx, `SELECT DISTINCT tp.type FROM target_packages tp
		JOIN targets t ON t.id=tp.target_id AND t.retired_at IS NULL
		JOIN target_sboms ts ON ts.target_id=tp.target_id AND ts.pkgs_status='indexed' AND ts.pkgs_sha=ts.sha256
		WHERE tp.type<>'' ORDER BY tp.type`)
}
