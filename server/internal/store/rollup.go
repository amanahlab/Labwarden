package store

import "context"

// Per-severity counts over a group of current findings, in Counts field order.
const findingCountsSQL = `SUM(cf.severity='Critical'), SUM(cf.severity='High'), SUM(cf.severity='Medium'), SUM(cf.severity='Low'),
	SUM(cf.severity='Negligible'), SUM(cf.severity='Unknown'), COUNT(*), SUM(cf.fix_state='fixed')`

// findingScoreSQL weights a group's severities like scoreSQL does for hosts.
const findingScoreSQL = `(SUM(cf.severity='Critical')*100 + SUM(cf.severity='High')*20 + SUM(cf.severity='Medium')*5 + SUM(cf.severity='Low'))`

func (c *Counts) dest() []any {
	return []any{&c.Critical, &c.High, &c.Medium, &c.Low, &c.Negligible, &c.Unknown, &c.Total, &c.Fixable}
}

// HostVulnRow is the filtered findings of one host.
type HostVulnRow struct {
	HostID    int64   `json:"host_id"`
	HostName  string  `json:"host_name"`
	Group     string  `json:"group"`
	Kind      string  `json:"kind"`
	Vulns     int     `json:"vulns"`
	KEV       int     `json:"kev"`
	MaxRisk   float64 `json:"max_risk"`
	FirstSeen string  `json:"first_seen"`
	Counts
}

var vulnHostSorts = map[string]string{
	"severity":   findingScoreSQL,
	"host":       "cf.host_name",
	"group":      "cf.grp",
	"critical":   "SUM(cf.severity='Critical')",
	"high":       "SUM(cf.severity='High')",
	"total":      "COUNT(*)",
	"vulns":      "COUNT(DISTINCT cf.vuln_id)",
	"risk":       "MAX(cf.risk)",
	"first_seen": "MIN(cf.first_seen)",
}

// ListVulnHosts groups the filtered current findings by host.
func (s *Store) ListVulnHosts(ctx context.Context, f FindingFilter, p Page) (*List[HostVulnRow], error) {
	p.norm()
	var w where
	f.apply(&w)
	base := ` FROM current_findings cf JOIN vulns v ON v.id = cf.vuln_id` + w.sql() + ` GROUP BY cf.host_id`
	out := &List[HostVulnRow]{Items: []HostVulnRow{}, Page: p.Page, Size: p.Size}
	if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM (SELECT cf.host_id`+base+`)`, w.args...).Scan(&out.Total); err != nil {
		return nil, err
	}
	q := `SELECT cf.host_id, cf.host_name, cf.grp, cf.host_kind, COUNT(DISTINCT cf.vuln_id),
	        COUNT(DISTINCT CASE WHEN cf.kev THEN cf.vuln_id END), MAX(cf.risk), MIN(cf.first_seen), ` + findingCountsSQL +
		base + p.orderBy(vulnHostSorts, "severity", "cf.host_name, cf.host_id") + p.limit()
	rows, err := s.r.QueryContext(ctx, q, w.args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r HostVulnRow
		dest := append([]any{&r.HostID, &r.HostName, &r.Group, &r.Kind, &r.Vulns, &r.KEV, &r.MaxRisk, &r.FirstSeen}, r.Counts.dest()...)
		if err := rows.Scan(dest...); err != nil {
			return nil, err
		}
		out.Items = append(out.Items, r)
	}
	return out, rows.Err()
}

// LocationRow is the filtered findings at one package path on one target.
type LocationRow struct {
	Location   string  `json:"location"`
	HostID     int64   `json:"host_id"`
	HostName   string  `json:"host_name"`
	TargetID   int64   `json:"target_id"`
	TargetName string  `json:"target_name"`
	Packages   string  `json:"packages"`
	Vulns      int     `json:"vulns"`
	KEV        int     `json:"kev"`
	MaxRisk    float64 `json:"max_risk"`
	FirstSeen  string  `json:"first_seen"`
	Counts
}

var locationSorts = map[string]string{
	"severity":   findingScoreSQL,
	"location":   "cf.location",
	"host":       "cf.host_name",
	"target":     "cf.target_name",
	"total":      "COUNT(*)",
	"vulns":      "COUNT(DISTINCT cf.vuln_id)",
	"risk":       "MAX(cf.risk)",
	"first_seen": "MIN(cf.first_seen)",
}

// ListVulnLocations groups the filtered current findings by target and
// package path, so the same path in two images stays two rows.
func (s *Store) ListVulnLocations(ctx context.Context, f FindingFilter, p Page) (*List[LocationRow], error) {
	p.norm()
	var w where
	f.apply(&w)
	base := ` FROM current_findings cf JOIN vulns v ON v.id = cf.vuln_id` + w.sql() + ` GROUP BY cf.target_id, cf.location`
	out := &List[LocationRow]{Items: []LocationRow{}, Page: p.Page, Size: p.Size}
	if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM (SELECT cf.target_id`+base+`)`, w.args...).Scan(&out.Total); err != nil {
		return nil, err
	}
	q := `SELECT cf.location, cf.host_id, cf.host_name, cf.target_id, cf.target_name, GROUP_CONCAT(DISTINCT cf.pkg_name),
	        COUNT(DISTINCT cf.vuln_id), COUNT(DISTINCT CASE WHEN cf.kev THEN cf.vuln_id END), MAX(cf.risk), MIN(cf.first_seen), ` +
		findingCountsSQL + base + p.orderBy(locationSorts, "severity", "cf.host_name, cf.target_id, cf.location") + p.limit()
	rows, err := s.r.QueryContext(ctx, q, w.args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r LocationRow
		dest := append([]any{&r.Location, &r.HostID, &r.HostName, &r.TargetID, &r.TargetName, &r.Packages,
			&r.Vulns, &r.KEV, &r.MaxRisk, &r.FirstSeen}, r.Counts.dest()...)
		if err := rows.Scan(dest...); err != nil {
			return nil, err
		}
		out.Items = append(out.Items, r)
	}
	return out, rows.Err()
}

// Per-severity counts for a remediation group, aliased so ORDER BY tiebreaks
// and sort keys can name them.
const remediationCountsSQL = `SUM(cf.severity='Critical') critical, SUM(cf.severity='High') high, SUM(cf.severity='Medium') medium,
	SUM(cf.severity='Low') low, SUM(cf.severity='Negligible') negligible, SUM(cf.severity='Unknown') unknown,
	COUNT(*) total, SUM(cf.fix_state='fixed') fixable`

// remediationScoreSQL weights a package-upgrade group like scoreSQL does for
// hosts, plus a bonus per distinct KEV vulnerability it fixes.
const remediationScoreSQL = `(SUM(CASE cf.sev_rank WHEN 5 THEN 100 WHEN 4 THEN 20 WHEN 3 THEN 5 WHEN 2 THEN 1 ELSE 0 END)
	+ COUNT(DISTINCT CASE WHEN cf.kev=1 THEN cf.vuln_id END)*50)`

// PackageRemediationRow is the filtered findings of one installed package
// (name, version, type) on one target that one upgrade candidate fixes.
type PackageRemediationRow struct {
	TargetID    int64   `json:"target_id"`
	TargetName  string  `json:"target_name"`
	HostID      int64   `json:"host_id"`
	HostName    string  `json:"host_name"`
	Group       string  `json:"group"`
	PkgName     string  `json:"pkg_name"`
	PkgVersion  string  `json:"pkg_version"`
	PkgType     string  `json:"pkg_type"`
	FixVersions string  `json:"fix_versions"`
	Vulns       int     `json:"vulns"`
	Findings    int     `json:"findings"`
	KEV         int     `json:"kev"`
	MaxRisk     float64 `json:"max_risk"`
	Score       int     `json:"score"`
	Counts
}

var remediationSorts = map[string]string{
	"severity": "score",
	"impact":   "score",
	"kev":      "kev",
	"vulns":    "vulns",
	"risk":     "max_risk",
	"package":  "cf.pkg_name",
	"host":     "cf.host_name",
	"target":   "cf.target_name",
	"fix":      "cf.fix_versions",
}

// ListVulnPackages groups the filtered current findings by the package
// upgrade that resolves them: every vulnerability a single bump of
// pkg_name/pkg_version on a target fixes collapses into one row. It defaults
// to fix_state='fixed' so the view is remediation-first; Fix="all" lifts the
// restriction.
func (s *Store) ListVulnPackages(ctx context.Context, f FindingFilter, p Page) (*List[PackageRemediationRow], error) {
	p.norm()
	if f.Fix == "" {
		f.Fix = "fixed"
	} else if f.Fix == "all" {
		f.Fix = ""
	}
	var w where
	f.apply(&w)
	base := ` FROM current_findings cf JOIN vulns v ON v.id = cf.vuln_id` + w.sql() +
		` GROUP BY cf.target_id, cf.pkg_name, cf.pkg_version, cf.pkg_type, cf.fix_versions`
	out := &List[PackageRemediationRow]{Items: []PackageRemediationRow{}, Page: p.Page, Size: p.Size}
	if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM (SELECT cf.target_id`+base+`)`, w.args...).Scan(&out.Total); err != nil {
		return nil, err
	}
	q := `SELECT cf.target_id, cf.target_name, cf.host_id, cf.host_name, cf.grp,
	        cf.pkg_name, cf.pkg_version, cf.pkg_type, cf.fix_versions,
	        COUNT(DISTINCT cf.vuln_id) vulns, COUNT(*) findings,
	        COUNT(DISTINCT CASE WHEN cf.kev=1 THEN cf.vuln_id END) kev,
	        MAX(cf.risk) max_risk, ` + remediationScoreSQL + ` score, ` + remediationCountsSQL +
		base + p.orderBy(remediationSorts, "severity", "kev DESC, critical DESC, high DESC, max_risk DESC, cf.pkg_name ASC") + p.limit()
	rows, err := s.r.QueryContext(ctx, q, w.args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r PackageRemediationRow
		dest := append([]any{&r.TargetID, &r.TargetName, &r.HostID, &r.HostName, &r.Group,
			&r.PkgName, &r.PkgVersion, &r.PkgType, &r.FixVersions,
			&r.Vulns, &r.Findings, &r.KEV, &r.MaxRisk, &r.Score}, r.Counts.dest()...)
		if err := rows.Scan(dest...); err != nil {
			return nil, err
		}
		out.Items = append(out.Items, r)
	}
	return out, rows.Err()
}
