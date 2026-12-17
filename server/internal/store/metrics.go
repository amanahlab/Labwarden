package store

import (
	"context"
	"database/sql"
	"strings"
)

// MetricsSnapshot is the fleet state the /metrics endpoint publishes. It is
// computed live from current_findings and the container/host tables inside one
// read-only transaction so every metric in a scrape comes from the same
// snapshot. Never reads from stats_daily (a trend point lags up to a day).
type MetricsSnapshot struct {
	Findings        Counts         // active findings by severity
	Vulnerabilities Counts         // active unique vulnerabilities by severity
	KEV             int            // active unique known-exploited vulnerabilities
	Groups          []NameCount    // active findings per group, sorted by name
	Hosts           map[string]int // "ok", "stale", "failing"
	Targets         int            // non-retired targets
	Images          map[string]int // running images by ImageStatuses
}

func (s *Store) MetricsSnapshot(ctx context.Context) (*MetricsSnapshot, error) {
	tx, err := s.r.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var out MetricsSnapshot
	q := func(query string, dest ...any) error { return tx.QueryRowContext(ctx, query).Scan(dest...) }

	f := &out.Findings
	if err := q(`SELECT COALESCE(SUM(severity='Critical'),0), COALESCE(SUM(severity='High'),0), COALESCE(SUM(severity='Medium'),0),
		COALESCE(SUM(severity='Low'),0), COALESCE(SUM(severity='Negligible'),0), COALESCE(SUM(severity='Unknown'),0),
		COUNT(*), COALESCE(SUM(fix_state='fixed'),0) FROM `+activeCF,
		&f.Critical, &f.High, &f.Medium, &f.Low, &f.Negligible, &f.Unknown, &f.Total, &f.Fixable); err != nil {
		return nil, err
	}

	u := &out.Vulnerabilities
	if err := q(`SELECT COALESCE(SUM(r=5),0), COALESCE(SUM(r=4),0), COALESCE(SUM(r=3),0),
		COALESCE(SUM(r=2),0), COALESCE(SUM(r=1),0), COALESCE(SUM(r=0),0),
		COUNT(*), COALESCE(SUM(fixable),0), COALESCE(SUM(kev),0)
		FROM (SELECT vuln_id, MAX(sev_rank) r, MAX(fix_state='fixed') fixable, MAX(kev) kev FROM `+activeCF+` GROUP BY vuln_id)`,
		&u.Critical, &u.High, &u.Medium, &u.Low, &u.Negligible, &u.Unknown, &u.Total, &u.Fixable, &out.KEV); err != nil {
		return nil, err
	}

	// Groups are the only dynamic metric label; they are bounded by the
	// fleet itself, so there is no LIMIT here as on the summary page.
	grows, err := tx.QueryContext(ctx, `SELECT grp, COUNT(*) FROM `+activeCF+` GROUP BY grp ORDER BY grp`)
	if err != nil {
		return nil, err
	}
	out.Groups = []NameCount{}
	for grows.Next() {
		var n NameCount
		if err := grows.Scan(&n.Name, &n.Count); err != nil {
			grows.Close()
			return nil, err
		}
		out.Groups = append(out.Groups, n)
	}
	grows.Close()
	if err := grows.Err(); err != nil {
		return nil, err
	}

	out.Hosts = map[string]int{"ok": 0, "stale": 0, "failing": 0}
	hrows, err := tx.QueryContext(ctx, `SELECT `+hostStatusSQL+`, COUNT(*) FROM hosts h GROUP BY 1`)
	if err != nil {
		return nil, err
	}
	for hrows.Next() {
		var st string
		var n int
		if err := hrows.Scan(&st, &n); err != nil {
			hrows.Close()
			return nil, err
		}
		out.Hosts[st] = n
	}
	hrows.Close()
	if err := hrows.Err(); err != nil {
		return nil, err
	}

	if err := q(`SELECT COUNT(*) FROM targets WHERE retired_at IS NULL`, &out.Targets); err != nil {
		return nil, err
	}

	// Running images grouped by the same status SQL as ListImages.
	out.Images = map[string]int{}
	for _, st := range ImageStatuses {
		out.Images[st] = 0
	}
	irows, err := tx.QueryContext(ctx, `SELECT status, COUNT(*) FROM (SELECT `+imageStatusSQL+` AS status
		FROM (`+strings.Replace(imageGroupBareSQL, "%s", "", 1)+`) g
		LEFT JOIN image_upstream u ON u.repository = g.repository AND u.tag = g.tag) GROUP BY status`)
	if err != nil {
		return nil, err
	}
	for irows.Next() {
		var st string
		var n int
		if err := irows.Scan(&st, &n); err != nil {
			irows.Close()
			return nil, err
		}
		if _, ok := out.Images[st]; ok {
			out.Images[st] = n
		}
	}
	irows.Close()
	return &out, irows.Err()
}
