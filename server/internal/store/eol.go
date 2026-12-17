package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/coronas2k/labwarden/server/internal/eol"
)

func (s *Store) SeedEOLCycles(ctx context.Context, cycles []eol.Cycle) error {
	return s.writeEOLCycles(ctx, cycles, true)
}

func (s *Store) UpsertEOLCycles(ctx context.Context, cycles []eol.Cycle) error {
	return s.writeEOLCycles(ctx, cycles, false)
}

func (s *Store) writeEOLCycles(ctx context.Context, cycles []eol.Cycle, seed bool) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	q := `INSERT INTO eol_cycles(product, cycle, is_eol, eol_from, eoas_from, is_lts, latest, fetched_at)
		VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(product, cycle) DO UPDATE SET
		is_eol=excluded.is_eol, eol_from=excluded.eol_from, eoas_from=excluded.eoas_from,
		is_lts=excluded.is_lts, latest=excluded.latest, fetched_at=excluded.fetched_at`
	if seed {
		q += ` WHERE eol_cycles.fetched_at < excluded.fetched_at`
	}
	stmt, err := tx.PrepareContext(ctx, q)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, c := range cycles {
		if _, err := stmt.ExecContext(ctx, c.Product, c.Cycle, c.IsEOL, c.EOLFrom, c.EOASFrom, c.IsLTS, c.Latest, c.FetchedAt); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) EOLCycleMap(ctx context.Context) (map[string]eol.Cycle, string, int, error) {
	return eolCycleMapQ(ctx, s.r)
}

func eolCycleMapQ(ctx context.Context, q sqler) (map[string]eol.Cycle, string, int, error) {
	rows, err := q.QueryContext(ctx, `SELECT product, cycle, is_eol, eol_from, eoas_from, is_lts, latest, fetched_at FROM eol_cycles`)
	if err != nil {
		return nil, "", 0, err
	}
	defer rows.Close()
	m := make(map[string]eol.Cycle)
	var fetched string
	for rows.Next() {
		var c eol.Cycle
		if err := rows.Scan(&c.Product, &c.Cycle, &c.IsEOL, &c.EOLFrom, &c.EOASFrom, &c.IsLTS, &c.Latest, &c.FetchedAt); err != nil {
			return nil, "", 0, err
		}
		m[c.Product+"|"+c.Cycle] = c
		fetched = max(fetched, c.FetchedAt)
	}
	return m, fetched, len(m), rows.Err()
}

type eolIndex struct {
	cycles map[string]eol.Cycle
	now    time.Time
}

func (s *Store) eolIndex(ctx context.Context) (eolIndex, error) {
	return eolIndexQ(ctx, s.r)
}

func eolIndexQ(ctx context.Context, q sqler) (eolIndex, error) {
	m, _, _, err := eolCycleMapQ(ctx, q)
	return eolIndex{m, time.Now()}, err
}

func (idx eolIndex) lookup(product, cycle string) *eol.Info {
	return eol.Evaluate(idx.cycles[product+"|"+cycle], idx.now)
}

func (idx eolIndex) host(kind, os string) *eol.Info {
	// A Docker agent reports its own Alpine container, not the machine.
	if kind != "vm" {
		return nil
	}
	return idx.lookup(eol.NormalizeHostOS(os))
}

func matchesEOL(info *eol.Info, filter string) bool {
	return info != nil && (info.State == "eol" || info.State == "approaching") &&
		(filter == "any" || info.State == filter)
}

func matchesHostEOL(info *eol.Info, eolTargets, approachingTargets int, filter string) bool {
	if matchesEOL(info, filter) {
		return true
	}
	switch filter {
	case "eol":
		return eolTargets > 0
	case "approaching":
		return approachingTargets > 0
	case "any":
		return eolTargets > 0 || approachingTargets > 0
	default:
		return false
	}
}

// hostTargetEOLCounts returns per-host counts of active targets that are [0]
// past EOL and [1] approaching EOL.
func hostTargetEOLCountsQ(ctx context.Context, q sqler, idx eolIndex) (map[int64][2]int, error) {
	rows, err := q.QueryContext(ctx, `SELECT host_id, distro FROM targets WHERE retired_at IS NULL AND distro <> ''`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	counts := map[int64][2]int{}
	for rows.Next() {
		var hostID int64
		var distro string
		if err := rows.Scan(&hostID, &distro); err != nil {
			return nil, err
		}
		info := idx.lookup(eol.NormalizeDistro(distro))
		if info == nil {
			continue
		}
		c := counts[hostID]
		if info.State == "eol" {
			c[0]++
		} else if info.State == "approaching" {
			c[1]++
		}
		counts[hostID] = c
	}
	return counts, rows.Err()
}

// hostTargetEOLCountsFor returns active target EOL counts for a single host
// (using the targets host_id index prefix).
func (s *Store) hostTargetEOLCountsFor(ctx context.Context, idx eolIndex, hostID int64) (eolCount, approaching int, err error) {
	rows, err := s.r.QueryContext(ctx, `SELECT distro FROM targets WHERE host_id=? AND retired_at IS NULL AND distro <> ''`, hostID)
	if err != nil {
		return 0, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var distro string
		if err := rows.Scan(&distro); err != nil {
			return 0, 0, err
		}
		info := idx.lookup(eol.NormalizeDistro(distro))
		if info == nil {
			continue
		}
		if info.State == "eol" {
			eolCount++
		} else if info.State == "approaching" {
			approaching++
		}
	}
	return eolCount, approaching, rows.Err()
}

type EOLHostRow struct {
	ID    int64     `json:"id"`
	Name  string    `json:"name"`
	Group string    `json:"group"`
	OS    string    `json:"os"`
	EOL   *eol.Info `json:"eol"`
}

type EOLTargetRow struct {
	ID       int64     `json:"id"`
	Name     string    `json:"name"`
	Type     string    `json:"type"`
	Distro   string    `json:"distro"`
	HostID   int64     `json:"host_id"`
	HostName string    `json:"host_name"`
	Group    string    `json:"group"`
	EOL      *eol.Info `json:"eol"`
}

type EOLOverview struct {
	Hosts     []EOLHostRow
	Targets   []EOLTargetRow
	FetchedAt string
	Cycles    int
}

func (s *Store) EOLOverview(ctx context.Context) (*EOLOverview, error) {
	tx, err := s.r.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	return eolOverviewQ(ctx, tx)
}

func eolOverviewQ(ctx context.Context, q sqler) (*EOLOverview, error) {
	m, fetched, count, err := eolCycleMapQ(ctx, q)
	if err != nil {
		return nil, err
	}
	out := &EOLOverview{Hosts: []EOLHostRow{}, Targets: []EOLTargetRow{}, FetchedAt: fetched, Cycles: count}
	idx := eolIndex{m, time.Now()}
	hosts, err := q.QueryContext(ctx, `SELECT id, name, grp, os FROM hosts WHERE kind='vm' ORDER BY name`)
	if err != nil {
		return nil, err
	}
	for hosts.Next() {
		var h EOLHostRow
		if err := hosts.Scan(&h.ID, &h.Name, &h.Group, &h.OS); err != nil {
			hosts.Close()
			return nil, err
		}
		h.EOL = idx.lookup(eol.NormalizeHostOS(h.OS))
		if matchesEOL(h.EOL, "any") {
			out.Hosts = append(out.Hosts, h)
		}
	}
	if err := hosts.Err(); err != nil {
		hosts.Close()
		return nil, err
	}
	hosts.Close()
	targets, err := q.QueryContext(ctx, `SELECT t.id, t.name, t.type, t.distro, h.id, h.name, h.grp
		FROM targets t JOIN hosts h ON h.id=t.host_id WHERE t.retired_at IS NULL ORDER BY h.name, t.name`)
	if err != nil {
		return nil, err
	}
	defer targets.Close()
	for targets.Next() {
		var t EOLTargetRow
		if err := targets.Scan(&t.ID, &t.Name, &t.Type, &t.Distro, &t.HostID, &t.HostName, &t.Group); err != nil {
			return nil, err
		}
		t.EOL = idx.lookup(eol.NormalizeDistro(t.Distro))
		if matchesEOL(t.EOL, "any") {
			out.Targets = append(out.Targets, t)
		}
	}
	return out, targets.Err()
}

func (o *EOLOverview) expired() (hosts, targets int) {
	for _, h := range o.Hosts {
		if h.EOL.State == "eol" {
			hosts++
		}
	}
	for _, t := range o.Targets {
		if t.EOL.State == "eol" {
			targets++
		}
	}
	return hosts, targets
}
