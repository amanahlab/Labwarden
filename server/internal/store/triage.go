package store

// Scoped triage rules: a vulnerability can be triaged globally, for a host
// group, one host or one target, and rules can carry an expiry. Narrower
// scopes override broader ones (target > host > group > global); an expired
// rule falls back to the next broader scope or "open".

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// TriageScope identifies what a rule applies to.
type TriageScope struct {
	Scope    string `json:"scope"` // "global" | "group" | "host" | "target"
	HostID   int64  `json:"host_id"`
	TargetID int64  `json:"target_id"`
	Group    string `json:"group"`
}

// TriageRule is one row of triage_rules with its resolved labels.
type TriageRule struct {
	ID         int64  `json:"id"`
	VulnID     string `json:"vuln_id"`
	Severity   string `json:"severity"`
	KEV        bool   `json:"kev"`
	Scope      string `json:"scope"`
	HostID     int64  `json:"host_id"`
	TargetID   int64  `json:"target_id"`
	Group      string `json:"group"`
	ScopeLabel string `json:"scope_label"`
	Status     string `json:"status"`
	Note       string `json:"note"`
	ExpiresAt  string `json:"expires_at"`
	Expired    bool   `json:"expired"`
	CreatedAt  string `json:"created_at"`
	UpdatedAt  string `json:"updated_at"`
}

// TriageFilter narrows the triage rules list. Empty values match anything.
type TriageFilter struct {
	Q       string
	Status  string // "" or "all" = any; or open|acknowledged|ignored|false_positive
	Scope   string // "" | global | group | host | target
	Expired string // "" | true | false | soon (within 7 days)
	Group   string
	HostID  int64
	VulnID  string
}

var triageScopes = map[string]bool{"global": true, "group": true, "host": true, "target": true}

// sqler is what *sql.DB and *sql.Tx share, so rule writes can run on their
// own or inside a bulk transaction.
type sqler interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// normScope fills in an empty Scope from the identifiers given and zeroes
// the fields a scope does not use, so the scope unique index stays strict.
func (sc *TriageScope) normScope() {
	if sc.Scope == "" {
		switch {
		case sc.TargetID > 0:
			sc.Scope = "target"
		case sc.HostID > 0:
			sc.Scope = "host"
		case sc.Group != "":
			sc.Scope = "group"
		default:
			sc.Scope = "global"
		}
	}
	switch sc.Scope {
	case "global":
		sc.HostID, sc.TargetID, sc.Group = 0, 0, ""
	case "host":
		sc.TargetID, sc.Group = 0, ""
	case "target":
		sc.HostID, sc.Group = 0, ""
	case "group":
		sc.HostID, sc.TargetID = 0, 0
	}
}

// validTriage checks status, scope (including that the scoped host, target
// or group exists) and the expiry, which is normalized to UTC RFC3339.
func validTriage(ctx context.Context, q sqler, sc TriageScope, status, expiresAt string) (string, error) {
	if !TriageStatuses[status] {
		return "", fmt.Errorf("%w: unknown status %q", ErrInvalid, status)
	}
	if !triageScopes[sc.Scope] {
		return "", fmt.Errorf("%w: unknown scope %q", ErrInvalid, sc.Scope)
	}
	var exists bool
	var err error
	switch sc.Scope {
	case "host":
		if sc.HostID <= 0 {
			return "", fmt.Errorf("%w: host scope needs host_id", ErrInvalid)
		}
		err = q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM hosts WHERE id=?)`, sc.HostID).Scan(&exists)
		if err == nil && !exists {
			err = fmt.Errorf("%w: no such host", ErrInvalid)
		}
	case "target":
		if sc.TargetID <= 0 {
			return "", fmt.Errorf("%w: target scope needs target_id", ErrInvalid)
		}
		err = q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM targets WHERE id=?)`, sc.TargetID).Scan(&exists)
		if err == nil && !exists {
			err = fmt.Errorf("%w: no such target", ErrInvalid)
		}
	case "group":
		if sc.Group == "" {
			return "", fmt.Errorf("%w: group scope needs group", ErrInvalid)
		}
		err = q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM hosts WHERE grp=?)`, sc.Group).Scan(&exists)
		if err == nil && !exists {
			err = fmt.Errorf("%w: no such group", ErrInvalid)
		}
	}
	if err != nil {
		return "", err
	}
	if expiresAt == "" {
		return "", nil
	}
	t, err := time.Parse(time.RFC3339, expiresAt)
	if err != nil {
		return "", fmt.Errorf("%w: expires_at must be RFC 3339", ErrInvalid)
	}
	exp := t.UTC().Format(time.RFC3339)
	if !t.After(time.Now().UTC()) {
		return "", fmt.Errorf("%w: expires_at is in the past", ErrInvalid)
	}
	return exp, nil
}

// activeNow matches triage rules that are currently in effect.
const activeNow = `(expires_at IS NULL OR expires_at > strftime('%Y-%m-%dT%H:%M:%SZ','now'))`

// broaderRule reports whether an active non-"open" rule on a broader scope
// covers sc: reopening (status "open" with no note) then writes an explicit
// override instead of just deleting the narrower rule.
func broaderRule(ctx context.Context, q sqler, vulnID string, sc TriageScope) (bool, error) {
	global := `(scope='global' AND target_id=0 AND host_id=0 AND grp='')`
	var cond string
	var args []any
	switch sc.Scope {
	case "group":
		cond = global
	case "host":
		cond = global + ` OR (scope='group' AND target_id=0 AND host_id=0 AND grp=(SELECT grp FROM hosts WHERE id=?))`
		args = []any{sc.HostID}
	case "target":
		cond = global +
			` OR (scope='group' AND target_id=0 AND host_id=0 AND grp=(SELECT h.grp FROM targets t JOIN hosts h ON h.id=t.host_id WHERE t.id=?))` +
			` OR (scope='host' AND target_id=0 AND host_id=(SELECT host_id FROM targets WHERE id=?) AND grp='')`
		args = []any{sc.TargetID, sc.TargetID}
	default:
		return false, nil
	}
	var exists bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM triage_rules WHERE vuln_id=? AND status<>'open' AND `+
		activeNow+` AND (`+cond+`))`, append([]any{vulnID}, args...)...).Scan(&exists)
	return exists, err
}

// applyTriage writes one rule on q. "open" with an empty note clears the
// scope's rule — unless a broader active rule would still hide the finding,
// in which case an explicit "open" override is kept.
func applyTriage(ctx context.Context, q sqler, vulnID string, sc TriageScope, status, note, expiresAt string) error {
	if status == "open" && note == "" {
		remove := sc.Scope == "global"
		if !remove {
			broader, err := broaderRule(ctx, q, vulnID, sc)
			if err != nil {
				return err
			}
			remove = !broader
		}
		if remove {
			_, err := q.ExecContext(ctx, `DELETE FROM triage_rules WHERE vuln_id=? AND scope=? AND target_id=? AND host_id=? AND grp=?`,
				vulnID, sc.Scope, sc.TargetID, sc.HostID, sc.Group)
			return err
		}
	}
	ts := now()
	_, err := q.ExecContext(ctx, `INSERT INTO triage_rules(vuln_id, scope, target_id, host_id, grp, status, note, expires_at, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(vuln_id, scope, target_id, host_id, grp) DO UPDATE SET
			status=excluded.status, note=excluded.note, expires_at=excluded.expires_at, updated_at=excluded.updated_at`,
		vulnID, sc.Scope, sc.TargetID, sc.HostID, sc.Group, status, note, nullStr(expiresAt), ts, ts)
	return err
}

// SetTriageRule records a triage decision on a scope. A global "open"
// deletes the rule; a narrower "open" deletes it unless a broader active
// rule exists, in which case an explicit open override is written so the
// operator can reopen a vuln for one host/target/group.
func (s *Store) SetTriageRule(ctx context.Context, vulnID string, sc TriageScope, status, note, expiresAt string) error {
	sc.normScope()
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	exp, err := validTriage(ctx, tx, sc, status, expiresAt)
	if err != nil {
		return err
	}
	if err := applyTriage(ctx, tx, vulnID, sc, status, note, exp); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.markDailyDirty()
	return nil
}

// SetTriage records a global (hostID 0) or per-host triage decision.
// Kept as a thin wrapper over SetTriageRule for existing callers.
func (s *Store) SetTriage(ctx context.Context, vulnID string, hostID int64, status, note string) error {
	return s.SetTriageRule(ctx, vulnID, TriageScope{HostID: hostID}, status, note, "")
}

// BulkSetTriage applies one triage decision to many vulnerabilities in a
// single transaction. Unknown vulnerability IDs are skipped, not errors.
func (s *Store) BulkSetTriage(ctx context.Context, vulnIDs []string, sc TriageScope, status, note, expiresAt string) (applied int, skipped []string, err error) {
	skipped = []string{}
	if len(vulnIDs) < 1 || len(vulnIDs) > 200 {
		return 0, skipped, fmt.Errorf("%w: vuln_ids must name 1 to 200 vulnerabilities", ErrInvalid)
	}
	sc.normScope()
	seen := map[string]bool{}
	ids := vulnIDs[:0]
	for _, id := range vulnIDs {
		if id != "" && !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return 0, skipped, err
	}
	defer tx.Rollback()
	exp, err := validTriage(ctx, tx, sc, status, expiresAt)
	if err != nil {
		return 0, skipped, err
	}
	for _, id := range ids {
		var exists bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM vulns WHERE id=?)`, id).Scan(&exists); err != nil {
			return 0, skipped, err
		}
		if !exists {
			skipped = append(skipped, id)
			continue
		}
		if err := applyTriage(ctx, tx, id, sc, status, note, exp); err != nil {
			return 0, skipped, err
		}
		applied++
	}
	if err := tx.Commit(); err != nil {
		return 0, skipped, err
	}
	s.markDailyDirty()
	return applied, skipped, nil
}

const triageRuleCols = `r.id, r.vuln_id, COALESCE(v.severity,''), COALESCE(v.kev,0), r.scope, r.host_id, r.target_id, r.grp,
	CASE r.scope
		WHEN 'global' THEN 'All hosts'
		WHEN 'group'  THEN 'Group: ' || r.grp
		WHEN 'host'   THEN COALESCE(h.name,'')
		ELSE COALESCE(t.name || ' (' || COALESCE(th.name,'') || ')','')
	END AS scope_label,
	r.status, r.note, COALESCE(r.expires_at,''),
	(r.expires_at IS NOT NULL AND r.expires_at <= strftime('%Y-%m-%dT%H:%M:%SZ','now')),
	r.created_at, r.updated_at`

const triageRuleJoins = ` FROM triage_rules r
	LEFT JOIN vulns v ON v.id = r.vuln_id
	LEFT JOIN hosts h ON h.id = r.host_id
	LEFT JOIN targets t ON t.id = r.target_id
	LEFT JOIN hosts th ON th.id = t.host_id`

func (f TriageFilter) apply(w *where) {
	if f.Q != "" {
		w.add(`(r.vuln_id LIKE ? ESCAPE '\' OR r.note LIKE ? ESCAPE '\' OR r.grp LIKE ? ESCAPE '\')`, like(f.Q), like(f.Q), like(f.Q))
	}
	if f.Status != "" && f.Status != "all" {
		w.add("r.status = ?", f.Status)
	}
	if f.Scope != "" {
		w.add("r.scope = ?", f.Scope)
	}
	switch f.Expired {
	case "true":
		w.add(`r.expires_at IS NOT NULL AND r.expires_at <= strftime('%Y-%m-%dT%H:%M:%SZ','now')`)
	case "false":
		w.add(`(r.expires_at IS NULL OR r.expires_at > strftime('%Y-%m-%dT%H:%M:%SZ','now'))`)
	case "soon":
		w.add(`r.expires_at IS NOT NULL AND r.expires_at > strftime('%Y-%m-%dT%H:%M:%SZ','now')
			AND r.expires_at <= strftime('%Y-%m-%dT%H:%M:%SZ','now','+7 days')`)
	}
	if f.Group != "" {
		w.add("r.grp = ?", f.Group)
	}
	if f.HostID > 0 {
		w.add("r.host_id = ?", f.HostID)
	}
	if f.VulnID != "" {
		w.add("r.vuln_id = ?", f.VulnID)
	}
}

var triageSorts = map[string]string{
	"updated":  "r.updated_at",
	"expiry":   "CASE WHEN r.expires_at IS NULL THEN '9999' ELSE r.expires_at END",
	"severity": "COALESCE(v.risk,0)",
	"vuln_id":  "r.vuln_id",
	"scope":    "r.scope",
	"status":   "r.status",
}

// ListTriageRules returns one page of rules, newest change first.
func (s *Store) ListTriageRules(ctx context.Context, f TriageFilter, p Page) (*List[TriageRule], error) {
	p.norm()
	var w where
	f.apply(&w)
	out := &List[TriageRule]{Items: []TriageRule{}, Page: p.Page, Size: p.Size}
	if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*)`+triageRuleJoins+w.sql(), w.args...).Scan(&out.Total); err != nil {
		return nil, err
	}
	rows, err := s.r.QueryContext(ctx, `SELECT `+triageRuleCols+triageRuleJoins+w.sql()+
		p.orderBy(triageSorts, "updated", "r.id DESC")+p.limit(), w.args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r TriageRule
		if err := rows.Scan(&r.ID, &r.VulnID, &r.Severity, &r.KEV, &r.Scope, &r.HostID, &r.TargetID, &r.Group,
			&r.ScopeLabel, &r.Status, &r.Note, &r.ExpiresAt, &r.Expired, &r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, err
		}
		out.Items = append(out.Items, r)
	}
	return out, rows.Err()
}

// VulnTriageRules returns every rule on a vulnerability, broadest first.
func (s *Store) VulnTriageRules(ctx context.Context, vulnID string) ([]TriageRule, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT `+triageRuleCols+triageRuleJoins+` WHERE r.vuln_id=?
		ORDER BY CASE r.scope WHEN 'global' THEN 1 WHEN 'group' THEN 2 WHEN 'host' THEN 3 ELSE 4 END, scope_label`, vulnID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TriageRule{}
	for rows.Next() {
		var r TriageRule
		if err := rows.Scan(&r.ID, &r.VulnID, &r.Severity, &r.KEV, &r.Scope, &r.HostID, &r.TargetID, &r.Group,
			&r.ScopeLabel, &r.Status, &r.Note, &r.ExpiresAt, &r.Expired, &r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// DeleteTriageRule removes one rule by id.
func (s *Store) DeleteTriageRule(ctx context.Context, id int64) error {
	res, err := s.w.ExecContext(ctx, `DELETE FROM triage_rules WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	s.markDailyDirty()
	return nil
}

// SuppressedVulnsForTarget returns the vulnerabilities an active rule marks
// ignored or false positive for this target. Evaluation order matches
// current_findings: global < group < host < target, narrowest wins.
func (s *Store) SuppressedVulnsForTarget(ctx context.Context, hostID, targetID int64) (map[string]bool, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT vuln_id, status FROM triage_rules
		WHERE `+activeNow+`
		  AND (
		    (scope='global' AND target_id=0 AND host_id=0 AND grp='')
		    OR (scope='group' AND target_id=0 AND host_id=0 AND grp=(SELECT grp FROM hosts WHERE id=?))
		    OR (scope='host' AND target_id=0 AND host_id=? AND grp='')
		    OR (scope='target' AND target_id=? AND host_id=0 AND grp='')
		  )
		ORDER BY CASE scope WHEN 'global' THEN 1 WHEN 'group' THEN 2 WHEN 'host' THEN 3 ELSE 4 END`, hostID, hostID, targetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id, status string
		if err := rows.Scan(&id, &status); err != nil {
			return nil, err
		}
		out[id] = status == "ignored" || status == "false_positive" // higher-precedence scopes come last and win
	}
	return out, rows.Err()
}

// SuppressedVulns returns the vulnerabilities triaged as ignored or false
// positive for a host, without any target-scoped rule.
func (s *Store) SuppressedVulns(ctx context.Context, hostID int64) (map[string]bool, error) {
	return s.SuppressedVulnsForTarget(ctx, hostID, 0)
}

// PruneExpiredTriage deletes rules that expired more than olderThanDays
// days ago. Active and non-expiring rules are never touched.
func (s *Store) PruneExpiredTriage(ctx context.Context, olderThanDays int) (int64, error) {
	res, err := s.w.ExecContext(ctx, `DELETE FROM triage_rules
		WHERE expires_at IS NOT NULL AND expires_at < strftime('%Y-%m-%dT%H:%M:%SZ','now',?)`,
		fmt.Sprintf("-%d days", olderThanDays))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
