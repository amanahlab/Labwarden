package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/coronas2k/labwarden/server/internal/registry"
)

// ContainerImage is one running container and the image it runs, as an agent
// reported it (validated and normalised by the API).
type ContainerImage struct {
	Container    string
	Ref          string
	Registry     string
	Repository   string
	Tag          string
	PinnedDigest string
	ImageID      string
	RepoDigest   string
	ImageCreated string // RFC 3339, "" = unknown
}

// ReplaceHostImages makes imgs the complete list of containers running on
// host: new ones are added, known ones refreshed, missing ones removed.
func (s *Store) ReplaceHostImages(ctx context.Context, host string, imgs []ContainerImage) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var hostID int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM hosts WHERE name=?`, host).Scan(&hostID); err != nil {
		return err
	}
	if err := replaceHostImagesTx(ctx, tx, hostID, imgs); err != nil {
		return err
	}
	return tx.Commit()
}

func replaceHostImagesTx(ctx context.Context, tx *sql.Tx, hostID int64, imgs []ContainerImage) error {
	// The agent (agent/labwarden-agent.sh) scans one target per distinct
	// image_id and names it after the container's Config.Image (ref), or the
	// 12-char image_id prefix when the container was started from a bare ID.
	// Link each container to its target so its findings show on the image.
	targets := map[string]int64{}
	trows, err := tx.QueryContext(ctx, `SELECT name, id FROM targets WHERE host_id=? AND retired_at IS NULL`, hostID)
	if err != nil {
		return err
	}
	for trows.Next() {
		var name string
		var id int64
		if err := trows.Scan(&name, &id); err != nil {
			trows.Close()
			return err
		}
		targets[name] = id
	}
	if err := trows.Err(); err != nil {
		trows.Close()
		return err
	}
	trows.Close()
	targetIDs := make([]int64, len(imgs))
	byImageID := map[string]int64{}
	for i, c := range imgs {
		id := targets[c.Ref]
		if id == 0 {
			id = targets[shortID(c.ImageID)]
		}
		targetIDs[i] = id
		if id != 0 {
			byImageID[c.ImageID] = id
		}
	}
	for i, c := range imgs {
		if targetIDs[i] == 0 {
			// The agent deduplicates scans by image_id: two containers sharing
			// one image under different refs link to the same single target.
			targetIDs[i] = byImageID[c.ImageID]
		}
	}
	ts := now()
	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO container_images(host_id, container, ref, registry, repository, tag, pinned_digest, image_id, repo_digest, image_created, target_id, first_seen, last_seen)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(host_id, container) DO UPDATE SET
		  ref=excluded.ref, registry=excluded.registry, repository=excluded.repository, tag=excluded.tag,
		  pinned_digest=excluded.pinned_digest, image_id=excluded.image_id, repo_digest=excluded.repo_digest,
		  image_created=excluded.image_created, target_id=excluded.target_id, last_seen=excluded.last_seen,
		  first_seen=CASE WHEN container_images.image_id = excluded.image_id THEN container_images.first_seen ELSE excluded.first_seen END`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for i, c := range imgs {
		var tid any
		if targetIDs[i] != 0 {
			tid = targetIDs[i]
		}
		if _, err := stmt.ExecContext(ctx, hostID, c.Container, c.Ref, c.Registry, c.Repository, c.Tag, c.PinnedDigest,
			c.ImageID, c.RepoDigest, c.ImageCreated, tid, ts, ts); err != nil {
			return err
		}
	}
	// Everything not reported has stopped running.
	q := `DELETE FROM container_images WHERE host_id=?`
	args := []any{hostID}
	if len(imgs) > 0 {
		names := make([]string, len(imgs))
		for i, c := range imgs {
			names[i] = c.Container
		}
		raw, err := json.Marshal(names)
		if err != nil {
			return err
		}
		q += ` AND container NOT IN (SELECT value FROM json_each(?))`
		args = append(args, string(raw))
	}
	_, err = tx.ExecContext(ctx, q, args...)
	return err
}

// ImageHost is a host running an image, with the containers that run it.
type ImageHost struct {
	ID         int64    `json:"id"`
	Name       string   `json:"name"`
	TargetID   int64    `json:"target_id,omitempty"` // the scanned image target the containers link to
	Containers []string `json:"containers"`
}

// ImageRow is one image running somewhere: a repository and tag at one
// digest, across every host that runs it.
type ImageRow struct {
	Name         string      `json:"name"` // short form: nginx, ghcr.io/x/y
	Repository   string      `json:"repository"`
	Registry     string      `json:"registry"`
	Tag          string      `json:"tag"`
	Ref          string      `json:"ref"`
	PinnedDigest string      `json:"pinned_digest"`
	Digest       string      `json:"digest"` // the digest it was pulled at; "" = local build
	ImageID      string      `json:"image_id"`
	ImageCreated string      `json:"image_created"`
	Status       string      `json:"status"`
	Hosts        []ImageHost `json:"hosts"`
	Containers   int         `json:"containers"`
	FirstSeen    string      `json:"first_seen"`
	LastSeen     string      `json:"last_seen"`

	// Findings of the linked image targets, deduplicated across the targets
	// so N containers or M hosts running the same digest count once.
	Counts
	TargetID int64 `json:"target_id"`
	Vulns    int   `json:"vulns"`
	KEV      int   `json:"kev"`
	Score    int   `json:"score"`

	// From the last registry check of repository:tag.
	UpstreamDigest string `json:"upstream_digest"`
	Drift          bool   `json:"drift"` // the tag points at another build upstream
	NewestTag      string `json:"newest_tag"`
	NewestInMajor  string `json:"newest_in_major"`
	CheckedAt      string `json:"checked_at"`
	CheckError     string `json:"check_error"`  // why the last check did not finish
	UpdateSince    string `json:"update_since"` // since when an update is available
}

// ImageStatuses are the values of ImageRow.Status.
var ImageStatuses = []string{"local", "pinned", "unchecked", "current", "outdated", "not_found", "error"}

// imageStatusSQL works on the grouped columns of imageGroupSQL (g) joined
// with image_upstream (u). A check that failed after an earlier good one
// keeps the earlier result; check_error says why it is old.
const imageStatusSQL = `CASE
	WHEN g.digest = '' THEN 'local'
	WHEN g.tag = '' THEN 'pinned'
	WHEN u.outcome IS NULL OR u.outcome = 'not_allowed' THEN 'unchecked'
	WHEN u.outcome = 'not_found' THEN 'not_found'
	WHEN u.digest = '' THEN 'error'
	WHEN u.newest_tag <> '' OR (g.pinned_digest = '' AND u.digest <> g.digest) THEN 'outdated'
	WHEN u.listed_at IS NULL THEN 'error'
	ELSE 'current' END`

// driftSinceSQL: when upstream first pointed the tag (g) away from the
// running build: the first digest seen after the running one, or the first
// check when upstream never pointed at the running one.
const driftSinceSQL = `(SELECT MIN(d.first_seen) FROM image_upstream_digests d
	WHERE d.repository = g.repository AND d.tag = g.tag AND d.digest <> g.digest
	  AND d.first_seen >= COALESCE((SELECT r.first_seen FROM image_upstream_digests r
	    WHERE r.repository = g.repository AND r.tag = g.tag AND r.digest = g.digest), ''))`

// checkableImageSQL picks the containers (ci) whose image can be checked:
// pulled (or pinned) from a repository under a tag.
const checkableImageSQL = `ci.repository <> '' AND ci.tag <> '' AND (ci.repo_digest <> '' OR ci.pinned_digest <> '')`

// imageGroupBareSQL groups containers into images without building the
// members JSON array; used by MetricsSnapshot and ListImages COUNT(*).
const imageGroupBareSQL = `SELECT ci.repository, ci.tag, ci.pinned_digest, ci.repo_digest AS digest,
	MIN(ci.image_id) AS image_id
	FROM container_images ci JOIN hosts h ON h.id = ci.host_id%s
	GROUP BY ci.repository, ci.tag, ci.pinned_digest, CASE WHEN ci.repo_digest = '' THEN ci.image_id ELSE ci.repo_digest END`

// imageGroupSQL groups containers into images. Local builds have no repo
// digest and are told apart by image ID. The %s takes the WHERE clause.
const imageGroupSQL = `SELECT ci.repository, ci.registry, ci.tag, ci.pinned_digest, ci.repo_digest AS digest,
	MIN(ci.ref) AS ref, MIN(ci.image_id) AS image_id, MIN(ci.image_created) AS image_created,
	COUNT(*) AS containers, COUNT(DISTINCT ci.host_id) AS hosts, MIN(ci.first_seen) AS first_seen, MAX(ci.last_seen) AS last_seen,
	COALESCE(MIN(ci.target_id), 0) AS target_id,
	json_group_array(json_object('id', h.id, 'name', h.name, 'container', ci.container, 'target', COALESCE(ci.target_id, 0))) AS members
	FROM container_images ci JOIN hosts h ON h.id = ci.host_id%s
	GROUP BY ci.repository, ci.tag, ci.pinned_digest, CASE WHEN ci.repo_digest = '' THEN ci.image_id ELSE ci.repo_digest END`

// imageVulnSQL aggregates the active findings of the targets linked to each
// image group. The inner SELECT deduplicates findings across the group's
// distinct targets by (vuln, package, type, location) so several containers
// or hosts running the same digest do not multiply counts; the severity
// bucket comes from the highest sev_rank seen. The %s takes the same WHERE
// clause as imageGroupSQL. Column letters match the Counts field order.
const imageVulnSQL = `SELECT repository, tag, pinned_digest, gkey,
	SUM(sev_rank=5) c, SUM(sev_rank=4) h, SUM(sev_rank=3) m, SUM(sev_rank=2) l,
	SUM(sev_rank=1) n, SUM(sev_rank=0) u, COUNT(*) t, SUM(fixable) f,
	COUNT(DISTINCT vuln_id) vulns, COUNT(DISTINCT CASE WHEN kev=1 THEN vuln_id END) kev
	FROM (SELECT ci.repository, ci.tag, ci.pinned_digest,
	    CASE WHEN ci.repo_digest = '' THEN ci.image_id ELSE ci.repo_digest END AS gkey,
	    cf.vuln_id, cf.pkg_name, cf.pkg_type, cf.location,
	    MAX(cf.sev_rank) sev_rank, MAX(cf.kev) kev, MAX(cf.fix_state='fixed') fixable
	  FROM container_images ci JOIN hosts h ON h.id = ci.host_id
	  JOIN current_findings cf ON cf.target_id = ci.target_id AND cf.status IN ('open','acknowledged')%s
	  GROUP BY ci.repository, ci.tag, ci.pinned_digest, gkey, cf.vuln_id, cf.pkg_name, cf.pkg_type, cf.location)
	GROUP BY repository, tag, pinned_digest, gkey`

// imageScoreSQL weights deduplicated severities like scoreSQL does for hosts,
// plus a bonus per distinct KEV vulnerability.
const imageScoreSQL = `(COALESCE(v.c,0)*100 + COALESCE(v.h,0)*20 + COALESCE(v.m,0)*5 + COALESCE(v.l,0) + COALESCE(v.kev,0)*50)`

var imageSorts = map[string]string{
	"name":       "g.repository",
	"tag":        "g.tag",
	"hosts":      "g.hosts",
	"containers": "g.containers",
	"status":     "status",
	"created":    "g.image_created",
	"first_seen": "g.first_seen",
	"checked":    "u.checked_at",
	"severity":   "score",
	"vulns":      "vulns",
	"kev":        "kev",
	"findings":   "total",
}

// ImageFilter narrows the Images page.
type ImageFilter struct {
	Q          string
	HostID     int64
	Registry   string
	Status     string
	Vulnerable bool
	KEV        bool
	Severity   []string
}

// imageSevCols maps a severity name onto its deduplicated count column in
// imageVulnSQL; only these names ever reach SQL.
var imageSevCols = map[string]string{
	"Critical": "v.c", "High": "v.h", "Medium": "v.m",
	"Low": "v.l", "Negligible": "v.n", "Unknown": "v.u",
}

func (s *Store) ListImages(ctx context.Context, f ImageFilter, p Page) (*List[ImageRow], error) {
	p.norm()
	var inner where
	if f.Q != "" {
		inner.add(`(ci.repository LIKE ? ESCAPE '\' OR ci.tag LIKE ? ESCAPE '\' OR ci.container LIKE ? ESCAPE '\' OR h.name LIKE ? ESCAPE '\')`,
			like(f.Q), like(f.Q), like(f.Q), like(f.Q))
	}
	if f.HostID > 0 {
		inner.add("ci.host_id = ?", f.HostID)
	}
	if f.Registry != "" {
		inner.add("ci.registry = ?", f.Registry)
	}
	var outer where
	needStatus := f.Status != ""
	if needStatus {
		outer.add(imageStatusSQL+" = ?", f.Status)
	}
	sevs := imageSeverityConds(f.Severity)
	needVuln := f.Vulnerable || f.KEV || sevs != ""
	if f.Vulnerable {
		outer.add("COALESCE(v.t,0) > 0")
	}
	if f.KEV {
		outer.add("COALESCE(v.kev,0) > 0")
	}
	if sevs != "" {
		outer.add(sevs)
	}
	tx, err := s.r.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	// COUNT(*) never needs json_group_array members, and skips imageVulnSQL /
	// image_upstream joins whenever outer filters don't reference them.
	countFrom := ` FROM (` + strings.Replace(imageGroupBareSQL, "%s", inner.sql(), 1) + `) g`
	countArgs := append([]any{}, inner.args...)
	if needVuln {
		countFrom += ` LEFT JOIN (` + strings.Replace(imageVulnSQL, "%s", inner.sql(), 1) + `) v ON v.repository = g.repository
		  AND v.tag = g.tag AND v.pinned_digest = g.pinned_digest
		  AND v.gkey = CASE WHEN g.digest = '' THEN g.image_id ELSE g.digest END`
		countArgs = append(countArgs, inner.args...)
	}
	if needStatus {
		countFrom += ` LEFT JOIN image_upstream u ON u.repository = g.repository AND u.tag = g.tag`
	}
	countFrom += outer.sql()
	countArgs = append(countArgs, outer.args...)

	out := &List[ImageRow]{Items: []ImageRow{}, Page: p.Page, Size: p.Size}
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*)`+countFrom, countArgs...).Scan(&out.Total); err != nil {
		return nil, err
	}
	if out.Total == 0 {
		return out, nil
	}
	from := ` FROM (` + strings.Replace(imageGroupSQL, "%s", inner.sql(), 1) + `) g
		LEFT JOIN (` + strings.Replace(imageVulnSQL, "%s", inner.sql(), 1) + `) v ON v.repository = g.repository
		  AND v.tag = g.tag AND v.pinned_digest = g.pinned_digest
		  AND v.gkey = CASE WHEN g.digest = '' THEN g.image_id ELSE g.digest END
		LEFT JOIN image_upstream u ON u.repository = g.repository AND u.tag = g.tag` + outer.sql()
	// inner's WHERE clause appears in both the group and the vuln subquery.
	args := append(append(append([]any{}, inner.args...), inner.args...), outer.args...)
	q := `SELECT g.repository, g.registry, g.tag, g.pinned_digest, g.digest, g.ref, g.image_id, g.image_created,
		` + imageStatusSQL + ` AS status, g.containers, g.first_seen, g.last_seen, g.members, g.target_id,
		COALESCE(v.c,0) critical, COALESCE(v.h,0) high, COALESCE(v.m,0) medium, COALESCE(v.l,0) low,
		COALESCE(v.n,0) negligible, COALESCE(v.u,0) unknown, COALESCE(v.t,0) total, COALESCE(v.f,0) fixable,
		COALESCE(v.vulns,0) vulns, COALESCE(v.kev,0) kev, ` + imageScoreSQL + ` score,
		COALESCE(u.digest, ''), COALESCE(` + driftSinceSQL + `, ''), COALESCE(u.newest_tag, ''), COALESCE(u.newest_in_major, ''),
		COALESCE(u.newest_since, ''), COALESCE(u.checked_at, ''), COALESCE(u.error, '')` +
		from + p.orderBy(imageSorts, "name", "g.repository, g.tag, g.digest")
	rows, err := tx.QueryContext(ctx, q+p.limit(), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r ImageRow
		var members, driftSince, newestSince string
		if err := rows.Scan(&r.Repository, &r.Registry, &r.Tag, &r.PinnedDigest, &r.Digest, &r.Ref, &r.ImageID, &r.ImageCreated,
			&r.Status, &r.Containers, &r.FirstSeen, &r.LastSeen, &members, &r.TargetID,
			&r.Critical, &r.High, &r.Medium, &r.Low, &r.Negligible, &r.Unknown, &r.Total, &r.Fixable,
			&r.Vulns, &r.KEV, &r.Score,
			&r.UpstreamDigest, &driftSince, &r.NewestTag, &r.NewestInMajor, &newestSince, &r.CheckedAt, &r.CheckError); err != nil {
			return nil, err
		}
		r.upstream(driftSince, newestSince)
		r.Name = registry.ShortName(r.Repository)
		if r.Repository == "" { // started from an image ID
			r.Name = shortID(r.ImageID)
		}
		if r.Hosts, err = imageHosts(members); err != nil {
			return nil, err
		}
		out.Items = append(out.Items, r)
	}
	return out, rows.Err()
}

// imageSeverityConds ORs the whitelisted severity-count columns the filter
// asked for; unknown names are dropped rather than reaching SQL.
func imageSeverityConds(severity []string) string {
	var conds []string
	for _, s := range severity {
		if col, ok := imageSevCols[s]; ok {
			conds = append(conds, "COALESCE("+col+",0) > 0")
		}
	}
	if len(conds) == 0 {
		return ""
	}
	return "(" + strings.Join(conds, " OR ") + ")"
}

// upstream fills in what the row's status needs from the last check.
func (r *ImageRow) upstream(driftSince, newestSince string) {
	if r.Status == "local" || r.Status == "pinned" {
		r.UpstreamDigest, r.NewestTag, r.NewestInMajor, r.CheckedAt, r.CheckError = "", "", "", "", ""
		return
	}
	r.Drift = r.PinnedDigest == "" && r.UpstreamDigest != "" && r.UpstreamDigest != r.Digest
	// The update is as old as the oldest thing that makes the row outdated.
	if r.Drift {
		r.UpdateSince = driftSince
	}
	if r.NewestTag != "" && newestSince != "" && (r.UpdateSince == "" || newestSince < r.UpdateSince) {
		r.UpdateSince = newestSince
	}
}

func shortID(id string) string {
	id = strings.TrimPrefix(id, "sha256:")
	if len(id) > 12 {
		id = id[:12]
	}
	return id
}

// imageHosts folds the per-container JSON of a group into hosts.
func imageHosts(members string) ([]ImageHost, error) {
	var ms []struct {
		ID        int64  `json:"id"`
		Name      string `json:"name"`
		Target    int64  `json:"target"`
		Container string `json:"container"`
	}
	if err := json.Unmarshal([]byte(members), &ms); err != nil {
		return nil, err
	}
	var out []ImageHost
	idx := map[int64]int{}
	for _, m := range ms {
		i, ok := idx[m.ID]
		if !ok {
			i = len(out)
			idx[m.ID] = i
			out = append(out, ImageHost{ID: m.ID, Name: m.Name})
		}
		if m.Target != 0 {
			out[i].TargetID = m.Target
		}
		out[i].Containers = append(out[i].Containers, m.Container)
	}
	return out, nil
}

// ImageHostOption is a host that runs containers, for the filter.
type ImageHostOption struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

// ImageHosts lists the hosts that report running containers, whatever
// their kind (a "vm" agent can scan Docker too).
func (s *Store) ImageHosts(ctx context.Context) ([]ImageHostOption, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT DISTINCT h.id, h.name FROM container_images ci JOIN hosts h ON h.id = ci.host_id ORDER BY h.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ImageHostOption{}
	for rows.Next() {
		var h ImageHostOption
		if err := rows.Scan(&h.ID, &h.Name); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// ImageRegistries lists the registries of running images, for the filter.
func (s *Store) ImageRegistries(ctx context.Context) ([]string, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT DISTINCT registry FROM container_images WHERE registry <> '' ORDER BY registry`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var r string
		if err := rows.Scan(&r); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ImageTags lists the running tags of repository that can be checked.
func (s *Store) ImageTags(ctx context.Context, repository string) ([]string, error) {
	return s.strings(ctx, `SELECT DISTINCT ci.tag FROM container_images ci WHERE ci.repository = ? AND `+checkableImageSQL+` ORDER BY ci.tag`, repository)
}

// UncheckedImageRepositories lists the repositories running on host that
// have a tag never checked upstream.
func (s *Store) UncheckedImageRepositories(ctx context.Context, host string) ([]string, error) {
	return s.strings(ctx, `SELECT DISTINCT ci.repository FROM container_images ci JOIN hosts h ON h.id = ci.host_id
		WHERE h.name = ? AND `+checkableImageSQL+`
		  AND NOT EXISTS (SELECT 1 FROM image_upstream u WHERE u.repository = ci.repository AND u.tag = ci.tag)
		ORDER BY ci.repository`, host)
}

// DueImageRepositories lists the running repositories with a tag not
// checked since before (RFC 3339); before = "" lists them all.
func (s *Store) DueImageRepositories(ctx context.Context, before string) ([]string, error) {
	return s.strings(ctx, `SELECT DISTINCT ci.repository FROM container_images ci
		LEFT JOIN image_upstream u ON u.repository = ci.repository AND u.tag = ci.tag
		WHERE `+checkableImageSQL+` AND (? = '' OR u.checked_at IS NULL OR u.checked_at < ?)
		ORDER BY ci.repository`, before, before)
}

// SaveImageCheck records a registry check of repository:tag. Every digest
// the tag points at is kept with its first-seen time; a newer tag keeps its
// time while one stays available. A failed check updates only the outcome,
// so the last good result stays on the page; an OK check whose tag list
// failed keeps the last newer tags and says why in error.
func (s *Store) SaveImageCheck(ctx context.Context, repository, tag string, r registry.Result) error {
	ts := now()
	if r.Outcome != registry.OK {
		_, err := s.w.ExecContext(ctx, `
			INSERT INTO image_upstream(repository, tag, outcome, error, checked_at) VALUES (?,?,?,?,?)
			ON CONFLICT(repository, tag) DO UPDATE SET outcome=excluded.outcome, error=excluded.error, checked_at=excluded.checked_at`,
			repository, tag, string(r.Outcome), r.Error, ts)
		return err
	}
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO image_upstream_digests(repository, tag, digest, first_seen) VALUES (?,?,?,?)`,
		repository, tag, r.Digest, ts); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO image_upstream(repository, tag, digest, digest_since, newest_tag, newest_in_major, newest_since, outcome, error, checked_at, listed_at)
		VALUES (?1, ?2, ?3, ?4, ?5, ?6, CASE WHEN ?5 = '' THEN NULL ELSE ?4 END, 'ok', ?8, ?4, CASE WHEN ?7 THEN ?4 END)
		ON CONFLICT(repository, tag) DO UPDATE SET
		  digest_since = CASE WHEN image_upstream.digest = excluded.digest THEN image_upstream.digest_since ELSE excluded.digest_since END,
		  digest = excluded.digest,
		  newest_since = CASE WHEN NOT ?7 THEN image_upstream.newest_since
		                      WHEN excluded.newest_tag = '' THEN NULL
		                      ELSE COALESCE(image_upstream.newest_since, excluded.newest_since) END,
		  newest_tag = CASE WHEN ?7 THEN excluded.newest_tag ELSE image_upstream.newest_tag END,
		  newest_in_major = CASE WHEN ?7 THEN excluded.newest_in_major ELSE image_upstream.newest_in_major END,
		  listed_at = CASE WHEN ?7 THEN excluded.checked_at ELSE image_upstream.listed_at END,
		  outcome = 'ok', error = excluded.error, checked_at = excluded.checked_at`,
		repository, tag, r.Digest, ts, r.Newest, r.NewestInMajor, r.Listed, r.Error); err != nil {
		return err
	}
	return tx.Commit()
}

// PruneImageChecks forgets the checks of tags no container runs any more.
func (s *Store) PruneImageChecks(ctx context.Context) (int64, error) {
	const gone = ` WHERE NOT EXISTS (
		SELECT 1 FROM container_images ci WHERE ci.repository = %[1]s.repository AND ci.tag = %[1]s.tag AND ` + checkableImageSQL + `)`
	if _, err := s.w.ExecContext(ctx, `DELETE FROM image_upstream_digests`+fmt.Sprintf(gone, "image_upstream_digests")); err != nil {
		return 0, err
	}
	res, err := s.w.ExecContext(ctx, `DELETE FROM image_upstream`+fmt.Sprintf(gone, "image_upstream"))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// LastImageCheck is when a registry check last ran ("" = never).
func (s *Store) LastImageCheck(ctx context.Context) (string, error) {
	var t sql.NullString
	err := s.r.QueryRowContext(ctx, `SELECT MAX(checked_at) FROM image_upstream`).Scan(&t)
	return t.String, err
}

func (s *Store) strings(ctx context.Context, q string, args ...any) ([]string, error) {
	rows, err := s.r.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
