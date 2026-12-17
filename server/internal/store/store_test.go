package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coronas2k/labwarden/server/internal/eol"
	"github.com/coronas2k/labwarden/server/internal/grype"
)

func openTest(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func fixture(t *testing.T, name string) *grype.Report {
	t.Helper()
	f, err := os.Open("../grype/testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rep, err := grype.Parse(f)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func TestSeedEOLCycles(t *testing.T) {
	ctx, s := t.Context(), openTest(t)
	seed, err := eol.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SeedEOLCycles(ctx, seed); err != nil {
		t.Fatal(err)
	}
	no := false
	newer := eol.Cycle{Product: "debian", Cycle: "12", IsEOL: &no, Latest: "newer", FetchedAt: "2099-01-01T00:00:00Z"}
	if err := s.UpsertEOLCycles(ctx, []eol.Cycle{newer}); err != nil {
		t.Fatal(err)
	}
	if err := s.SeedEOLCycles(ctx, seed); err != nil {
		t.Fatal(err)
	}
	m, fetched, count, err := s.EOLCycleMap(ctx)
	if err != nil || count != len(seed) || fetched != newer.FetchedAt {
		t.Fatalf("cache: count=%d, fetched=%q, err=%v", count, fetched, err)
	}
	if c := m["debian|12"]; c.Latest != newer.Latest || c.IsEOL == nil || *c.IsEOL || c.EOLFrom != "" {
		t.Fatalf("seed replaced newer cache: %+v", c)
	}
	if c := m["alpine-linux|3.12"]; c.IsEOL == nil || !*c.IsEOL || c.EOLFrom != "2022-05-01" {
		t.Fatalf("missing embedded Alpine release: %+v", c)
	}
}

func TestEOLInventory(t *testing.T) {
	ctx, s := t.Context(), openTest(t)
	soon := time.Now().UTC().AddDate(0, 0, 30).Format(time.DateOnly)
	if err := s.SeedEOLCycles(ctx, []eol.Cycle{
		{Product: "alpine-linux", Cycle: "3.12", EOLFrom: "2022-05-01"},
		{Product: "debian", Cycle: "10", EOLFrom: "2024-06-30"},
		{Product: "ubuntu", Cycle: "22.04", EOLFrom: soon},
		{Product: "debian", Cycle: "12"},
	}); err != nil {
		t.Fatal(err)
	}
	ingest := func(host, kind, os, distro, version string) *IngestResult {
		t.Helper()
		res, err := s.IngestReport(ctx, IngestMeta{Host: host, Kind: kind, OS: os, Target: "app"},
			&grype.Report{Distro: grype.Distro{Name: distro, Version: version}})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	docker := ingest("docker", "docker", "Alpine Linux v3.12", "alpine", "3.12")
	central := ingest("central", "central", "Debian GNU/Linux 10", "ubuntu", "22.04")
	vm := ingest("old", "vm", "Debian GNU/Linux 10 (buster)", "", "")
	ingest("soon", "vm", "Ubuntu 22.04.1 LTS", "", "")
	unknown := ingest("ambiguous", "vm", "Debian GNU/Linux 12", "debian", "10")
	if _, err := s.w.ExecContext(ctx, `UPDATE targets SET retired_at=? WHERE id=?`, now(), unknown.TargetID); err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{docker.HostID, central.HostID, unknown.HostID} {
		if h, err := s.GetHost(ctx, id); err != nil || h.EOL != nil {
			t.Fatalf("unexpected host assessment: %+v, %v", h, err)
		}
	}
	if h, err := s.GetHost(ctx, vm.HostID); err != nil || h.EOL == nil || h.EOL.State != "eol" {
		t.Fatalf("VM host: %+v, %v", h, err)
	}
	targets, err := s.HostTargets(ctx, docker.HostID)
	if err != nil || len(targets) != 1 || targets[0].EOL == nil || targets[0].EOL.State != "eol" {
		t.Fatalf("Docker target: %+v, %v", targets, err)
	}
	// ListHosts eol filter includes hosts with matching host OS OR active targets.
	for _, tc := range []struct {
		filter string
		want   []string
	}{
		{"eol", []string{"docker", "old"}},
		{"approaching", []string{"central", "soon"}},
		{"any", []string{"central", "docker", "old", "soon"}},
	} {
		hosts, err := s.ListHosts(ctx, HostFilter{EOL: tc.filter}, Page{Page: 1, Size: 10, Sort: "name", Order: "asc"})
		if err != nil || hosts.Total != len(tc.want) || len(hosts.Items) != len(tc.want) {
			t.Fatalf("filter %+v: %+v, %v", tc, hosts, err)
		}
		for i, name := range tc.want {
			if hosts.Items[i].Name != name {
				t.Fatalf("filter %s[%d]: got %q, want %q", tc.filter, i, hosts.Items[i].Name, name)
			}
		}
	}
	dockerHosts, err := s.ListHosts(ctx, HostFilter{Q: "docker", EOL: "eol"}, Page{Page: 1, Size: 10})
	if err != nil || len(dockerHosts.Items) != 1 || dockerHosts.Items[0].EOL != nil || dockerHosts.Items[0].EOLTargets != 1 {
		t.Fatalf("docker EOL host row = %+v, %v", dockerHosts, err)
	}
	sum, err := s.Summary(ctx)
	if err != nil || sum.EOLHosts != 1 || sum.EOLTargets != 1 || sum.EOLApproachingHosts != 1 || sum.EOLApproachingTargets != 1 {
		t.Fatalf("summary: %+v, %v", sum, err)
	}
	digest, err := s.DigestSummary(ctx, 7)
	if err != nil || digest.EOLHosts != 1 || digest.EOLTargets != 1 {
		t.Fatalf("digest: %+v, %v", digest, err)
	}
}

func TestIngestAndQuery(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	img := fixture(t, "alpine312.json")
	dir := fixture(t, "app-dir.json")

	r1, err := s.IngestReport(ctx, IngestMeta{Host: "vm-1", Kind: "vm", Group: "lab", IntervalSec: 3600}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if r1.Findings == 0 || r1.New != 0 {
		t.Fatalf("first ingest: %+v", r1)
	}
	if _, err := s.IngestReport(ctx, IngestMeta{Host: "docker-1", Kind: "docker", Group: "lab"}, img); err != nil {
		t.Fatal(err)
	}
	// Re-ingesting the same report creates a new scan with no new/fixed findings.
	r2, err := s.IngestReport(ctx, IngestMeta{Host: "vm-1", Kind: "vm"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if r2.New != 0 || r2.Fixed != 0 || r2.TargetID != r1.TargetID {
		t.Fatalf("re-ingest: %+v", r2)
	}

	sum, err := s.Summary(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Hosts != 2 || sum.Targets != 2 || sum.Findings.Total != r1.Findings+len(mustFindings(img)) {
		t.Fatalf("summary: hosts=%d targets=%d findings=%d", sum.Hosts, sum.Targets, sum.Findings.Total)
	}
	if sum.Unique.Critical == 0 || len(sum.TopVulns) == 0 || len(sum.TopHosts) != 2 {
		t.Fatalf("summary content: %+v", sum.Unique)
	}

	vl, err := s.ListVulns(ctx, FindingFilter{Q: "lodash"}, Page{Size: 5, Sort: "cvss"})
	if err != nil {
		t.Fatal(err)
	}
	if vl.Total == 0 || len(vl.Items) > 5 {
		t.Fatalf("vuln search: total=%d items=%d", vl.Total, len(vl.Items))
	}
	// Unknown sort keys are ignored rather than interpolated.
	if _, err := s.ListVulns(ctx, FindingFilter{}, Page{Sort: "id; DROP TABLE hosts"}); err != nil {
		t.Fatal(err)
	}

	hosts, err := s.ListHosts(ctx, HostFilter{Group: "lab"}, Page{Sort: "critical"})
	if err != nil || hosts.Total != 2 {
		t.Fatalf("hosts: %v %+v", err, hosts)
	}
	if hosts.Items[0].Status != "ok" {
		t.Fatalf("fresh host status = %q", hosts.Items[0].Status)
	}

	// By host: one row per host, matching the Hosts page totals.
	vh, err := s.ListVulnHosts(ctx, FindingFilter{}, Page{Sort: "x; DROP TABLE hosts"})
	if err != nil || vh.Total != 2 || len(vh.Items) != 2 {
		t.Fatalf("vuln hosts: %v %+v", err, vh)
	}
	hostTotal := map[int64]int{}
	for _, h := range hosts.Items {
		hostTotal[h.ID] = h.Total
	}
	for _, h := range vh.Items {
		if h.Total != hostTotal[h.HostID] || h.Vulns == 0 || h.Vulns > h.Total {
			t.Fatalf("vuln host %s: total=%d vulns=%d, hosts page total=%d", h.HostName, h.Total, h.Vulns, hostTotal[h.HostID])
		}
	}
	crit, err := s.ListVulnHosts(ctx, FindingFilter{Severity: []string{"Critical"}}, Page{})
	if err != nil || len(crit.Items) == 0 {
		t.Fatalf("critical vuln hosts: %v %+v", err, crit)
	}
	for _, h := range crit.Items {
		if h.Total != h.Critical || h.High != 0 {
			t.Fatalf("severity filter not applied: %+v", h)
		}
	}

	// By location: drilling into a row's target and path returns exactly its findings.
	locs, err := s.ListVulnLocations(ctx, FindingFilter{}, Page{Size: 500, Sort: "total"})
	if err != nil || locs.Total == 0 {
		t.Fatalf("locations: %v %+v", err, locs)
	}
	sum0 := 0
	for _, l := range locs.Items {
		if l.TargetID == 0 || l.HostID == 0 {
			t.Fatalf("location without target/host: %+v", l)
		}
		sum0 += l.Total
	}
	if sum0 != sum.Findings.Total {
		t.Fatalf("location totals %d != findings %d", sum0, sum.Findings.Total)
	}
	var top LocationRow
	for _, l := range locs.Items {
		if l.Location != "" {
			top = l
			break
		}
	}
	if top.Location == "" {
		t.Fatal("no finding has a location")
	}
	drill, err := s.ListFindings(ctx, FindingFilter{TargetID: top.TargetID, Location: top.Location}, Page{Size: 500})
	if err != nil || drill.Total != top.Total {
		t.Fatalf("drill into %q: %v total=%d want %d", top.Location, err, drill.Total, top.Total)
	}
	for _, f := range drill.Items {
		if f.Location != top.Location {
			t.Fatalf("location filter returned %q", f.Location)
		}
	}

	// Ignoring a vuln removes it from active counts.
	before := sum.Findings.Total
	if err := s.SetTriage(ctx, "CVE-2022-37434", 0, "ignored", "test"); err != nil {
		t.Fatal(err)
	}
	sum2, _ := s.Summary(ctx)
	if sum2.Findings.Total >= before {
		t.Fatalf("ignore did not reduce active findings: %d -> %d", before, sum2.Findings.Total)
	}

	// Completing a run with a target list retires targets the agent no longer has.
	retired, err := s.CompleteRun(ctx, IngestMeta{Host: "docker-1"}, "ok", []string{"something-else"})
	if err != nil || retired != 1 {
		t.Fatalf("retire: %d %v", retired, err)
	}
	sum3, _ := s.Summary(ctx)
	if sum3.Targets != 1 {
		t.Fatalf("targets after retire = %d", sum3.Targets)
	}
	// nil = no list sent: nothing is retired.
	if retired, err := s.CompleteRun(ctx, IngestMeta{Host: "vm-1"}, "ok", nil); err != nil || retired != 0 {
		t.Fatalf("nil target list retired %d (%v)", retired, err)
	}
	// An empty list = the host has no targets left.
	if retired, err := s.CompleteRun(ctx, IngestMeta{Host: "vm-1"}, "ok", []string{}); err != nil || retired != 1 {
		t.Fatalf("empty target list retired %d (%v), want 1", retired, err)
	}

	trends, err := s.Trends(ctx, 30)
	if err != nil || len(trends) != 1 {
		t.Fatalf("trends: %v %v", trends, err)
	}
}

func mustFindings(rep *grype.Report) []grype.Finding {
	_, f := grype.Normalize(rep)
	return f
}

func TestTargetSBOMs(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	m := IngestMeta{Host: "vm-1", Kind: "vm", Target: "/", RunID: "r1"}
	res, err := s.IngestReport(ctx, m, fixture(t, "app-dir.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.TargetSBOM(ctx, res.TargetID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("no sbom yet: err = %v", err)
	}
	for _, sha := range []string{"aaa", "bbb"} { // the second upload replaces the first
		if err := s.SetTargetSBOM(ctx, res.TargetID, sha, 10, m); err != nil {
			t.Fatal(err)
		}
	}
	sha, got, err := s.TargetSBOM(ctx, res.TargetID)
	if err != nil || sha != "bbb" || got != m {
		t.Fatalf("TargetSBOM = %q %+v %v", sha, got, err)
	}
	if refs, _ := s.SBOMRefs(ctx); len(refs) != 1 || !refs["bbb"] {
		t.Fatalf("refs = %v", refs)
	}
	if ids, _ := s.LiveSBOMTargets(ctx); len(ids) != 1 || ids[0] != res.TargetID {
		t.Fatalf("live = %v", ids)
	}
	if _, err := s.CompleteRun(ctx, m, "ok", []string{}); err != nil { // retires the target
		t.Fatal(err)
	}
	if ids, _ := s.LiveSBOMTargets(ctx); len(ids) != 0 {
		t.Fatalf("retired target still live: %v", ids)
	}
}

func TestPackageIndexLifecycle(t *testing.T) {
	s := openTest(t)
	ctx := t.Context()
	m := IngestMeta{Host: "docker-1", Target: "app"}
	upload := func(sha string) int64 {
		t.Helper()
		res, err := s.IngestReport(ctx, m, &grype.Report{})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.SetTargetSBOM(ctx, res.TargetID, sha, 10, m); err != nil {
			t.Fatal(err)
		}
		return res.TargetID
	}
	check := func(want PackageIndexStats, rows int) {
		t.Helper()
		got, err := s.PackageIndexStatus(ctx)
		if err != nil || got != want {
			t.Fatalf("index status = %+v, %v; want %+v", got, err, want)
		}
		var n int
		if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM target_packages`).Scan(&n); err != nil || n != rows {
			t.Fatalf("stored packages = %d, %v; want %d", n, err, rows)
		}
	}
	id := upload("first")
	replace := func(sha string, want bool) {
		t.Helper()
		got, err := s.ReplaceTargetPackages(ctx, id, sha, []PackageEntry{{Name: sha, Type: "deb"}})
		if err != nil || got != want {
			t.Fatalf("replace %q = %v, %v; want %v", sha, got, err, want)
		}
	}
	upload("second")
	replace("first", false)
	if err := s.MarkTargetPackagesFailed(ctx, id, "first", "stale"); err != nil {
		t.Fatal(err)
	}
	check(PackageIndexStats{Pending: 1}, 0)
	replace("second", true)
	upload("second")
	check(PackageIndexStats{Indexed: 1}, 1)
	if n, err := s.CompleteRun(ctx, m, "ok", []string{}); err != nil || n != 1 {
		t.Fatalf("retirement: %d, %v", n, err)
	}
	replace("second", false)
	check(PackageIndexStats{}, 0)
	if pending, err := s.PendingPackageTargets(ctx, 25); err != nil || len(pending) != 0 {
		t.Fatalf("retired target queued: %v, %v", pending, err)
	}
	// B3: reactivation with identical content must not reuse an empty index.
	if got := upload("second"); got != id {
		t.Fatalf("reactivated target = %d, want %d", got, id)
	}
	check(PackageIndexStats{Pending: 1}, 0)
	pending, err := s.PendingPackageTargets(ctx, 25)
	if err != nil || len(pending) != 1 || pending[0].TargetID != id || pending[0].SHA256 != "second" {
		t.Fatalf("backfill = %v, %v", pending, err)
	}
	replace("second", true)
	check(PackageIndexStats{Indexed: 1}, 1)
	if ok, err := s.ReplaceTargetPackages(ctx, id+1, "second", nil); err != nil || ok {
		t.Fatalf("missing target: applied=%v, %v", ok, err)
	}
}

func TestPackageInventory(t *testing.T) {
	s := openTest(t)
	ctx := t.Context()
	a := grype.Artifact{Name: "lib", Version: "1", Type: "deb"}
	b := a
	b.Locations = []grype.Location{{Path: "/b"}}
	v := grype.Vulnerability{ID: "CVE-A", Severity: "High", KnownExploited: []grype.KEV{{}}, Fix: grype.Fix{State: "fixed"}}
	rep := &grype.Report{Matches: []grype.Match{
		{Artifact: a, Vulnerability: v},
		{Artifact: b, Vulnerability: v},
		{Artifact: a, Vulnerability: grype.Vulnerability{ID: "CVE-B", Severity: "Low"}},
		{Artifact: a, Vulnerability: grype.Vulnerability{ID: "CVE-C", Severity: "Medium"}},
	}}
	for _, host := range []string{"east", "west"} {
		m := IngestMeta{Host: host, Target: "app", Group: host}
		res, err := s.IngestReport(ctx, m, rep)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.SetTargetSBOM(ctx, res.TargetID, host, 10, m); err != nil {
			t.Fatal(err)
		}
		ok, err := s.ReplaceTargetPackages(ctx, res.TargetID, host, []PackageEntry{
			{Name: "lib", Version: "1", Type: "deb", Location: "/a", PURL: "pkg:deb/lib@1"},
			{Name: "lib", Version: "1", Type: "deb", Location: "/b"},
			{Name: "lib", Version: "2", Type: "deb"},
			{Name: "lib", Version: "1", Type: "rpm"},
		})
		if err != nil || !ok {
			t.Fatalf("replace = %v, %v", ok, err)
		}
	}
	for id, status := range map[string]string{"CVE-B": "acknowledged", "CVE-C": "ignored"} {
		if err := s.SetTriageRule(ctx, id, TriageScope{Scope: "global"}, status, "", ""); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.ListPackages(ctx, PackageFilter{}, Page{})
	if err != nil || got.Total != 3 || len(got.Items) != 3 {
		t.Fatalf("inventory = %+v, %v", got, err)
	}
	r := got.Items[0]
	want := Counts{High: 1, Low: 1, Total: 2, Fixable: 1}
	if r.Hosts != 2 || len(r.Targets) != 4 || r.Targets[1].Location != "/b" || r.PURL != "pkg:deb/lib@1" ||
		r.Counts != want || r.Vulns != 2 || r.KEV != 1 || got.Items[1].Vulns != 0 || got.Items[2].Vulns != 0 {
		t.Fatalf("unexpected package rows: %+v", got.Items)
	}
	f := PackageFilter{Name: "lib", Version: "1", Group: "west", Vulnerable: true}
	got, err = s.ListPackages(ctx, f, Page{Sort: "vulns", Order: "desc"})
	if err != nil || got.Total != 1 || len(got.Items) != 1 || got.Items[0].Hosts != 1 ||
		len(got.Items[0].Targets) != 2 || got.Items[0].Targets[0].HostName != "west" {
		t.Fatalf("filtered = %+v, %v", got, err)
	}
}

func TestPackageExactLookupPlan(t *testing.T) {
	s := openTest(t)
	q, args := (PackageFilter{Name: "lib", Version: "1"}).inventorySQL()
	rows, err := s.r.QueryContext(t.Context(), `EXPLAIN QUERY PLAN `+q+packageCountsSQL+`
		SELECT i.name, i.version, i.type, MAX(i.purl), c.vulns FROM inventory i
		LEFT JOIN counts c USING(name,version,type) GROUP BY i.name,i.version,i.type`, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	found := false
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		t.Log(detail)
		// The four-column membership probe in active is not the outer lookup.
		if strings.Contains(detail, "SEARCH tp") && strings.Contains(detail, "target_packages_name (name=? AND version=?)") {
			found = true
		}
	}
	if err := rows.Err(); err != nil || !found {
		t.Fatalf("exact lookup did not use the name/version index: %v", err)
	}
}

func TestRematchKeepsARetiredTargetRetired(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	m := IngestMeta{Host: "docker-1", Kind: "docker", Target: "img:1"}
	res, err := s.IngestReport(ctx, m, fixture(t, "alpine312.json"))
	if err != nil {
		t.Fatal(err)
	}
	if n, err := s.CompleteRun(ctx, m, "ok", []string{}); err != nil || n != 1 {
		t.Fatalf("retired %d (%v)", n, err)
	}
	// A re-match queued before the retirement runs after it.
	m.Rematch = true
	if _, err := s.IngestReport(ctx, m, fixture(t, "alpine312.json")); err != nil {
		t.Fatal(err)
	}
	if live, err := s.LiveSBOMTargets(ctx); err != nil {
		t.Fatal(err)
	} else if len(live) != 0 {
		t.Fatalf("live targets = %v", live)
	}
	var retired sql.NullString
	if err := s.r.QueryRowContext(ctx, `SELECT retired_at FROM targets WHERE id=?`, res.TargetID).Scan(&retired); err != nil || !retired.Valid {
		t.Fatalf("re-match un-retired the target (retired_at %v, %v)", retired, err)
	}
	// The agent seeing it again brings it back.
	m.Rematch = false
	if _, err := s.IngestReport(ctx, m, fixture(t, "alpine312.json")); err != nil {
		t.Fatal(err)
	}
	if err := s.r.QueryRowContext(ctx, `SELECT retired_at FROM targets WHERE id=?`, res.TargetID).Scan(&retired); err != nil || retired.Valid {
		t.Fatalf("agent ingest did not revive the target (retired_at %v, %v)", retired, err)
	}
}

func TestMigrateV7ToV10(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "v7.db")

	q := url.Values{}
	for _, p := range []string{"journal_mode(WAL)", "busy_timeout(10000)", "foreign_keys(1)", "synchronous(NORMAL)"} {
		q.Add("_pragma", p)
	}
	raw, err := sql.Open("sqlite", "file:"+dbPath+"?"+q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 7; i++ {
		if _, err := raw.Exec(migrations[i]); err != nil {
			t.Fatalf("apply v%d: %v", i+1, err)
		}
		if _, err := raw.Exec(`INSERT INTO schema_migrations(version) VALUES (?)`, i+1); err != nil {
			t.Fatal(err)
		}
	}

	ts := "2026-01-15T12:00:00Z"
	if _, err := raw.Exec(`INSERT INTO hosts(id, name, kind, grp, first_seen, last_seen) VALUES (1, 'vm-1', 'vm', 'lab', ?, ?)`, ts, ts); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO targets(id, host_id, name, type, latest_scan_id, first_seen, last_scanned) VALUES (10, 1, '/', 'filesystem', 100, ?, ?)`, ts, ts); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO targets(id, host_id, name, type, latest_scan_id, first_seen, last_scanned) VALUES (11, 1, 'nginx:1', 'image', NULL, ?, ?)`, ts, ts); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO scans(id, target_id, host_id, scanned_at, received_at) VALUES (100, 10, 1, ?, ?)`, ts, ts); err != nil {
		t.Fatal(err)
	}
	for _, vid := range []string{"CVE-GLOBAL", "CVE-HOST", "CVE-BOTH"} {
		if _, err := raw.Exec(`INSERT INTO vulns(id, severity, first_seen, updated_at) VALUES (?, 'High', ?, ?)`, vid, ts, ts); err != nil {
			t.Fatal(err)
		}
		if _, err := raw.Exec(`INSERT INTO findings(scan_id, vuln_id, severity, sev_rank, pkg_name, pkg_version, pkg_type, fix_state, first_seen)
			VALUES (100, ?, 'High', 4, 'pkg', '1.0', 'deb', 'fixed', ?)`, vid, ts); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := raw.Exec(`INSERT INTO container_images(host_id, container, ref, image_id, first_seen, last_seen)
		VALUES (1, 'web', 'nginx:1', 'sha256:abc', ?, ?), (1, 'web-alias', 'nginx:latest', 'sha256:abc', ?, ?)`, ts, ts, ts, ts); err != nil {
		t.Fatal(err)
	}
	type seedTriage struct {
		vulnID    string
		hostID    int64
		status    string
		note      string
		updatedAt string
	}
	seeds := []seedTriage{
		{"CVE-GLOBAL", 0, "ignored", "global note", "2026-01-01T00:00:00Z"},
		{"CVE-HOST", 1, "acknowledged", "host note", "2026-01-02T00:00:00Z"},
		{"CVE-BOTH", 0, "ignored", "global both", "2026-01-03T00:00:00Z"},
		{"CVE-BOTH", 1, "false_positive", "host both", "2026-01-04T00:00:00Z"},
	}
	for _, r := range seeds {
		if _, err := raw.Exec(`INSERT INTO triage(vuln_id, host_id, status, note, updated_at) VALUES (?,?,?,?,?)`,
			r.vulnID, r.hostID, r.status, r.note, r.updatedAt); err != nil {
			t.Fatal(err)
		}
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}

	s, err := Open(dbPath)
	if err != nil {
		t.Fatalf("migrate v7 -> v10: %v", err)
	}
	defer s.Close()

	var ver int
	if err := s.r.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&ver); err != nil || ver != len(migrations) {
		t.Fatalf("schema version = %d (err %v), want %d", ver, err, len(migrations))
	}
	var legacy int
	if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='triage'`).Scan(&legacy); err != nil || legacy != 0 {
		t.Fatalf("legacy triage table still present: count=%d err=%v", legacy, err)
	}

	var count int
	if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM triage_rules`).Scan(&count); err != nil || count != len(seeds) {
		t.Fatalf("triage_rules count = %d (err %v), want %d", count, err, len(seeds))
	}
	for _, r := range seeds {
		wantScope := "global"
		if r.hostID != 0 {
			wantScope = "host"
		}
		var scope, grp, status, note, createdAt, updatedAt string
		var targetID, hostID int64
		var expiresAt sql.NullString
		err := s.r.QueryRowContext(ctx, `SELECT scope, target_id, host_id, grp, status, note, expires_at, created_at, updated_at
			FROM triage_rules WHERE vuln_id=? AND host_id=?`, r.vulnID, r.hostID).Scan(
			&scope, &targetID, &hostID, &grp, &status, &note, &expiresAt, &createdAt, &updatedAt)
		if err != nil {
			t.Fatalf("migrated row (%s, %d): %v", r.vulnID, r.hostID, err)
		}
		if scope != wantScope || targetID != 0 || grp != "" || status != r.status || note != r.note ||
			expiresAt.Valid || createdAt != r.updatedAt || updatedAt != r.updatedAt {
			t.Fatalf("migrated row (%s, %d) mismatch: scope=%q target=%d grp=%q status=%q note=%q exp=%v created=%q updated=%q",
				r.vulnID, r.hostID, scope, targetID, grp, status, note, expiresAt, createdAt, updatedAt)
		}
	}

	// Verify effective statuses in current_findings, GetVuln, and SuppressedVulns.
	wantStatus := map[string]string{
		"CVE-GLOBAL": "ignored",
		"CVE-HOST":   "acknowledged",
		"CVE-BOTH":   "false_positive",
	}
	for vid, want := range wantStatus {
		var got string
		if err := s.r.QueryRowContext(ctx, `SELECT status FROM current_findings WHERE vuln_id=?`, vid).Scan(&got); err != nil || got != want {
			t.Fatalf("current_findings %s status = %q (err %v), want %q", vid, got, err, want)
		}
	}
	v, err := s.GetVuln(ctx, "CVE-GLOBAL")
	if err != nil || v.Status != "ignored" || v.Note != "global note" {
		t.Fatalf("GetVuln(CVE-GLOBAL) = %+v, %v", v, err)
	}
	sup, err := s.SuppressedVulns(ctx, 1)
	if err != nil || !sup["CVE-GLOBAL"] || sup["CVE-HOST"] || !sup["CVE-BOTH"] {
		t.Fatalf("SuppressedVulns(1) = %v, %v", sup, err)
	}

	// Verify migration 8 backfilled container_images.target_id (direct ref and same-image sibling) and migration 10 tables.
	for _, cname := range []string{"web", "web-alias"} {
		var tid sql.NullInt64
		if err := s.r.QueryRowContext(ctx, `SELECT target_id FROM container_images WHERE host_id=1 AND container=?`, cname).Scan(&tid); err != nil || !tid.Valid || tid.Int64 != 11 {
			t.Fatalf("container %s target_id = %v (err %v), want 11", cname, tid, err)
		}
	}
	if _, err := s.w.ExecContext(ctx, `INSERT INTO notify_pending(host_id, host, target_id, target, kind, vuln_id, severity, pkg_name, pkg_version, created_at)
		VALUES (1, 'vm-1', 10, '/', 'new', 'CVE-HOST', 'High', 'pkg', '1.0', ?)`, ts); err != nil {
		t.Fatalf("notify_pending insert: %v", err)
	}
	if _, err := s.w.ExecContext(ctx, `INSERT INTO notify_op_state(kind, subject, state, alerted_at) VALUES ('stale', 'vm-1', 'alerted', ?)`, ts); err != nil {
		t.Fatalf("notify_op_state insert: %v", err)
	}
}

func TestCurrentFindingsPrecedenceAndExpiry(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	dir := fixture(t, "app-dir.json")

	r1, err := s.IngestReport(ctx, IngestMeta{Host: "vm-1", Kind: "vm", Group: "prod", Target: "/"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	r1Opt, err := s.IngestReport(ctx, IngestMeta{Host: "vm-1", Kind: "vm", Group: "prod", Target: "/opt"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := s.IngestReport(ctx, IngestMeta{Host: "vm-2", Kind: "vm", Group: "prod", Target: "/"}, dir)
	if err != nil {
		t.Fatal(err)
	}

	fl, err := s.ListFindings(ctx, FindingFilter{TargetID: r1.TargetID}, Page{Size: 1})
	if err != nil || len(fl.Items) == 0 {
		t.Fatalf("list findings: %v %+v", err, fl)
	}
	vid := fl.Items[0].VulnID

	// Verify current_findings uses the triage_rules_scope index for all four scopes.
	planRows, err := s.r.QueryContext(ctx, `EXPLAIN QUERY PLAN SELECT status FROM current_findings WHERE target_id=? AND vuln_id=?`, r1.TargetID, vid)
	if err != nil {
		t.Fatal(err)
	}
	var planLines []string
	for planRows.Next() {
		var id, parent, notused int
		var detail string
		if err := planRows.Scan(&id, &parent, &notused, &detail); err != nil {
			planRows.Close()
			t.Fatal(err)
		}
		planLines = append(planLines, detail)
	}
	planRows.Close()
	if hits := strings.Count(strings.Join(planLines, "\n"), "triage_rules_scope"); hits != 4 {
		t.Fatalf("expected 4 triage_rules_scope index lookups, got %d:\n%s", hits, strings.Join(planLines, "\n"))
	}

	statusFor := func(targetID int64) string {
		t.Helper()
		var st string
		if err := s.r.QueryRowContext(ctx, `SELECT status FROM current_findings WHERE target_id=? AND vuln_id=? LIMIT 1`, targetID, vid).Scan(&st); err != nil {
			t.Fatalf("statusFor(%d): %v", targetID, err)
		}
		return st
	}
	upsertRule := func(scope string, targetID, hostID int64, grp, status string, expiresAt *string) {
		t.Helper()
		ts := now()
		var exp sql.NullString
		if expiresAt != nil {
			exp = sql.NullString{String: *expiresAt, Valid: true}
		}
		_, err := s.w.ExecContext(ctx, `INSERT INTO triage_rules(vuln_id, scope, target_id, host_id, grp, status, note, expires_at, created_at, updated_at)
			VALUES (?,?,?,?,?,?,'',?,?,?)
			ON CONFLICT(vuln_id, scope, target_id, host_id, grp) DO UPDATE SET
				status=excluded.status, expires_at=excluded.expires_at, updated_at=excluded.updated_at`,
			vid, scope, targetID, hostID, grp, status, exp, ts, ts)
		if err != nil {
			t.Fatalf("upsertRule(%s): %v", scope, err)
		}
	}

	if got := statusFor(r1.TargetID); got != "open" {
		t.Fatalf("default status = %q, want open", got)
	}

	// Global applies everywhere.
	upsertRule("global", 0, 0, "", "ignored", nil)
	if statusFor(r1.TargetID) != "ignored" || statusFor(r1Opt.TargetID) != "ignored" || statusFor(r2.TargetID) != "ignored" {
		t.Fatalf("global rule not applied: r1=%q r1Opt=%q r2=%q", statusFor(r1.TargetID), statusFor(r1Opt.TargetID), statusFor(r2.TargetID))
	}

	// Group overrides global.
	upsertRule("group", 0, 0, "prod", "acknowledged", nil)
	if statusFor(r1.TargetID) != "acknowledged" || statusFor(r2.TargetID) != "acknowledged" {
		t.Fatalf("group did not override global: r1=%q r2=%q", statusFor(r1.TargetID), statusFor(r2.TargetID))
	}
	if sup, err := s.SuppressedVulns(ctx, r2.HostID); err != nil || sup[vid] {
		t.Fatalf("SuppressedVulns group override failed: %v %v", sup, err)
	}

	// Host overrides group for vm-1 only.
	upsertRule("host", 0, r1.HostID, "", "false_positive", nil)
	if statusFor(r1.TargetID) != "false_positive" || statusFor(r1Opt.TargetID) != "false_positive" || statusFor(r2.TargetID) != "acknowledged" {
		t.Fatalf("host override mismatch: r1=%q r1Opt=%q r2=%q", statusFor(r1.TargetID), statusFor(r1Opt.TargetID), statusFor(r2.TargetID))
	}
	if sup, err := s.SuppressedVulns(ctx, r1.HostID); err != nil || !sup[vid] {
		t.Fatalf("SuppressedVulns host override failed: %v %v", sup, err)
	}

	// Target overrides host for r1 only.
	future := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	past := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)

	upsertRule("target", r1.TargetID, 0, "", "open", &future)
	if statusFor(r1.TargetID) != "open" || statusFor(r1Opt.TargetID) != "false_positive" {
		t.Fatalf("future target rule mismatch: r1=%q r1Opt=%q", statusFor(r1.TargetID), statusFor(r1Opt.TargetID))
	}

	// Past expiry on target falls back to host.
	upsertRule("target", r1.TargetID, 0, "", "open", &past)
	if got := statusFor(r1.TargetID); got != "false_positive" {
		t.Fatalf("expired target status = %q, want false_positive", got)
	}

	// Expiring host, group, and global reopens the finding and clears global views.
	upsertRule("host", 0, r1.HostID, "", "false_positive", &past)
	upsertRule("group", 0, 0, "prod", "acknowledged", &past)
	upsertRule("global", 0, 0, "", "ignored", &past)
	if got := statusFor(r1.TargetID); got != "open" {
		t.Fatalf("all expired status = %q, want open", got)
	}
	if vd, err := s.GetVuln(ctx, vid); err != nil || vd.Status != "open" {
		t.Fatalf("GetVuln with expired global = %+v, %v", vd, err)
	}
	if vl, err := s.ListVulns(ctx, FindingFilter{VulnID: vid}, Page{}); err != nil || len(vl.Items) != 1 || vl.Items[0].Status != "open" {
		t.Fatalf("ListVulns with expired global = %+v, %v", vl, err)
	}
	if sup, err := s.SuppressedVulns(ctx, r1.HostID); err != nil || sup[vid] {
		t.Fatalf("SuppressedVulns with expired rules = %v, %v", sup, err)
	}

	// Future global rule applies in GetVuln, ListVulns, and SuppressedVulns.
	upsertRule("global", 0, 0, "", "ignored", &future)
	if vd, err := s.GetVuln(ctx, vid); err != nil || vd.Status != "ignored" {
		t.Fatalf("GetVuln with future global = %+v, %v", vd, err)
	}
	if vl, err := s.ListVulns(ctx, FindingFilter{VulnID: vid, Status: "all"}, Page{}); err != nil || len(vl.Items) != 1 || vl.Items[0].Status != "ignored" {
		t.Fatalf("ListVulns with future global = %+v, %v", vl, err)
	}
	if sup, err := s.SuppressedVulns(ctx, r1.HostID); err != nil || !sup[vid] {
		t.Fatalf("SuppressedVulns with future global = %v, %v", sup, err)
	}

	// DeleteHost cleans up host and target triage rules without removing global or group rules.
	if err := s.DeleteHost(ctx, r1.HostID); err != nil {
		t.Fatal(err)
	}
	var hostOrTargetLeft, globalOrGroupLeft int
	if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM triage_rules WHERE host_id=? OR target_id IN (?, ?)`,
		r1.HostID, r1.TargetID, r1Opt.TargetID).Scan(&hostOrTargetLeft); err != nil || hostOrTargetLeft != 0 {
		t.Fatalf("DeleteHost left %d host/target rules (err %v)", hostOrTargetLeft, err)
	}
	if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM triage_rules WHERE scope IN ('global', 'group')`).Scan(&globalOrGroupLeft); err != nil || globalOrGroupLeft != 2 {
		t.Fatalf("DeleteHost altered global/group rules: count=%d err=%v", globalOrGroupLeft, err)
	}
}

// findingKeys returns the diff identity (vuln_id|pkg_name|pkg_type|location)
// of every finding of a scan.
func findingKeys(t *testing.T, s *Store, scanID int64) map[string]bool {
	t.Helper()
	rows, err := s.r.QueryContext(context.Background(),
		`SELECT vuln_id, pkg_name, pkg_type, location FROM findings WHERE scan_id=?`, scanID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var v, n, ty, l string
		if err := rows.Scan(&v, &n, &ty, &l); err != nil {
			t.Fatal(err)
		}
		out[v+"|"+n+"|"+ty+"|"+l] = true
	}
	return out
}

func diffKeys(fs []DiffFinding) map[string]bool {
	out := map[string]bool{}
	for _, f := range fs {
		out[f.VulnID+"|"+f.PkgName+"|"+f.PkgType+"|"+f.Location] = true
	}
	return out
}

func wantKeys(in, notIn map[string]bool) map[string]bool {
	out := map[string]bool{}
	for k := range in {
		if !notIn[k] {
			out[k] = true
		}
	}
	return out
}

func TestScanDiff(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	dir := fixture(t, "app-dir.json")
	img := fixture(t, "alpine312.json")
	m := IngestMeta{Host: "vm-1", Kind: "vm", Target: "/"}

	r1, err := s.IngestReport(ctx, m, dir)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := s.IngestReport(ctx, m, img)
	if err != nil {
		t.Fatal(err)
	}
	r3, err := s.IngestReport(ctx, m, dir)
	if err != nil {
		t.Fatal(err)
	}

	// First scan of a target has nothing to compare with.
	d1, err := s.ScanDiff(ctx, r1.ScanID)
	if err != nil {
		t.Fatal(err)
	}
	if d1.Available || d1.Reason != "First scan of this target" || d1.Added == nil || d1.Resolved == nil {
		t.Fatalf("first scan diff: %+v", d1)
	}
	if d1.Scan.ID != r1.ScanID || d1.Scan.RunID != "" {
		t.Fatalf("diff scan row: %+v", d1.Scan)
	}

	// Scan 2's findings were pruned when scan 3 landed (2-scan retention).
	d2, err := s.ScanDiff(ctx, r2.ScanID)
	if err != nil {
		t.Fatal(err)
	}
	if d2.Available || d2.PreviousScanID != r1.ScanID || !strings.HasPrefix(d2.Reason, "Findings for earlier scans") {
		t.Fatalf("pruned scan diff: %+v", d2)
	}

	// The latest scan diffs against scan 2.
	d3, err := s.ScanDiff(ctx, r3.ScanID)
	if err != nil {
		t.Fatal(err)
	}
	if !d3.Available || d3.Reason != "" || d3.PreviousScanID != r2.ScanID {
		t.Fatalf("latest diff: %+v", d3)
	}
	keys3, keys2 := findingKeys(t, s, r3.ScanID), findingKeys(t, s, r2.ScanID)
	wantAdded, wantResolved := wantKeys(keys3, keys2), wantKeys(keys2, keys3)
	if len(d3.Added) != len(wantAdded) || len(d3.Added) != r3.New {
		t.Fatalf("added %d, want %d (new_count %d)", len(d3.Added), len(wantAdded), r3.New)
	}
	if len(d3.Resolved) != len(wantResolved) || len(d3.Resolved) != r3.Fixed {
		t.Fatalf("resolved %d, want %d (fixed_count %d)", len(d3.Resolved), len(wantResolved), r3.Fixed)
	}
	for name, got := range map[string]map[string]bool{"added": diffKeys(d3.Added), "resolved": diffKeys(d3.Resolved)} {
		want := wantAdded
		if name == "resolved" {
			want = wantResolved
		}
		for k := range got {
			if !want[k] {
				t.Fatalf("%s has unexpected finding %s", name, k)
			}
		}
	}
	for _, f := range append(append([]DiffFinding{}, d3.Added...), d3.Resolved...) {
		if f.VulnID == "" || f.Severity == "" || f.PkgName == "" || f.FirstSeen == "" {
			t.Fatalf("diff finding missing fields: %+v", f)
		}
	}

	if _, err := s.ScanDiff(ctx, 99999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown scan: err = %v", err)
	}
}

func TestSetTriageRuleScopes(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	dir := fixture(t, "app-dir.json")

	r1, err := s.IngestReport(ctx, IngestMeta{Host: "vm-1", Kind: "vm", Group: "prod", Target: "/"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	r1Opt, err := s.IngestReport(ctx, IngestMeta{Host: "vm-1", Kind: "vm", Group: "prod", Target: "/opt"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := s.IngestReport(ctx, IngestMeta{Host: "vm-2", Kind: "vm", Group: "prod", Target: "/"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	r3, err := s.IngestReport(ctx, IngestMeta{Host: "vm-3", Kind: "vm", Group: "dev", Target: "/"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	fl, err := s.ListFindings(ctx, FindingFilter{TargetID: r1.TargetID}, Page{Size: 1})
	if err != nil || len(fl.Items) == 0 {
		t.Fatalf("findings: %v %+v", err, fl)
	}
	vid := fl.Items[0].VulnID
	statusFor := func(targetID int64) string {
		t.Helper()
		var st string
		if err := s.r.QueryRowContext(ctx, `SELECT status FROM current_findings WHERE target_id=? AND vuln_id=? LIMIT 1`, targetID, vid).Scan(&st); err != nil {
			t.Fatalf("statusFor(%d): %v", targetID, err)
		}
		return st
	}

	// Global ignore suppresses everywhere.
	if err := s.SetTriageRule(ctx, vid, TriageScope{}, "ignored", "fp scanner", ""); err != nil {
		t.Fatal(err)
	}
	for _, target := range []int64{r1.TargetID, r1Opt.TargetID, r2.TargetID, r3.TargetID} {
		if got := statusFor(target); got != "ignored" {
			t.Fatalf("global ignore: target %d = %q", target, got)
		}
	}
	sup, err := s.SuppressedVulnsForTarget(ctx, r1.HostID, r1.TargetID)
	if err != nil || !sup[vid] {
		t.Fatalf("SuppressedVulnsForTarget global = %v, %v", sup, err)
	}

	// Reopening on one host keeps an explicit "open" override (broader
	// non-open rule exists), and the host's findings go back to open.
	if err := s.SetTriageRule(ctx, vid, TriageScope{HostID: r1.HostID}, "open", "", ""); err != nil {
		t.Fatal(err)
	}
	if statusFor(r1.TargetID) != "open" || statusFor(r1Opt.TargetID) != "open" {
		t.Fatalf("host open override not applied: r1=%q opt=%q", statusFor(r1.TargetID), statusFor(r1Opt.TargetID))
	}
	if statusFor(r2.TargetID) != "ignored" || statusFor(r3.TargetID) != "ignored" {
		t.Fatalf("host open leaked to other hosts: vm2=%q vm3=%q", statusFor(r2.TargetID), statusFor(r3.TargetID))
	}
	if sup, err := s.SuppressedVulnsForTarget(ctx, r1.HostID, r1.TargetID); err != nil || sup[vid] {
		t.Fatalf("host open override still suppressed: %v %v", sup, err)
	}
	var openOverrides int
	if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM triage_rules WHERE vuln_id=? AND scope='host' AND host_id=? AND status='open'`,
		vid, r1.HostID).Scan(&openOverrides); err != nil || openOverrides != 1 {
		t.Fatalf("expected explicit host open override, count=%d err=%v", openOverrides, err)
	}

	// Target scope is narrower still: suppress only r1's "/" target.
	if err := s.SetTriageRule(ctx, vid, TriageScope{TargetID: r1.TargetID}, "false_positive", "", ""); err != nil {
		t.Fatal(err)
	}
	if statusFor(r1.TargetID) != "false_positive" || statusFor(r1Opt.TargetID) != "open" {
		t.Fatalf("target rule mismatch: r1=%q opt=%q", statusFor(r1.TargetID), statusFor(r1Opt.TargetID))
	}
	if sup, err := s.SuppressedVulnsForTarget(ctx, r1.HostID, r1.TargetID); err != nil || !sup[vid] {
		t.Fatalf("target fp not suppressed: %v %v", sup, err)
	}
	if sup, err := s.SuppressedVulnsForTarget(ctx, r1.HostID, r1Opt.TargetID); err != nil || sup[vid] {
		t.Fatalf("target fp leaked to sibling target: %v %v", sup, err)
	}

	// Group scope on prod overrides global for prod hosts only.
	if err := s.SetTriageRule(ctx, vid, TriageScope{Group: "prod"}, "acknowledged", "", ""); err != nil {
		t.Fatal(err)
	}
	if statusFor(r2.TargetID) != "acknowledged" || statusFor(r3.TargetID) != "ignored" {
		t.Fatalf("group rule mismatch: vm2=%q vm3=%q", statusFor(r2.TargetID), statusFor(r3.TargetID))
	}

	// A narrower "open" with no broader non-open rule deletes the row:
	// clear all rules, then reopen the host — no row may remain.
	if err := s.SetTriageRule(ctx, vid, TriageScope{}, "open", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := s.SetTriageRule(ctx, vid, TriageScope{Group: "prod"}, "open", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := s.SetTriageRule(ctx, vid, TriageScope{TargetID: r1.TargetID}, "open", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := s.SetTriageRule(ctx, vid, TriageScope{HostID: r1.HostID}, "open", "", ""); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM triage_rules WHERE vuln_id=?`, vid).Scan(&left); err != nil || left != 0 {
		t.Fatalf("reopening with no broader rule left %d rows (err %v)", left, err)
	}
	if statusFor(r1.TargetID) != "open" || statusFor(r2.TargetID) != "open" {
		t.Fatalf("cleared rules: r1=%q r2=%q", statusFor(r1.TargetID), statusFor(r2.TargetID))
	}
}

func TestSetTriageRuleValidation(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	res, err := s.IngestReport(ctx, IngestMeta{Host: "vm-1", Kind: "vm", Group: "lab", Target: "/"}, fixture(t, "app-dir.json"))
	if err != nil {
		t.Fatal(err)
	}
	past := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)
	future := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	for name, tc := range map[string]struct {
		sc      TriageScope
		status  string
		expires string
	}{
		"bad status":       {TriageScope{}, "bogus", ""},
		"bad scope":        {TriageScope{Scope: "planet"}, "ignored", ""},
		"missing host":     {TriageScope{HostID: 9999}, "ignored", ""},
		"missing target":   {TriageScope{TargetID: 9999}, "ignored", ""},
		"missing group":    {TriageScope{Group: "nope"}, "ignored", ""},
		"host id zero":     {TriageScope{Scope: "host"}, "ignored", ""},
		"target id zero":   {TriageScope{Scope: "target"}, "ignored", ""},
		"empty group":      {TriageScope{Scope: "group"}, "ignored", ""},
		"past expiry":      {TriageScope{}, "ignored", past},
		"malformed expiry": {TriageScope{}, "ignored", "next week"},
		"valid host":       {TriageScope{HostID: res.HostID}, "acknowledged", ""},
		"valid target":     {TriageScope{TargetID: res.TargetID}, "acknowledged", future},
		"valid group":      {TriageScope{Group: "lab"}, "acknowledged", ""},
		"valid global exp": {TriageScope{}, "acknowledged", future},
	} {
		err := s.SetTriageRule(ctx, "CVE-X", tc.sc, tc.status, "", tc.expires)
		wantErr := !strings.HasPrefix(name, "valid")
		if wantErr && !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
		if !wantErr && err != nil {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestExpiredTriageRuleReopens(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	res, err := s.IngestReport(ctx, IngestMeta{Host: "vm-1", Kind: "vm", Target: "/"}, fixture(t, "app-dir.json"))
	if err != nil {
		t.Fatal(err)
	}
	fl, err := s.ListFindings(ctx, FindingFilter{TargetID: res.TargetID}, Page{Size: 1})
	if err != nil || len(fl.Items) == 0 {
		t.Fatal("no findings")
	}
	vid := fl.Items[0].VulnID

	future := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	if err := s.SetTriageRule(ctx, vid, TriageScope{}, "ignored", "temporary", future); err != nil {
		t.Fatal(err)
	}
	vd, err := s.GetVuln(ctx, vid)
	if err != nil || vd.Status != "ignored" || vd.ExpiresAt == "" {
		t.Fatalf("GetVuln before expiry: %+v %v", vd, err)
	}
	if sup, _ := s.SuppressedVulnsForTarget(ctx, res.HostID, res.TargetID); !sup[vid] {
		t.Fatal("vuln not suppressed before expiry")
	}

	// Push the rule into the past: it must stop applying everywhere.
	if _, err := s.w.ExecContext(ctx, `UPDATE triage_rules SET expires_at=strftime('%Y-%m-%dT%H:%M:%SZ','now','-1 hour') WHERE vuln_id=?`, vid); err != nil {
		t.Fatal(err)
	}
	var status string
	if err := s.r.QueryRowContext(ctx, `SELECT status FROM current_findings WHERE vuln_id=?`, vid).Scan(&status); err != nil || status != "open" {
		t.Fatalf("expired rule: current_findings status %q (err %v)", status, err)
	}
	vd, err = s.GetVuln(ctx, vid)
	if err != nil || vd.Status != "open" || vd.ExpiresAt != "" {
		t.Fatalf("expired rule: GetVuln %+v (err %v)", vd, err)
	}
	if sup, _ := s.SuppressedVulnsForTarget(ctx, res.HostID, res.TargetID); sup[vid] {
		t.Fatal("expired rule still suppresses")
	}
	if err := s.RefreshDaily(ctx); err != nil {
		t.Fatal(err)
	}
	if tr, err := s.Trends(ctx, 30); err != nil || len(tr) != 1 {
		t.Fatalf("trends after expiry: %v %v", tr, err)
	}

	// ListTriageRules still shows the rule, flagged expired.
	rules, err := s.ListTriageRules(ctx, TriageFilter{Expired: "true"}, Page{})
	if err != nil || rules.Total != 1 || !rules.Items[0].Expired {
		t.Fatalf("expired filter: %+v %v", rules, err)
	}
	rules, err = s.ListTriageRules(ctx, TriageFilter{Expired: "false"}, Page{})
	if err != nil || rules.Total != 0 {
		t.Fatalf("expired=false: total %d", rules.Total)
	}
	rules, err = s.ListTriageRules(ctx, TriageFilter{Expired: "soon"}, Page{})
	if err != nil || rules.Total != 0 {
		t.Fatalf("expired=soon excludes lapsed rules: total %d", rules.Total)
	}

	// Expiring soon: an active rule inside the 7-day window shows up.
	soon := time.Now().UTC().Add(3 * 24 * time.Hour).Format(time.RFC3339)
	if err := s.SetTriageRule(ctx, vid, TriageScope{Group: "default"}, "acknowledged", "", soon); err != nil {
		t.Fatal(err)
	}
	rules, err = s.ListTriageRules(ctx, TriageFilter{Expired: "soon"}, Page{})
	if err != nil || rules.Total != 1 || rules.Items[0].Expired || rules.Items[0].Scope != "group" {
		t.Fatalf("expired=soon: %+v %v", rules, err)
	}
}

func TestBulkSetTriage(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	res, err := s.IngestReport(ctx, IngestMeta{Host: "vm-1", Kind: "vm", Target: "/"}, fixture(t, "app-dir.json"))
	if err != nil {
		t.Fatal(err)
	}
	fl, err := s.ListFindings(ctx, FindingFilter{TargetID: res.TargetID}, Page{Size: 3})
	if err != nil || len(fl.Items) < 2 {
		t.Fatalf("need 2+ findings: %+v", fl)
	}
	v1, v2 := fl.Items[0].VulnID, fl.Items[1].VulnID
	if v1 == v2 {
		v2 = fl.Items[2].VulnID
	}

	// Dedup: v1 twice counts once; the missing vuln is skipped.
	applied, skipped, err := s.BulkSetTriage(ctx, []string{v1, v1, v2, "CVE-NOT-HERE"}, TriageScope{}, "ignored", "bulk", "")
	if err != nil || applied != 2 || len(skipped) != 1 || skipped[0] != "CVE-NOT-HERE" {
		t.Fatalf("bulk: applied=%d skipped=%v err=%v", applied, skipped, err)
	}
	sup, _ := s.SuppressedVulnsForTarget(ctx, res.HostID, res.TargetID)
	if !sup[v1] || !sup[v2] {
		t.Fatalf("bulk ignore not applied: %v", sup)
	}

	if _, _, err := s.BulkSetTriage(ctx, nil, TriageScope{}, "ignored", "", ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty list: %v", err)
	}
	tooMany := make([]string, 201)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("CVE-%d", i)
	}
	if _, _, err := s.BulkSetTriage(ctx, tooMany, TriageScope{}, "ignored", "", ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("201 ids: %v", err)
	}
	past := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)
	for name, tc := range map[string]struct {
		sc      TriageScope
		expires string
	}{
		"bad host":   {TriageScope{HostID: 4242}, ""},
		"bad target": {TriageScope{TargetID: 4242}, ""},
		"bad group":  {TriageScope{Group: "ghost"}, ""},
		"past exp":   {TriageScope{}, past},
	} {
		if _, _, err := s.BulkSetTriage(ctx, []string{v1}, tc.sc, "ignored", "", tc.expires); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
	// A skipped vuln must not block the rest, and nothing is half-written.
	applied, skipped, err = s.BulkSetTriage(ctx, []string{"CVE-GONE", v1}, TriageScope{HostID: res.HostID}, "acknowledged", "", "")
	if err != nil || applied != 1 || len(skipped) != 1 {
		t.Fatalf("partial bulk: applied=%d skipped=%v err=%v", applied, skipped, err)
	}
	rules, err := s.VulnTriageRules(ctx, v1)
	if err != nil || len(rules) != 2 {
		t.Fatalf("VulnTriageRules: %+v %v", rules, err)
	}
	if rules[0].Scope != "global" || rules[1].Scope != "host" {
		t.Fatalf("rule order: %+v", rules)
	}
}

func TestListAndDeleteTriageRules(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	res, err := s.IngestReport(ctx, IngestMeta{Host: "vm-1", Kind: "vm", Group: "lab", Target: "/"}, fixture(t, "app-dir.json"))
	if err != nil {
		t.Fatal(err)
	}
	fl, err := s.ListFindings(ctx, FindingFilter{TargetID: res.TargetID}, Page{Size: 2})
	if err != nil || len(fl.Items) == 0 {
		t.Fatal("no findings")
	}
	vid := fl.Items[0].VulnID

	if err := s.SetTriageRule(ctx, vid, TriageScope{}, "ignored", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := s.SetTriageRule(ctx, vid, TriageScope{HostID: res.HostID}, "acknowledged", "note", ""); err != nil {
		t.Fatal(err)
	}
	if err := s.SetTriageRule(ctx, vid, TriageScope{TargetID: res.TargetID}, "open", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := s.SetTriageRule(ctx, vid, TriageScope{Group: "lab"}, "false_positive", "", ""); err != nil {
		t.Fatal(err)
	}

	all, err := s.ListTriageRules(ctx, TriageFilter{}, Page{Sort: "scope", Order: "asc"})
	if err != nil || all.Total != 4 {
		t.Fatalf("all rules: %v %+v", err, all)
	}
	labels := map[string]string{}
	for _, r := range all.Items {
		labels[r.Scope] = r.ScopeLabel
		if r.VulnID != vid || r.Severity == "" || r.CreatedAt == "" || r.UpdatedAt == "" {
			t.Fatalf("rule fields: %+v", r)
		}
	}
	if labels["global"] != "All hosts" || labels["group"] != "Group: lab" ||
		labels["host"] != "vm-1" || !strings.HasPrefix(labels["target"], "/ (") {
		t.Fatalf("scope labels: %v", labels)
	}
	for name, tc := range map[string]struct {
		f    TriageFilter
		want int
	}{
		"scope=host":   {TriageFilter{Scope: "host"}, 1},
		"scope=bogus":  {TriageFilter{Scope: "bogus"}, 0},
		"status=open":  {TriageFilter{Status: "open"}, 1},
		"status=all":   {TriageFilter{Status: "all"}, 4},
		"group":        {TriageFilter{Group: "lab"}, 1},
		"host_id":      {TriageFilter{HostID: res.HostID}, 1},
		"vuln+status":  {TriageFilter{VulnID: vid, Status: "ignored"}, 1},
		"q":            {TriageFilter{Q: vid}, 4},
		"q miss":       {TriageFilter{Q: "CVE-XXXX-0000"}, 0},
		"expired=true": {TriageFilter{Expired: "true"}, 0},
	} {
		got, err := s.ListTriageRules(ctx, tc.f, Page{Sort: "id; DROP TABLE triage_rules"})
		if err != nil || got.Total != tc.want {
			t.Errorf("%s: total %d, want %d (err %v)", name, got.Total, tc.want, err)
		}
	}

	// Delete by id; a second delete is ErrNotFound.
	if err := s.DeleteTriageRule(ctx, all.Items[0].ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteTriageRule(ctx, all.Items[0].ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete: %v, want ErrNotFound", err)
	}
	rest, _ := s.ListTriageRules(ctx, TriageFilter{}, Page{})
	if rest.Total != 3 {
		t.Fatalf("after delete: total %d", rest.Total)
	}
}

func TestPruneExpiredTriage(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	if _, err := s.IngestReport(ctx, IngestMeta{Host: "vm-1", Kind: "vm", Target: "/"}, fixture(t, "app-dir.json")); err != nil {
		t.Fatal(err)
	}
	fl, _ := s.ListFindings(ctx, FindingFilter{}, Page{Size: 2})
	v1, v2 := fl.Items[0].VulnID, fl.Items[1].VulnID
	future := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	for _, vid := range []string{v1, v2} {
		if err := s.SetTriageRule(ctx, vid, TriageScope{}, "ignored", "", future); err != nil {
			t.Fatal(err)
		}
	}
	// v1 expired 40 days ago (older than the 30-day prune), v2 is active.
	if _, err := s.w.ExecContext(ctx, `UPDATE triage_rules SET expires_at=strftime('%Y-%m-%dT%H:%M:%SZ','now','-40 days') WHERE vuln_id=?`, v1); err != nil {
		t.Fatal(err)
	}
	n, err := s.PruneExpiredTriage(ctx, 30)
	if err != nil || n != 1 {
		t.Fatalf("prune = %d, want 1 (err %v)", n, err)
	}
	var left int
	if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM triage_rules`).Scan(&left); err != nil || left != 1 {
		t.Fatalf("rules left = %d, want 1", left)
	}
	// Active rules are never pruned; a rule that expired yesterday stays.
	if n, err := s.PruneExpiredTriage(ctx, 30); err != nil || n != 0 {
		t.Fatalf("second prune = %d, want 0", n)
	}
}

func TestFindingFilterNewDaysAndPkgName(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	m := IngestMeta{Host: "vm-1", Kind: "vm", Target: "/"}
	if _, err := s.IngestReport(ctx, m, fixture(t, "app-dir.json")); err != nil {
		t.Fatal(err)
	}

	all, err := s.ListFindings(ctx, FindingFilter{}, Page{Size: 500})
	if err != nil || all.Total == 0 {
		t.Fatalf("findings: %v %+v", err, all)
	}
	pkg := all.Items[0].PkgName

	// pkg_name is an exact match.
	byPkg, err := s.ListFindings(ctx, FindingFilter{PkgName: pkg}, Page{Size: 500})
	if err != nil || byPkg.Total == 0 || byPkg.Total > all.Total {
		t.Fatalf("pkg_name filter: %v total=%d", err, byPkg.Total)
	}
	for _, f := range byPkg.Items {
		if f.PkgName != pkg {
			t.Fatalf("pkg_name filter returned %q", f.PkgName)
		}
	}
	vl, err := s.ListVulns(ctx, FindingFilter{PkgName: pkg}, Page{Size: 500})
	if err != nil {
		t.Fatal(err)
	}
	var pkgInstances int
	if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM current_findings WHERE pkg_name=?`, pkg).Scan(&pkgInstances); err != nil {
		t.Fatal(err)
	}
	vlInst := 0
	for _, v := range vl.Items {
		vlInst += v.Instances
	}
	if vlInst != pkgInstances {
		t.Fatalf("ListVulns pkg_name instances %d, want %d", vlInst, pkgInstances)
	}

	// Every finding is fresh: new_days=1 keeps all of them.
	fresh, err := s.ListFindings(ctx, FindingFilter{NewDays: 1}, Page{Size: 500})
	if err != nil || fresh.Total != all.Total {
		t.Fatalf("new_days=1: total %d, want %d (err %v)", fresh.Total, all.Total, err)
	}

	// Age one finding beyond a week.
	old := all.Items[0].ID
	if _, err := s.w.ExecContext(ctx, `UPDATE findings SET first_seen=strftime('%Y-%m-%dT%H:%M:%SZ','now','-10 days') WHERE id=?`, old); err != nil {
		t.Fatal(err)
	}
	wk, err := s.ListFindings(ctx, FindingFilter{NewDays: 7}, Page{Size: 500})
	if err != nil || wk.Total != all.Total-1 {
		t.Fatalf("new_days=7: total %d, want %d (err %v)", wk.Total, all.Total-1, err)
	}
	for _, f := range wk.Items {
		if f.ID == old {
			t.Fatal("aged finding passed new_days=7")
		}
	}
	mo, err := s.ListFindings(ctx, FindingFilter{NewDays: 30}, Page{Size: 500})
	if err != nil || mo.Total != all.Total {
		t.Fatalf("new_days=30: total %d, want %d (err %v)", mo.Total, all.Total, err)
	}
}

func TestListVulnPackages(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	ts := "2026-01-15T12:00:00Z"
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.w.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`INSERT INTO hosts(id,name,kind,grp,first_seen,last_seen) VALUES (1,'vm-1','vm','lab',?,?)`, ts, ts)
	exec(`INSERT INTO targets(id,host_id,name,type,latest_scan_id,first_seen,last_scanned)
		VALUES (10,1,'img-a','image',100,?,?),(11,1,'img-b','image',101,?,?)`, ts, ts, ts, ts)
	exec(`INSERT INTO scans(id,target_id,host_id,scanned_at,received_at) VALUES (100,10,1,?,?),(101,11,1,?,?)`, ts, ts, ts, ts)
	for _, v := range []struct {
		id, sev string
		kev     int
	}{
		{"CVE-A", "Critical", 0}, {"CVE-B", "High", 0}, {"CVE-C", "Critical", 1},
		{"CVE-D", "High", 0}, {"CVE-NF", "Medium", 0},
	} {
		exec(`INSERT INTO vulns(id,severity,kev,first_seen,updated_at) VALUES (?,?,?,?,?)`, v.id, v.sev, v.kev, ts, ts)
	}
	addFinding := func(scanID int64, vulnID, sev string, rank int, pkg, ver, fixState, fixVers string, kev int, risk float64) {
		t.Helper()
		exec(`INSERT INTO findings(scan_id,vuln_id,severity,sev_rank,pkg_name,pkg_version,pkg_type,fix_state,fix_versions,risk,kev,first_seen)
			VALUES (?,?,?,?,?,?,'deb',?,?,?,?,?)`, scanID, vulnID, sev, rank, pkg, ver, fixState, fixVers, risk, kev, ts)
	}
	// Three CVEs on img-a fixed by the same openssl bump: one row.
	addFinding(100, "CVE-A", "Critical", 5, "openssl", "1.0", "fixed", "1.1", 0, 50)
	addFinding(100, "CVE-B", "High", 4, "openssl", "1.0", "fixed", "1.1", 0, 30)
	addFinding(100, "CVE-C", "Critical", 5, "openssl", "1.0", "fixed", "1.1", 1, 90)
	// Same package, another version, on a second target: its own row.
	addFinding(101, "CVE-A", "Critical", 5, "openssl", "2.0", "fixed", "2.1", 0, 50)
	// Fixed finding without a concrete fix version keeps its own row.
	addFinding(100, "CVE-D", "High", 4, "curl", "3.0", "fixed", "", 0, 20)
	// Not-fixed: excluded by default, listed by Fix="all".
	addFinding(100, "CVE-NF", "Medium", 3, "wget", "1.0", "not-fixed", "", 0, 10)

	out, err := s.ListVulnPackages(ctx, FindingFilter{}, Page{Sort: "x; DROP TABLE findings"})
	if err != nil {
		t.Fatal(err)
	}
	if out.Total != 3 || len(out.Items) != 3 {
		t.Fatalf("default rows: total=%d items=%d", out.Total, len(out.Items))
	}
	// KEV + Critical rows rank first.
	top := out.Items[0]
	if top.PkgName != "openssl" || top.PkgVersion != "1.0" || top.FixVersions != "1.1" ||
		top.TargetID != 10 || top.TargetName != "img-a" || top.HostID != 1 || top.HostName != "vm-1" ||
		top.Group != "lab" || top.PkgType != "deb" {
		t.Fatalf("top row identity: %+v", top)
	}
	if top.Vulns != 3 || top.Findings != 3 || top.KEV != 1 || top.MaxRisk != 90 ||
		top.Critical != 2 || top.High != 1 || top.Total != 3 || top.Fixable != 3 {
		t.Fatalf("top row roll-up: %+v", top)
	}
	wantScore := 100 + 20 + 100 + 50 // sev weights + one KEV bonus
	if top.Score != wantScore {
		t.Fatalf("top score = %d, want %d", top.Score, wantScore)
	}
	for _, r := range out.Items[1:] {
		if r.PkgName == "wget" {
			t.Fatalf("not-fixed finding in default view: %+v", r)
		}
	}
	var seen map[string]bool = map[string]bool{}
	for _, r := range out.Items {
		seen[r.PkgName+"|"+r.PkgVersion+"|"+r.FixVersions] = true
	}
	if !seen["openssl|1.0|1.1"] || !seen["openssl|2.0|2.1"] || !seen["curl|3.0|"] {
		t.Fatalf("rows = %v", seen)
	}

	all, err := s.ListVulnPackages(ctx, FindingFilter{Fix: "all"}, Page{})
	if err != nil || all.Total != 4 {
		t.Fatalf("fix=all: total=%d err=%v, want 4", all.Total, err)
	}
	found := false
	for _, r := range all.Items {
		if r.PkgName == "wget" {
			found = true
		}
	}
	if !found {
		t.Fatal("fix=all is missing the not-fixed row")
	}

	// Severity filter narrows the groups.
	crit, err := s.ListVulnPackages(ctx, FindingFilter{Severity: []string{"Critical"}}, Page{})
	if err != nil || crit.Total != 2 {
		t.Fatalf("severity=Critical: total=%d err=%v, want 2", crit.Total, err)
	}
	for _, r := range crit.Items {
		if r.Total != r.Critical || r.High != 0 {
			t.Fatalf("severity filter not applied: %+v", r)
		}
	}

	// The grouped query must keep using the triage_rules_scope index for each
	// of the four scopes and must not fall back to full scans of triage_rules
	// or targets.
	planRows, err := s.r.QueryContext(ctx, `EXPLAIN QUERY PLAN
		SELECT cf.target_id, cf.pkg_name, cf.pkg_version, cf.pkg_type, cf.fix_versions, COUNT(*)
		FROM current_findings cf JOIN vulns v ON v.id = cf.vuln_id
		GROUP BY cf.target_id, cf.pkg_name, cf.pkg_version, cf.pkg_type, cf.fix_versions`)
	if err != nil {
		t.Fatal(err)
	}
	var planLines []string
	for planRows.Next() {
		var id, parent, notused int
		var detail string
		if err := planRows.Scan(&id, &parent, &notused, &detail); err != nil {
			planRows.Close()
			t.Fatal(err)
		}
		planLines = append(planLines, detail)
	}
	planRows.Close()
	joined := strings.Join(planLines, "\n")
	if hits := strings.Count(joined, "triage_rules_scope"); hits != 4 {
		t.Fatalf("expected 4 triage_rules_scope index lookups, got %d:\n%s", hits, joined)
	}
	for _, line := range planLines {
		if strings.Contains(line, "SCAN triage_rules") || strings.Contains(line, "SCAN targets") {
			t.Fatalf("unintended full scan:\n%s", joined)
		}
	}
}

func TestMigrateV10ToCurrent(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "v10.db")

	q := url.Values{}
	for _, p := range []string{"journal_mode(WAL)", "busy_timeout(10000)", "foreign_keys(1)", "synchronous(NORMAL)"} {
		q.Add("_pragma", p)
	}
	raw, err := sql.Open("sqlite", "file:"+dbPath+"?"+q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		if _, err := raw.Exec(migrations[i]); err != nil {
			t.Fatalf("apply v%d: %v", i+1, err)
		}
		if _, err := raw.Exec(`INSERT INTO schema_migrations(version) VALUES (?)`, i+1); err != nil {
			t.Fatal(err)
		}
	}

	ts := "2026-01-15T12:00:00Z"
	seeds := []string{
		`INSERT INTO hosts(id, name, kind, grp, first_seen, last_seen) VALUES (1, 'vm-1', 'vm', 'lab', '` + ts + `', '` + ts + `')`,
		`INSERT INTO targets(id, host_id, name, type, latest_scan_id, first_seen, last_scanned) VALUES (10, 1, '/', 'filesystem', 100, '` + ts + `', '` + ts + `')`,
		`INSERT INTO scans(id, target_id, host_id, scanned_at, received_at) VALUES (100, 10, 1, '` + ts + `', '` + ts + `')`,
		`INSERT INTO sessions(id_hash, created_at, expires_at, last_seen, ip, user_agent, pw_fp)
			VALUES ('abc', '` + ts + `', '2027-01-15T12:00:00Z', '` + ts + `', '10.0.0.1', 'test', 'fp')`,
		`INSERT INTO target_sboms(target_id, sha256, size_bytes, meta, received_at)
			VALUES (10, 'deadbeef', 123, '{"Host":"vm-1"}', '` + ts + `')`,
		`INSERT INTO triage_rules(vuln_id, scope, status, note, created_at, updated_at)
			VALUES ('CVE-X', 'global', 'ignored', 'seeded', '` + ts + `', '` + ts + `')`,
		`INSERT INTO notify_pending(host_id, host, target_id, target, kind, vuln_id, severity, pkg_name, pkg_version, created_at)
			VALUES (1, 'vm-1', 10, '/', 'new', 'CVE-X', 'High', 'pkg', '1.0', '` + ts + `')`,
		`INSERT INTO notify_op_state(kind, subject, state, alerted_at) VALUES ('stale', 'vm-1', 'alerted', '` + ts + `')`,
	}
	for _, stmt := range seeds {
		if _, err := raw.Exec(stmt); err != nil {
			t.Fatalf("seed: %v\n%s", err, stmt)
		}
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}

	s, err := Open(dbPath)
	if err != nil {
		t.Fatalf("migrate v10 -> current: %v", err)
	}
	defer s.Close()

	var ver int
	if err := s.r.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&ver); err != nil || ver != len(migrations) {
		t.Fatalf("schema version = %d (err %v), want %d", ver, err, len(migrations))
	}
	for _, tbl := range []string{"sessions", "target_sboms", "triage_rules", "notify_pending", "notify_op_state"} {
		var n int
		if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+tbl).Scan(&n); err != nil || n != 1 {
			t.Fatalf("%s count = %d (err %v), want 1: migration lost seeded data", tbl, n, err)
		}
	}

	// The new api_tokens table works end to end.
	tok, plain, err := s.CreateAPIToken(ctx, "migrated", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.VerifyAPIToken(ctx, plain, "10.0.0.2"); err != nil {
		t.Fatalf("verify on migrated db: %v", err)
	}
	if list, err := s.ListAPITokens(ctx); err != nil || len(list) != 1 || list[0].ID != tok.ID {
		t.Fatalf("list on migrated db: %+v %v", list, err)
	}
}

func TestAPITokens(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)

	// Validation.
	for name, call := range map[string]func() error{
		"empty name":    func() error { _, _, err := s.CreateAPIToken(ctx, "   ", 0); return err },
		"overlong name": func() error { _, _, err := s.CreateAPIToken(ctx, strings.Repeat("x", 65), 0); return err },
		"negative ttl":  func() error { _, _, err := s.CreateAPIToken(ctx, "ok", -time.Hour); return err },
	} {
		if err := call(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
	if list, err := s.ListAPITokens(ctx); err != nil || list == nil || len(list) != 0 {
		t.Fatalf("empty list = %#v %v, want non-nil empty", list, err)
	}

	tok, plain, err := s.CreateAPIToken(ctx, " scraper ", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if tok.Name != "scraper" || !strings.HasPrefix(plain, "vxr_") || len(plain) != 68 || tok.Prefix != plain[:8] || tok.ExpiresAt == "" {
		t.Fatalf("created token = %+v, plain %d chars", tok, len(plain))
	}

	got, err := s.VerifyAPIToken(ctx, plain, "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != tok.ID || got.Name != "scraper" || got.LastUsed == "" || got.LastIP != "10.0.0.1" {
		t.Fatalf("verify = %+v", got)
	}
	if _, err := s.VerifyAPIToken(ctx, "vxr_"+strings.Repeat("0", 64), "10.0.0.1"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("unknown token: err = %v, want ErrUnauthorized", err)
	}

	// last_used is written at most once a minute per token, even across alternating addresses.
	sentinel := stamp(time.Now().UTC().Add(-30 * time.Second))
	if _, err := s.w.ExecContext(ctx, `UPDATE api_tokens SET last_used=? WHERE id=?`, sentinel, tok.ID); err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{"10.0.0.1", "10.0.0.2", "10.0.0.1"} {
		got, err = s.VerifyAPIToken(ctx, plain, addr)
		if err != nil {
			t.Fatal(err)
		}
		if got.LastUsed != sentinel {
			t.Fatalf("addr %s: last_used = %q, want throttled sentinel %q", addr, got.LastUsed, sentinel)
		}
	}
	// Once a minute has elapsed, usage metadata refreshes with the caller's address.
	old := stamp(time.Now().UTC().Add(-2 * time.Minute))
	if _, err := s.w.ExecContext(ctx, `UPDATE api_tokens SET last_used=? WHERE id=?`, old, tok.ID); err != nil {
		t.Fatal(err)
	}
	got, err = s.VerifyAPIToken(ctx, plain, "10.0.0.2")
	if err != nil {
		t.Fatal(err)
	}
	if got.LastUsed == old || got.LastIP != "10.0.0.2" {
		t.Fatalf("elapsed update did not refresh: %+v", got)
	}

	// Expired tokens are refused.
	exp, expPlain, err := s.CreateAPIToken(ctx, "expired", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.w.ExecContext(ctx, `UPDATE api_tokens SET expires_at=? WHERE id=?`, "2020-01-01T00:00:00Z", exp.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.VerifyAPIToken(ctx, expPlain, "10.0.0.1"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expired token: err = %v, want ErrUnauthorized", err)
	}

	// Revocation is sticky and unknown ids are ErrNotFound.
	if err := s.RevokeAPIToken(ctx, tok.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.VerifyAPIToken(ctx, plain, "10.0.0.1"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("revoked token: err = %v, want ErrUnauthorized", err)
	}
	if err := s.RevokeAPIToken(ctx, 99999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoke unknown: err = %v, want ErrNotFound", err)
	}
	list, err := s.ListAPITokens(ctx)
	if err != nil || len(list) != 2 {
		t.Fatalf("list = %+v %v", list, err)
	}
	if list[0].RevokedAt == "" || list[1].RevokedAt != "" {
		t.Fatalf("revoked_at not reflected in list: %+v", list)
	}
}

// TestMetricsSnapshot reconciles the /metrics counts with Summary and checks
// the group, host, target and image series.
func TestMetricsSnapshot(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)

	snap, err := s.MetricsSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Findings.Total != 0 || snap.Vulnerabilities.Total != 0 || snap.Targets != 0 || len(snap.Groups) != 0 {
		t.Fatalf("empty fleet snapshot: %+v", snap)
	}
	if snap.Hosts["ok"] != 0 || snap.Hosts["stale"] != 0 || snap.Hosts["failing"] != 0 {
		t.Fatalf("empty hosts: %+v", snap.Hosts)
	}
	for _, st := range ImageStatuses {
		if _, ok := snap.Images[st]; !ok {
			t.Fatalf("image status %q missing from snapshot", st)
		}
	}

	dir := fixture(t, "app-dir.json")
	if _, err := s.IngestReport(ctx, IngestMeta{Host: "vm-1", Kind: "vm", Group: "lab", Target: "/"}, dir); err != nil {
		t.Fatal(err)
	}
	if _, err := s.IngestReport(ctx, IngestMeta{Host: "vm-2", Kind: "vm", Group: "prod", Target: "/"}, dir); err != nil {
		t.Fatal(err)
	}
	if _, err := s.IngestReport(ctx, IngestMeta{Host: "docker-1", Kind: "docker", Group: "prod", Target: "nginx:1"}, fixture(t, "alpine312.json")); err != nil {
		t.Fatal(err)
	}
	img := ContainerImage{Container: "app", Ref: "myapp", ImageID: "sha256:" + strings.Repeat("2", 64)}
	if err := s.ReplaceHostImages(ctx, "docker-1", []ContainerImage{img}); err != nil {
		t.Fatal(err)
	}

	sum, err := s.Summary(ctx)
	if err != nil {
		t.Fatal(err)
	}
	snap, err = s.MetricsSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Findings != sum.Findings {
		t.Fatalf("findings %+v != summary %+v", snap.Findings, sum.Findings)
	}
	if snap.Vulnerabilities != sum.Unique {
		t.Fatalf("unique %+v != summary %+v", snap.Vulnerabilities, sum.Unique)
	}
	if snap.KEV != sum.KEV || snap.Targets != sum.Targets {
		t.Fatalf("kev %d/%d targets %d/%d", snap.KEV, sum.KEV, snap.Targets, sum.Targets)
	}
	if snap.Hosts["ok"] != 3 || snap.Hosts["stale"] != 0 || snap.Hosts["failing"] != 0 {
		t.Fatalf("hosts: %+v", snap.Hosts)
	}
	// Groups carry every group (no LIMIT) sorted by name.
	if len(snap.Groups) != 2 || snap.Groups[0].Name != "lab" || snap.Groups[1].Name != "prod" {
		t.Fatalf("groups: %+v", snap.Groups)
	}
	groupSum := 0
	for _, g := range snap.Groups {
		groupSum += g.Count
	}
	if groupSum != snap.Findings.Total {
		t.Fatalf("group total %d != findings %d", groupSum, snap.Findings.Total)
	}
	if snap.Images["local"] != 1 {
		t.Fatalf("images: %+v", snap.Images)
	}
}

func TestPackageInventoryExcludesSupersededAndFailedIndex(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	res, err := st.IngestReport(ctx, IngestMeta{Host: "vm-stale", Kind: "vm", Group: "lab", Target: "/"}, fixture(t, "app-dir.json"))
	if err != nil {
		t.Fatal(err)
	}
	sha1 := strings.Repeat("a", 64)
	sha2 := strings.Repeat("b", 64)
	if err := st.SetTargetSBOM(ctx, res.TargetID, sha1, 100, IngestMeta{Host: "vm-stale", Target: "/"}); err != nil {
		t.Fatal(err)
	}
	ok, err := st.ReplaceTargetPackages(ctx, res.TargetID, sha1, []PackageEntry{
		{Name: "libopenssl", Version: "1.0", Type: "deb", Location: "/var/lib/dpkg/status"},
		{Name: "openssl", Version: "3.0", Type: "deb", Location: "/var/lib/dpkg/status"},
	})
	if err != nil || !ok {
		t.Fatalf("initial index: ok=%v err=%v", ok, err)
	}
	// Exact search match ranks ahead of substring matches before pagination.
	exact, err := st.ListPackages(ctx, PackageFilter{Q: "openssl"}, Page{Page: 1, Size: 1})
	if err != nil || exact.Total != 2 || len(exact.Items) != 1 || exact.Items[0].Name != "openssl" {
		t.Fatalf("exact search ranking: %+v, %v", exact, err)
	}
	// A redundant failure for an already-indexed SHA must not clobber the valid index.
	if err := st.MarkTargetPackagesFailed(ctx, res.TargetID, sha1, "transient read error"); err != nil {
		t.Fatal(err)
	}
	kept, err := st.ListPackages(ctx, PackageFilter{}, Page{Page: 1, Size: 25})
	if err != nil || kept.Total != 2 || kept.IndexStatus.Indexed != 1 || kept.IndexStatus.Failed != 0 {
		t.Fatalf("valid index clobbered by redundant failure: %+v, %v", kept, err)
	}
	// New SBOM arrives and fails to parse; superseded rows must not appear in inventory or ecosystems.
	if err := st.SetTargetSBOM(ctx, res.TargetID, sha2, 120, IngestMeta{Host: "vm-stale", Target: "/"}); err != nil {
		t.Fatal(err)
	}
	if err := st.MarkTargetPackagesFailed(ctx, res.TargetID, sha2, "corrupt sbom"); err != nil {
		t.Fatal(err)
	}
	list, err := st.ListPackages(ctx, PackageFilter{}, Page{Page: 1, Size: 25})
	if err != nil {
		t.Fatal(err)
	}
	if list.Total != 0 || len(list.Items) != 0 {
		t.Fatalf("expected 0 packages after failed replacement index, got total=%d items=%+v", list.Total, list.Items)
	}
	if list.IndexStatus.Failed != 1 || list.IndexStatus.Indexed != 0 {
		t.Fatalf("index_status = %+v, want failed=1 indexed=0", list.IndexStatus)
	}
	ecos, err := st.PackageEcosystems(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(ecos) != 0 {
		t.Fatalf("expected 0 ecosystems after failed replacement index, got %v", ecos)
	}
}

func TestIngestReportRematchDiscardsSupersededSBOM(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	var notified int
	s.OnIngest(func(IngestMeta, *IngestResult) { notified++ })

	shaA := strings.Repeat("a", 64)
	shaB := strings.Repeat("b", 64)
	repA := fixture(t, "alpine312.json")
	repB := fixture(t, "app-dir.json")

	resA, err := s.IngestReport(ctx, IngestMeta{
		Host: "vm-race", Kind: "vm", Target: "/", Source: "server", SBOMSHA: shaA, SBOMSize: 100,
	}, repA)
	if err != nil {
		t.Fatal(err)
	}
	resB, err := s.IngestReport(ctx, IngestMeta{
		Host: "vm-race", Kind: "vm", Target: "/", Source: "server", SBOMSHA: shaB, SBOMSize: 200,
	}, repB)
	if err != nil {
		t.Fatal(err)
	}
	if notified != 2 {
		t.Fatalf("expected 2 initial notifications, got %d", notified)
	}

	// Simulate an older re-match of SBOM A completing after B became current.
	stale, err := s.IngestReport(ctx, IngestMeta{
		Host: "vm-race", Kind: "vm", Target: "/", Source: "server",
		Rematch: true, ExpectedTargetID: resA.TargetID, ExpectedSBOMSHA: shaA,
	}, repA)
	if err != nil {
		t.Fatal(err)
	}
	if !stale.Superseded {
		t.Fatal("expected superseded re-match result")
	}
	if notified != 2 {
		t.Fatalf("superseded re-match should not notify: got %d", notified)
	}
	gotSHA, _, err := s.TargetSBOM(ctx, resB.TargetID)
	if err != nil || gotSHA != shaB {
		t.Fatalf("target SBOM = %q, %v; want %q", gotSHA, err, shaB)
	}
	targets, err := s.HostTargets(ctx, resB.HostID)
	if err != nil || len(targets) != 1 {
		t.Fatalf("host targets: %+v, %v", targets, err)
	}
	if targets[0].Distro != repB.DistroString() {
		t.Fatalf("distro = %q, want %q (from SBOM B)", targets[0].Distro, repB.DistroString())
	}
	findings, err := s.ListFindings(ctx, FindingFilter{TargetID: resB.TargetID}, Page{Size: 200})
	if err != nil {
		t.Fatal(err)
	}
	if findings.Total != resB.Findings {
		t.Fatalf("findings count = %d, want %d (from SBOM B)", findings.Total, resB.Findings)
	}
}

func TestConcurrentIngestRematchAndTriage(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)

	shaA := strings.Repeat("a", 64)
	shaB := strings.Repeat("b", 64)
	repA := fixture(t, "alpine312.json")
	repB := fixture(t, "app-dir.json")

	resA, err := s.IngestReport(ctx, IngestMeta{
		Host: "vm-concurrent", Kind: "vm", Target: "/", Source: "server", SBOMSHA: shaA, SBOMSize: 100,
	}, repA)
	if err != nil {
		t.Fatal(err)
	}
	if len(repB.Matches) == 0 {
		t.Fatal("app-dir fixture has no matches")
	}
	triagedCVE := repB.Matches[0].Vulnerability.ID

	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, 3)

	// 1. Fresh upload of SBOM B.
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		_, err := s.IngestReport(ctx, IngestMeta{
			Host: "vm-concurrent", Kind: "vm", Target: "/", Source: "server", SBOMSHA: shaB, SBOMSize: 200,
		}, repB)
		if err != nil {
			errs <- fmt.Errorf("fresh ingest B: %w", err)
		}
	}()

	// 2. Concurrent re-match of older SBOM A.
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		_, err := s.IngestReport(ctx, IngestMeta{
			Host: "vm-concurrent", Kind: "vm", Target: "/", Source: "server",
			Rematch: true, ExpectedTargetID: resA.TargetID, ExpectedSBOMSHA: shaA,
		}, repA)
		if err != nil {
			errs <- fmt.Errorf("rematch A: %w", err)
		}
	}()

	// 3. Concurrent triage rule write for a finding in SBOM B.
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		if err := s.SetTriageRule(ctx, triagedCVE, TriageScope{TargetID: resA.TargetID}, "ignored", "accepted", ""); err != nil {
			errs <- fmt.Errorf("set triage rule: %w", err)
		}
	}()

	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	gotSHA, _, err := s.TargetSBOM(ctx, resA.TargetID)
	if err != nil || gotSHA != shaB {
		t.Fatalf("final target SBOM = %q, %v; want %q", gotSHA, err, shaB)
	}
	findings, err := s.ListFindings(ctx, FindingFilter{TargetID: resA.TargetID, Status: "all"}, Page{Size: 200})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	triagedSeen := false
	for _, f := range findings.Items {
		key := f.VulnID + "|" + f.PkgName + "|" + f.PkgVersion + "|" + f.PkgType + "|" + f.Location
		if seen[key] {
			t.Fatalf("duplicate finding after concurrent ingest/rematch: %s", key)
		}
		seen[key] = true
		if f.VulnID == triagedCVE {
			if f.Status != "ignored" {
				t.Fatalf("triaged CVE %s status = %q, want ignored", triagedCVE, f.Status)
			}
			triagedSeen = true
		}
	}
	if !triagedSeen {
		t.Fatalf("expected triaged CVE %s in current findings (count=%d)", triagedCVE, findings.Total)
	}
}

func TestPackageInventorySkipsAlreadyIndexedIdenticalSBOM(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	sha1 := strings.Repeat("1", 64)
	rep := fixture(t, "app-dir.json")
	res1, err := st.IngestReport(ctx, IngestMeta{
		Host: "vm-same", Kind: "vm", Target: "/", Source: "server", SBOMSHA: sha1, SBOMSize: 100,
	}, rep)
	if err != nil {
		t.Fatal(err)
	}
	if !res1.NeedsPackageIndex {
		t.Fatal("initial upload should need package indexing")
	}
	ok, err := st.ReplaceTargetPackages(ctx, res1.TargetID, sha1, []PackageEntry{
		{Name: "openssl", Version: "3.0.1", Type: "deb", Location: "/var/lib/dpkg/status"},
	})
	if err != nil || !ok {
		t.Fatalf("initial ReplaceTargetPackages: ok=%v err=%v", ok, err)
	}

	// Identical SBOM re-upload must not request re-indexing or rewrite valid rows.
	res2, err := st.IngestReport(ctx, IngestMeta{
		Host: "vm-same", Kind: "vm", Target: "/", Source: "server", SBOMSHA: sha1, SBOMSize: 100,
	}, rep)
	if err != nil {
		t.Fatal(err)
	}
	if res2.NeedsPackageIndex {
		t.Fatal("identical already-indexed SBOM should not request re-indexing")
	}
	rewrote, err := st.ReplaceTargetPackages(ctx, res2.TargetID, sha1, []PackageEntry{
		{Name: "sentinel", Version: "9.9.9", Type: "deb", Location: "/tmp"},
	})
	if err != nil || rewrote {
		t.Fatalf("already-indexed SHA should not rewrite rows: rewrote=%v err=%v", rewrote, err)
	}
	list, err := st.ListPackages(ctx, PackageFilter{}, Page{Page: 1, Size: 25})
	if err != nil || list.Total != 1 || list.Items[0].Name != "openssl" {
		t.Fatalf("existing packages modified: %+v, %v", list, err)
	}
}

func TestFindingsFilterByPkgVersion(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	rep := func(cve, ver string) *grype.Report {
		raw := fmt.Sprintf(`{
			"matches": [{
				"vulnerability": {"id": %q, "severity": "High", "fix": {"versions": ["3.0.9"], "state": "fixed"}},
				"artifact": {"name": "openssl", "version": %q, "type": "deb", "locations": [{"path": "/var/lib/dpkg/status"}]}
			}],
			"source": {"type": "directory", "target": "/"},
			"distro": {"name": "debian", "version": "12"},
			"descriptor": {"name": "grype", "version": "0.100.0"}
		}`, cve, ver)
		r, err := grype.Parse(strings.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if _, err := st.IngestReport(ctx, IngestMeta{Host: "h-v1", Kind: "vm", Target: "/"}, rep("CVE-2026-1001", "1.1.1")); err != nil {
		t.Fatal(err)
	}
	if _, err := st.IngestReport(ctx, IngestMeta{Host: "h-v3", Kind: "vm", Target: "/"}, rep("CVE-2026-3001", "3.0.1")); err != nil {
		t.Fatal(err)
	}
	f1, err := st.ListFindings(ctx, FindingFilter{PkgName: "openssl", PkgVersion: "1.1.1", PkgType: "deb"}, Page{Size: 25})
	if err != nil || f1.Total != 1 || f1.Items[0].VulnID != "CVE-2026-1001" {
		t.Fatalf("version 1.1.1 findings: %+v, %v", f1, err)
	}
	f3, err := st.ListFindings(ctx, FindingFilter{PkgName: "openssl", PkgVersion: "3.0.1", PkgType: "deb"}, Page{Size: 25})
	if err != nil || f3.Total != 1 || f3.Items[0].VulnID != "CVE-2026-3001" {
		t.Fatalf("version 3.0.1 findings: %+v, %v", f3, err)
	}
}

func TestDigestSummaryFallbackWhenEOLUnavailable(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	res, err := st.IngestReport(ctx, IngestMeta{Host: "vm-eol-err", Kind: "vm", Target: "/"}, fixture(t, "app-dir.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.w.ExecContext(ctx, `DROP TABLE eol_cycles`); err != nil {
		t.Fatal(err)
	}
	d, err := st.DigestSummary(ctx, 1)
	if err != nil {
		t.Fatalf("DigestSummary should degrade gracefully when EOL fails: %v", err)
	}
	if !d.EOLUnavailable {
		t.Fatal("expected EOLUnavailable=true when eol_cycles lookup fails")
	}
	if d.OpenCritical == 0 && d.OpenHigh == 0 {
		t.Fatalf("expected core vulnerability counts preserved, got %+v", d)
	}
	if _, err := st.GetHost(ctx, res.HostID); err == nil {
		t.Fatal("GetHost should propagate EOL lookup error")
	}
}

func TestUpdateHostAndListGroups(t *testing.T) {
	ctx := t.Context()
	st := openTest(t)
	rep := fixture(t, "app-dir.json")
	h1, err := st.IngestReport(ctx, IngestMeta{Host: "web-1", Kind: "vm", Group: "prod", Target: "/", IntervalSec: 3600}, rep)
	if err != nil {
		t.Fatal(err)
	}
	h2, err := st.IngestReport(ctx, IngestMeta{Host: "web-2", Kind: "vm", Group: "prod", Target: "/", IntervalSec: 3600}, rep)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.IngestReport(ctx, IngestMeta{Host: "nas-1", Kind: "vm", Group: "lab", Target: "/", IntervalSec: 3600}, rep); err != nil {
		t.Fatal(err)
	}
	if _, err := st.w.ExecContext(ctx, `UPDATE hosts SET last_seen = '2020-01-01T00:00:00Z' WHERE id = ?`, h2.HostID); err != nil {
		t.Fatal(err)
	}

	if err := st.UpdateHost(ctx, h1.HostID, nil, nil); err != nil {
		t.Fatalf("empty UpdateHost: %v", err)
	}
	grp, notes := "edge", "primary web node"
	if err := st.UpdateHost(ctx, h1.HostID, &grp, &notes); err != nil {
		t.Fatalf("UpdateHost: %v", err)
	}
	got, err := st.GetHost(ctx, h1.HostID)
	if err != nil || got.Group != "edge" || got.Notes != "primary web node" {
		t.Fatalf("GetHost after update = %+v, %v", got, err)
	}

	blank := "   "
	if err := st.UpdateHost(ctx, h1.HostID, &blank, nil); err != nil {
		t.Fatalf("UpdateHost blank group: %v", err)
	}
	got, err = st.GetHost(ctx, h1.HostID)
	if err != nil || got.Group != "default" {
		t.Fatalf("blank group = %q, want default", got.Group)
	}
	if err := st.UpdateHost(ctx, 999999, &grp, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("UpdateHost missing id: err = %v, want ErrNotFound", err)
	}

	groups, err := st.ListGroups(ctx)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]GroupRow{}
	for _, g := range groups {
		byName[g.Name] = g
	}
	if len(groups) != 3 || byName["prod"].Hosts != 1 || byName["prod"].Stale != 1 || byName["prod"].Total == 0 {
		t.Fatalf("ListGroups = %+v", groups)
	}
	if byName["default"].Hosts != 1 || byName["default"].Stale != 0 || byName["lab"].Hosts != 1 {
		t.Fatalf("ListGroups default/lab = %+v", byName)
	}
}

func TestPruneEvents(t *testing.T) {
	ctx := t.Context()
	st := openTest(t)
	for i := 1; i <= 5; i++ {
		if err := st.AddEvent(ctx, Event{Level: "info", Source: "system", Message: fmt.Sprintf("ev-%d", i)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.PruneEvents(ctx, 10); err != nil {
		t.Fatal(err)
	}
	list, err := st.ListEvents(ctx, EventFilter{}, Page{Size: 20})
	if err != nil || list.Total != 5 {
		t.Fatalf("after PruneEvents(10): total=%d err=%v", list.Total, err)
	}
	if err := st.PruneEvents(ctx, 2); err != nil {
		t.Fatal(err)
	}
	list, err = st.ListEvents(ctx, EventFilter{}, Page{Size: 20})
	if err != nil || list.Total != 2 || list.Items[0].Message != "ev-5" || list.Items[1].Message != "ev-4" {
		t.Fatalf("after PruneEvents(2): %+v, err=%v", list, err)
	}
	if err := st.PruneEvents(ctx, 0); err != nil {
		t.Fatal(err)
	}
	list, err = st.ListEvents(ctx, EventFilter{}, Page{Size: 20})
	if err != nil || list.Total != 0 {
		t.Fatalf("after PruneEvents(0): total=%d err=%v", list.Total, err)
	}
}

func TestCentralTargetLifecycle(t *testing.T) {
	ctx := t.Context()
	st := openTest(t)
	if _, err := st.CreateCentralTarget(ctx, CentralTarget{Ref: "-bad"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid ref: err = %v, want ErrInvalid", err)
	}
	c, err := st.CreateCentralTarget(ctx, CentralTarget{Ref: "alpine:3.20"})
	if err != nil {
		t.Fatal(err)
	}
	if c.HostName != "central" || c.Group != "central" || c.IntervalMin != 1440 || !c.Enabled {
		t.Fatalf("defaults = %+v", c)
	}
	if _, err := st.CreateCentralTarget(ctx, CentralTarget{Ref: "alpine:3.20"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("duplicate ref: err = %v, want ErrInvalid", err)
	}

	if err := st.SetCentralTargetEnabled(ctx, c.ID, false); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetCentralTarget(ctx, c.ID)
	if err != nil || got.Enabled {
		t.Fatalf("after disable: %+v, err=%v", got, err)
	}
	due, err := st.DueCentralTargets(ctx)
	if err != nil || len(due) != 0 {
		t.Fatalf("disabled target due: %+v, err=%v", due, err)
	}

	if err := st.SetCentralTargetEnabled(ctx, c.ID, true); err != nil {
		t.Fatal(err)
	}
	due, err = st.DueCentralTargets(ctx)
	if err != nil || len(due) != 1 || due[0].ID != c.ID {
		t.Fatalf("enabled target due: %+v, err=%v", due, err)
	}
	if err := st.MarkCentralRun(ctx, c.ID, "ok"); err != nil {
		t.Fatal(err)
	}
	due, err = st.DueCentralTargets(ctx)
	if err != nil || len(due) != 0 {
		t.Fatalf("just-ran target due: %+v, err=%v", due, err)
	}

	if err := st.DeleteCentralTarget(ctx, c.ID); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteCentralTarget(ctx, c.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete: err = %v, want ErrNotFound", err)
	}
	if _, err := st.GetCentralTarget(ctx, c.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("GetCentralTarget after delete: err = %v, want ErrNoRows", err)
	}
}

func TestOpenPragmasPoolAndURIEncoding(t *testing.T) {
	ctx := t.Context()
	dir := filepath.Join(t.TempDir(), "dir #1 %20?q")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dir, "labwarden.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open(%q): %v", dbPath, err)
	}
	defer st.Close()
	if _, err := os.Stat(dbPath); err != nil {
		t.Fatalf("db file not created at exact URI-encoded path %q: %v", dbPath, err)
	}

	var mode string
	var busy, fk, syncMode, tempStore, cacheSize int
	if err := st.w.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&mode); err != nil || mode != "wal" {
		t.Fatalf("writer journal_mode = %q (%v), want wal", mode, err)
	}
	if err := st.w.QueryRowContext(ctx, `PRAGMA busy_timeout`).Scan(&busy); err != nil || busy != 10000 {
		t.Fatalf("writer busy_timeout = %d (%v), want 10000", busy, err)
	}
	if err := st.w.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&fk); err != nil || fk != 1 {
		t.Fatalf("writer foreign_keys = %d (%v), want 1", fk, err)
	}
	if err := st.w.QueryRowContext(ctx, `PRAGMA synchronous`).Scan(&syncMode); err != nil || syncMode != 1 {
		t.Fatalf("writer synchronous = %d (%v), want 1", syncMode, err)
	}
	if err := st.w.QueryRowContext(ctx, `PRAGMA temp_store`).Scan(&tempStore); err != nil || tempStore != 2 {
		t.Fatalf("writer temp_store = %d (%v), want 2 (MEMORY)", tempStore, err)
	}
	if err := st.w.QueryRowContext(ctx, `PRAGMA cache_size`).Scan(&cacheSize); err != nil || cacheSize != -16000 {
		t.Fatalf("writer cache_size = %d (%v), want -16000", cacheSize, err)
	}
	// _dqs=false rejects double-quoted string literals.
	var dqsTest string
	if err := st.w.QueryRowContext(ctx, `SELECT "not_a_column"`).Scan(&dqsTest); err == nil {
		t.Fatalf("expected _dqs=false to reject double-quoted string literal, got %q", dqsTest)
	}
	// _defensive=true turns PRAGMA writable_schema=ON into a no-op.
	if _, err := st.w.ExecContext(ctx, `PRAGMA writable_schema = ON`); err != nil {
		t.Fatalf("PRAGMA writable_schema: %v", err)
	}
	var writable int
	if err := st.w.QueryRowContext(ctx, `PRAGMA writable_schema`).Scan(&writable); err != nil || writable != 0 {
		t.Fatalf("writer writable_schema = %d (%v), want 0 (_defensive=true)", writable, err)
	}

	// Reader PRAGMAs and read-only enforcement.
	var qOnly, rBusy, rTemp, rCache int
	if err := st.r.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&qOnly); err != nil || qOnly != 1 {
		t.Fatalf("reader query_only = %d (%v), want 1", qOnly, err)
	}
	if err := st.r.QueryRowContext(ctx, `PRAGMA busy_timeout`).Scan(&rBusy); err != nil || rBusy != 10000 {
		t.Fatalf("reader busy_timeout = %d (%v), want 10000", rBusy, err)
	}
	if err := st.r.QueryRowContext(ctx, `PRAGMA temp_store`).Scan(&rTemp); err != nil || rTemp != 2 {
		t.Fatalf("reader temp_store = %d (%v), want 2", rTemp, err)
	}
	if err := st.r.QueryRowContext(ctx, `PRAGMA cache_size`).Scan(&rCache); err != nil || rCache != -8000 {
		t.Fatalf("reader cache_size = %d (%v), want -8000", rCache, err)
	}
	if _, err := st.r.ExecContext(ctx, `INSERT INTO events(ts, level, source, message) VALUES ('2026-01-01T00:00:00Z','info','test','ro')`); err == nil {
		t.Fatal("expected write on reader pool to fail")
	}

	// Reader pool keeps >2 idle connections after parallel bursts (SetMaxIdleConns(8)).
	const conns = 6
	ready := make(chan struct{}, conns)
	release := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(conns)
	for range conns {
		go func() {
			defer wg.Done()
			c, err := st.r.Conn(ctx)
			if err != nil {
				return
			}
			defer c.Close()
			var one int
			_ = c.QueryRowContext(ctx, `SELECT 1`).Scan(&one)
			ready <- struct{}{}
			<-release
		}()
	}
	for range conns {
		<-ready
	}
	close(release)
	wg.Wait()
	if idle := st.r.Stats().Idle; idle < conns {
		t.Fatalf("reader idle conns = %d, want >= %d (SetMaxIdleConns(8))", idle, conns)
	}
}

func TestCompleteRunExceedsSQLiteVarLimit(t *testing.T) {
	ctx := t.Context()
	s := openTest(t)
	rep := fixture(t, "app-dir.json")
	if _, err := s.IngestReport(ctx, IngestMeta{Host: "docker-big", Kind: "docker", Target: "keep-me"}, rep); err != nil {
		t.Fatal(err)
	}
	if _, err := s.IngestReport(ctx, IngestMeta{Host: "docker-big", Kind: "docker", Target: "retire-me"}, rep); err != nil {
		t.Fatal(err)
	}
	targets := make([]string, 35000)
	targets[0] = "keep-me"
	for i := 1; i < len(targets); i++ {
		targets[i] = fmt.Sprintf("t-%d", i)
	}
	retired, err := s.CompleteRun(ctx, IngestMeta{Host: "docker-big", Kind: "docker"}, "ok", targets)
	if err != nil {
		t.Fatalf("CompleteRun(%d targets): %v", len(targets), err)
	}
	if retired != 1 {
		t.Fatalf("retired = %d, want 1", retired)
	}
}

func TestSummaryNewLast7dNoConcatCollision(t *testing.T) {
	ctx := t.Context()
	s := openTest(t)
	ts := now()
	if _, err := s.w.ExecContext(ctx, `INSERT INTO hosts(id, name, kind, grp, first_seen, last_seen) VALUES (1, 'vm-1', 'vm', 'lab', ?, ?)`, ts, ts); err != nil {
		t.Fatal(err)
	}
	if _, err := s.w.ExecContext(ctx, `INSERT INTO targets(id, host_id, name, type, latest_scan_id, first_seen, last_scanned) VALUES (1, 1, '/', 'filesystem', 1, ?, ?)`, ts, ts); err != nil {
		t.Fatal(err)
	}
	if _, err := s.w.ExecContext(ctx, `INSERT INTO scans(id, target_id, host_id, scanned_at, received_at) VALUES (1, 1, 1, ?, ?)`, ts, ts); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"CVE-1", "CVE-1a"} {
		if _, err := s.w.ExecContext(ctx, `INSERT INTO vulns(id, severity, risk, first_seen, updated_at) VALUES (?, 'High', 5.0, ?, ?)`, id, ts, ts); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.w.ExecContext(ctx, `INSERT INTO findings(scan_id, vuln_id, severity, sev_rank, pkg_name, pkg_version, pkg_type, location, fix_state, first_seen)
		VALUES (1, 'CVE-1', 'High', 4, 'ab', '1.0', 'deb', '/a', 'fixed', ?),
		       (1, 'CVE-1a', 'High', 4, 'b', '1.0', 'deb', '/b', 'fixed', ?)`, ts, ts); err != nil {
		t.Fatal(err)
	}
	sum, err := s.Summary(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if sum.NewLast7d != 2 {
		t.Fatalf("Summary.NewLast7d = %d, want 2 (no string-concat collision)", sum.NewLast7d)
	}
}

func TestCloseOptimizesAndCheckpointsWAL(t *testing.T) {
	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "close.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.IngestReport(ctx, IngestMeta{Host: "vm-1", Kind: "vm"}, fixture(t, "app-dir.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Summary(ctx); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if info, err := os.Stat(dbPath + "-wal"); err == nil && info.Size() > 0 {
		t.Fatalf("WAL file not truncated on Close: %d bytes", info.Size())
	}
	roDSN, err := sqliteDSN(dbPath, true)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", roDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var statRows int
	if err := raw.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_stat1`).Scan(&statRows); err != nil || statRows == 0 {
		t.Fatalf("expected PRAGMA optimize on Close to populate sqlite_stat1: rows=%d err=%v", statRows, err)
	}
}

func TestOpenRelativePath(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.MkdirAll("data", 0o700); err != nil {
		t.Fatal(err)
	}
	st, err := Open(filepath.Join("data", "labwarden.db"))
	if err != nil {
		t.Fatalf("Open(relative path): %v", err)
	}
	defer st.Close()
	if err := st.Ping(t.Context()); err != nil {
		t.Fatalf("Ping: %v", err)
	}
}

func TestStatsDailyDeferredAndFreshOnTrends(t *testing.T) {
	ctx := t.Context()
	s := openTest(t)
	res, err := s.IngestReport(ctx, IngestMeta{Host: "vm-daily", Kind: "vm"}, fixture(t, "app-dir.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rows int
	if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM stats_daily`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 0 {
		t.Fatalf("stats_daily rows right after IngestReport = %d, want 0 (deferred off write tx)", rows)
	}
	trends, err := s.Trends(ctx, 30)
	if err != nil || len(trends) != 1 || trends[0].Hosts != 1 || trends[0].Total == 0 {
		t.Fatalf("Trends after ingest = %+v, %v", trends, err)
	}
	before := trends[0].Total

	// Triage marks dirty without updating synchronously; Trends refreshes on demand.
	vid := res.NewFindings[0].VulnID
	if err := s.SetTriageRule(ctx, vid, TriageScope{Scope: "global"}, "ignored", "test", ""); err != nil {
		t.Fatal(err)
	}
	var staleTotal int
	if err := s.r.QueryRowContext(ctx, `SELECT total FROM stats_daily`).Scan(&staleTotal); err != nil {
		t.Fatal(err)
	}
	if staleTotal != before {
		t.Fatalf("stats_daily updated synchronously on SetTriageRule: %d -> %d", before, staleTotal)
	}
	trends, err = s.Trends(ctx, 30)
	if err != nil || len(trends) != 1 || trends[0].Total >= before {
		t.Fatalf("Trends after triage = %+v (before=%d), %v", trends, before, err)
	}

	// Group change in UpdateHost affects group-scoped triage rules and must mark stats_daily dirty.
	if _, err := s.Heartbeat(ctx, IngestMeta{Host: "vm-silenced-seed", Kind: "vm", Group: "silenced"}); err != nil {
		t.Fatal(err)
	}
	vid2 := res.NewFindings[1].VulnID
	if err := s.SetTriageRule(ctx, vid2, TriageScope{Scope: "group", Group: "silenced"}, "ignored", "grp", ""); err != nil {
		t.Fatal(err)
	}
	trends, err = s.Trends(ctx, 30)
	if err != nil || len(trends) != 1 {
		t.Fatalf("Trends before group move = %+v, %v", trends, err)
	}
	beforeMove := trends[0].Total
	grp := "silenced"
	if err := s.UpdateHost(ctx, res.HostID, &grp, nil); err != nil {
		t.Fatal(err)
	}
	trends, err = s.Trends(ctx, 30)
	if err != nil || len(trends) != 1 || trends[0].Total >= beforeMove {
		t.Fatalf("Trends after UpdateHost grp change = %+v (before=%d), %v", trends, beforeMove, err)
	}

	// DeleteHost also refreshes via Trends.
	if err := s.DeleteHost(ctx, res.HostID); err != nil {
		t.Fatal(err)
	}
	trends, err = s.Trends(ctx, 30)
	if err != nil || len(trends) != 1 || trends[0].Hosts != 0 || trends[0].Total != 0 {
		t.Fatalf("Trends after DeleteHost = %+v, %v", trends, err)
	}
}

func TestTrendsServesCachedRowsWhenWriterBusy(t *testing.T) {
	ctx := t.Context()
	s := openTest(t)
	if _, err := s.IngestReport(ctx, IngestMeta{Host: "vm-busy-trends", Kind: "vm"}, fixture(t, "app-dir.json")); err != nil {
		t.Fatal(err)
	}
	// Populate an initial cached row and confirm RefreshDaily clears dailyDirty.
	if err := s.RefreshDaily(ctx); err != nil {
		t.Fatal(err)
	}
	if s.dailyDirty.Load() {
		t.Fatalf("expected RefreshDaily to clear dailyDirty")
	}
	s.markDailyDirty()

	// Hold s.w exclusively while calling Trends with a bounded caller context.
	locked := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		tx, err := s.w.BeginTx(ctx, nil)
		if err != nil {
			done <- err
			return
		}
		close(locked)
		<-release
		done <- tx.Rollback()
	}()
	<-locked
	defer func() {
		close(release)
		if err := <-done; err != nil {
			t.Errorf("release writer lock: %v", err)
		}
	}()

	callCtx, cancel := context.WithTimeout(ctx, 1*time.Second)
	defer cancel()
	trends, err := s.Trends(callCtx, 30)
	if err != nil {
		t.Fatalf("Trends under busy writer failed: %v (want graceful fallback to cached stats_daily)", err)
	}
	if len(trends) != 1 || trends[0].Hosts != 1 {
		t.Fatalf("Trends under busy writer = %+v, want 1 cached row", trends)
	}
	if !s.dailyDirty.Load() {
		t.Fatalf("dailyDirty should stay true when writer-busy refresh was skipped")
	}
}

func TestTrendsReturnsImmediatelyWhenDailyMuHeld(t *testing.T) {
	ctx := t.Context()
	s := openTest(t)
	if _, err := s.IngestReport(ctx, IngestMeta{Host: "vm-trylock", Kind: "vm"}, fixture(t, "app-dir.json")); err != nil {
		t.Fatal(err)
	}
	if err := s.RefreshDaily(ctx); err != nil {
		t.Fatal(err)
	}
	s.markDailyDirty()

	// Simulate an in-progress housekeeping refresh holding dailyMu.
	s.dailyMu.Lock()
	done := make(chan struct{})
	var trends []DailyStat
	var err error
	go func() {
		trends, err = s.Trends(ctx, 30)
		close(done)
	}()
	select {
	case <-done:
		s.dailyMu.Unlock()
	case <-time.After(150 * time.Millisecond):
		s.dailyMu.Unlock()
		<-done
		t.Fatalf("Trends blocked while dailyMu was held by another refresh (want immediate fallback via TryLock)")
	}
	if err != nil || len(trends) != 1 {
		t.Fatalf("Trends = (%+v, %v), want 1 cached row", trends, err)
	}
}

func TestMigrateV13ToCurrent(t *testing.T) {
	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "v13.db")
	dsn, err := sqliteDSN(dbPath, false)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 13; i++ {
		if _, err := raw.Exec(migrations[i]); err != nil {
			t.Fatalf("apply v%d: %v", i+1, err)
		}
		if _, err := raw.Exec(`INSERT INTO schema_migrations(version) VALUES (?)`, i+1); err != nil {
			t.Fatal(err)
		}
	}
	ts := "2026-01-15T12:00:00Z"
	seeds := []string{
		`INSERT INTO hosts(id, name, kind, grp, first_seen, last_seen) VALUES (1, 'vm-1', 'vm', 'lab', '` + ts + `', '` + ts + `')`,
		`INSERT INTO targets(id, host_id, name, type, latest_scan_id, first_seen, last_scanned) VALUES (10, 1, '/', 'filesystem', 100, '` + ts + `', '` + ts + `')`,
		`INSERT INTO scans(id, target_id, host_id, scanned_at, received_at) VALUES (100, 10, 1, '` + ts + `', '` + ts + `')`,
		`INSERT INTO vulns(id, severity, first_seen, updated_at) VALUES ('CVE-1', 'High', '` + ts + `', '` + ts + `')`,
		`INSERT INTO findings(scan_id, vuln_id, severity, sev_rank, pkg_name, pkg_version, pkg_type, location, fix_state, first_seen) VALUES (100, 'CVE-1', 'High', 4, 'openssl', '3.0', 'deb', '/usr/lib', 'fixed', '` + ts + `')`,
		`INSERT INTO target_packages(target_id, seq, name, version, type) VALUES (10, 0, 'openssl', '3.0', 'deb')`,
		`INSERT INTO notify_pending(host_id, host, target_id, target, kind, vuln_id, severity, pkg_name, pkg_version, created_at)
			VALUES (1, 'vm-1', 10, '/', 'scan', 'CVE-1', 'High', 'openssl', '3.0', '` + ts + `')`,
		`INSERT INTO sessions(id_hash, created_at, expires_at, last_seen, ip, user_agent, pw_fp)
			VALUES ('h1', '` + ts + `', '2027-01-15T12:00:00Z', '` + ts + `', '10.0.0.1', 'test', 'fp')`,
		`INSERT INTO events(ts, level, source, host, message) VALUES ('` + ts + `', 'info', 'ingest', 'vm-1', 'ok')`,
	}
	for _, stmt := range seeds {
		if _, err := raw.Exec(stmt); err != nil {
			t.Fatalf("seed: %v\n%s", err, stmt)
		}
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}

	s, err := Open(dbPath)
	if err != nil {
		t.Fatalf("migrate v13 -> current: %v", err)
	}
	defer s.Close()

	var ver int
	if err := s.r.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&ver); err != nil || ver < 14 {
		t.Fatalf("schema version = %d (err %v), want >= 14", ver, err)
	}
	for _, tbl := range []string{"hosts", "targets", "scans", "findings", "target_packages", "notify_pending", "sessions", "events"} {
		var n int
		if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+tbl).Scan(&n); err != nil || n != 1 {
			t.Fatalf("%s count = %d (err %v), want 1", tbl, n, err)
		}
	}
	wantIndexes := []string{
		"targets_latest_live",
		"scans_received",
		"findings_scan_key",
		"findings_pkg_lookup",
		"target_packages_type",
		"notify_pending_host",
		"notify_pending_target",
		"sessions_last_seen",
		"events_host",
		"events_level",
		"events_source",
	}
	for _, idx := range wantIndexes {
		var exists int
		if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name=?`, idx).Scan(&exists); err != nil || exists != 1 {
			t.Errorf("expected index %s to exist (count=%d, err=%v)", idx, exists, err)
		}
	}
	for _, dropped := range []string{"events_ts", "notify_pending_created", "findings_scan"} {
		var exists int
		if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name=?`, dropped).Scan(&exists); err != nil || exists != 0 {
			t.Errorf("expected redundant/unused index %s to be dropped (count=%d, err=%v)", dropped, exists, err)
		}
	}
}

func TestQueryPlansUseMigration14Indexes(t *testing.T) {
	ctx := t.Context()
	s := openTest(t)
	res, err := s.IngestReport(ctx, IngestMeta{Host: "vm-plan", Kind: "vm"}, fixture(t, "app-dir.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReplaceTargetPackages(ctx, res.TargetID, "sha-plan", []PackageEntry{
		{Name: "openssl", Version: "3.0", Type: "deb"},
		{Name: "stdlib", Version: "1.24", Type: "go-module"},
	}); err != nil {
		t.Fatal(err)
	}
	_ = s.AddEvent(ctx, Event{Level: "info", Source: "ingest", Host: "vm-plan", RunID: "r1", Message: "ok"})
	if _, err := s.w.ExecContext(ctx, `ANALYZE`); err != nil {
		t.Fatal(err)
	}

	planOf := func(q string, args ...any) string {
		rows, err := s.r.QueryContext(ctx, "EXPLAIN QUERY PLAN "+q, args...)
		if err != nil {
			t.Fatalf("EXPLAIN %s: %v", q, err)
		}
		defer rows.Close()
		var parts []string
		for rows.Next() {
			var id, parent, notused int
			var detail string
			if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
				t.Fatal(err)
			}
			parts = append(parts, detail)
		}
		return strings.Join(parts, " | ")
	}

	cases := []struct {
		name      string
		query     string
		args      []any
		wantIndex string
	}{
		{
			name:      "scans received_at range",
			query:     `SELECT COUNT(*) FROM scans WHERE received_at >= ?`,
			args:      []any{"2026-01-01T00:00:00Z"},
			wantIndex: "scans_received",
		},
		{
			name:      "target_packages distinct ecosystems",
			query:     `SELECT DISTINCT type FROM target_packages WHERE type <> '' ORDER BY type`,
			wantIndex: "target_packages_type",
		},
		{
			name:      "live targets by latest_scan_id",
			query:     `SELECT host_id FROM targets WHERE latest_scan_id = ? AND retired_at IS NULL`,
			args:      []any{res.ScanID},
			wantIndex: "targets_latest_live",
		},
		{
			name:      "events by host ordered by id desc",
			query:     `SELECT id, message FROM events WHERE host = ? ORDER BY id DESC LIMIT 50`,
			args:      []any{"vm-plan"},
			wantIndex: "events_host",
		},
		{
			name:      "events by level ordered by id desc",
			query:     `SELECT id, message FROM events WHERE level = ? ORDER BY id DESC LIMIT 50`,
			args:      []any{"info"},
			wantIndex: "events_level",
		},
		{
			name:      "events by source ordered by id desc",
			query:     `SELECT id, message FROM events WHERE source = ? ORDER BY id DESC LIMIT 50`,
			args:      []any{"ingest"},
			wantIndex: "events_source",
		},
		{
			name:      "scan diff findings key probe",
			query:     `SELECT 1 FROM findings p WHERE p.scan_id=? AND p.vuln_id=? AND p.pkg_name=? AND p.pkg_type=? AND p.location=?`,
			args:      []any{res.ScanID, "CVE-1", "openssl", "deb", "/usr/lib"},
			wantIndex: "findings_scan_key",
		},
		{
			name:      "findings package lookup",
			query:     `SELECT scan_id FROM findings WHERE pkg_name=? AND pkg_version=? AND pkg_type=?`,
			args:      []any{"openssl", "3.0", "deb"},
			wantIndex: "findings_pkg_lookup",
		},
		{
			name:      "notify_pending host cascade",
			query:     `DELETE FROM notify_pending WHERE host_id = ?`,
			args:      []any{res.HostID},
			wantIndex: "notify_pending_host",
		},
		{
			name:      "notify_pending target cascade",
			query:     `DELETE FROM notify_pending WHERE target_id = ?`,
			args:      []any{res.TargetID},
			wantIndex: "notify_pending_target",
		},
		{
			name:      "sessions prune by last_seen",
			query:     `DELETE FROM sessions WHERE last_seen <= ?`,
			args:      []any{"2026-01-01T00:00:00Z"},
			wantIndex: "sessions_last_seen",
		},
	}
	for _, tc := range cases {
		plan := planOf(tc.query, tc.args...)
		if !strings.Contains(plan, tc.wantIndex) {
			t.Errorf("%s: plan %q does not use %s", tc.name, plan, tc.wantIndex)
		}
	}
}

func TestTriageAtomicAgainstConcurrentDeleteHost(t *testing.T) {
	ctx := t.Context()
	s := openTest(t)
	rep := fixture(t, "app-dir.json")
	for i := range 30 {
		host := fmt.Sprintf("race-host-%d", i)
		res, err := s.IngestReport(ctx, IngestMeta{Host: host, Kind: "vm"}, rep)
		if err != nil {
			t.Fatal(err)
		}
		vid := res.NewFindings[0].VulnID
		start := make(chan struct{})
		done := make(chan struct{}, 2)
		go func() {
			<-start
			if i%2 == 0 {
				_ = s.SetTriageRule(ctx, vid, TriageScope{Scope: "host", HostID: res.HostID}, "ignored", "race", "")
			} else {
				_, _, _ = s.BulkSetTriage(ctx, []string{vid}, TriageScope{Scope: "host", HostID: res.HostID}, "ignored", "race", "")
			}
			done <- struct{}{}
		}()
		go func() {
			<-start
			_ = s.DeleteHost(ctx, res.HostID)
			done <- struct{}{}
		}()
		close(start)
		<-done
		<-done
	}
	var orphans int
	if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM triage_rules WHERE scope='host' AND host_id NOT IN (SELECT id FROM hosts)`).Scan(&orphans); err != nil {
		t.Fatal(err)
	}
	if orphans != 0 {
		t.Fatalf("orphaned host triage_rules after concurrent SetTriage/BulkSetTriage + DeleteHost = %d, want 0", orphans)
	}
}

func TestDueCentralTargetsSingleQuery(t *testing.T) {
	ctx := t.Context()
	s := openTest(t)

	neverRun, err := s.CreateCentralTarget(ctx, CentralTarget{Ref: "a/never:1", HostName: "central", IntervalMin: 60})
	if err != nil {
		t.Fatal(err)
	}
	recent, err := s.CreateCentralTarget(ctx, CentralTarget{Ref: "b/recent:1", HostName: "central", IntervalMin: 60})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.MarkCentralRun(ctx, recent.ID, "ok"); err != nil {
		t.Fatal(err)
	}
	elapsed, err := s.CreateCentralTarget(ctx, CentralTarget{Ref: "c/elapsed:1", HostName: "central", IntervalMin: 30})
	if err != nil {
		t.Fatal(err)
	}
	oldTS := time.Now().UTC().Add(-2 * time.Hour).Format(time.RFC3339)
	if _, err := s.w.ExecContext(ctx, `UPDATE central_targets SET last_run=? WHERE id=?`, oldTS, elapsed.ID); err != nil {
		t.Fatal(err)
	}
	disabled, err := s.CreateCentralTarget(ctx, CentralTarget{Ref: "d/disabled:1", HostName: "central", IntervalMin: 15})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetCentralTargetEnabled(ctx, disabled.ID, false); err != nil {
		t.Fatal(err)
	}
	corrupt, err := s.CreateCentralTarget(ctx, CentralTarget{Ref: "e/corrupt:1", HostName: "central", IntervalMin: 60})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.w.ExecContext(ctx, `UPDATE central_targets SET last_run='not-a-timestamp' WHERE id=?`, corrupt.ID); err != nil {
		t.Fatal(err)
	}

	due, err := s.DueCentralTargets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(due) != 3 || due[0].ID != neverRun.ID || due[1].ID != elapsed.ID || due[2].ID != corrupt.ID {
		t.Fatalf("DueCentralTargets = %+v, want [%d, %d, %d]", due, neverRun.ID, elapsed.ID, corrupt.ID)
	}
}

func TestListPackagesPaginateFirstParity(t *testing.T) {
	ctx := t.Context()
	s := openTest(t)
	res, err := s.IngestReport(ctx, IngestMeta{Host: "vm-pkg-opt", Kind: "vm", SBOMSHA: "sha-opt", SBOMSize: 10}, fixture(t, "app-dir.json"))
	if err != nil {
		t.Fatal(err)
	}
	vulnPkg := res.NewFindings[0]
	if _, err := s.ReplaceTargetPackages(ctx, res.TargetID, "sha-opt", []PackageEntry{
		{Name: "aaa-clean", Version: "1.0", Type: "deb"},
		{Name: vulnPkg.PkgName, Version: vulnPkg.PkgVersion, Type: "python"},
		{Name: "zzz-clean", Version: "2.0", Type: "deb"},
	}); err != nil {
		t.Fatal(err)
	}
	// Exact Q match should rank first on paginate-first path.
	qRes, err := s.ListPackages(ctx, PackageFilter{Q: "zzz-clean"}, Page{Page: 1, Size: 10, Sort: "name", Order: "asc"})
	if err != nil || qRes.Total != 1 || len(qRes.Items) != 1 || qRes.Items[0].Name != "zzz-clean" {
		t.Fatalf("ListPackages(Q=zzz-clean) = %+v, %v", qRes, err)
	}
	// Paginated default path vs vulns-sort path should agree on Total and per-package vuln counts.
	p1, err := s.ListPackages(ctx, PackageFilter{}, Page{Page: 1, Size: 2, Sort: "name", Order: "asc"})
	if err != nil || p1.Total != 3 || len(p1.Items) != 2 {
		t.Fatalf("ListPackages page 1 = %+v, %v", p1, err)
	}
	p2, err := s.ListPackages(ctx, PackageFilter{}, Page{Page: 2, Size: 2, Sort: "name", Order: "asc"})
	if err != nil || p2.Total != 3 || len(p2.Items) != 1 {
		t.Fatalf("ListPackages page 2 = %+v, %v", p2, err)
	}
	byVulns, err := s.ListPackages(ctx, PackageFilter{}, Page{Page: 1, Size: 10, Sort: "vulns", Order: "desc"})
	if err != nil || byVulns.Total != 3 || len(byVulns.Items) != 3 {
		t.Fatalf("ListPackages(sort=vulns) = %+v, %v", byVulns, err)
	}
	gotVulns := map[string]int{}
	for _, it := range append(p1.Items, p2.Items...) {
		gotVulns[it.Name] = it.Vulns
	}
	for _, it := range byVulns.Items {
		if gotVulns[it.Name] != it.Vulns {
			t.Fatalf("vuln count mismatch for %s: paginate-first=%d, vulns-sort=%d", it.Name, gotVulns[it.Name], it.Vulns)
		}
	}
	// Verify all non-vulns sort keys (hosts, version, type) and Q exact-match ranking work on the paginate-first path.
	for _, sort := range []string{"hosts", "version", "type"} {
		for _, ord := range []string{"asc", "desc"} {
			got, err := s.ListPackages(ctx, PackageFilter{}, Page{Page: 1, Size: 10, Sort: sort, Order: ord})
			if err != nil || got.Total != 3 || len(got.Items) != 3 {
				t.Fatalf("ListPackages(sort=%s, order=%s) = %+v, %v", sort, ord, got, err)
			}
		}
	}
	// Q ranking: exact name match ranks before substring match.
	res2, err := s.IngestReport(ctx, IngestMeta{Host: "vm-pkg-opt-2", Kind: "vm", SBOMSHA: "sha-opt-2", SBOMSize: 10}, fixture(t, "app-dir.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReplaceTargetPackages(ctx, res2.TargetID, "sha-opt-2", []PackageEntry{
		{Name: "foo-lib", Version: "1.0", Type: "deb"},
		{Name: "foo", Version: "2.0", Type: "deb"},
	}); err != nil {
		t.Fatal(err)
	}
	ranked, err := s.ListPackages(ctx, PackageFilter{Q: "foo"}, Page{Page: 1, Size: 10})
	if err != nil || len(ranked.Items) != 2 || ranked.Items[0].Name != "foo" {
		t.Fatalf("ListPackages(Q=foo) ranked = %+v, %v", ranked, err)
	}
}

func TestStreamFindingsSnapshotAndCancellation(t *testing.T) {
	ctx := t.Context()
	s := openTest(t)
	rep := fixture(t, "app-dir.json")
	if _, err := s.IngestReport(ctx, IngestMeta{Host: "vm-stream-1", Kind: "vm"}, rep); err != nil {
		t.Fatal(err)
	}
	want, err := s.ListFindings(ctx, FindingFilter{}, Page{Page: 1, Size: 500, Sort: "severity", Order: "desc"})
	if err != nil || want.Total < 2 {
		t.Fatalf("ListFindings = %+v, %v", want, err)
	}

	// Single-snapshot isolation: ingesting a second host mid-stream must not
	// leak into the already-open ReadOnly transaction.
	var streamed []FindingRow
	ingestedMidStream := false
	err = s.StreamFindings(ctx, FindingFilter{}, Page{Sort: "severity", Order: "desc"}, func(r FindingRow) error {
		streamed = append(streamed, r)
		if !ingestedMidStream {
			ingestedMidStream = true
			if _, err := s.IngestReport(ctx, IngestMeta{Host: "vm-stream-2", Kind: "vm"}, rep); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("StreamFindings: %v", err)
	}
	if len(streamed) != want.Total {
		t.Fatalf("streamed %d rows across concurrent ingest, want %d (initial snapshot)", len(streamed), want.Total)
	}
	for i := range streamed {
		if streamed[i].ID != want.Items[i].ID {
			t.Fatalf("row %d ID = %d, want %d", i, streamed[i].ID, want.Items[i].ID)
		}
	}

	// Early stop from callback error stops iteration immediately.
	stopErr := errors.New("stop early")
	seen := 0
	if err := s.StreamFindings(ctx, FindingFilter{}, Page{}, func(r FindingRow) error {
		seen++
		return stopErr
	}); !errors.Is(err, stopErr) || seen != 1 {
		t.Fatalf("early stop = (%v, seen=%d), want (stopErr, 1)", err, seen)
	}

	// Context cancellation stops iteration cleanly.
	cctx, cancel := context.WithCancel(ctx)
	seen = 0
	if err := s.StreamFindings(cctx, FindingFilter{}, Page{}, func(r FindingRow) error {
		seen++
		cancel()
		return nil
	}); !errors.Is(err, context.Canceled) || seen != 1 {
		t.Fatalf("canceled stream = (%v, seen=%d), want (context.Canceled, 1)", err, seen)
	}
}
