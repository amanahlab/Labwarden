package store

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/coronas2k/labwarden/server/internal/grype"
	"github.com/coronas2k/labwarden/server/internal/registry"
)

func TestReplaceHostImagesAndList(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	for _, h := range []string{"docker-1", "docker-2"} {
		if _, err := s.Heartbeat(ctx, IngestMeta{Host: h, Kind: "docker"}); err != nil {
			t.Fatal(err)
		}
	}
	id := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	nginx := ContainerImage{Ref: "nginx:1.27", Registry: "docker.io", Repository: "docker.io/library/nginx", Tag: "1.27",
		ImageID: id("1"), RepoDigest: id("a"), ImageCreated: "2026-01-02T03:04:05Z"}
	web1, web2 := nginx, nginx
	web1.Container, web2.Container = "web", "web-2"
	local := ContainerImage{Container: "app", Ref: "myapp", Registry: "docker.io", Repository: "docker.io/library/myapp", Tag: "latest", ImageID: id("2")}
	pinned := ContainerImage{Container: "proxy", Ref: "ghcr.io/x/proxy@" + id("c"), Registry: "ghcr.io", Repository: "ghcr.io/x/proxy",
		PinnedDigest: id("c"), ImageID: id("3"), RepoDigest: id("c")}
	if err := s.ReplaceHostImages(ctx, "docker-1", []ContainerImage{web1, web2, local, pinned}); err != nil {
		t.Fatal(err)
	}
	web3 := nginx
	web3.Container, web3.ImageID = "edge", id("4") // another platform, same pulled digest
	if err := s.ReplaceHostImages(ctx, "docker-2", []ContainerImage{web3}); err != nil {
		t.Fatal(err)
	}

	all, err := s.ListImages(ctx, ImageFilter{}, Page{Sort: "name", Order: "asc"})
	if err != nil {
		t.Fatal(err)
	}
	if all.Total != 3 {
		t.Fatalf("total = %d, want 3 (nginx across both hosts, myapp, proxy): %+v", all.Total, all.Items)
	}
	byName := map[string]ImageRow{}
	for _, r := range all.Items {
		byName[r.Name] = r
	}
	n := byName["nginx"]
	if n.Status != "unchecked" || n.Containers != 3 || len(n.Hosts) != 2 || n.ImageCreated != "2026-01-02T03:04:05Z" {
		t.Errorf("nginx row = %+v", n)
	}
	if len(n.Hosts[0].Containers)+len(n.Hosts[1].Containers) != 3 {
		t.Errorf("nginx containers = %+v", n.Hosts)
	}
	if byName["myapp"].Status != "local" {
		t.Errorf("myapp status = %q, want local", byName["myapp"].Status)
	}
	if p := byName["ghcr.io/x/proxy"]; p.Status != "pinned" || p.PinnedDigest != id("c") {
		t.Errorf("proxy row = %+v", p)
	}

	for _, c := range []struct {
		f    ImageFilter
		want int
	}{
		{ImageFilter{Status: "local"}, 1},
		{ImageFilter{Registry: "ghcr.io"}, 1},
		{ImageFilter{Q: "edge"}, 1},
		{ImageFilter{HostID: 2}, 1},
	} {
		got, err := s.ListImages(ctx, c.f, Page{})
		if err != nil || got.Total != c.want {
			t.Errorf("ListImages(%+v) total = %v (%v), want %d", c.f, got, err, c.want)
		}
	}
	// An unknown sort key falls back to the default instead of reaching SQL.
	if _, err := s.ListImages(ctx, ImageFilter{}, Page{Sort: "1; DROP TABLE hosts"}); err != nil {
		t.Errorf("unknown sort: %v", err)
	}

	// The next report replaces the list: stopped containers disappear.
	if err := s.ReplaceHostImages(ctx, "docker-1", []ContainerImage{web1}); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ListImages(ctx, ImageFilter{HostID: 1}, Page{}); got.Total != 1 || got.Items[0].Containers != 1 {
		t.Errorf("after replace: %+v", got)
	}
	if err := s.ReplaceHostImages(ctx, "docker-1", []ContainerImage{}); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ListImages(ctx, ImageFilter{HostID: 1}, Page{}); got.Total != 0 {
		t.Errorf("empty report kept %d images", got.Total)
	}

	// Deleting a host drops its containers.
	if err := s.DeleteHost(ctx, 2); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ListImages(ctx, ImageFilter{}, Page{}); got.Total != 0 {
		t.Errorf("deleted host left %d images", got.Total)
	}
	if regs, err := s.ImageRegistries(ctx); err != nil || len(regs) != 0 {
		t.Errorf("registries = %v, %v", regs, err)
	}
	if hosts, err := s.ImageHosts(ctx); err != nil || len(hosts) != 0 {
		t.Errorf("hosts = %v, %v", hosts, err)
	}
}

// The update age counts from the first upstream build after the running one,
// and a check that could not list the tags never claims "up to date".
func TestImageCheckHistoryAndListing(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	if _, err := s.Heartbeat(ctx, IngestMeta{Host: "docker-1", Kind: "docker"}); err != nil {
		t.Fatal(err)
	}
	id := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	const nginx, app, redis = "docker.io/library/nginx", "ghcr.io/x/app", "docker.io/library/redis"
	running := []ContainerImage{
		{Container: "web", Ref: "nginx:1.27", Registry: "docker.io", Repository: nginx, Tag: "1.27", ImageID: id("1"), RepoDigest: id("a")},
		{Container: "app", Ref: "ghcr.io/x/app:2.0.0", Registry: "ghcr.io", Repository: app, Tag: "2.0.0", ImageID: id("2"), RepoDigest: id("c")},
		{Container: "cache", Ref: "redis:7", Registry: "docker.io", Repository: redis, Tag: "7", ImageID: id("3"), RepoDigest: id("r")},
	}
	if err := s.ReplaceHostImages(ctx, "docker-1", running); err != nil {
		t.Fatal(err)
	}
	row := func(repo string) ImageRow {
		t.Helper()
		got, err := s.ListImages(ctx, ImageFilter{Q: strings.TrimPrefix(repo, "docker.io/library/")}, Page{Size: 100})
		if err != nil || len(got.Items) != 1 {
			t.Fatalf("row %s: %+v, %v", repo, got, err)
		}
		return got.Items[0]
	}
	save := func(repo, tag string, r registry.Result) {
		t.Helper()
		if err := s.SaveImageCheck(ctx, repo, tag, r); err != nil {
			t.Fatal(err)
		}
	}
	seen := func(digest, at string) {
		t.Helper()
		if _, err := s.w.ExecContext(ctx, `UPDATE image_upstream_digests SET first_seen=? WHERE digest=?`, at, digest); err != nil {
			t.Fatal(err)
		}
	}

	// Upstream moves a -> b -> c while the host runs a: the update is as old as b.
	save(nginx, "1.27", registry.Result{Outcome: registry.OK, Digest: id("a"), Listed: true})
	seen(id("a"), "2026-01-01T00:00:00Z")
	save(nginx, "1.27", registry.Result{Outcome: registry.OK, Digest: id("b"), Listed: true})
	seen(id("b"), "2026-02-01T00:00:00Z")
	save(nginx, "1.27", registry.Result{Outcome: registry.OK, Digest: id("c"), Listed: true})
	if r := row(nginx); !r.Drift || r.UpdateSince != "2026-02-01T00:00:00Z" {
		t.Errorf("a -> b -> c: %+v", r)
	}
	// Upstream never pointed at the running build: since the first check.
	save(redis, "7", registry.Result{Outcome: registry.OK, Digest: id("x"), Listed: true})
	seen(id("x"), "2026-03-01T00:00:00Z")
	save(redis, "7", registry.Result{Outcome: registry.OK, Digest: id("y"), Listed: true})
	if r := row(redis); !r.Drift || r.UpdateSince != "2026-03-01T00:00:00Z" {
		t.Errorf("never seen: %+v", r)
	}

	// The tag list failed on the first check: newer versions are unknown.
	unlisted := registry.Result{Outcome: registry.OK, Digest: id("c"), Error: "could not list tags: boom"}
	save(app, "2.0.0", unlisted)
	if r := row(app); r.Status != "error" || r.CheckError != unlisted.Error || r.UpstreamDigest != id("c") {
		t.Errorf("first check unlisted: %+v", r)
	}
	save(app, "2.0.0", registry.Result{Outcome: registry.OK, Digest: id("c"), Listed: true})
	if r := row(app); r.Status != "current" || r.CheckError != "" {
		t.Errorf("listed: %+v", r)
	}
	// Later list failures and rate limits keep the last good result, with a note.
	save(app, "2.0.0", unlisted)
	if r := row(app); r.Status != "current" || r.CheckError != unlisted.Error {
		t.Errorf("unlisted after listed: %+v", r)
	}
	save(app, "2.0.0", registry.Result{Outcome: registry.RateLimited, Error: "rate limited by the registry"})
	if r := row(app); r.Status != "current" || r.CheckError == "" {
		t.Errorf("rate limited after good: %+v", r)
	}

	// The history goes with the last container that runs the tag.
	if err := s.ReplaceHostImages(ctx, "docker-1", running[:1]); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PruneImageChecks(ctx); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM image_upstream_digests WHERE repository <> ?`, nginx).Scan(&left); err != nil || left != 0 {
		t.Errorf("history left after prune: %d, %v", left, err)
	}
}

// imageCounts derives the severity/count fields an image row should show
// from a report's normalized findings.
func imageCounts(rep *grype.Report) (c Counts, vulns, kev int) {
	seen := map[string]bool{}
	seenKEV := map[string]bool{}
	for _, f := range mustFindings(rep) {
		c.Total++
		switch f.Severity {
		case "Critical":
			c.Critical++
		case "High":
			c.High++
		case "Medium":
			c.Medium++
		case "Low":
			c.Low++
		case "Negligible":
			c.Negligible++
		default:
			c.Unknown++
		}
		if f.FixState == "fixed" {
			c.Fixable++
		}
		seen[f.VulnID] = true
		if f.KEV {
			seenKEV[f.VulnID] = true
		}
	}
	return c, len(seen), len(seenKEV)
}

func checkImageCounts(t *testing.T, r ImageRow, c Counts, vulns, kev int) {
	t.Helper()
	if r.Counts != c || r.Vulns != vulns || r.KEV != kev {
		t.Errorf("%s: counts %+v vulns %d kev %d, want %+v vulns %d kev %d", r.Name, r.Counts, r.Vulns, r.KEV, c, vulns, kev)
	}
	want := c.Critical*100 + c.High*20 + c.Medium*5 + c.Low + kev*50
	if r.Score != want {
		t.Errorf("%s: score %d, want %d", r.Name, r.Score, want)
	}
}

// Containers link to their image's scan target whether the container list
// arrives before or after the report, and the findings show on the image
// row once, however many containers or hosts run the digest.
func TestImageTargetLinkingAndCounts(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	img := fixture(t, "alpine312.json")
	want, wantVulns, wantKEV := imageCounts(img)
	id := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	const repo = "docker.io/library/nginx"

	// Case 1, report first: a tagged ref links when the container list lands.
	if _, err := s.IngestReport(ctx, IngestMeta{Host: "vm-1", Kind: "vm", Target: "nginx:1.27"}, img); err != nil {
		t.Fatal(err)
	}
	web := ContainerImage{Container: "web", Ref: "nginx:1.27", Registry: "docker.io", Repository: repo, Tag: "1.27",
		ImageID: id("1"), RepoDigest: id("a")}
	if err := s.ReplaceHostImages(ctx, "vm-1", []ContainerImage{web}); err != nil {
		t.Fatal(err)
	}

	// Case 2: pinned ref (its name is the whole Config.Image string).
	pinnedRef := "nginx@sha256:" + strings.Repeat("c", 64)
	pinned := ContainerImage{Container: "proxy", Ref: pinnedRef, Registry: "docker.io", Repository: repo,
		PinnedDigest: id("c"), ImageID: id("3"), RepoDigest: id("c")}

	// Case 3: a bare image ID links to the 12-char truncated target name.
	byID := ContainerImage{Container: "by-id", Ref: id("4"), ImageID: id("4")}

	// Case 4: a local build (no repo digest) still links by its ref name.
	local := ContainerImage{Container: "app", Ref: "myapp:latest", Registry: "docker.io", Repository: "docker.io/library/myapp",
		Tag: "latest", ImageID: id("5")}

	if _, err := s.IngestReport(ctx, IngestMeta{Host: "docker-1", Kind: "docker", Target: pinnedRef}, img); err != nil {
		t.Fatal(err)
	}
	if _, err := s.IngestReport(ctx, IngestMeta{Host: "docker-1", Kind: "docker", Target: shortID(id("4"))}, img); err != nil {
		t.Fatal(err)
	}
	if _, err := s.IngestReport(ctx, IngestMeta{Host: "docker-1", Kind: "docker", Target: "myapp:latest"}, img); err != nil {
		t.Fatal(err)
	}
	// Case 5: two containers share one image_id under different spellings of
	// the same ref; the agent scans one target (named "nginx:1.27").
	twinA := ContainerImage{Container: "twin-a", Ref: "nginx:1.27", Registry: "docker.io", Repository: repo, Tag: "1.27",
		ImageID: id("6"), RepoDigest: id("b")}
	twinB := ContainerImage{Container: "twin-b", Ref: "docker.io/library/nginx:1.27", Registry: "docker.io", Repository: repo,
		Tag: "1.27", ImageID: id("6"), RepoDigest: id("b")}
	if _, err := s.IngestReport(ctx, IngestMeta{Host: "docker-1", Kind: "docker", Target: "nginx:1.27"}, img); err != nil {
		t.Fatal(err)
	}
	// Case 1, list first: vm-2 gets the container before its report.
	if _, err := s.Heartbeat(ctx, IngestMeta{Host: "vm-2", Kind: "vm"}); err != nil {
		t.Fatal(err)
	}
	web2 := web
	web2.Container = "web-2"
	if err := s.ReplaceHostImages(ctx, "vm-2", []ContainerImage{web2}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.IngestReport(ctx, IngestMeta{Host: "vm-2", Kind: "vm", Target: "nginx:1.27"}, img); err != nil {
		t.Fatal(err)
	}
	// A container with no matching scan target stays unlinked.
	ghost := ContainerImage{Container: "ghost", Ref: "unscanned:1", Registry: "docker.io",
		Repository: "docker.io/library/unscanned", Tag: "1", ImageID: id("9")}
	if err := s.ReplaceHostImages(ctx, "docker-1", []ContainerImage{pinned, byID, local, twinA, twinB, ghost}); err != nil {
		t.Fatal(err)
	}

	got, err := s.ListImages(ctx, ImageFilter{}, Page{Size: 100})
	if err != nil {
		t.Fatal(err)
	}
	if got.Total != 6 {
		t.Fatalf("total = %d, want 6 groups: %+v", got.Total, got.Items)
	}
	byKey := map[string]ImageRow{}
	for _, r := range got.Items {
		byKey[r.Name+"/"+r.Tag+"/"+r.Digest] = r
	}
	// nginx:1.27 groups by digest: id("a") on vm-1+vm-2, id("b") twins on docker-1.
	n1 := byKey["nginx/1.27/"+id("a")]
	if n1.Containers != 2 || len(n1.Hosts) != 2 {
		t.Fatalf("nginx@a group = %+v", n1)
	}
	checkImageCounts(t, n1, want, wantVulns, wantKEV) // two hosts, not doubled
	for _, h := range n1.Hosts {
		if h.TargetID == 0 {
			t.Errorf("host %s has no linked target", h.Name)
		}
	}
	n2 := byKey["nginx/1.27/"+id("b")]
	if n2.Containers != 2 || len(n2.Hosts) != 1 {
		t.Fatalf("twin group = %+v", n2)
	}
	checkImageCounts(t, n2, want, wantVulns, wantKEV) // two containers, one target
	if n2.TargetID == 0 || n2.Hosts[0].TargetID != n2.TargetID {
		t.Errorf("twin target_id = %d / %+v", n2.TargetID, n2.Hosts[0])
	}
	var tidA, tidB int64
	if err := s.r.QueryRowContext(ctx, `SELECT target_id FROM container_images WHERE container='twin-a'`).Scan(&tidA); err != nil {
		t.Fatal(err)
	}
	if err := s.r.QueryRowContext(ctx, `SELECT target_id FROM container_images WHERE container='twin-b'`).Scan(&tidB); err != nil {
		t.Fatal(err)
	}
	if tidA == 0 || tidA != tidB {
		t.Errorf("twin links: a=%d b=%d, want both on the same target", tidA, tidB)
	}

	p := byKey["nginx//"+id("c")] // pinned: no tag
	if p.Status != "pinned" || p.TargetID == 0 {
		t.Fatalf("pinned row = %+v", p)
	}
	checkImageCounts(t, p, want, wantVulns, wantKEV)

	b := byKey[shortID(id("4"))+"//"]
	if b.Name != shortID(id("4")) || b.TargetID == 0 {
		t.Fatalf("by-id row = %+v", b)
	}
	checkImageCounts(t, b, want, wantVulns, wantKEV)

	l := byKey["myapp/latest/"]
	if l.Status != "local" || l.TargetID == 0 {
		t.Fatalf("local row = %+v", l)
	}
	checkImageCounts(t, l, want, wantVulns, wantKEV)

	// Case 6, per-host view: only that host's linked targets count.
	h1, err := s.ListImages(ctx, ImageFilter{HostID: n1.Hosts[0].ID}, Page{})
	if err != nil || h1.Total != 1 {
		t.Fatalf("host filter = %+v, %v", h1, err)
	}
	checkImageCounts(t, h1.Items[0], want, wantVulns, wantKEV)

	// Case 7: retiring the target clears the containers' link.
	retired, err := s.CompleteRun(ctx, IngestMeta{Host: "vm-1"}, "ok", []string{})
	if err != nil || retired == 0 {
		t.Fatalf("retired %d, %v", retired, err)
	}
	var nulls int
	if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM container_images WHERE host_id =
		(SELECT id FROM hosts WHERE name='vm-1') AND target_id IS NULL`).Scan(&nulls); err != nil || nulls != 1 {
		t.Fatalf("cleared links = %d, %v", nulls, err)
	}
	got, _ = s.ListImages(ctx, ImageFilter{HostID: n1.Hosts[0].ID}, Page{})
	if got.Items[0].Total != 0 || got.Items[0].TargetID != 0 {
		t.Errorf("retired target still counted: %+v", got.Items[0])
	}

	// Case 8: filters and sorts on the new metrics. Five groups have
	// findings; the unlinked "ghost" has none.
	if v, _ := s.ListImages(ctx, ImageFilter{Vulnerable: true}, Page{}); v.Total != 5 {
		t.Errorf("vulnerable total = %d, want 5", v.Total)
	}
	if v, _ := s.ListImages(ctx, ImageFilter{KEV: true}, Page{}); v.Total != 0 && wantKEV == 0 {
		t.Errorf("kev filter total = %d, want 0 (fixture has no KEV)", v.Total)
	}
	for _, c := range []struct {
		sev  []string
		want int
	}{
		{[]string{"Critical"}, 5},
		{[]string{"High", "Medium"}, 5},
		{[]string{"Bogus"}, 6}, // unknown names are ignored: no filter
	} {
		v, err := s.ListImages(ctx, ImageFilter{Severity: c.sev}, Page{})
		if err != nil || v.Total != c.want {
			t.Errorf("severity %v: total %d (%v), want %d", c.sev, v.Total, err, c.want)
		}
	}
	if wantKEV == 0 {
		// Mark one vuln KEV to exercise the filter and sort.
		fl, err := s.ListFindings(ctx, FindingFilter{}, Page{Size: 1})
		if err != nil || len(fl.Items) == 0 {
			t.Fatalf("findings: %v", err)
		}
		if _, err := s.w.ExecContext(ctx, `UPDATE findings SET kev=1 WHERE vuln_id=?`, fl.Items[0].VulnID); err != nil {
			t.Fatal(err)
		}
		if v, _ := s.ListImages(ctx, ImageFilter{KEV: true}, Page{}); v.Total != 5 {
			t.Errorf("kev after flag: total %d, want 5", v.Total)
		}
	}
	for _, sort := range []string{"severity", "vulns", "kev", "findings"} {
		v, err := s.ListImages(ctx, ImageFilter{}, Page{Sort: sort, Size: 100})
		if err != nil {
			t.Fatalf("sort %s: %v", sort, err)
		}
		prev := -1
		for _, r := range v.Items {
			metric := map[string]int{"severity": r.Score, "vulns": r.Vulns, "kev": r.KEV, "findings": r.Total}[sort]
			if prev >= 0 && metric > prev {
				t.Errorf("sort %s not descending: %+v", sort, v.Items)
			}
			prev = metric
		}
	}
	// First item under severity sort must be a vulnerable image.
	v, _ := s.ListImages(ctx, ImageFilter{}, Page{Sort: "severity", Size: 1})
	if v.Items[0].Score == 0 {
		t.Errorf("severity sort put a score-0 image first")
	}
}

func TestReplaceHostImagesUnknownHost(t *testing.T) {
	if err := openTest(t).ReplaceHostImages(context.Background(), "nobody", nil); err == nil {
		t.Error("unknown host accepted")
	}
}

func TestImageChecks(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	if _, err := s.Heartbeat(ctx, IngestMeta{Host: "docker-1", Kind: "docker"}); err != nil {
		t.Fatal(err)
	}
	id := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	const nginx, app, gone = "docker.io/library/nginx", "ghcr.io/x/app", "ghcr.io/x/gone"
	imgs := []ContainerImage{
		{Container: "web", Ref: "nginx:1.27", Registry: "docker.io", Repository: nginx, Tag: "1.27", ImageID: id("1"), RepoDigest: id("a")},
		{Container: "app", Ref: "ghcr.io/x/app:2.0.0@" + id("c"), Registry: "ghcr.io", Repository: app, Tag: "2.0.0", PinnedDigest: id("c"), ImageID: id("2"), RepoDigest: id("c")},
		{Container: "old", Ref: "ghcr.io/x/gone:1", Registry: "ghcr.io", Repository: gone, Tag: "1", ImageID: id("3"), RepoDigest: id("d")},
		{Container: "local", Ref: "mine", Registry: "docker.io", Repository: "docker.io/library/mine", Tag: "latest", ImageID: id("4")},
		{Container: "bare", Ref: "ghcr.io/x/b@" + id("e"), Registry: "ghcr.io", Repository: "ghcr.io/x/b", PinnedDigest: id("e"), ImageID: id("5"), RepoDigest: id("e")},
	}
	if err := s.ReplaceHostImages(ctx, "docker-1", imgs); err != nil {
		t.Fatal(err)
	}
	row := func(repo string) ImageRow {
		t.Helper()
		got, err := s.ListImages(ctx, ImageFilter{}, Page{Size: 100})
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range got.Items {
			if r.Repository == repo {
				return r
			}
		}
		t.Fatalf("no row for %s", repo)
		return ImageRow{}
	}
	save := func(repo, tag string, r registry.Result) {
		t.Helper()
		if err := s.SaveImageCheck(ctx, repo, tag, r); err != nil {
			t.Fatal(err)
		}
	}
	strs := func(v []string, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(v, ",")
	}

	// Local builds and bare digests are never checked.
	if got := strs(s.UncheckedImageRepositories(ctx, "docker-1")); got != strings.Join(slices.Sorted(slices.Values([]string{app, nginx, gone})), ",") {
		t.Errorf("unchecked = %s", got)
	}
	if got := strs(s.ImageTags(ctx, nginx)); got != "1.27" {
		t.Errorf("tags = %s", got)
	}

	save(nginx, "1.27", registry.Result{Outcome: registry.OK, Digest: id("a"), Listed: true})
	if r := row(nginx); r.Status != "current" || r.CheckedAt == "" || r.Drift || r.UpdateSince != "" {
		t.Errorf("current: %+v", r)
	}

	// The tag was pushed again.
	save(nginx, "1.27", registry.Result{Outcome: registry.OK, Digest: id("b"), Listed: true})
	if r := row(nginx); r.Status != "outdated" || !r.Drift || r.UpstreamDigest != id("b") || r.UpdateSince == "" {
		t.Errorf("drift: %+v", r)
	}
	if _, err := s.w.ExecContext(ctx, `UPDATE image_upstream_digests SET first_seen = CASE digest WHEN ? THEN '2025-12-01T00:00:00Z' ELSE '2026-01-01T00:00:00Z' END`, id("a")); err != nil {
		t.Fatal(err)
	}
	// A rate limit keeps the last good result and says why it is old.
	save(nginx, "1.27", registry.Result{Outcome: registry.RateLimited, Error: "rate limited by the registry"})
	if r := row(nginx); r.Status != "outdated" || r.CheckError == "" || r.UpstreamDigest != id("b") {
		t.Errorf("rate limited: %+v", r)
	}
	// The same digest again keeps its first-seen time; a newer tag is older
	// news only once it has been seen for longer.
	save(nginx, "1.27", registry.Result{Outcome: registry.OK, Digest: id("b"), Newest: "1.29", NewestInMajor: "", Listed: true})
	if r := row(nginx); r.UpdateSince != "2026-01-01T00:00:00Z" || r.NewestTag != "1.29" || r.CheckError != "" {
		t.Errorf("since: %+v", r)
	}

	// Pinned: the digest moving upstream is intended, a newer tag is not.
	save(app, "2.0.0", registry.Result{Outcome: registry.OK, Digest: id("f"), Listed: true})
	if r := row(app); r.Status != "current" || r.Drift {
		t.Errorf("pinned digest drift: %+v", r)
	}
	save(app, "2.0.0", registry.Result{Outcome: registry.OK, Digest: id("f"), Newest: "3.0.0", NewestInMajor: "2.1.0", Listed: true})
	if _, err := s.w.ExecContext(ctx, `UPDATE image_upstream SET newest_since='2026-02-01T00:00:00Z' WHERE repository=?`, app); err != nil {
		t.Fatal(err)
	}
	// The tag list could not be read this time: the newer tags stay.
	save(app, "2.0.0", registry.Result{Outcome: registry.OK, Digest: id("f")})
	if r := row(app); r.Status != "outdated" || r.NewestTag != "3.0.0" || r.NewestInMajor != "2.1.0" || r.UpdateSince != "2026-02-01T00:00:00Z" {
		t.Errorf("newer tag: %+v", r)
	}
	// Once current again, the time goes.
	save(app, "2.0.0", registry.Result{Outcome: registry.OK, Digest: id("f"), Listed: true})
	if r := row(app); r.Status != "current" || r.UpdateSince != "" {
		t.Errorf("current again: %+v", r)
	}

	save(gone, "1", registry.Result{Outcome: registry.NotFound, Error: "not found upstream, or it needs credentials"})
	if r := row(gone); r.Status != "not_found" || r.CheckError == "" {
		t.Errorf("not found: %+v", r)
	}
	save(gone, "1", registry.Result{Outcome: registry.Failed, Error: "boom"})
	if r := row(gone); r.Status != "error" {
		t.Errorf("error without data: %+v", r)
	}
	save(gone, "1", registry.Result{Outcome: registry.NotAllowed, Error: "not on the allowlist"})
	if r := row(gone); r.Status != "unchecked" || r.CheckError == "" {
		t.Errorf("not allowed: %+v", r)
	}
	if r := row("docker.io/library/mine"); r.Status != "local" || r.CheckedAt != "" {
		t.Errorf("local: %+v", r)
	}

	if got, err := s.ListImages(ctx, ImageFilter{Status: "outdated"}, Page{Sort: "checked"}); err != nil || got.Total != 1 {
		t.Errorf("outdated filter: %+v, %v", got, err)
	}
	if got := strs(s.UncheckedImageRepositories(ctx, "docker-1")); got != "" {
		t.Errorf("unchecked after checks = %s", got)
	}
	if got := strs(s.DueImageRepositories(ctx, "2000-01-01T00:00:00Z")); got != "" {
		t.Errorf("due long ago = %s", got)
	}
	if got := strs(s.DueImageRepositories(ctx, "")); got != strings.Join(slices.Sorted(slices.Values([]string{app, nginx, gone})), ",") {
		t.Errorf("due (all) = %s", got)
	}
	if last, err := s.LastImageCheck(ctx); err != nil || last == "" {
		t.Errorf("last check = %q, %v", last, err)
	}

	// gone stops running: its check is forgotten.
	if err := s.ReplaceHostImages(ctx, "docker-1", imgs[:2]); err != nil {
		t.Fatal(err)
	}
	if n, err := s.PruneImageChecks(ctx); err != nil || n != 1 {
		t.Errorf("pruned %d, %v", n, err)
	}
}

func TestCompleteRunWithImagesAtomicSemantics(t *testing.T) {
	ctx := t.Context()
	s := openTest(t)
	rep := fixture(t, "alpine312.json")
	meta := IngestMeta{Host: "docker-atomic", Kind: "docker"}
	if _, err := s.IngestReport(ctx, IngestMeta{Host: "docker-atomic", Kind: "docker", Target: "nginx:1.27"}, rep); err != nil {
		t.Fatal(err)
	}
	if _, err := s.IngestReport(ctx, IngestMeta{Host: "docker-atomic", Kind: "docker", Target: "old:1"}, rep); err != nil {
		t.Fatal(err)
	}

	// 1. Atomic retirement + image linking: old:1 is retired before image linking,
	// so only nginx:1.27 links to a live target.
	imgNginx := ContainerImage{Container: "web", Ref: "nginx:1.27", Registry: "docker.io",
		Repository: "docker.io/library/nginx", Tag: "1.27", ImageID: "sha256:" + strings.Repeat("1", 64)}
	imgOld := ContainerImage{Container: "legacy", Ref: "old:1", Registry: "docker.io",
		Repository: "docker.io/library/old", Tag: "1", ImageID: "sha256:" + strings.Repeat("2", 64)}
	retired, err := s.CompleteRunWithImages(ctx, meta, "ok", []string{"nginx:1.27"}, []ContainerImage{imgNginx, imgOld})
	if err != nil || retired != 1 {
		t.Fatalf("CompleteRunWithImages = (%d, %v), want (1, nil)", retired, err)
	}
	var linkedLive, linkedRetired int
	if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM container_images WHERE container='web' AND target_id IS NOT NULL`).Scan(&linkedLive); err != nil || linkedLive != 1 {
		t.Fatalf("live container target_id link = %d, %v", linkedLive, err)
	}
	if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM container_images WHERE container='legacy' AND target_id IS NOT NULL`).Scan(&linkedRetired); err != nil || linkedRetired != 0 {
		t.Fatalf("retired container target_id link = %d (want 0), err=%v", linkedRetired, err)
	}

	// 2. images == nil leaves existing container_images untouched.
	if _, err := s.CompleteRunWithImages(ctx, meta, "ok", nil, nil); err != nil {
		t.Fatal(err)
	}
	var imgCount int
	if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM container_images`).Scan(&imgCount); err != nil || imgCount != 2 {
		t.Fatalf("images after nil imgs = %d, want 2", imgCount)
	}

	// 3. status == "error" (targets == nil) keeps live targets while recording status and replacing images.
	if retired, err := s.CompleteRunWithImages(ctx, meta, "error", nil, []ContainerImage{imgNginx}); err != nil || retired != 0 {
		t.Fatalf("error run = (%d, %v), want (0, nil)", retired, err)
	}
	var status string
	if err := s.r.QueryRowContext(ctx, `SELECT last_run_status FROM hosts WHERE name='docker-atomic'`).Scan(&status); err != nil || status != "error" {
		t.Fatalf("last_run_status = %q (%v), want error", status, err)
	}
	if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM container_images`).Scan(&imgCount); err != nil || imgCount != 1 {
		t.Fatalf("images after error run = %d, want 1", imgCount)
	}

	// 4. Mid-transaction image failure rolls back both last_run_status and target retirement.
	if _, err := s.w.ExecContext(ctx, `CREATE TRIGGER fail_img_insert BEFORE INSERT ON container_images BEGIN SELECT RAISE(ABORT, 'boom'); END`); err != nil {
		t.Fatal(err)
	}
	imgNew := ContainerImage{Container: "brand-new", Ref: "alpine:3.20", Registry: "docker.io",
		Repository: "docker.io/library/alpine", Tag: "3.20", ImageID: "sha256:" + strings.Repeat("3", 64)}
	if _, err := s.CompleteRunWithImages(ctx, meta, "ok", []string{}, []ContainerImage{imgNew}); err == nil {
		t.Fatal("expected CompleteRunWithImages to fail on trigger")
	}
	if _, err := s.w.ExecContext(ctx, `DROP TRIGGER fail_img_insert`); err != nil {
		t.Fatal(err)
	}
	if err := s.r.QueryRowContext(ctx, `SELECT last_run_status FROM hosts WHERE name='docker-atomic'`).Scan(&status); err != nil || status != "error" {
		t.Fatalf("last_run_status after rolled-back run = %q, want error (unchanged)", status)
	}
	var liveTargets int
	if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM targets WHERE name='nginx:1.27' AND retired_at IS NULL`).Scan(&liveTargets); err != nil || liveTargets != 1 {
		t.Fatalf("live nginx:1.27 target after rolled-back run = %d, want 1", liveTargets)
	}

	// 5. Non-nil empty images slice clears all host container_images.
	if _, err := s.CompleteRunWithImages(ctx, meta, "ok", nil, []ContainerImage{}); err != nil {
		t.Fatal(err)
	}
	if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM container_images`).Scan(&imgCount); err != nil || imgCount != 0 {
		t.Fatalf("images after empty slice = %d, want 0", imgCount)
	}
}
