package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/coronas2k/labwarden/server/internal/store"
)

var (
	imgA = "sha256:" + strings.Repeat("a", 64)
	imgB = "sha256:" + strings.Repeat("b", 64)
)

func runWithImages(images string) string {
	return `{"host":"docker-1","kind":"docker","run_id":"r1","status":"ok","targets":[],"images":` + images + `}`
}

func TestRunReportsRunningImages(t *testing.T) {
	ts, st := newTestServer(t)
	cred := enroll(t, st, "docker-1")
	images := fmt.Sprintf(`[
		{"container":"/web","ref":"nginx:1.27@%[1]s","image_id":"%[2]s","repo_digests":["nginx@%[1]s"],"created":"2026-03-01T10:00:00.123456789Z"},
		{"container":"/app","ref":"myapp","image_id":"%[2]s","repo_digests":[],"created":"1970-01-01T00:00:00Z"},
		{"container":"/by-id","ref":"%[2]s","image_id":"%[2]s"},
		{"container":"/bad-ref","ref":"Not A Ref","image_id":"%[2]s"},
		{"container":"/bad-id","ref":"nginx","image_id":"sha256:short"},
		{"container":"","ref":"nginx","image_id":"%[2]s"}
	]`, imgA, imgB)
	if code, out := postAgent(t, ts, cred, "/api/v1/ingest/run", runWithImages(images)); code != http.StatusAccepted {
		t.Fatalf("run with images: status %d, %v", code, out)
	}

	var list store.List[store.ImageRow]
	c := login(t, ts, testPassword)
	if code := getJSON(t, c, ts.URL+"/api/v1/images?sort=name&order=asc", &list); code != http.StatusOK {
		t.Fatalf("list images: status %d", code)
	}
	if list.Total != 3 {
		t.Fatalf("total = %d, want 3 valid containers: %+v", list.Total, list.Items)
	}
	got := map[string]store.ImageRow{}
	for _, r := range list.Items {
		got[r.Hosts[0].Containers[0]] = r
	}
	web := got["web"]
	if web.Name != "nginx" || web.Tag != "1.27" || web.PinnedDigest != imgA || web.Digest != imgA ||
		web.ImageCreated != "2026-03-01T10:00:00Z" || web.Status != "unchecked" {
		t.Errorf("web = %+v", web)
	}
	if app := got["app"]; app.Status != "local" || app.ImageCreated != "" {
		t.Errorf("app (local build, epoch timestamp) = %+v", app)
	}
	if byID := got["by-id"]; byID.Repository != "" || byID.Name != strings.Repeat("b", 12) || byID.Status != "local" {
		t.Errorf("by-id = %+v", byID)
	}

	var regs []string
	if getJSON(t, c, ts.URL+"/api/v1/images/registries", &regs); len(regs) != 1 || regs[0] != "docker.io" {
		t.Errorf("registries = %v", regs)
	}
	var hosts []store.ImageHostOption
	if getJSON(t, c, ts.URL+"/api/v1/images/hosts", &hosts); len(hosts) != 1 || hosts[0].Name != "docker-1" || hosts[0].ID == 0 {
		t.Errorf("hosts = %v", hosts)
	}

	// An older agent sends no list: what is stored stays.
	old := `{"host":"docker-1","kind":"docker","run_id":"r2","status":"ok","targets":[]}`
	if code, _ := postAgent(t, ts, cred, "/api/v1/ingest/run", old); code != http.StatusAccepted {
		t.Fatalf("run without images: status %d", code)
	}
	getJSON(t, c, ts.URL+"/api/v1/images", &list)
	if list.Total != 3 {
		t.Errorf("run without images changed the inventory: total %d", list.Total)
	}
	// An empty list means nothing runs any more.
	if code, _ := postAgent(t, ts, cred, "/api/v1/ingest/run", runWithImages(`[]`)); code != http.StatusAccepted {
		t.Fatalf("run with no containers: status %d", code)
	}
	getJSON(t, c, ts.URL+"/api/v1/images", &list)
	if list.Total != 0 {
		t.Errorf("empty list kept %d images", list.Total)
	}
}

func TestImageFindingsFieldsFiltersSorts(t *testing.T) {
	ts, st := newTestServer(t)
	cred := enroll(t, st, "docker-1")
	// A scan target named after the container's ref links the image row.
	ingestFixture(t, st, "docker-1", "nginx:1.27")
	images := fmt.Sprintf(`[
		{"container":"/web","ref":"nginx:1.27","image_id":"%[1]s","repo_digests":["nginx@%[2]s"]},
		{"container":"/other","ref":"redis:7","image_id":"%[3]s","repo_digests":["redis@%[4]s"]}
	]`, imgA, imgB, "sha256:"+strings.Repeat("c", 64), "sha256:"+strings.Repeat("d", 64))
	// The run's target list keeps "nginx:1.27" active; an empty list would
	// retire it before the containers link.
	body := `{"host":"docker-1","kind":"docker","run_id":"r1","status":"ok","targets":["nginx:1.27"],"images":` + images + `}`
	if code, out := postAgent(t, ts, cred, "/api/v1/ingest/run", body); code != http.StatusAccepted {
		t.Fatalf("run with images: status %d, %v", code, out)
	}

	c := login(t, ts, testPassword)
	var list store.List[store.ImageRow]
	if code := getJSON(t, c, ts.URL+"/api/v1/images?sort=name&order=asc", &list); code != http.StatusOK || list.Total != 2 {
		t.Fatalf("list: status %d total %d", code, list.Total)
	}
	var web store.ImageRow
	for _, r := range list.Items {
		if r.Name == "nginx" {
			web = r
		}
	}
	if web.TargetID == 0 || web.Total == 0 || web.Vulns == 0 || web.Score == 0 ||
		web.Vulns > web.Total || web.Hosts[0].TargetID != web.TargetID {
		t.Errorf("web findings = %+v", web)
	}
	var scans store.List[store.ScanRow]
	getJSON(t, c, ts.URL+"/api/v1/scans", &scans)
	if scans.Items[0].Total != web.Total {
		t.Errorf("image total %d != scan total %d", web.Total, scans.Items[0].Total)
	}

	var filtered store.List[store.ImageRow]
	getJSON(t, c, ts.URL+"/api/v1/images?vulnerable=true", &filtered)
	if filtered.Total != 1 || filtered.Items[0].Name != "nginx" {
		t.Errorf("vulnerable=true: %+v", filtered)
	}
	getJSON(t, c, ts.URL+"/api/v1/images?kev=true", &filtered)
	if filtered.Total != 0 {
		t.Errorf("kev=true: total %d, want 0", filtered.Total)
	}
	getJSON(t, c, ts.URL+"/api/v1/images?severity=Critical,High", &filtered)
	if filtered.Total != 1 || filtered.Items[0].Name != "nginx" {
		t.Errorf("severity filter: %+v", filtered)
	}
	getJSON(t, c, ts.URL+"/api/v1/images?severity=Low", &filtered)
	if filtered.Total != 1 {
		t.Errorf("severity=Low: total %d, want 1 (app-dir fixture has Low findings)", filtered.Total)
	}

	for _, sort := range []string{"severity", "vulns", "kev", "findings"} {
		var sorted store.List[store.ImageRow]
		if code := getJSON(t, c, ts.URL+"/api/v1/images?sort="+sort, &sorted); code != http.StatusOK {
			t.Fatalf("sort %s: status %d", sort, code)
		}
		if sorted.Items[0].Name != "nginx" {
			t.Errorf("sort %s: first = %s, want nginx (the vulnerable image)", sort, sorted.Items[0].Name)
		}
	}
	// Unknown sort keys never reach SQL.
	getJSON(t, c, ts.URL+"/api/v1/images?sort="+url.QueryEscape("1;DROP TABLE hosts"), &list)
}

func TestRunImagesLimits(t *testing.T) {
	ts, st := newTestServer(t)
	cred := enroll(t, st, "docker-1")
	many := make([]imageIn, maxImages+1)
	for i := range many {
		many[i] = imageIn{Container: fmt.Sprint("c", i), Ref: "nginx", ImageID: imgA}
	}
	b, _ := json.Marshal(many)
	if code, _ := postAgent(t, ts, cred, "/api/v1/ingest/run", runWithImages(string(b))); code != http.StatusBadRequest {
		t.Errorf("%d images: status %d, want 400", len(many), code)
	}
	// A credential cannot report another host's containers.
	enroll(t, st, "victim")
	body := strings.Replace(runWithImages(`[]`), `"docker-1"`, `"victim"`, 1)
	if code, _ := postAgent(t, ts, cred, "/api/v1/ingest/run", body); code != http.StatusForbidden {
		t.Errorf("images for another host: status %d, want 403", code)
	}
}

func TestRunTargetsLimit(t *testing.T) {
	ts, st := newTestServer(t)
	cred := enroll(t, st, "docker-1")
	many := make([]string, maxTargets+1)
	for i := range many {
		many[i] = fmt.Sprintf("img-%d", i)
	}
	payload, _ := json.Marshal(map[string]any{
		"host":    "docker-1",
		"kind":    "docker",
		"run_id":  "r-limit",
		"status":  "ok",
		"targets": many,
	})
	if code, _ := postAgent(t, ts, cred, "/api/v1/ingest/run", string(payload)); code != http.StatusBadRequest {
		t.Fatalf("%d targets: status %d, want 400", len(many), code)
	}
	// Error runs never retire targets, so an oversized target list must not block
	// recording the failure or updating the host's running container inventory.
	errPayload, _ := json.Marshal(map[string]any{
		"host":    "docker-1",
		"kind":    "docker",
		"run_id":  "r-limit-err",
		"status":  "error",
		"targets": many,
		"images":  []imageIn{{Container: "web", Ref: "nginx:1.27", ImageID: imgA}},
	})
	if code, _ := postAgent(t, ts, cred, "/api/v1/ingest/run", string(errPayload)); code != http.StatusAccepted {
		t.Fatalf("error run with %d targets: status %d, want 202", len(many), code)
	}
}

func TestRunImagesUTF8BoundaryContainerName(t *testing.T) {
	ts, st := newTestServer(t)
	cred := enroll(t, st, "docker-utf8")
	c := login(t, ts, testPassword)
	// 255 ASCII bytes + 2-byte UTF-8 rune splits the rune at byte 256 if sliced raw.
	longName := strings.Repeat("a", 255) + "é"
	imgs, _ := json.Marshal([]imageIn{{Container: longName, Ref: "nginx:1.27", ImageID: imgA}})
	body := fmt.Sprintf(`{"host":"docker-utf8","kind":"docker","run_id":"r1","status":"ok","images":%s}`, imgs)
	if code, _ := postAgent(t, ts, cred, "/api/v1/ingest/run", body); code != http.StatusAccepted {
		t.Fatalf("status %d, want 202", code)
	}
	var list struct {
		Total int `json:"total"`
	}
	getJSON(t, c, ts.URL+"/api/v1/images", &list)
	if list.Total != 1 {
		t.Fatalf("images total = %d, want 1 (UTF-8 boundary container name was deleted)", list.Total)
	}
}

func TestImageChecksOff(t *testing.T) {
	ts, _ := newTestServer(t) // the test queue has no checker
	c := login(t, ts, testPassword)
	resp, err := c.Post(ts.URL+"/api/v1/images/check", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("check now while off: status %d", resp.StatusCode)
	}
	var sys struct {
		ImageCheck struct {
			Enabled         bool     `json:"enabled"`
			IntervalHours   float64  `json:"interval_hours"`
			Registries      []string `json:"registries"`
			WithCredentials []string `json:"with_credentials"`
		} `json:"image_check"`
	}
	if code := getJSON(t, c, ts.URL+"/api/v1/system", &sys); code != http.StatusOK {
		t.Fatalf("system: %d", code)
	}
	if ic := sys.ImageCheck; ic.Enabled || ic.IntervalHours != 24 || ic.Registries == nil || ic.WithCredentials == nil {
		t.Errorf("image_check = %+v", ic)
	}
}
