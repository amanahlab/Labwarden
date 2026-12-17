package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/coronas2k/labwarden/server/internal/eol"
	"github.com/coronas2k/labwarden/server/internal/grype"
	"github.com/coronas2k/labwarden/server/internal/jobs"
	"github.com/coronas2k/labwarden/server/internal/notify"
	"github.com/coronas2k/labwarden/server/internal/sboms"
	"github.com/coronas2k/labwarden/server/internal/scanner"
	"github.com/coronas2k/labwarden/server/internal/store"
)

const (
	testPassword  = "correct horse battery staple"
	testToken     = "vxe_test_token_0123456789abcdef" // enrollment token
	testMaxQueued = 3
)

func newTestServer(t *testing.T) (*httptest.Server, *store.Store) {
	t.Helper()
	return newTestServerWith(t, nil)
}

// newTestServerWith lets a test adjust the server config before it starts.
func newTestServerWith(t *testing.T, configure func(*Config)) (*httptest.Server, *store.Store) {
	t.Helper()
	srv, st := newTestAPI(t, configure)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, st
}

func newTestAPI(t *testing.T, configure func(*Config)) (*Server, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "labwarden.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.ImportToken(context.Background(), "test", testToken); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	agentFS := fstest.MapFS{"install.sh": {Data: []byte("#!/bin/sh\n")}, "labwarden-agent.sh": {Data: []byte("#!/bin/sh\n")}}
	webFS := fstest.MapFS{"index.html": {Data: []byte("<!doctype html><title>LabWarden</title>")}}
	nt, err := notify.New(notify.Config{MinSeverity: "Critical"}, st, log)
	if err != nil {
		t.Fatal(err)
	}
	sb, err := sboms.New(filepath.Join(t.TempDir(), "sboms"))
	if err != nil {
		t.Fatal(err)
	}
	sc := scanner.New("grype-not-installed", "syft-not-installed", sb, st, log)
	// The queue is never started, so uploads stay queued: MaxQueued is reachable.
	q, err := jobs.Open(context.Background(), jobs.Config{Path: filepath.Join(t.TempDir(), "queue.db"),
		DBUpdateAt: "03:00", SBOMs: sb, MaxQueued: testMaxQueued}, st, sc, log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { q.Stop(context.Background()) })
	cfg := Config{Version: "test", AdminPassword: testPassword, SessionKey: bytes.Repeat([]byte("k"), 32)}
	if configure != nil {
		configure(&cfg)
	}
	return New(cfg, st, sc, q, nt, log, webFS, agentFS), st
}

func fixture(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("../grype/testdata/app-dir.json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func gz(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// enroll enrolls host with the test enrollment token and returns its credential.
func enroll(t *testing.T, st *store.Store, host string) string {
	t.Helper()
	cred, err := st.Enroll(context.Background(), testToken, host, "")
	if err != nil {
		t.Fatal(err)
	}
	return cred
}

// ingestFixture stores the test Grype report as target of host, as a match of an SBOM would.
func ingestFixture(t *testing.T, st *store.Store, host, target string) {
	t.Helper()
	rep, err := grype.Parse(bytes.NewReader(fixture(t)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.IngestReport(context.Background(), store.IngestMeta{Host: host, Kind: "vm", Target: target, RunID: "r1", Source: "agent"}, rep); err != nil {
		t.Fatal(err)
	}
}

func login(t *testing.T, ts *httptest.Server, password string) *http.Client {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	b, _ := json.Marshal(map[string]string{"password": password})
	resp, err := c.Post(ts.URL+"/api/v1/auth/login", "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if password == testPassword && resp.StatusCode != http.StatusOK {
		t.Fatalf("login: status %d", resp.StatusCode)
	}
	return c
}

func getJSON(t *testing.T, c *http.Client, url string, out any) int {
	t.Helper()
	resp, err := c.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if out != nil && resp.StatusCode == http.StatusOK {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			t.Fatal(err)
		}
	}
	return resp.StatusCode
}

func TestIngestRequiresAgentCredential(t *testing.T) {
	ts, st := newTestServer(t)
	sbom := []byte(`{"artifacts":[],"source":{"type":"directory"}}`)
	for name, tok := range map[string]string{"missing": "", "wrong": "vxa_wrong_0000000000000000", "enrollment token": testToken} {
		if code, _ := postSBOM(t, ts, tok, "h1", "/", "r1", sbom, false); code != http.StatusUnauthorized {
			t.Errorf("%s: status %d, want 401", name, code)
		}
	}
	cred := enroll(t, st, "h1")
	if code, _ := postSBOM(t, ts, cred, "h1", "/", "r1", sbom, false); code != http.StatusAccepted {
		t.Errorf("plain upload with the host's credential: status %d, want 202", code)
	}
	if code, _ := postSBOM(t, ts, cred, "", "/gz", "r1", sbom, true); code != http.StatusAccepted {
		t.Errorf("gzip upload without a host name: status %d, want 202", code)
	}
}

func TestFindingsByHostAndLocation(t *testing.T) {
	ts, st := newTestServer(t)
	ingestFixture(t, st, "plain-host", "/")
	ingestFixture(t, st, "gzip-host", "/")
	c := login(t, ts, testPassword)
	var byHost struct {
		Total int `json:"total"`
	}
	if code := getJSON(t, c, ts.URL+"/api/v1/findings/by-host", &byHost); code != http.StatusOK || byHost.Total != 2 {
		t.Fatalf("findings by host: status %d total %d, want 200 and 2", code, byHost.Total)
	}
	var byLoc struct {
		Total int `json:"total"`
		Items []struct {
			Location string `json:"location"`
			Total    int    `json:"total"`
			TargetID int64  `json:"target_id"`
		} `json:"items"`
	}
	if code := getJSON(t, c, ts.URL+"/api/v1/findings/by-location?sort=location&order=desc", &byLoc); code != http.StatusOK || byLoc.Total == 0 {
		t.Fatalf("findings by location: status %d total %d", code, byLoc.Total)
	}
	top := byLoc.Items[0]
	var drill struct {
		Total int `json:"total"`
	}
	q := url.Values{"location": {top.Location}, "target_id": {strconv.FormatInt(top.TargetID, 10)}}
	getJSON(t, c, ts.URL+"/api/v1/findings?"+q.Encode(), &drill)
	if top.Location == "" || drill.Total != top.Total {
		t.Fatalf("drill into %q: total %d, want %d", top.Location, drill.Total, top.Total)
	}
}

func TestUIRequiresSession(t *testing.T) {
	ts, _ := newTestServer(t)
	if code := getJSON(t, http.DefaultClient, ts.URL+"/api/v1/summary", nil); code != http.StatusUnauthorized {
		t.Fatalf("anonymous summary: status %d, want 401", code)
	}
	bad := login(t, ts, "wrong password")
	if code := getJSON(t, bad, ts.URL+"/api/v1/summary", nil); code != http.StatusUnauthorized {
		t.Fatalf("bad login summary: status %d, want 401", code)
	}
	// An agent token is not a UI credential.
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/summary", nil)
	req.Header.Set("Authorization", "Bearer "+testToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("token on UI endpoint: status %d, want 401", resp.StatusCode)
	}
	good := login(t, ts, testPassword)
	if code := getJSON(t, good, ts.URL+"/api/v1/summary", nil); code != http.StatusOK {
		t.Fatalf("summary after login: status %d", code)
	}
}

func TestPublicEndpoints(t *testing.T) {
	ts, _ := newTestServer(t)
	for _, p := range []string{"/healthz", "/install.sh", "/agent/labwarden-agent.sh", "/", "/hosts/42"} {
		if code := getJSON(t, http.DefaultClient, ts.URL+p, nil); code != http.StatusOK {
			t.Errorf("GET %s: status %d", p, code)
		}
	}
}

// Before login the server does not say which version it runs.
func TestVersionOnlyAfterLogin(t *testing.T) {
	ts, _ := newTestServer(t)
	for _, p := range []string{"/healthz", "/api/v1/auth/me"} {
		var out map[string]any
		getJSON(t, http.DefaultClient, ts.URL+p, &out)
		if _, ok := out["version"]; ok {
			t.Errorf("GET %s without a session reveals the version", p)
		}
	}
	var me map[string]any
	getJSON(t, login(t, ts, testPassword), ts.URL+"/api/v1/auth/me", &me)
	if me["version"] != "test" {
		t.Errorf("/auth/me after login: version %v, want test", me["version"])
	}
}

func TestExportNeutralizesFormulas(t *testing.T) {
	ts, st := newTestServer(t)
	ingestFixture(t, st, "h1", "=HYPERLINK(1)")
	c := login(t, ts, testPassword)
	resp, err := c.Get(ts.URL + "/api/v1/vulnerabilities/export.csv")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	rows, err := csv.NewReader(resp.Body).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) < 2 {
		t.Fatalf("export has %d rows", len(rows))
	}
	for _, row := range rows[1:] {
		for _, cell := range row {
			if strings.HasPrefix(cell, "=") {
				t.Fatalf("formula cell not neutralized: %q", cell)
			}
		}
		if row[2] != "'=HYPERLINK(1)" {
			t.Fatalf("target cell = %q", row[2])
		}
	}
}

func TestExportStreamsAllMatchingRows(t *testing.T) {
	ts, st := newTestServer(t)
	ingestFixture(t, st, "exp-1", "/app")
	ingestFixture(t, st, "exp-2", "/app")
	want, err := st.ListFindings(t.Context(), store.FindingFilter{}, store.Page{Page: 1, Size: 500})
	if err != nil || want.Total < 2 {
		t.Fatalf("ListFindings = %+v, %v", want, err)
	}
	c := login(t, ts, testPassword)
	resp, err := c.Get(ts.URL + "/api/v1/vulnerabilities/export.csv?sort=severity&order=desc")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	rows, err := csv.NewReader(resp.Body).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows)-1 != want.Total {
		t.Fatalf("exported %d rows, want %d", len(rows)-1, want.Total)
	}
}

func TestCSVRow(t *testing.T) {
	got := csvRow("=1+1", "+x", "-y", "@z", "plain", "")
	want := []string{"'=1+1", "'+x", "'-y", "'@z", "plain", ""}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("cell %d = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestMissingAssetIs404(t *testing.T) {
	ts, _ := newTestServer(t)
	res, err := http.Get(ts.URL + "/assets/Overview-old.js")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNotFound || strings.HasPrefix(res.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("missing asset: %d %s", res.StatusCode, res.Header.Get("Content-Type"))
	}
	// Client routes still get the SPA.
	res, err = http.Get(ts.URL + "/hosts/1")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("client route: %d %s", res.StatusCode, res.Header.Get("Content-Type"))
	}
}

func postSBOM(t *testing.T, ts *httptest.Server, cred, host, target, run string, body []byte, gzipped bool) (int, map[string]any) {
	t.Helper()
	if gzipped {
		body = gz(t, body)
	}
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/ingest/sbom?host="+host+"&kind=vm&run_id="+run+
		"&target="+url.QueryEscape(target), bytes.NewReader(body))
	if cred != "" {
		req.Header.Set("Authorization", "Bearer "+cred)
	}
	if gzipped {
		req.Header.Set("Content-Encoding", "gzip")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestIngestSBOMQueuesWithBackpressure(t *testing.T) {
	ts, st := newTestServer(t)
	cred := enroll(t, st, "h1")
	uploadSBOM := func(t *testing.T, ts *httptest.Server, target, run string, body []byte) (int, map[string]any) {
		return postSBOM(t, ts, cred, "h1", target, run, body, true)
	}
	sbom := []byte(`{"artifacts":[],"source":{"type":"directory"}}`)
	start := time.Now()
	code, out := uploadSBOM(t, ts, "/a", "r1", sbom)
	if code != http.StatusAccepted || out["queued"] != true || out["job_id"] == nil {
		t.Fatalf("status %d, body %v", code, out)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("upload took %s; it should only queue", d)
	}
	// A retry of the same run and target is the same job, not a second one.
	if _, again := uploadSBOM(t, ts, "/a", "r1", sbom); again["job_id"] != out["job_id"] {
		t.Fatalf("retry got job %v, want %v", again["job_id"], out["job_id"])
	}
	for i := 1; i < testMaxQueued; i++ {
		if code, _ := uploadSBOM(t, ts, fmt.Sprintf("/t%d", i), "r1", sbom); code != http.StatusAccepted {
			t.Fatalf("upload %d: status %d", i, code)
		}
	}
	if code, _ := uploadSBOM(t, ts, "/over", "r1", sbom); code != http.StatusServiceUnavailable {
		t.Fatalf("over the backlog limit: status %d, want 503", code)
	}
	if code, _ := uploadSBOM(t, ts, "/empty", "r1", nil); code != http.StatusBadRequest && code != http.StatusServiceUnavailable {
		t.Fatalf("empty sbom: status %d", code)
	}
}

func TestCapReaderFailsInsteadOfTruncating(t *testing.T) {
	r := &capReader{r: strings.NewReader("0123456789"), n: 5}
	_, err := io.ReadAll(r)
	var mbe *http.MaxBytesError
	if !errors.As(err, &mbe) {
		t.Fatalf("err = %v, want MaxBytesError", err)
	}
	got, err := io.ReadAll(&capReader{r: strings.NewReader("01234"), n: 5})
	if err != nil || string(got) != "01234" {
		t.Fatalf("at the limit: %q, %v", got, err)
	}
}

func TestUpdateDBNowIsQueuedOnce(t *testing.T) {
	ts, _ := newTestServer(t)
	post := func(c *http.Client, path string) int {
		resp, err := c.Post(ts.URL+path, "application/json", strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := post(http.DefaultClient, "/api/v1/db/update"); code != http.StatusUnauthorized {
		t.Fatalf("anonymous: status %d, want 401", code)
	}
	c := login(t, ts, testPassword)
	for i, want := range []int{http.StatusAccepted, http.StatusConflict} {
		if code := post(c, "/api/v1/db/update"); code != want {
			t.Fatalf("request %d: status %d, want %d", i, code, want)
		}
	}
	for i, want := range []int{http.StatusAccepted, http.StatusConflict} {
		if code := post(c, "/api/v1/rematch"); code != want {
			t.Fatalf("rematch %d: status %d, want %d", i, code, want)
		}
	}
	var sys struct {
		Queue struct {
			NextDBUpdate string `json:"next_db_update"`
		} `json:"queue"`
	}
	if code := getJSON(t, c, ts.URL+"/api/v1/system", &sys); code != http.StatusOK || sys.Queue.NextDBUpdate == "" {
		t.Fatalf("system: status %d, next_db_update %q", code, sys.Queue.NextDBUpdate)
	}
}

func TestScanDiffAndFindingFilters(t *testing.T) {
	ts, st := newTestServer(t)
	ingestFixture(t, st, "h1", "/")
	ingestFixture(t, st, "h1", "/") // second scan makes a diff available
	c := login(t, ts, testPassword)

	var scans struct {
		Items []struct {
			ID    int64  `json:"id"`
			RunID string `json:"run_id"`
		} `json:"items"`
	}
	if code := getJSON(t, c, ts.URL+"/api/v1/scans?target_id=0", &scans); code != http.StatusOK || len(scans.Items) != 2 {
		t.Fatalf("scans: status %d items %d", code, len(scans.Items))
	}
	latest, prev := scans.Items[0].ID, scans.Items[1].ID // received_at sort is newest first
	if scans.Items[0].RunID != "r1" {
		t.Fatalf("run_id = %q, want r1", scans.Items[0].RunID)
	}

	resp, err := c.Get(ts.URL + "/api/v1/scans/" + strconv.FormatInt(latest, 10) + "/diff")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("diff: status %d", resp.StatusCode)
	}
	var raw map[string]json.RawMessage
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		t.Fatal(err)
	}
	var diff store.ScanDiff
	if err := json.Unmarshal(raw["scan"], &diff.Scan); err != nil {
		t.Fatal(err)
	}
	var available bool
	if err := json.Unmarshal(raw["available"], &available); err != nil {
		t.Fatal(err)
	}
	var prevID int64
	if err := json.Unmarshal(raw["previous_scan_id"], &prevID); err != nil {
		t.Fatal(err)
	}
	if !available || prevID != prev || diff.Scan.ID != latest {
		t.Fatalf("diff: available=%v prev=%d scan=%d, want available prev=%d scan=%d", available, prevID, diff.Scan.ID, prev, latest)
	}
	for _, k := range []string{"added", "resolved"} { // [] not null, even when empty
		if string(raw[k]) != "[]" {
			t.Fatalf("%s = %s, want []", k, raw[k])
		}
	}

	if code := getJSON(t, c, ts.URL+"/api/v1/scans/abc/diff", nil); code != http.StatusBadRequest {
		t.Fatalf("bad id: status %d, want 400", code)
	}
	if code := getJSON(t, c, ts.URL+"/api/v1/scans/99999/diff", nil); code != http.StatusNotFound {
		t.Fatalf("unknown id: status %d, want 404", code)
	}
	if code := getJSON(t, http.DefaultClient, ts.URL+"/api/v1/scans/1/diff", nil); code != http.StatusUnauthorized {
		t.Fatalf("anonymous: status %d, want 401", code)
	}

	var findings struct {
		Total int `json:"total"`
		Items []struct {
			PkgName string `json:"pkg_name"`
		} `json:"items"`
	}
	if code := getJSON(t, c, ts.URL+"/api/v1/findings?size=1", &findings); code != http.StatusOK || findings.Total == 0 {
		t.Fatalf("findings: status %d total %d", code, findings.Total)
	}
	pkg := url.QueryEscape(findings.Items[0].PkgName)
	var filtered struct {
		Total int `json:"total"`
	}
	if code := getJSON(t, c, ts.URL+"/api/v1/findings?new_days=7&pkg_name="+pkg, &filtered); code != http.StatusOK || filtered.Total == 0 {
		t.Fatalf("new_days+pkg_name: status %d total %d", code, filtered.Total)
	}
}

// putTriage is a small helper for the triage endpoints.
func putTriage(t *testing.T, c *http.Client, url string, body any) (int, map[string]any) {
	t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPut, url, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func firstVulnID(t *testing.T, c *http.Client, ts *httptest.Server) string {
	t.Helper()
	var vulns struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	if code := getJSON(t, c, ts.URL+"/api/v1/vulnerabilities?size=1&status=all", &vulns); code != http.StatusOK || len(vulns.Items) == 0 {
		t.Fatalf("vulnerabilities: status %d", code)
	}
	return vulns.Items[0].ID
}

func TestTriageScopesAndBulkAPI(t *testing.T) {
	ts, st := newTestServer(t)
	ingestFixture(t, st, "h1", "/")
	c := login(t, ts, testPassword)
	vid := firstVulnID(t, c, ts)

	// Find the host/target ids the ingest created.
	var host struct {
		Host struct {
			ID int64 `json:"id"`
		} `json:"host"`
		Targets []struct {
			ID int64 `json:"id"`
		} `json:"targets"`
	}
	if code := getJSON(t, c, ts.URL+"/api/v1/hosts/1", &host); code != http.StatusOK || host.Host.ID == 0 || len(host.Targets) == 0 {
		t.Fatalf("host detail: status %d %+v", code, host)
	}
	targetID := host.Targets[0].ID
	future := time.Now().UTC().Add(48 * time.Hour).Format(time.RFC3339)
	past := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)

	// Backward-compatible body: host_id + status.
	if code, _ := putTriage(t, c, ts.URL+"/api/v1/vulnerabilities/"+vid+"/triage",
		map[string]any{"host_id": host.Host.ID, "status": "acknowledged", "note": "looking"}); code != http.StatusOK {
		t.Fatalf("host triage: status %d", code)
	}
	// Target scope with an expiry.
	if code, _ := putTriage(t, c, ts.URL+"/api/v1/vulnerabilities/"+vid+"/triage",
		map[string]any{"target_id": targetID, "status": "ignored", "expires_at": future}); code != http.StatusOK {
		t.Fatalf("target triage: status %d", code)
	}
	// Group scope.
	if code, _ := putTriage(t, c, ts.URL+"/api/v1/vulnerabilities/"+vid+"/triage",
		map[string]any{"scope": "group", "group": "default", "status": "false_positive"}); code != http.StatusOK {
		t.Fatalf("group triage: status %d", code)
	}
	// Rejections: past expiry, nonexistent host, bad status, bad scope.
	if code, _ := putTriage(t, c, ts.URL+"/api/v1/vulnerabilities/"+vid+"/triage",
		map[string]any{"status": "ignored", "expires_at": past}); code != http.StatusBadRequest {
		t.Fatalf("past expiry: status %d, want 400", code)
	}
	if code, _ := putTriage(t, c, ts.URL+"/api/v1/vulnerabilities/"+vid+"/triage",
		map[string]any{"host_id": 9999, "status": "ignored"}); code != http.StatusBadRequest {
		t.Fatalf("unknown host: status %d, want 400", code)
	}
	if code, _ := putTriage(t, c, ts.URL+"/api/v1/vulnerabilities/"+vid+"/triage",
		map[string]any{"status": "meh"}); code != http.StatusBadRequest {
		t.Fatalf("bad status: status %d, want 400", code)
	}
	if code, _ := putTriage(t, c, ts.URL+"/api/v1/vulnerabilities/"+vid+"/triage",
		map[string]any{"scope": "universe", "status": "ignored"}); code != http.StatusBadRequest {
		t.Fatalf("bad scope: status %d, want 400", code)
	}

	// The vuln detail now carries its rules.
	var detail struct {
		Rules []struct {
			Scope     string `json:"scope"`
			Status    string `json:"status"`
			ExpiresAt string `json:"expires_at"`
		} `json:"triage_rules"`
	}
	if code := getJSON(t, c, ts.URL+"/api/v1/vulnerabilities/"+vid, &detail); code != http.StatusOK || len(detail.Rules) != 3 {
		t.Fatalf("vuln detail rules: status %d %+v", code, detail.Rules)
	}
	if detail.Rules[0].Scope != "group" && detail.Rules[len(detail.Rules)-1].Scope != "target" {
		t.Fatalf("rule order: %+v", detail.Rules)
	}
	var hasExpiry bool
	for _, r := range detail.Rules {
		if r.ExpiresAt != "" {
			hasExpiry = true
		}
	}
	if !hasExpiry {
		t.Fatalf("no rule carries expires_at: %+v", detail.Rules)
	}

	// The rules list endpoint.
	var list struct {
		Total int `json:"total"`
		Items []struct {
			ID         int64  `json:"id"`
			Scope      string `json:"scope"`
			ScopeLabel string `json:"scope_label"`
		} `json:"items"`
	}
	if code := getJSON(t, c, ts.URL+"/api/v1/triage?scope=target&sort=expiry", &list); code != http.StatusOK || list.Total != 1 {
		t.Fatalf("triage list: status %d %+v", code, list)
	}
	if code := getJSON(t, c, ts.URL+"/api/v1/triage?expired=false", &list); code != http.StatusOK || list.Total != 3 {
		t.Fatalf("expired=false: status %d total %d", code, list.Total)
	}
	ruleID := list.Items[0].ID

	// Bulk: one known vuln plus a missing one.
	resp, err := c.Post(ts.URL+"/api/v1/triage", "application/json",
		strings.NewReader(fmt.Sprintf(`{"vuln_ids":[%q,"CVE-MISSING"],"status":"ignored"}`, vid)))
	if err != nil {
		t.Fatal(err)
	}
	var bulk struct {
		Applied int      `json:"applied"`
		Skipped []string `json:"skipped"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&bulk)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || bulk.Applied != 1 || len(bulk.Skipped) != 1 || bulk.Skipped[0] != "CVE-MISSING" {
		t.Fatalf("bulk: status %d %+v", resp.StatusCode, bulk)
	}
	resp, err = c.Post(ts.URL+"/api/v1/triage", "application/json", strings.NewReader(`{"vuln_ids":[],"status":"ignored"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("empty bulk: status %d, want 400", resp.StatusCode)
	}
	// Cross-site POST is refused even with a session.
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/triage",
		strings.NewReader(fmt.Sprintf(`{"vuln_ids":[%q],"status":"ignored"}`, vid)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	resp, err = c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-site bulk: status %d, want 403", resp.StatusCode)
	}

	// Delete a rule: 200, then 404; a bad id is 400.
	req, _ = http.NewRequest(http.MethodDelete, ts.URL+"/api/v1/triage/"+strconv.FormatInt(ruleID, 10), nil)
	resp, err = c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delete rule: status %d", resp.StatusCode)
	}
	req, _ = http.NewRequest(http.MethodDelete, ts.URL+"/api/v1/triage/"+strconv.FormatInt(ruleID, 10), nil)
	resp, err = c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("delete again: status %d, want 404", resp.StatusCode)
	}
	req, _ = http.NewRequest(http.MethodDelete, ts.URL+"/api/v1/triage/abc", nil)
	resp, err = c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad id: status %d, want 400", resp.StatusCode)
	}
	if code := getJSON(t, http.DefaultClient, ts.URL+"/api/v1/triage", nil); code != http.StatusUnauthorized {
		t.Fatalf("anonymous list: status %d, want 401", code)
	}
}

func TestFindingsByPackage(t *testing.T) {
	ts, st := newTestServer(t)
	ingestFixture(t, st, "h1", "/")
	ingestFixture(t, st, "h2", "/")

	if code := getJSON(t, http.DefaultClient, ts.URL+"/api/v1/findings/by-package", nil); code != http.StatusUnauthorized {
		t.Fatalf("anonymous: status %d, want 401", code)
	}
	c := login(t, ts, testPassword)
	type row struct {
		PkgName     string `json:"pkg_name"`
		PkgVersion  string `json:"pkg_version"`
		PkgType     string `json:"pkg_type"`
		FixVersions string `json:"fix_versions"`
		TargetID    int64  `json:"target_id"`
		HostID      int64  `json:"host_id"`
		Vulns       int    `json:"vulns"`
		Findings    int    `json:"findings"`
		KEV         int    `json:"kev"`
		Score       int    `json:"score"`
		Critical    int    `json:"critical"`
		Total       int    `json:"total"`
	}
	var out struct {
		Total int   `json:"total"`
		Items []row `json:"items"`
	}
	// A bad sort key must fall back to the default ranking, not error or
	// reach SQL.
	if code := getJSON(t, c, ts.URL+"/api/v1/findings/by-package?size=500&sort=x%3B+DROP+TABLE+findings", &out); code != http.StatusOK || out.Total == 0 {
		t.Fatalf("by-package: status %d total %d", code, out.Total)
	}
	last := out.Items[0].Score
	for _, r := range out.Items {
		if r.PkgName == "" || r.PkgVersion == "" || r.PkgType == "" || r.TargetID == 0 || r.HostID == 0 ||
			r.Vulns == 0 || r.Findings < r.Vulns {
			t.Fatalf("remediation row: %+v", r)
		}
		if r.Score > last {
			t.Fatalf("rows not ranked by score: %d after %d", r.Score, last)
		}
		last = r.Score
	}
	// The view defaults to fixable upgrades: every row names its fix versions.
	for _, r := range out.Items {
		if r.FixVersions == "" {
			t.Fatalf("default view row without fix_versions: %+v", r)
		}
	}

	// host_id filter.
	var byHost struct {
		Total int   `json:"total"`
		Items []row `json:"items"`
	}
	hostID := out.Items[0].HostID
	if code := getJSON(t, c, ts.URL+"/api/v1/findings/by-package?size=500&host_id="+strconv.FormatInt(hostID, 10), &byHost); code != http.StatusOK || byHost.Total == 0 || byHost.Total >= out.Total {
		t.Fatalf("host_id filter: status %d total %d (of %d)", code, byHost.Total, out.Total)
	}
	for _, r := range byHost.Items {
		if r.HostID != hostID {
			t.Fatalf("host_id filter returned host %d", r.HostID)
		}
	}

	// severity + kev filters are accepted.
	var filtered struct {
		Total int   `json:"total"`
		Items []row `json:"items"`
	}
	if code := getJSON(t, c, ts.URL+"/api/v1/findings/by-package?size=500&severity=Critical", &filtered); code != http.StatusOK || filtered.Total == 0 {
		t.Fatalf("severity filter: status %d total %d", code, filtered.Total)
	}
	for _, r := range filtered.Items {
		if r.Critical == 0 || r.Total != r.Critical {
			t.Fatalf("severity filter row: %+v", r)
		}
	}
	var kevOnly struct {
		Total int `json:"total"`
	}
	if code := getJSON(t, c, ts.URL+"/api/v1/findings/by-package?kev=true", &kevOnly); code != http.StatusOK {
		t.Fatalf("kev filter: status %d", code)
	}

	// fix=all lifts the fixed-only restriction.
	var unfixed struct {
		Total int `json:"total"`
	}
	if code := getJSON(t, c, ts.URL+"/api/v1/findings/by-package?fix=all&size=500", &unfixed); code != http.StatusOK || unfixed.Total < out.Total {
		t.Fatalf("fix=all: status %d total %d (< %d)", code, unfixed.Total, out.Total)
	}
}

// bearerRequest does a request with Authorization: Bearer tok and returns the status.
func bearerRequest(t *testing.T, ts *httptest.Server, method, path, tok, body, contentType string) int {
	t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req, _ := http.NewRequest(method, ts.URL+"/api/v1"+path, rdr)
	req.Header.Set("Authorization", "Bearer "+tok)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func TestEOLAPI(t *testing.T) {
	ts, st := newTestServer(t)
	ctx := t.Context()
	seed, err := eol.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SeedEOLCycles(ctx, seed); err != nil {
		t.Fatal(err)
	}
	m := store.IngestMeta{Host: "expired", Kind: "vm", OS: "Debian GNU/Linux 10", Target: "app"}
	rep := &grype.Report{Distro: grype.Distro{Name: "alpine", Version: "3.12"}}
	if _, err := st.IngestReport(ctx, m, rep); err != nil {
		t.Fatal(err)
	}
	ingestFixture(t, st, "other", "app")
	_, token, err := st.CreateAPIToken(ctx, "lifecycle", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	base := ts.URL + "/api/v1"
	if code := getJSON(t, http.DefaultClient, base+"/eol", nil); code != http.StatusUnauthorized {
		t.Fatalf("anonymous EOL access: %d", code)
	}
	if code := bearerRequest(t, ts, "GET", "/eol", token, "", ""); code != http.StatusOK {
		t.Fatalf("read token EOL access: %d", code)
	}
	client := login(t, ts, testPassword)
	var overview struct {
		Hosts   []store.EOLHostRow
		Targets []store.EOLTargetRow
		Dataset struct {
			RefreshEnabled *bool  `json:"refresh_enabled"`
			FetchedAt      string `json:"fetched_at"`
			Cycles         int
		}
	}
	if code := getJSON(t, client, base+"/eol", &overview); code != http.StatusOK ||
		len(overview.Hosts) != 1 || overview.Hosts[0].Name != "expired" || overview.Hosts[0].EOL.State != "eol" ||
		len(overview.Targets) != 1 || overview.Targets[0].HostName != "expired" || overview.Targets[0].EOL.Product != "alpine-linux" ||
		overview.Dataset.Cycles != len(seed) || overview.Dataset.FetchedAt == "" ||
		overview.Dataset.RefreshEnabled == nil || *overview.Dataset.RefreshEnabled {
		t.Fatalf("overview: %d %+v", code, overview)
	}
	var hosts store.List[store.HostRow]
	if code := getJSON(t, client, base+"/hosts?eol=eol", &hosts); code != http.StatusOK ||
		hosts.Total != 1 || len(hosts.Items) != 1 || hosts.Items[0].Name != "expired" || hosts.Items[0].EOL.State != "eol" {
		t.Fatalf("hosts: %d %+v", code, hosts)
	}
	if code := getJSON(t, client, base+"/hosts?eol=other", nil); code != http.StatusBadRequest {
		t.Fatalf("invalid filter: %d", code)
	}
	var system struct {
		EOL struct {
			Enabled   *bool
			Cycles    int
			FetchedAt string `json:"fetched_at"`
		}
	}
	if code := getJSON(t, client, base+"/system", &system); code != http.StatusOK || system.EOL.Enabled == nil ||
		*system.EOL.Enabled || system.EOL.Cycles != len(seed) || system.EOL.FetchedAt != overview.Dataset.FetchedAt {
		t.Fatalf("system: %d %+v", code, system)
	}
}

func TestPackageInventoryAPI(t *testing.T) {
	ts, st := newTestServer(t)
	ctx := t.Context()
	m := store.IngestMeta{Host: "lab-host", Group: "lab", Target: "app-image"}
	rep := &grype.Report{Matches: []grype.Match{{
		Artifact:      grype.Artifact{Name: "lib_x", Version: "1.2", Type: "deb"},
		Vulnerability: grype.Vulnerability{ID: "CVE-A", Severity: "Medium"},
	}}}
	res, err := st.IngestReport(ctx, m, rep)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetTargetSBOM(ctx, res.TargetID, "current", 10, m); err != nil {
		t.Fatal(err)
	}
	ok, err := st.ReplaceTargetPackages(ctx, res.TargetID, "current", []store.PackageEntry{
		{Name: "lib_x", Version: "1.2", Type: "deb", Location: "/lib", PURL: "pkg:deb/lib_x@1.2"},
		{Name: "lib_x", Version: "2.0", Type: "rpm"},
		{Name: "app"},
	})
	if err != nil || !ok {
		t.Fatalf("replace = %v, %v", ok, err)
	}
	m.Target = "pending"
	pending, err := st.IngestReport(ctx, m, &grype.Report{})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetTargetSBOM(ctx, pending.TargetID, "new", 10, m); err != nil {
		t.Fatal(err)
	}
	client := login(t, ts, testPassword)
	_, token, err := st.CreateAPIToken(ctx, "inventory", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	base := ts.URL + "/api/v1/packages"
	for _, path := range []string{"/packages", "/packages/ecosystems"} {
		if code := getJSON(t, http.DefaultClient, ts.URL+"/api/v1"+path, nil); code != http.StatusUnauthorized {
			t.Errorf("anonymous GET %s: %d", path, code)
		}
		if code := bearerRequest(t, ts, http.MethodGet, path, token, "", ""); code != http.StatusOK {
			t.Errorf("read-only GET %s: %d", path, code)
		}
	}
	var ecosystems []string
	if code := getJSON(t, client, base+"/ecosystems", &ecosystems); code != http.StatusOK || strings.Join(ecosystems, ",") != "deb,rpm" {
		t.Fatalf("ecosystems: %d, %v", code, ecosystems)
	}
	query := fmt.Sprintf("?name=lib_x&version=1.2&pkg_type=deb&group=lab&host_id=%d&target_id=%d&vulnerable=true&q=pkg:deb",
		res.HostID, res.TargetID)
	var page store.PackageList
	if code := getJSON(t, client, base+query, &page); code != http.StatusOK || page.Total != 1 || len(page.Items) != 1 ||
		page.Items[0].PkgType != "deb" || page.Items[0].Vulns != 1 || page.Items[0].Medium != 1 ||
		page.IndexStatus != (store.PackageIndexStats{Indexed: 1, Pending: 1}) {
		t.Fatalf("filtered inventory: %d, %+v", code, page)
	}
	for query, want := range map[string]int{
		"name=lib_x": 2, "version=1.2": 1, "pkg_type=rpm": 1, "group=other": 0, "target_id=999": 0,
		"host_id=999": 0, "vulnerable=true": 1, "q=LAB-HOST": 3, "q=app-image": 3, "q=_": 2, "q=1.2": 1,
	} {
		var got store.PackageList
		if code := getJSON(t, client, base+"?"+query, &got); code != http.StatusOK || got.Total != want {
			t.Errorf("GET packages?%s: status %d, total %d; want %d", query, code, got.Total, want)
		}
	}
	var sorted store.PackageList
	if code := getJSON(t, client, base+"?page=2&size=1&sort=version&order=asc", &sorted); code != http.StatusOK ||
		sorted.Total != 3 || sorted.Page != 2 || sorted.Size != 1 || len(sorted.Items) != 1 || sorted.Items[0].Version != "1.2" {
		t.Fatalf("sorted page: %d, %+v", code, sorted)
	}
}

func TestAPITokenScope(t *testing.T) {
	ts, st := newTestServer(t)
	ctx := context.Background()
	ingestFixture(t, st, "h1", "/")

	tok, plain, err := st.CreateAPIToken(ctx, "scraper", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(plain, "vxr_") || tok.Prefix != plain[:8] {
		t.Fatalf("token = %+v", tok)
	}
	get := func(tok, path string) int {
		return bearerRequest(t, ts, http.MethodGet, path, tok, "", "")
	}

	// A vxr_ token reads the GET allowlist.
	for _, p := range []string{"/summary", "/vulnerabilities", "/findings/by-package", "/hosts", "/images", "/scans", "/triage"} {
		if code := get(plain, p); code != http.StatusOK {
			t.Errorf("GET %s with api token: status %d, want 200", p, code)
		}
	}
	// It is refused on the session-only GET endpoints.
	for _, p := range []string{"/tokens", "/agent-credentials", "/api-tokens", "/events", "/system", "/central-targets"} {
		if code := get(plain, p); code != http.StatusUnauthorized {
			t.Errorf("GET %s with api token: status %d, want 401", p, code)
		}
	}
	// And on every mutation (they all live behind requireSession).
	for _, m := range []struct {
		method, path string
	}{
		{http.MethodPost, "/triage"}, {http.MethodPost, "/tokens"}, {http.MethodPost, "/api-tokens"},
		{http.MethodDelete, "/hosts/1"}, {http.MethodPost, "/db/update"},
	} {
		if code := bearerRequest(t, ts, m.method, m.path, plain, `{}`, "application/json"); code != http.StatusUnauthorized && code != http.StatusMethodNotAllowed {
			t.Errorf("%s %s with api token: status %d, want 401/405", m.method, m.path, code)
		}
	}

	// Admin CRUD over a session works, and the plaintext is only shown once.
	c := login(t, ts, testPassword)
	resp, err := c.Post(ts.URL+"/api/v1/api-tokens", "application/json", strings.NewReader(`{"name":"ui-made","ttl_hours":1}`))
	if err != nil {
		t.Fatal(err)
	}
	var created struct {
		Token struct {
			ID   int64  `json:"id"`
			Name string `json:"name"`
		} `json:"token"`
		Value string `json:"value"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&created)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated || !strings.HasPrefix(created.Value, "vxr_") || created.Token.Name != "ui-made" {
		t.Fatalf("create: status %d token=%+v has_vxr=%v", resp.StatusCode, created.Token, strings.HasPrefix(created.Value, "vxr_"))
	}
	var list []struct {
		ID   int64  `json:"id"`
		Hash string `json:"hash"`
	}
	if code := getJSON(t, c, ts.URL+"/api/v1/api-tokens", &list); code != http.StatusOK || len(list) != 2 {
		t.Fatalf("list: status %d %+v", code, list)
	}
	for _, it := range list {
		if it.Hash != "" {
			t.Fatal("list leaks token hashes")
		}
	}
	if code := get(created.Value, "/summary"); code != http.StatusOK {
		t.Fatalf("newly created HTTP token on /summary: status %d, want 200", code)
	}
	req, _ := http.NewRequest(http.MethodDelete, ts.URL+"/api/v1/api-tokens/"+strconv.FormatInt(created.Token.ID, 10), nil)
	if resp, err := c.Do(req); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke: %v %v", err, resp.Status)
	} else {
		resp.Body.Close()
	}
	if code := get(created.Value, "/summary"); code != http.StatusUnauthorized {
		t.Fatalf("HTTP-revoked token on /summary: status %d, want 401", code)
	}

	// An expired token is refused (expires_at is stored at second
	// resolution, so a nanosecond TTL is in the past a second later).
	if _, expPlain, err := st.CreateAPIToken(ctx, "expired", time.Nanosecond); err != nil {
		t.Fatal(err)
	} else {
		time.Sleep(1100 * time.Millisecond)
		if code := get(expPlain, "/summary"); code != http.StatusUnauthorized {
			t.Fatalf("expired token: status %d, want 401", code)
		}
	}

	// Agent credentials and enrollment tokens are not api tokens.
	cred := enroll(t, st, "h2")
	for name, tok := range map[string]string{"agent credential": cred, "enrollment token": testToken, "garbage": "nonsense"} {
		if code := get(tok, "/summary"); code != http.StatusUnauthorized {
			t.Errorf("%s on /summary: status %d, want 401", name, code)
		}
	}

	// Enough bad tokens lock the address out (429), but a valid token from
	// the same address still gets through.
	bad := "vxr_" + strings.Repeat("0", 64)
	var code int
	for i := 0; i < 20 && code != http.StatusTooManyRequests; i++ {
		code = get(bad, "/summary")
	}
	if code != http.StatusTooManyRequests {
		t.Fatalf("repeated bad tokens: last status %d, want 429", code)
	}
	if code := get(plain, "/summary"); code != http.StatusOK {
		t.Fatalf("valid token behind a locked-out address: status %d, want 200", code)
	}

	// A session still reads everything, including the session-only GETs.
	for _, p := range []string{"/summary", "/tokens", "/events", "/system"} {
		if code := getJSON(t, c, ts.URL+"/api/v1"+p, nil); code != http.StatusOK {
			t.Errorf("GET %s with session: status %d, want 200", p, code)
		}
	}
}

func TestAPITokenCreateCrossOrigin(t *testing.T) {
	ts, _ := newTestServer(t)
	c := login(t, ts, testPassword)
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/api-tokens", strings.NewReader(`{"name":"x"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin create: status %d, want 403", resp.StatusCode)
	}
}

func TestAPITokenStorageFailureReturns500(t *testing.T) {
	ts, st := newTestServer(t)
	_, plain, err := st.CreateAPIToken(context.Background(), "db-err", 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 15; i++ {
		if code := bearerRequest(t, ts, http.MethodGet, "/summary", plain, "", ""); code != http.StatusInternalServerError {
			t.Fatalf("attempt %d after store close: status %d, want 500", i+1, code)
		}
	}
}

const testMetricsToken = "metrics-token-0123456789"

// getMetrics GETs /metrics (root path, outside /api/v1) and returns the
// response; the caller closes the body.
func getMetrics(t *testing.T, ts *httptest.Server, c *http.Client, tok string) *http.Response {
	t.Helper()
	if c == nil {
		c = http.DefaultClient
	}
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/metrics", nil)
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestMetricsDisabled(t *testing.T) {
	ts, _ := newTestServer(t)
	resp := getMetrics(t, ts, nil, "")
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("disabled /metrics: status %d, want 404", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Fatalf("disabled /metrics content type %q, want text/plain (not the SPA)", ct)
	}
	if string(body) != "metrics disabled\n" {
		t.Fatalf("disabled body %q", body)
	}
}

func TestMetricsBearer(t *testing.T) {
	ts, st := newTestServerWith(t, func(c *Config) {
		c.MetricsMode = "bearer"
		c.MetricsToken = testMetricsToken
	})
	ingestFixture(t, st, "h1", "/")

	// Anonymous and admin-session-cookie requests are refused.
	if resp := getMetrics(t, ts, nil, ""); resp.StatusCode != http.StatusUnauthorized {
		resp.Body.Close()
		t.Fatalf("anonymous: status %d, want 401", resp.StatusCode)
	} else {
		resp.Body.Close()
	}
	if resp := getMetrics(t, ts, login(t, ts, testPassword), ""); resp.StatusCode != http.StatusUnauthorized {
		resp.Body.Close()
		t.Fatalf("admin session cookie on /metrics: status %d, want 401", resp.StatusCode)
	} else {
		resp.Body.Close()
	}
	// Agent credentials are not metrics credentials.
	cred := enroll(t, st, "h2")
	if resp := getMetrics(t, ts, nil, cred); resp.StatusCode != http.StatusUnauthorized {
		resp.Body.Close()
		t.Fatalf("vxa_ credential: status %d, want 401", resp.StatusCode)
	} else {
		resp.Body.Close()
	}

	// The dedicated token and a vxr_ api token both work.
	_, plain, err := st.CreateAPIToken(context.Background(), "scraper", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var body []byte
	for name, tok := range map[string]string{"dedicated token": testMetricsToken, "api token": plain} {
		resp := getMetrics(t, ts, nil, tok)
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: status %d, want 200", name, resp.StatusCode)
		}
		if ct := resp.Header.Get("Content-Type"); ct != "text/plain; version=0.0.4; charset=utf-8" {
			t.Fatalf("%s: content type %q", name, ct)
		}
		if resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: cache-control %q", name, resp.Header.Get("Cache-Control"))
		}
		body = b
	}
	out := string(body)
	if strings.Contains(out, testMetricsToken) || strings.Contains(out, plain) {
		t.Fatal("metrics output leaks a token")
	}
	if !strings.Contains(out, `labwarden_info{version="test"} 1`) {
		t.Fatal("labwarden_info missing")
	}

	// Reconcile with /api/v1/summary.
	c := login(t, ts, testPassword)
	var sum struct {
		Findings struct {
			Total int `json:"total"`
		} `json:"findings"`
		Unique struct {
			Total int `json:"total"`
		} `json:"unique"`
		Hosts   int `json:"hosts"`
		Targets int `json:"targets"`
		KEV     int `json:"kev"`
	}
	if code := getJSON(t, c, ts.URL+"/api/v1/summary", &sum); code != http.StatusOK {
		t.Fatalf("summary: status %d", code)
	}
	totalFindings := 0
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "labwarden_findings{") {
			var n int
			if _, err := fmt.Sscanf(line[strings.LastIndexByte(line, ' ')+1:], "%d", &n); err != nil {
				t.Fatalf("parse %q: %v", line, err)
			}
			totalFindings += n
		}
	}
	if totalFindings != sum.Findings.Total {
		t.Fatalf("findings total %d != summary %d", totalFindings, sum.Findings.Total)
	}
	for _, want := range []string{
		fmt.Sprintf("labwarden_kev_vulnerabilities %d", sum.KEV),
		fmt.Sprintf("labwarden_targets %d", sum.Targets),
		fmt.Sprintf("labwarden_hosts{status=\"ok\"} %d", sum.Hosts),
		"labwarden_queue_jobs{state=\"queued\"}",
		"labwarden_grype_db_ready",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in output", want)
		}
	}
}

// TestExportSBOM covers the raw Syft JSON download (session-only) and the
// has_sbom flag on the host detail.
func TestExportSBOM(t *testing.T) {
	var files *sboms.Files
	ts, st := newTestServerWith(t, func(c *Config) {
		var err error
		if files, err = sboms.New(t.TempDir()); err != nil {
			t.Fatal(err)
		}
		c.SBOMs = files
	})
	ctx := context.Background()
	newTarget := func(host, target string) *store.IngestResult {
		t.Helper()
		rep, err := grype.Parse(bytes.NewReader(fixture(t)))
		if err != nil {
			t.Fatal(err)
		}
		res, err := st.IngestReport(ctx, store.IngestMeta{Host: host, Kind: "vm", Target: target, RunID: "r1", Source: "agent"}, rep)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	hostName := `evil "../host`
	targetName := "../weird \"tgt\"\r\nx"
	res := newTarget(hostName, targetName)
	syft := `{"artifacts":[{"name":"pkg"}],"source":{"type":"directory"}}`
	sha, size, err := files.Put(strings.NewReader(syft))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetTargetSBOM(ctx, res.TargetID, sha, size, store.IngestMeta{}); err != nil {
		t.Fatal(err)
	}
	c := login(t, ts, testPassword)
	get := func(cl *http.Client, targetID int64) *http.Response {
		t.Helper()
		resp, err := cl.Get(fmt.Sprintf("%s/api/v1/targets/%d/sbom", ts.URL, targetID))
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// The happy path: the exact Syft JSON with safe download headers. Host
	// and target names with ../, spaces, quotes and CRLF must not reach the
	// Content-Disposition header.
	resp := get(c, res.TargetID)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d, body %s", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json; charset=utf-8" {
		t.Fatalf("content type %q", ct)
	}
	wantCD := `attachment; filename="labwarden-` + slug(hostName, "host") + `-` + slug(targetName, "target") + `.syft.json"`
	if cd := resp.Header.Get("Content-Disposition"); cd != wantCD {
		t.Fatalf("content-disposition %q, want %q", cd, wantCD)
	}
	fn := strings.TrimSuffix(strings.TrimPrefix(wantCD, `attachment; filename="`), `"`)
	if strings.ContainsAny(fn, "\"\r\n/") || strings.Contains(fn, "..") {
		t.Fatalf("unsafe filename %q", fn)
	}
	if string(body) != syft {
		t.Fatalf("body %q, want %q", body, syft)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("cache-control %q, want no-store", cc)
	}

	// The host detail flags which targets have a stored SBOM.
	plain := newTarget(hostName, "/")
	var host struct {
		Targets []struct {
			ID      int64 `json:"id"`
			HasSBOM bool  `json:"has_sbom"`
		} `json:"targets"`
	}
	if code := getJSON(t, c, fmt.Sprintf("%s/api/v1/hosts/%d", ts.URL, res.HostID), &host); code != http.StatusOK {
		t.Fatalf("host detail: status %d", code)
	}
	seen := map[int64]bool{}
	for _, tg := range host.Targets {
		seen[tg.ID] = tg.HasSBOM
	}
	if !seen[res.TargetID] || seen[plain.TargetID] {
		t.Fatalf("has_sbom flags %v (target %d has one, %d does not)", seen, res.TargetID, plain.TargetID)
	}

	// 404s: unknown target, target without an SBOM, retired target, and an
	// SBOM recorded but gone from disk.
	for name, targetID := range map[string]int64{
		"unknown target":    99999,
		"target w/o sbom":   plain.TargetID,
		"file missing disk": 0, // filled below
	} {
		if targetID == 0 {
			gone := newTarget("gone-host", "/")
			if err := st.SetTargetSBOM(ctx, gone.TargetID, strings.Repeat("b", 64), 1, store.IngestMeta{}); err != nil {
				t.Fatal(err)
			}
			targetID = gone.TargetID
		}
		r := get(c, targetID)
		r.Body.Close()
		if r.StatusCode != http.StatusNotFound {
			t.Errorf("%s: status %d, want 404", name, r.StatusCode)
		}
	}
	retired := newTarget("retire-me", "/")
	if err := st.SetTargetSBOM(ctx, retired.TargetID, sha, size, store.IngestMeta{}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CompleteRun(ctx, store.IngestMeta{Host: "retire-me"}, "ok", []string{}); err != nil {
		t.Fatal(err)
	}
	r := get(c, retired.TargetID)
	r.Body.Close()
	if r.StatusCode != http.StatusNotFound {
		t.Fatalf("retired target: status %d, want 404", r.StatusCode)
	}

	// Session-only: neither anonymous callers nor vxr_ read-only tokens.
	r = get(http.DefaultClient, res.TargetID)
	r.Body.Close()
	if r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous: status %d, want 401", r.StatusCode)
	}
	_, plain2, err := st.CreateAPIToken(ctx, "scraper", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if code := bearerRequest(t, ts, http.MethodGet, fmt.Sprintf("/targets/%d/sbom", res.TargetID), plain2, "", ""); code != http.StatusUnauthorized {
		t.Fatalf("vxr_ token: status %d, want 401", code)
	}
}

// TestSystemMetricsStatus checks the metrics block of GET /api/v1/system
// and that it never carries the dedicated token.
func TestSystemMetricsStatus(t *testing.T) {
	ts, _ := newTestServerWith(t, func(c *Config) {
		c.MetricsMode = "bearer"
		c.MetricsToken = testMetricsToken
	})
	c := login(t, ts, testPassword)
	resp, err := c.Get(ts.URL + "/api/v1/system")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if strings.Contains(string(raw), testMetricsToken) {
		t.Fatal("/api/v1/system leaks LABWARDEN_METRICS_TOKEN")
	}
	var sys struct {
		Metrics struct {
			Enabled        bool   `json:"enabled"`
			Mode           string `json:"mode"`
			DedicatedToken bool   `json:"dedicated_token"`
		} `json:"metrics"`
	}
	if err := json.Unmarshal(raw, &sys); err != nil {
		t.Fatal(err)
	}
	if !sys.Metrics.Enabled || sys.Metrics.Mode != "bearer" || !sys.Metrics.DedicatedToken {
		t.Fatalf("metrics status: %+v", sys.Metrics)
	}
}

// TestMetricsBearerWhenDashboardAuthDisabled verifies /metrics still enforces
// bearer authentication even when dashboard login is disabled.
func TestMetricsBearerWhenDashboardAuthDisabled(t *testing.T) {
	ts, st := newTestServerWith(t, func(c *Config) {
		c.AdminPassword = ""
		c.MetricsMode = "bearer"
		c.MetricsToken = testMetricsToken
	})
	if resp := getMetrics(t, ts, nil, ""); resp.StatusCode != http.StatusUnauthorized {
		resp.Body.Close()
		t.Fatalf("anonymous with auth disabled: status %d, want 401", resp.StatusCode)
	} else {
		resp.Body.Close()
	}
	if resp := getMetrics(t, ts, nil, testMetricsToken); resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		t.Fatalf("dedicated token with auth disabled: status %d, want 200", resp.StatusCode)
	} else {
		resp.Body.Close()
	}
	_, plain, err := st.CreateAPIToken(context.Background(), "scraper", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if resp := getMetrics(t, ts, nil, plain); resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		t.Fatalf("vxr_ token with auth disabled: status %d, want 200", resp.StatusCode)
	} else {
		resp.Body.Close()
	}
	// Bare Authorization value without the Bearer scheme is refused.
	bareReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/metrics", nil)
	bareReq.Header.Set("Authorization", testMetricsToken)
	if resp, err := http.DefaultClient.Do(bareReq); err != nil {
		t.Fatal(err)
	} else if resp.StatusCode != http.StatusUnauthorized {
		resp.Body.Close()
		t.Fatalf("bare Authorization header: status %d, want 401", resp.StatusCode)
	} else {
		resp.Body.Close()
	}
	// Lockout pauses the static env secret while keeping managed vxr_ tokens working.
	for range 6 {
		resp := getMetrics(t, ts, nil, "wrong-metrics-token-guess")
		resp.Body.Close()
	}
	if resp := getMetrics(t, ts, nil, testMetricsToken); resp.StatusCode != http.StatusTooManyRequests {
		resp.Body.Close()
		t.Fatalf("static token during lockout: status %d, want 429", resp.StatusCode)
	} else {
		resp.Body.Close()
	}
	if resp := getMetrics(t, ts, nil, plain); resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		t.Fatalf("managed vxr_ token during lockout: status %d, want 200", resp.StatusCode)
	} else {
		resp.Body.Close()
	}
}

func TestExportSBOMAbortsOnCapExceeded(t *testing.T) {
	sb, err := sboms.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// Stored SBOM exceeds 4 * MaxReportMB (4 MiB for MaxReportMB=1).
	big := strings.Repeat("a", 5<<20)
	sha, sz, err := sb.Put(strings.NewReader(big))
	if err != nil {
		t.Fatal(err)
	}
	ts, st := newTestServerWith(t, func(c *Config) {
		c.SBOMs = sb
		c.MaxReportMB = 1
	})
	rep, err := grype.Parse(bytes.NewReader(fixture(t)))
	if err != nil {
		t.Fatal(err)
	}
	res, err := st.IngestReport(context.Background(), store.IngestMeta{Host: "vm-big", Kind: "vm", Target: "/", RunID: "r1", Source: "agent"}, rep)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetTargetSBOM(context.Background(), res.TargetID, sha, sz, store.IngestMeta{Host: "vm-big", Target: "/"}); err != nil {
		t.Fatal(err)
	}
	c := login(t, ts, testPassword)
	resp, err := c.Get(fmt.Sprintf("%s/api/v1/targets/%d/sbom", ts.URL, res.TargetID))
	if err != nil {
		return // transport abort before headers is also acceptable
	}
	defer resp.Body.Close()
	if _, err := io.ReadAll(resp.Body); err == nil {
		t.Fatal("expected aborted HTTP transfer on oversized SBOM, got clean EOF")
	}
}

func TestExportSBOMAbortsOnCorruptGzipMidStream(t *testing.T) {
	dir := t.TempDir()
	sb, err := sboms.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	// Create a valid stored SBOM large enough (>128 KiB) that HTTP 200 headers
	// and initial body bytes are flushed before the trailing corrupt gzip block.
	sha, sz, err := sb.Put(strings.NewReader(`{"artifacts":[]}` + strings.Repeat(" ", 256<<10)))
	if err != nil {
		t.Fatal(err)
	}
	gzPath := filepath.Join(dir, sha+".json.gz")
	raw, err := os.ReadFile(gzPath)
	if err != nil {
		t.Fatal(err)
	}
	// Truncate the gzip trailer/final deflate block so gzip.NewReader succeeds
	// and streams initial data, then io.Copy fails mid-stream.
	if err := os.WriteFile(gzPath, raw[:len(raw)-16], 0o600); err != nil {
		t.Fatal(err)
	}
	ts, st := newTestServerWith(t, func(c *Config) { c.SBOMs = sb })
	rep, err := grype.Parse(bytes.NewReader(fixture(t)))
	if err != nil {
		t.Fatal(err)
	}
	res, err := st.IngestReport(context.Background(), store.IngestMeta{
		Host: "vm-corrupt", Kind: "vm", Target: "/", RunID: "r1", Source: "agent", SBOMSHA: sha, SBOMSize: sz,
	}, rep)
	if err != nil {
		t.Fatal(err)
	}
	c := login(t, ts, testPassword)
	resp, err := c.Get(fmt.Sprintf("%s/api/v1/targets/%d/sbom", ts.URL, res.TargetID))
	if err != nil {
		return // transport abort before headers is also acceptable
	}
	defer resp.Body.Close()
	if _, err := io.ReadAll(resp.Body); err == nil {
		t.Fatal("expected aborted HTTP transfer on corrupt gzip stream, got clean EOF")
	}
}
