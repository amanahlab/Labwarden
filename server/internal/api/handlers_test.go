package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/amanahlab/labwarden/server/internal/jobs"
	"github.com/amanahlab/labwarden/server/internal/notify"
	"github.com/amanahlab/labwarden/server/internal/registry"
	"github.com/amanahlab/labwarden/server/internal/sboms"
	"github.com/amanahlab/labwarden/server/internal/scanner"
	"github.com/amanahlab/labwarden/server/internal/store"
)

func doJSON(t *testing.T, c *http.Client, method, url, body string, out any) int {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, r)
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if out != nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			t.Fatal(err)
		}
	}
	return resp.StatusCode
}

func TestHostUpdateDeleteGroupsAndTrends(t *testing.T) {
	ts, st := newTestServer(t)
	ingestFixture(t, st, "web-1", "/")
	ingestFixture(t, st, "db-1", "/")
	cred := enroll(t, st, "web-1")
	c := login(t, ts, testPassword)

	_, roToken, err := st.CreateAPIToken(t.Context(), "reader", 0)
	if err != nil {
		t.Fatal(err)
	}

	var hosts store.List[store.HostRow]
	if code := getJSON(t, c, ts.URL+"/api/v1/hosts?q=web-1", &hosts); code != http.StatusOK || len(hosts.Items) != 1 {
		t.Fatalf("list hosts: status %d items=%+v", code, hosts.Items)
	}
	hid := strconv.FormatInt(hosts.Items[0].ID, 10)

	if code := doJSON(t, c, http.MethodPatch, ts.URL+"/api/v1/hosts/bad", `{"group":"prod"}`, nil); code != http.StatusBadRequest {
		t.Errorf("updateHost bad id: status %d, want 400", code)
	}
	if code := doJSON(t, c, http.MethodPatch, ts.URL+"/api/v1/hosts/"+hid, `{bad`, nil); code != http.StatusBadRequest {
		t.Errorf("updateHost bad json: status %d, want 400", code)
	}
	if code := doJSON(t, c, http.MethodPatch, ts.URL+"/api/v1/hosts/99999", `{"group":"prod"}`, nil); code != http.StatusNotFound {
		t.Errorf("updateHost missing id: status %d, want 404", code)
	}

	// Read-only API token can read /groups and /trends, but cannot mutate hosts.
	req, _ := http.NewRequest(http.MethodPatch, ts.URL+"/api/v1/hosts/"+hid, strings.NewReader(`{"group":"prod"}`))
	req.Header.Set("Authorization", "Bearer "+roToken)
	req.Header.Set("Content-Type", "application/json")
	if resp, err := http.DefaultClient.Do(req); err != nil {
		t.Fatal(err)
	} else {
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("read-only token PATCH host: status %d, want 401", resp.StatusCode)
		}
	}

	if code := doJSON(t, c, http.MethodPatch, ts.URL+"/api/v1/hosts/"+hid, `{"group":"prod","notes":"main web"}`, nil); code != http.StatusOK {
		t.Fatalf("updateHost: status %d, want 200", code)
	}
	var detail struct {
		Host store.HostRow `json:"host"`
	}
	if code := getJSON(t, c, ts.URL+"/api/v1/hosts/"+hid, &detail); code != http.StatusOK || detail.Host.Group != "prod" || detail.Host.Notes != "main web" {
		t.Fatalf("updated host: status %d detail=%+v", code, detail)
	}

	var groups []store.GroupRow
	if code := getJSON(t, c, ts.URL+"/api/v1/groups", &groups); code != http.StatusOK || len(groups) != 2 {
		t.Fatalf("listGroups: status %d groups=%+v", code, groups)
	}

	req, _ = http.NewRequest(http.MethodGet, ts.URL+"/api/v1/trends?days=14", nil)
	req.Header.Set("Authorization", "Bearer "+roToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var trends []store.DailyStat
	if err := json.NewDecoder(resp.Body).Decode(&trends); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(trends) == 0 {
		t.Fatalf("trends: status %d len=%d", resp.StatusCode, len(trends))
	}

	if code := doJSON(t, c, http.MethodDelete, ts.URL+"/api/v1/hosts/bad", "", nil); code != http.StatusBadRequest {
		t.Errorf("deleteHost bad id: status %d, want 400", code)
	}
	if code := doJSON(t, c, http.MethodDelete, ts.URL+"/api/v1/hosts/99999", "", nil); code != http.StatusNotFound {
		t.Errorf("deleteHost missing id: status %d, want 404", code)
	}
	if code := doJSON(t, c, http.MethodDelete, ts.URL+"/api/v1/hosts/"+hid, "", nil); code != http.StatusOK {
		t.Fatalf("deleteHost: status %d, want 200", code)
	}
	if code, _ := postAgent(t, ts, cred, "/api/v1/ingest/run", `{"host":"web-1","run_id":"r2","status":"started"}`); code != http.StatusUnauthorized {
		t.Errorf("deleted host credential still accepted: status %d, want 401", code)
	}
}

func TestCentralTargetsEndpoints(t *testing.T) {
	ts, _ := newTestServer(t)
	c := login(t, ts, testPassword)

	if code := doJSON(t, c, http.MethodPost, ts.URL+"/api/v1/central-targets", `{"ref":"alpine:3.20","host_name":"bad host"}`, nil); code != http.StatusBadRequest {
		t.Errorf("createCentral bad host_name: status %d, want 400", code)
	}
	var created store.CentralTarget
	if code := doJSON(t, c, http.MethodPost, ts.URL+"/api/v1/central-targets", `{"ref":"alpine:3.20","host_name":"reg-1","group":"images","interval_min":60}`, &created); code != http.StatusCreated || created.ID == 0 {
		t.Fatalf("createCentral: status %d created=%+v", code, created)
	}
	cid := strconv.FormatInt(created.ID, 10)

	var list []store.CentralTarget
	if code := getJSON(t, c, ts.URL+"/api/v1/central-targets", &list); code != http.StatusOK || len(list) != 1 || list[0].Ref != "alpine:3.20" {
		t.Fatalf("listCentral: status %d list=%+v", code, list)
	}

	if code := doJSON(t, c, http.MethodPatch, ts.URL+"/api/v1/central-targets/bad", `{"enabled":false}`, nil); code != http.StatusBadRequest {
		t.Errorf("updateCentral bad id: status %d, want 400", code)
	}
	if code := doJSON(t, c, http.MethodPatch, ts.URL+"/api/v1/central-targets/"+cid, `{bad`, nil); code != http.StatusBadRequest {
		t.Errorf("updateCentral bad json: status %d, want 400", code)
	}
	if code := doJSON(t, c, http.MethodPatch, ts.URL+"/api/v1/central-targets/"+cid, `{"enabled":false}`, nil); code != http.StatusOK {
		t.Fatalf("updateCentral: status %d, want 200", code)
	}
	if code := getJSON(t, c, ts.URL+"/api/v1/central-targets", &list); code != http.StatusOK || list[0].Enabled {
		t.Fatalf("central target should be disabled: %+v", list)
	}

	// createCentral already enqueued one scan in the unstarted queue, so scanCentral conflicts (409).
	if code := doJSON(t, c, http.MethodPost, ts.URL+"/api/v1/central-targets/bad/scan", "", nil); code != http.StatusBadRequest {
		t.Errorf("scanCentral bad id: status %d, want 400", code)
	}
	if code := doJSON(t, c, http.MethodPost, ts.URL+"/api/v1/central-targets/99999/scan", "", nil); code != http.StatusNotFound {
		t.Errorf("scanCentral missing id: status %d, want 404", code)
	}
	if code := doJSON(t, c, http.MethodPost, ts.URL+"/api/v1/central-targets/"+cid+"/scan", "", nil); code != http.StatusConflict {
		t.Errorf("scanCentral already queued: status %d, want 409", code)
	}

	if code := doJSON(t, c, http.MethodDelete, ts.URL+"/api/v1/central-targets/bad", "", nil); code != http.StatusBadRequest {
		t.Errorf("deleteCentral bad id: status %d, want 400", code)
	}
	if code := doJSON(t, c, http.MethodDelete, ts.URL+"/api/v1/central-targets/"+cid, "", nil); code != http.StatusOK {
		t.Fatalf("deleteCentral: status %d, want 200", code)
	}
	if code := doJSON(t, c, http.MethodDelete, ts.URL+"/api/v1/central-targets/"+cid, "", nil); code != http.StatusNotFound {
		t.Errorf("deleteCentral second time: status %d, want 404", code)
	}
}

func TestScanCentralAcceptedAndTestNotify(t *testing.T) {
	var hookCalls atomic.Int32
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hookCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer hook.Close()

	// Default server has notifications disabled: /notify/test returns 502.
	tsOff, _ := newTestServer(t)
	cOff := login(t, tsOff, testPassword)
	if code := doJSON(t, cOff, http.MethodPost, tsOff.URL+"/api/v1/notify/test", "", nil); code != http.StatusBadGateway {
		t.Errorf("testNotify while disabled: status %d, want 502", code)
	}

	// Server with a working webhook and a central target created directly in the store (not yet queued).
	srv, st := newTestAPI(t, nil)
	nt, err := notify.New(notify.Config{URL: hook.URL, MinSeverity: "Critical"}, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	srv.notify = nt
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	c := login(t, ts, testPassword)

	if code := doJSON(t, c, http.MethodPost, ts.URL+"/api/v1/notify/test", "", nil); code != http.StatusOK || hookCalls.Load() != 1 {
		t.Fatalf("testNotify enabled: status %d calls=%d, want 200 and 1", code, hookCalls.Load())
	}

	ct, err := st.CreateCentralTarget(t.Context(), store.CentralTarget{Ref: "debian:12", HostName: "reg-2"})
	if err != nil {
		t.Fatal(err)
	}
	if code := doJSON(t, c, http.MethodPost, ts.URL+"/api/v1/central-targets/"+strconv.FormatInt(ct.ID, 10)+"/scan", "", nil); code != http.StatusAccepted {
		t.Fatalf("scanCentral fresh target: status %d, want 202", code)
	}
}

func TestIngestEventEndpoint(t *testing.T) {
	ts, st := newTestServer(t)
	cred := enroll(t, st, "vm-ev")

	if code, _ := postAgent(t, ts, cred, "/api/v1/ingest/event", `{"host":"vm-ev","level":"info","message":"   "}`); code != http.StatusBadRequest {
		t.Errorf("empty message: status %d, want 400", code)
	}
	if code, _ := postAgent(t, ts, cred, "/api/v1/ingest/event", `{bad`); code != http.StatusBadRequest {
		t.Errorf("bad json: status %d, want 400", code)
	}
	if code, _ := postAgent(t, ts, cred, "/api/v1/ingest/event", `{"host":"vm-ev","level":"warn","message":"disk nearly full","run_id":"r9"}`); code != http.StatusAccepted {
		t.Fatalf("valid ingestEvent: status %d, want 202", code)
	}
	evs, err := st.ListEvents(t.Context(), store.EventFilter{Host: "vm-ev", Source: "agent"}, store.Page{Size: 10})
	if err != nil || evs.Total != 1 || evs.Items[0].Message != "disk nearly full" || evs.Items[0].RunID != "r9" {
		t.Fatalf("stored event = %+v, err=%v", evs, err)
	}
}

type stubChecker struct{}

func (stubChecker) Check(context.Context, string, []string) map[string]registry.Result { return nil }
func (stubChecker) Registries() []string                                               { return []string{"docker.io", "ghcr.io"} }
func (stubChecker) Credentials() []string                                              { return nil }

func TestCheckImagesEnabled(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "labwarden.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	sb, err := sboms.New(filepath.Join(t.TempDir(), "sboms"))
	if err != nil {
		t.Fatal(err)
	}
	sc := scanner.New("grype-not-installed", "syft-not-installed", sb, st, log)
	nt, err := notify.New(notify.Config{MinSeverity: "Critical"}, st, log)
	if err != nil {
		t.Fatal(err)
	}
	q, err := jobs.Open(t.Context(), jobs.Config{
		Path: filepath.Join(t.TempDir(), "queue.db"), DBUpdateAt: "03:00", SBOMs: sb,
		ImageChecker: stubChecker{}, ImageCheckEvery: 12 * time.Hour,
	}, st, sc, log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { q.Stop(context.Background()) })

	agentFS := fstest.MapFS{"install.sh": {Data: []byte("#!/bin/sh\n")}, "labwarden-agent.sh": {Data: []byte("#!/bin/sh\n")}}
	webFS := fstest.MapFS{"index.html": {Data: []byte("<!doctype html>")}}
	srv := New(Config{Version: "test", AdminPassword: testPassword, SessionKey: bytes.Repeat([]byte("k"), 32)}, st, sc, q, nt, log, webFS, agentFS)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	c := login(t, ts, testPassword)

	if code := doJSON(t, c, http.MethodPost, ts.URL+"/api/v1/images/check", "{}", nil); code != http.StatusAccepted {
		t.Fatalf("first checkImages: status %d, want 202", code)
	}
	if code := doJSON(t, c, http.MethodPost, ts.URL+"/api/v1/images/check", "{}", nil); code != http.StatusConflict {
		t.Fatalf("duplicate checkImages: status %d, want 409", code)
	}
	var sys struct {
		ImageCheck imageCheck `json:"image_check"`
	}
	if code := getJSON(t, c, ts.URL+"/api/v1/system", &sys); code != http.StatusOK || !sys.ImageCheck.Enabled ||
		len(sys.ImageCheck.Registries) != 2 || sys.ImageCheck.WithCredentials == nil {
		t.Fatalf("system image_check = status %d %+v", code, sys.ImageCheck)
	}
}

func TestSPAServing(t *testing.T) {
	srv, _ := newTestAPI(t, nil)
	srv.webFS = fstest.MapFS{
		"index.html":        {Data: []byte("<!doctype html><html>spa</html>")},
		"favicon.svg":       {Data: []byte("<svg/>")},
		"assets/app-123.js": {Data: []byte("console.log(1)")},
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Static hashed asset gets immutable cache header.
	resp, err := http.Get(ts.URL + "/assets/app-123.js")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "console.log(1)" || !strings.Contains(resp.Header.Get("Cache-Control"), "immutable") {
		t.Fatalf("hashed asset: status %d cache=%q body=%q", resp.StatusCode, resp.Header.Get("Cache-Control"), body)
	}

	// Missing hashed asset must 404, not fall back to index.html.
	resp, err = http.Get(ts.URL + "/assets/old-chunk.js")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("missing hashed asset: status %d, want 404", resp.StatusCode)
	}

	// Client route falls back to index.html with no-cache.
	resp, err = http.Get(ts.URL + "/hosts/42")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "spa") || resp.Header.Get("Cache-Control") != "no-cache" {
		t.Fatalf("spa fallback: status %d cache=%q body=%q", resp.StatusCode, resp.Header.Get("Cache-Control"), body)
	}

	// Non-GET to unknown path returns 404 JSON.
	resp, err = http.Post(ts.URL+"/unknown-route", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("POST unknown route: status %d, want 404", resp.StatusCode)
	}

	// Missing index.html returns 404 message.
	srv.webFS = fstest.MapFS{}
	resp, err = http.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound || !strings.Contains(string(body), "not built") {
		t.Fatalf("empty webFS: status %d body=%q", resp.StatusCode, body)
	}
}
