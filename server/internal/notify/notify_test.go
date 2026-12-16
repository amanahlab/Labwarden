package notify

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coronas2k/labwarden/server/internal/eol"
	"github.com/coronas2k/labwarden/server/internal/grype"
	"github.com/coronas2k/labwarden/server/internal/registry"
	"github.com/coronas2k/labwarden/server/internal/store"
)

type hook struct {
	reqs chan *http.Request
	body chan []byte
}

func receiver(t *testing.T, status int) (*httptest.Server, *hook) {
	t.Helper()
	h := &hook{reqs: make(chan *http.Request, 32), body: make(chan []byte, 32)}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		h.reqs <- r
		h.body <- b
		w.WriteHeader(status)
	}))
	t.Cleanup(ts.Close)
	return ts, h
}

func setup(t *testing.T, cfg Config) (*Notifier, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	n, err := New(cfg, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return n, st
}

func report(t *testing.T) *grype.Report {
	t.Helper()
	f, err := os.Open("../grype/testdata/app-dir.json")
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

// match is one synthetic finding for building test reports.
func match(id, severity, pkg, fixState string, kev bool) grype.Match {
	m := grype.Match{
		Vulnerability: grype.Vulnerability{ID: id, Severity: severity, Fix: grype.Fix{State: fixState}},
		Artifact:      grype.Artifact{Name: pkg, Version: "1.0", Type: "deb"},
	}
	if kev {
		m.Vulnerability.KnownExploited = []grype.KEV{{CVE: id}}
	}
	return m
}

// synth builds a minimal grype report out of matches.
func synth(matches ...grype.Match) *grype.Report {
	return &grype.Report{
		Source:     grype.Source{Type: "directory"},
		Descriptor: grype.Descriptor{Name: "grype", Version: "test"},
		Matches:    matches,
	}
}

func wait(t *testing.T, h *hook) (*http.Request, []byte) {
	t.Helper()
	select {
	case r := <-h.reqs:
		return r, <-h.body
	case <-time.After(5 * time.Second):
		t.Fatal("no webhook call")
		return nil, nil
	}
}

// drain returns whatever webhooks arrived without waiting.
func drain(h *hook) int {
	n := 0
	for {
		select {
		case <-h.reqs:
			<-h.body
			n++
		default:
			return n
		}
	}
}

func want(t *testing.T, h *hook, n int) {
	t.Helper()
	if got := drain(h); got != n {
		t.Fatalf("webhook calls = %d, want %d", got, n)
	}
}

func ingest(t *testing.T, st *store.Store, m store.IngestMeta, rep *grype.Report) *store.IngestResult {
	t.Helper()
	res, err := st.IngestReport(context.Background(), m, rep)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func flush(t *testing.T, n *Notifier) int {
	t.Helper()
	sent, err := n.FlushPending(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return sent
}

func TestFlushCoalescesScansPerHost(t *testing.T) {
	ts, h := receiver(t, http.StatusNoContent)
	n, st := setup(t, Config{URL: ts.URL, MinSeverity: "Critical", KEV: true})
	ctx := context.Background()
	_ = ctx
	ingest(t, st, store.IngestMeta{Host: "vm-1", Target: "/"}, report(t))
	ingest(t, st, store.IngestMeta{Host: "vm-1", Target: "/opt"}, report(t))
	ingest(t, st, store.IngestMeta{Host: "vm-2", Target: "/"}, report(t))

	if sent := flush(t, n); sent != 2 {
		t.Fatalf("sent = %d, want 2", sent)
	}
	want(t, h, 2)
}

func TestRepeatScanAlertsNothing(t *testing.T) {
	ts, h := receiver(t, http.StatusNoContent)
	n, st := setup(t, Config{URL: ts.URL, MinSeverity: "Critical"})
	meta := store.IngestMeta{Host: "vm-1"}
	ingest(t, st, meta, report(t))
	ingest(t, st, meta, report(t)) // nothing new the second time
	if sent := flush(t, n); sent != 1 {
		t.Fatalf("sent = %d, want 1", sent)
	}
	want(t, h, 1)
	if sent := flush(t, n); sent != 0 {
		t.Fatalf("second flush sent %d", sent)
	}
}

func TestRematchesCoalesceIntoOneMessage(t *testing.T) {
	ts, h := receiver(t, http.StatusOK)
	n, st := setup(t, Config{URL: ts.URL, MinSeverity: "Low"})
	r1 := synth(match("CVE-OLD-1", "High", "pkg-a", "fixed", false))
	r2 := synth(match("CVE-OLD-1", "High", "pkg-a", "fixed", false),
		match("CVE-NEW-1", "Critical", "pkg-b", "fixed", true))
	// Two hosts, two targets each: initial scans drain as per-host alerts.
	for _, host := range []string{"vm-1", "vm-2"} {
		for _, target := range []string{"/a", "/b"} {
			ingest(t, st, store.IngestMeta{Host: host, Target: target}, r1)
		}
	}
	flush(t, n)
	want(t, h, 2)
	// A DB re-match of every target finds CVE-NEW-1 on each: 8 rows, 1 alert.
	for _, host := range []string{"vm-1", "vm-2"} {
		for _, target := range []string{"/a", "/b"} {
			m := store.IngestMeta{Host: host, Target: target, Rematch: true}
			ingest(t, st, m, r2)
		}
	}
	if sent := flush(t, n); sent != 1 {
		t.Fatalf("sent = %d, want 1 coalesced message", sent)
	}
	_, b := wait(t, h)
	want(t, h, 0)
	if !strings.Contains(string(b), "CVE-NEW-1") || !strings.Contains(string(b), "vm-2") {
		t.Fatalf("coalesced payload: %s", b)
	}
}

func TestUploadAndRematchRaceDeduplicates(t *testing.T) {
	ts, h := receiver(t, http.StatusOK)
	n, st := setup(t, Config{URL: ts.URL, MinSeverity: "Low"})
	m := store.IngestMeta{Host: "vm-1", Target: "/"}
	// An upload queues CVE-X, then an older SBOM's findings go away and a
	// re-match queues the same CVE-X again before the window flushes.
	ingest(t, st, m, synth(match("CVE-X", "Critical", "pkg-a", "fixed", false)))
	ingest(t, st, m, synth(match("CVE-Y", "Critical", "pkg-a", "fixed", false)))
	m.Rematch = true
	ingest(t, st, m, synth(match("CVE-X", "Critical", "pkg-a", "fixed", false)))
	if sent := flush(t, n); sent != 1 {
		t.Fatalf("sent = %d, want 1", sent)
	}
	_, b := wait(t, h)
	want(t, h, 0)
	var p struct {
		Message string `json:"message"`
	}
	if err := json.Unmarshal(b, &p); err != nil {
		t.Fatal(err)
	}
	if strings.Count(p.Message, "CVE-X") != 1 {
		t.Fatalf("CVE-X alerted more than once: %s", b)
	}
}

func TestGroupAndFixableFilters(t *testing.T) {
	ts, h := receiver(t, http.StatusOK)
	n, st := setup(t, Config{URL: ts.URL, MinSeverity: "Low", Groups: []string{"prod"}, FixableOnly: true})
	rep := synth(
		match("CVE-FIX", "Critical", "pkg-a", "fixed", false),
		match("CVE-NOFIX", "Critical", "pkg-b", "not-fixed", false),
	)
	ingest(t, st, store.IngestMeta{Host: "prod-1", Group: "prod"}, rep)
	ingest(t, st, store.IngestMeta{Host: "dev-1", Group: "dev"}, rep)
	if sent := flush(t, n); sent != 1 {
		t.Fatalf("sent = %d, want 1", sent)
	}
	_, b := wait(t, h)
	want(t, h, 0)
	if !strings.Contains(string(b), "CVE-FIX") || strings.Contains(string(b), "CVE-NOFIX") || strings.Contains(string(b), "dev-1") {
		t.Fatalf("filters: %s", b)
	}
}

func TestScopedTriageSuppressesAtFlush(t *testing.T) {
	ts, h := receiver(t, http.StatusOK)
	n, st := setup(t, Config{URL: ts.URL, MinSeverity: "Low"})
	ctx := context.Background()
	res := ingest(t, st, store.IngestMeta{Host: "vm-1"},
		synth(match("CVE-A", "Critical", "pkg-a", "fixed", false)))
	if err := st.SetTriageRule(ctx, "CVE-A", store.TriageScope{TargetID: res.TargetID}, "ignored", "accepted", ""); err != nil {
		t.Fatal(err)
	}
	if sent := flush(t, n); sent != 0 {
		t.Fatalf("suppressed finding alerted, sent = %d", sent)
	}
	want(t, h, 0)
}

func TestDisabledNotifierDrainsQueue(t *testing.T) {
	n, st := setup(t, Config{MinSeverity: "Low"}) // no URL
	ingest(t, st, store.IngestMeta{Host: "vm-1"}, synth(match("CVE-A", "Critical", "pkg-a", "fixed", false)))
	if sent := flush(t, n); sent != 0 {
		t.Fatalf("sent = %d", sent)
	}
	rows, err := st.ListPendingAlerts(context.Background(), 10)
	if err != nil || len(rows) != 0 {
		t.Fatalf("pending = %v rows, %v; want empty", len(rows), err)
	}
}

func TestFailedDeliveryRetriesThenDrops(t *testing.T) {
	const wantAttempts = 5
	ts, h := receiver(t, http.StatusInternalServerError)
	secret := ts.URL + "/hooks/s3cr3t-token"
	n, st := setup(t, Config{URL: secret, MinSeverity: "Low"})
	ingest(t, st, store.IngestMeta{Host: "vm-1"}, synth(match("CVE-A", "Critical", "pkg-a", "fixed", false)))
	ctx := context.Background()
	for i := 1; i <= wantAttempts; i++ {
		if sent := flush(t, n); sent != 0 {
			t.Fatalf("flush %d sent %d", i, sent)
		}
		rows, err := st.ListPendingAlerts(ctx, 10)
		if err != nil {
			t.Fatal(err)
		}
		wantRows := 1
		if i == wantAttempts {
			wantRows = 0
		}
		if len(rows) != wantRows {
			t.Fatalf("pending rows after attempt %d = %d, want %d", i, len(rows), wantRows)
		}
	}
	if got := drain(h); got != wantAttempts {
		t.Fatalf("webhook attempts = %d, want %d", got, wantAttempts)
	}
	// Events mention the failure but never the webhook URL or its secret.
	ev, err := st.ListEvents(ctx, store.EventFilter{Level: []string{"warn"}}, store.Page{Size: 100})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ev.Items {
		if strings.Contains(e.Message, "s3cr3t") || strings.Contains(e.Message, ts.URL) {
			t.Fatalf("webhook URL leaked into event: %q", e.Message)
		}
	}
	if len(ev.Items) != wantAttempts {
		t.Fatalf("failure events = %d, want %d", len(ev.Items), wantAttempts)
	}
}

func TestFailedDeliveryRecoversBeforeLimit(t *testing.T) {
	var attempts int
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts <= 2 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(ts.Close)

	n, st := setup(t, Config{URL: ts.URL, MinSeverity: "Low"})
	ingest(t, st, store.IngestMeta{Host: "vm-1"}, synth(match("CVE-A", "Critical", "pkg-a", "fixed", false)))
	ctx := context.Background()

	for i := 1; i <= 2; i++ {
		if sent := flush(t, n); sent != 0 {
			t.Fatalf("flush %d sent %d, want 0", i, sent)
		}
		rows, err := st.ListPendingAlerts(ctx, 10)
		if err != nil || len(rows) != 1 {
			t.Fatalf("pending rows after failed attempt %d = %d, %v; want 1", i, len(rows), err)
		}
	}
	if sent := flush(t, n); sent != 1 {
		t.Fatalf("recovery flush sent %d, want 1", sent)
	}
	if attempts != 3 {
		t.Fatalf("webhook attempts = %d, want 3", attempts)
	}
	rows, err := st.ListPendingAlerts(ctx, 10)
	if err != nil || len(rows) != 0 {
		t.Fatalf("pending rows after recovery = %d, %v; want 0", len(rows), err)
	}
	ev, err := st.ListEvents(ctx, store.EventFilter{Level: []string{"warn"}}, store.Page{Size: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(ev.Items) != 2 {
		t.Fatalf("failure events = %d, want 2", len(ev.Items))
	}
}

func TestOperationalHostTransitions(t *testing.T) {
	ts, h := receiver(t, http.StatusOK)
	n, st := setup(t, Config{URL: ts.URL, MinSeverity: "Critical", Operational: true})
	ctx := context.Background()
	m := store.IngestMeta{Host: "vm-1", Group: "prod"}
	ingest(t, st, m, synth())
	if sent, err := n.CheckOperational(ctx); err != nil || sent != 0 {
		t.Fatalf("ok host: sent %d, err %v", sent, err)
	}
	// ok -> failing alerts once.
	if _, err := st.CompleteRun(ctx, m, "error", nil); err != nil {
		t.Fatal(err)
	}
	if sent, _ := n.CheckOperational(ctx); sent != 1 {
		t.Fatalf("failing host: sent %d, want 1", sent)
	}
	want(t, h, 1)
	if sent, _ := n.CheckOperational(ctx); sent != 0 {
		t.Fatalf("still failing: sent %d, want 0", sent)
	}
	// failing -> ok -> failing alerts again.
	if _, err := st.CompleteRun(ctx, m, "ok", nil); err != nil {
		t.Fatal(err)
	}
	if sent, _ := n.CheckOperational(ctx); sent != 0 {
		t.Fatalf("recovered: sent %d, want 0", sent)
	}
	if _, err := st.CompleteRun(ctx, m, "error", nil); err != nil {
		t.Fatal(err)
	}
	if sent, _ := n.CheckOperational(ctx); sent != 1 {
		t.Fatalf("failing again: sent %d, want 1", sent)
	}
	want(t, h, 1)
}

func TestOperationalOutdatedVulnerableImage(t *testing.T) {
	ts, h := receiver(t, http.StatusOK)
	n, st := setup(t, Config{URL: ts.URL, MinSeverity: "Critical", Operational: true})
	ctx := context.Background()
	ingest(t, st, store.IngestMeta{Host: "docker-1", Kind: "docker", Target: "nginx:1.25"}, report(t))
	if err := st.ReplaceHostImages(ctx, "docker-1", []store.ContainerImage{{
		Container: "web", Ref: "nginx:1.25", Registry: "docker.io",
		Repository: "docker.io/library/nginx", Tag: "1.25",
		ImageID: "sha256:aaaa", RepoDigest: "sha256:old"}}); err != nil {
		t.Fatal(err)
	}
	up := registry.Result{Digest: "sha256:new", Outcome: registry.OK, Listed: true}
	if err := st.SaveImageCheck(ctx, "docker.io/library/nginx", "1.25", up); err != nil {
		t.Fatal(err)
	}
	if sent, err := n.CheckOperational(ctx); err != nil || sent != 1 {
		t.Fatalf("outdated image: sent %d, err %v; want 1", sent, err)
	}
	_, b := wait(t, h)
	want(t, h, 0)
	if !strings.Contains(string(b), "nginx") {
		t.Fatalf("image alert: %s", b)
	}
	if sent, _ := n.CheckOperational(ctx); sent != 0 {
		t.Fatalf("same digest: sent %d, want 0", sent)
	}
	up.Digest = "sha256:newer"
	if err := st.SaveImageCheck(ctx, "docker.io/library/nginx", "1.25", up); err != nil {
		t.Fatal(err)
	}
	if sent, _ := n.CheckOperational(ctx); sent != 1 {
		t.Fatalf("new upstream digest: sent %d, want 1", sent)
	}
	want(t, h, 1)
}

func TestDBFailureAlertsOnceUntilCleared(t *testing.T) {
	ts, h := receiver(t, http.StatusOK)
	n, _ := setup(t, Config{URL: ts.URL, MinSeverity: "Critical", Operational: true})
	ctx := context.Background()
	n.AlertDBFailure(ctx, "download failed")
	n.AlertDBFailure(ctx, "download failed again")
	want(t, h, 1)
	n.ClearDBFailure(ctx)
	n.AlertDBFailure(ctx, "download failed")
	want(t, h, 1)
	// Operational off: silent.
	n2, _ := setup(t, Config{URL: ts.URL, MinSeverity: "Critical"})
	n2.AlertDBFailure(ctx, "x")
	want(t, h, 0)
}

func TestDigestEOLLine(t *testing.T) {
	ts, h := receiver(t, http.StatusOK)
	n, st := setup(t, Config{URL: ts.URL, MinSeverity: "Critical", Digest: "weekly"})
	ctx := t.Context()
	ingest(t, st, store.IngestMeta{Host: "vm", Kind: "vm", OS: "Debian GNU/Linux 10"}, report(t))
	if err := n.SendDigest(ctx); err != nil {
		t.Fatal(err)
	}
	if _, b := wait(t, h); strings.Contains(string(b), "EOL") {
		t.Fatal("digest includes an EOL line with no expired releases")
	}
	if err := st.SeedEOLCycles(ctx, []eol.Cycle{{Product: "debian", Cycle: "10", EOLFrom: "2024-06-30"}}); err != nil {
		t.Fatal(err)
	}
	if err := n.SendDigest(ctx); err != nil {
		t.Fatal(err)
	}
	if _, b := wait(t, h); !strings.Contains(string(b), "EOL") {
		t.Fatal("digest missing expired VM")
	}
}

func TestDigestSends(t *testing.T) {
	ts, h := receiver(t, http.StatusOK)
	n, st := setup(t, Config{URL: ts.URL, MinSeverity: "Critical", Digest: "daily"})
	ingest(t, st, store.IngestMeta{Host: "vm-1"}, report(t))
	if err := n.SendDigest(context.Background()); err != nil {
		t.Fatal(err)
	}
	_, b := wait(t, h)
	if !strings.Contains(string(b), "digest") || !strings.Contains(string(b), "critical") {
		t.Fatalf("digest payload: %s", b)
	}
	n2, _ := setup(t, Config{URL: ts.URL, MinSeverity: "Critical", Digest: "weekly"})
	if err := n2.SendDigest(context.Background()); err != nil {
		t.Fatal(err)
	}
	_, b = wait(t, h)
	if !strings.Contains(string(b), "weekly") {
		t.Fatalf("weekly digest: %s", b)
	}
	n3, _ := setup(t, Config{URL: ts.URL, MinSeverity: "Critical"}) // off
	if err := n3.SendDigest(context.Background()); err != nil {
		t.Fatal(err)
	}
	want(t, h, 0)
}

func TestAlertingFiltersAndSuppresses(t *testing.T) {
	n, _ := setup(t, Config{MinSeverity: "High", KEV: true})
	found := []store.NewFinding{
		{VulnID: "CVE-1", Severity: "Medium"},
		{VulnID: "CVE-2", Severity: "High"},
		{VulnID: "CVE-3", Severity: "Low", KEV: true},
		{VulnID: "CVE-4", Severity: "Critical"},
		{VulnID: "CVE-4", Severity: "Critical"}, // same vuln in a second package
		{VulnID: "CVE-5", Severity: "Critical"},
	}
	got := n.Alerting(found, map[string]bool{"CVE-5": true})
	ids := []string{}
	for _, f := range got {
		ids = append(ids, f.VulnID)
	}
	if strings.Join(ids, ",") != "CVE-3,CVE-4,CVE-2" {
		t.Fatalf("got %v", ids)
	}
}

func TestNtfyFormat(t *testing.T) {
	ts, h := receiver(t, http.StatusOK)
	n, _ := setup(t, Config{URL: ts.URL, Format: "ntfy", MinSeverity: "Critical", KEV: true})
	if err := n.Test(context.Background()); err != nil {
		t.Fatal(err)
	}
	r, b := wait(t, h)
	if r.Header.Get("Title") != "LabWarden test notification" || r.Header.Get("Priority") != "3" || !strings.Contains(string(b), "working") {
		t.Fatalf("headers %v body %q", r.Header, b)
	}
}

func TestErrorsHideURL(t *testing.T) {
	ts, _ := receiver(t, http.StatusForbidden)
	secret := ts.URL + "/hooks/s3cr3t-token"
	n, _ := setup(t, Config{URL: secret, MinSeverity: "Critical"})
	err := n.Test(context.Background())
	if err == nil || strings.Contains(err.Error(), "s3cr3t") {
		t.Fatalf("err = %v", err)
	}
	// Unreachable host: net/http errors embed the URL unless stripped.
	n2, _ := setup(t, Config{URL: "http://127.0.0.1:1/hooks/s3cr3t-token", MinSeverity: "Critical"})
	if err := n2.Test(context.Background()); err == nil || strings.Contains(err.Error(), "s3cr3t") {
		t.Fatalf("err = %v", err)
	}
}

func TestConfigValidation(t *testing.T) {
	for _, cfg := range []Config{
		{Format: "xml", MinSeverity: "High"},
		{MinSeverity: "Negligible"},
		{URL: "ftp://x", MinSeverity: "High"},
		{MinSeverity: "High", Window: 10 * time.Second},
		{MinSeverity: "High", Digest: "hourly"},
		{MinSeverity: "High", DigestAt: "7:3"},
		{MinSeverity: "High", DigestAt: "25:00"},
	} {
		if _, err := New(cfg, nil, nil); err == nil {
			t.Errorf("accepted %+v", cfg)
		}
	}
	n, err := New(Config{}, nil, nil)
	if err != nil || n.Enabled() || n.cfg.MinSeverity != "Critical" || n.cfg.Format != "json" ||
		n.cfg.Digest != "off" || n.cfg.DigestAt != "07:30" || n.cfg.Window != 60*time.Second {
		t.Fatalf("defaults: %v %+v", err, n.cfg)
	}
	if n.Window() != 60*time.Second || n.Operational() || n.Digest() != "off" || n.DigestAt() != "07:30" {
		t.Fatalf("accessors: window=%v op=%v digest=%q at=%q", n.Window(), n.Operational(), n.Digest(), n.DigestAt())
	}
}

func TestStatusHidesURL(t *testing.T) {
	n, _ := setup(t, Config{URL: "https://hooks.example/s3cr3t-token", MinSeverity: "High", KEV: true})
	status := n.Status()
	if enabled, ok := status["enabled"].(bool); !ok || !enabled {
		t.Fatalf("enabled = %v, want true", status["enabled"])
	}
	if _, hasURL := status["url"]; hasURL {
		t.Fatalf("Status() exposed url key: %+v", status)
	}
	b, err := json.Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "s3cr3t") || strings.Contains(string(b), "hooks.example") {
		t.Fatalf("Status() leaked webhook URL: %s", b)
	}
}

func TestFlushKEVOverridesMinSeverity(t *testing.T) {
	ts, h := receiver(t, http.StatusOK)
	n, st := setup(t, Config{URL: ts.URL, MinSeverity: "Critical", KEV: true})
	ingest(t, st, store.IngestMeta{Host: "vm-1", Target: "/"}, synth(
		match("CVE-MED-NOKEV", "Medium", "pkg-a", "fixed", false),
		match("CVE-LOW-KEV", "Low", "pkg-b", "fixed", true),
	))
	if sent := flush(t, n); sent != 1 {
		t.Fatalf("sent with KEV=true = %d, want 1", sent)
	}
	_, body := wait(t, h)
	if !strings.Contains(string(body), "CVE-LOW-KEV") || strings.Contains(string(body), "CVE-MED-NOKEV") {
		t.Fatalf("payload = %s", body)
	}

	// With KEV override disabled, a Low KEV finding below Critical must be dropped.
	nNoKEV, st2 := setup(t, Config{URL: ts.URL, MinSeverity: "Critical", KEV: false})
	ingest(t, st2, store.IngestMeta{Host: "vm-2", Target: "/"}, synth(
		match("CVE-LOW-KEV", "Low", "pkg-b", "fixed", true),
	))
	if sent := flush(t, nNoKEV); sent != 0 {
		t.Fatalf("sent with KEV=false = %d, want 0", sent)
	}
	want(t, h, 0)
}
