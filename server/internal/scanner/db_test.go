package scanner

import (
	"bytes"
	"context"
	"database/sql"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coronas2k/labwarden/server/internal/store"
)

// fakeGrype logs each call as "<auto-update> <cache dir> <args>". "db update"
// copies the DB in $FAKE_DIR/next; "db status" prints $FAKE_DIR/status.
const fakeGrype = `#!/bin/sh
echo "$GRYPE_DB_AUTO_UPDATE $GRYPE_DB_CACHE_DIR $*" >>"$FAKE_DIR/calls"
case "$1" in
version) echo '{"version":"0.0.0-fake"}' ;;
db) case "$2" in
  status) [ -f "$FAKE_DIR/status" ] || { echo '{"valid":false}'; exit 1; }
    cat "$FAKE_DIR/status" ;;
  check) printf '{"updateAvailable":%s}' "$(cat "$FAKE_DIR/available")" ;;
  update) mkdir -p "$GRYPE_DB_CACHE_DIR/6" "$GRYPE_DB_CACHE_DIR/grype-db-download1"
    cp "$FAKE_DIR/next/"* "$GRYPE_DB_CACHE_DIR/6/"; rmdir "$GRYPE_DB_CACHE_DIR/grype-db-download1" ;;
  esac ;;
sbom:*) cat "$FAKE_DIR/report.json" ;;
esac
`

// builtAgo returns the build date of a DB built d ago, as RFC3339.
func builtAgo(d time.Duration) string {
	return time.Now().Add(-d).UTC().Truncate(time.Second).Format(time.RFC3339)
}

// writeDB writes a small v6 DB into dir as grype lays it out: db_metadata
// with the column types and timestamp text grype v0.121.2 writes, and
// import.json. built is RFC3339; model 0 leaves db_metadata empty.
func writeDB(t *testing.T, dir, built string, model int) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "vulnerability.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("CREATE TABLE `db_metadata` (`build_timestamp` datetime NOT NULL,`model` integer NOT NULL,`revision` integer NOT NULL,`addition` integer NOT NULL)"); err != nil {
		t.Fatal(err)
	}
	if model != 0 {
		tm, err := time.Parse(time.RFC3339, built)
		if err != nil {
			t.Fatal(err)
		}
		// grype stores text like "2026-11-27 06:22:11+00:00"
		ts := tm.UTC().Format("2006-01-02 15:04:05-07:00")
		if _, err := db.Exec("INSERT INTO db_metadata VALUES (?, ?, 1, 10)", ts, model); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, filepath.Join(dir, "import.json"), `{"digest":"xxh64:dcd41b921ab3f906","client_version":"v6.1.10"}`)
}

func writeFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

type fake struct {
	t     *testing.T
	dir   string // FAKE_DIR
	dbDir string
	next  string // build date of the DB "db update" downloads
	s     *Scanner
}

// newFake starts a scanner with a live DB built at liveDB (RFC3339), or none.
func newFake(t *testing.T, liveDB string) *fake {
	t.Helper()
	f := &fake{t: t, dir: t.TempDir(), dbDir: filepath.Join(t.TempDir(), "grype-db")}
	bin := filepath.Join(f.dir, "grype")
	f.write("grype", fakeGrype)
	if err := os.Chmod(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	report, err := os.ReadFile("../grype/testdata/alpine312.json")
	if err != nil {
		t.Fatal(err)
	}
	f.write("report.json", string(report))
	f.write("available", "false")
	f.next = builtAgo(30 * time.Minute)
	writeDB(t, filepath.Join(f.dir, "next"), f.next, 6)
	if liveDB != "" {
		writeDB(t, filepath.Join(f.dbDir, "6"), liveDB, 6)
	}
	t.Setenv("FAKE_DIR", f.dir)
	t.Setenv("GRYPE_DB_CACHE_DIR", f.dbDir)

	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	f.s = New(bin, "syft-not-installed", nil, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	f.s.refreshVersion(context.Background())
	f.s.refreshDBStatus(context.Background())
	return f
}

func (f *fake) write(name, data string) { writeFile(f.t, filepath.Join(f.dir, name), data) }

func (f *fake) calls() []string {
	b, _ := os.ReadFile(filepath.Join(f.dir, "calls"))
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

// statusCalls counts "grype db status" runs, each of which hashes the whole DB.
func (f *fake) statusCalls() int {
	n := 0
	for _, c := range f.calls() {
		if strings.HasSuffix(c, " db status -o json") {
			n++
		}
	}
	return n
}

// live returns the live DB's build date.
func (f *fake) live() string {
	f.t.Helper()
	ds, err := readDBStatus(context.Background(), f.dbDir, time.Now())
	if err != nil || !ds.Valid {
		f.t.Fatalf("live DB: %+v %v", ds, err)
	}
	return ds.Built
}

func TestScansNeverAutoUpdateTheDB(t *testing.T) {
	f := newFake(t, liveBuilt)
	if _, err := f.s.grype(context.Background(), "sbom:/tmp/x.json"); err != nil {
		t.Fatal(err)
	}
	calls := f.calls()
	if want := "false " + f.dbDir + " sbom:/tmp/x.json -o json -q"; calls[len(calls)-1] != want {
		t.Fatalf("scan call = %q, want %q", calls[len(calls)-1], want)
	}
}

func TestScanWithoutDBFailsInsteadOfDownloading(t *testing.T) {
	f := newFake(t, "")
	_, err := f.s.grype(context.Background(), "sbom:/tmp/x.json")
	if err == nil || !strings.Contains(err.Error(), "not been downloaded") {
		t.Fatalf("err = %v", err)
	}
	for _, c := range f.calls() {
		if strings.Contains(c, "sbom:") {
			t.Fatalf("grype ran without a DB: %q", c)
		}
	}
}

func TestUpdateDBStagesSwapsAndCleansUp(t *testing.T) {
	f := newFake(t, liveBuilt)
	for _, d := range []string{"grype-db-download123", "grype-db-download456/x", "6.old", stagingDir + "/6"} {
		if err := os.MkdirAll(filepath.Join(f.dbDir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	f.write("available", "true")

	f.s.UpdateDB(context.Background(), 0)

	if got := f.live(); got != f.next {
		t.Fatalf("live DB = %q, want the new one", got)
	}
	entries, _ := os.ReadDir(f.dbDir)
	if len(entries) != 1 || entries[0].Name() != "6" {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("cache dir holds %v, want only 6", names)
	}
	var updates int
	for _, c := range f.calls() {
		if strings.HasSuffix(c, " db update") {
			updates++
			if want := "false " + filepath.Join(f.dbDir, stagingDir) + " db update"; c != want {
				t.Fatalf("update call = %q, want a download into staging", c)
			}
		}
	}
	if updates != 1 {
		t.Fatalf("%d downloads, want 1", updates)
	}
	if st := f.s.Status(); st.DBBuilt != f.next || st.DBSchema != "v6.1.10" || st.DBError != "" {
		t.Fatalf("status = %+v", st)
	}
	if n := f.statusCalls(); n != 0 {
		t.Fatalf("grype db status ran %d times; it hashes the whole DB", n)
	}
}

func TestUpdateDBSkipsDownloadWhenCurrent(t *testing.T) {
	f := newFake(t, liveBuilt)
	f.s.UpdateDB(context.Background(), 0)
	for _, c := range f.calls() {
		if strings.HasSuffix(c, " db update") {
			t.Fatalf("downloaded although the DB is current: %q", c)
		}
	}
	if f.live() != liveBuilt {
		t.Fatal("live DB changed")
	}
}

func TestUpdateDBDownloadsWhenMissing(t *testing.T) {
	f := newFake(t, "")
	f.s.UpdateDB(context.Background(), 0)
	if f.live() != f.next || f.s.Status().DBBuilt == "" {
		t.Fatal("DB not downloaded on first start")
	}
	if _, err := f.s.grype(context.Background(), "sbom:/tmp/x.json"); err != nil {
		t.Fatalf("scan after first download: %v", err)
	}
}

func TestUpdateDBRunsOneAtATime(t *testing.T) {
	f := newFake(t, liveBuilt)
	f.write("available", "true")
	f.s.updating.Store(true) // another update is running
	f.s.UpdateDB(context.Background(), 0)
	if f.live() != liveBuilt {
		t.Fatal("a second update ran concurrently")
	}
}

func TestSwapWaitsForRunningScans(t *testing.T) {
	f := newFake(t, liveBuilt)
	staging := filepath.Join(f.dbDir, stagingDir)
	if err := os.MkdirAll(filepath.Join(staging, "6"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeDB(t, filepath.Join(staging, "6"), f.next, 6)
	f.s.dbLock.RLock() // a running scan
	done := make(chan error, 1)
	go func() { done <- f.s.swapDB(context.Background(), staging) }()
	// Once swapDB blocks on dbLock.Lock(), TryRLock stops succeeding because
	// RWMutex blocks new readers behind a waiting writer.
	lockDeadline := time.Now().Add(5 * time.Second)
	for {
		select {
		case err := <-done:
			f.s.dbLock.RUnlock()
			t.Fatalf("swap finished while scan still held RLock (err=%v)", err)
		default:
		}
		if !f.s.dbLock.TryRLock() {
			break
		}
		f.s.dbLock.RUnlock()
		if time.Now().After(lockDeadline) {
			f.s.dbLock.RUnlock()
			t.Fatal("timed out waiting for swapDB to block on dbLock")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if f.live() != liveBuilt {
		f.s.dbLock.RUnlock()
		t.Fatal("live DB changed under a running scan")
	}
	f.s.dbLock.RUnlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("swap did not happen after the scan finished")
	}
	if f.live() != f.next {
		t.Fatalf("live DB = %q after the swap", f.live())
	}
}

func TestUpdateDBMaxAgeSkipsARecentDB(t *testing.T) {
	recent := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	f := newFake(t, recent)
	f.write("available", "true")
	if updated, err := f.s.UpdateDB(context.Background(), 36*time.Hour); updated || err != nil {
		t.Fatalf("updated=%v err=%v; a DB built an hour ago is recent enough", updated, err)
	}
	for _, c := range f.calls() {
		if strings.Contains(c, " db check") || strings.Contains(c, " db update") {
			t.Fatalf("checked although the DB is recent: %q", c)
		}
	}
	if updated, err := f.s.UpdateDB(context.Background(), 0); !updated || err != nil {
		t.Fatalf("updated=%v err=%v; without maxAge the newer DB is taken", updated, err)
	}
}

// liveBuilt is the build date of the live DB most tests start with.
var liveBuilt = builtAgo(48 * time.Hour)

func TestDBStatusReadsTheMetadataWithoutGrype(t *testing.T) {
	f := newFake(t, liveBuilt)
	ds, err := f.s.dbStatus(context.Background(), f.dbDir)
	want := dbStatus{SchemaVersion: "v6.1.10", Built: liveBuilt, Valid: true}
	if err != nil || ds != want {
		t.Fatalf("dbStatus = %+v, %v; want %+v", ds, err, want)
	}
	if n := f.statusCalls(); n != 0 {
		t.Fatalf("grype db status ran %d times; it hashes the whole DB", n)
	}
}

func TestDBStatusInvalidDBs(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, dir string) // dir is <cache dir>/6
		valid bool
	}{
		{"no DB", func(t *testing.T, dir string) {}, false},
		{"empty db_metadata", func(t *testing.T, dir string) { writeDB(t, dir, "", 0) }, false},
		{"wrong model", func(t *testing.T, dir string) { writeDB(t, dir, liveBuilt, 5) }, false},
		{"no import.json", func(t *testing.T, dir string) {
			writeDB(t, dir, liveBuilt, 6)
			if err := os.Remove(filepath.Join(dir, "import.json")); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"import.json without an xxh64 digest", func(t *testing.T, dir string) {
			writeDB(t, dir, liveBuilt, 6)
			writeFile(t, filepath.Join(dir, "import.json"), `{"digest":"sha256:00"}`)
		}, false},
		// grype refuses a DB built more than 120h ago
		{"older than 120h", func(t *testing.T, dir string) { writeDB(t, dir, builtAgo(121*time.Hour), 6) }, false},
		{"just under 120h", func(t *testing.T, dir string) { writeDB(t, dir, builtAgo(119*time.Hour), 6) }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake(t, "")
			f.write("status", `{"schemaVersion":"v6.1.10","built":"2026-01-01T00:00:00Z","valid":true}`)
			tc.setup(t, filepath.Join(f.dbDir, "6"))
			ds, err := f.s.dbStatus(context.Background(), f.dbDir)
			if err != nil || ds.Valid != tc.valid {
				t.Fatalf("dbStatus = %+v, %v; want valid=%v", ds, err, tc.valid)
			}
			if n := f.statusCalls(); n != 0 {
				t.Fatalf("grype db status ran %d times", n)
			}
		})
	}
}

func TestDBStatusMaxAgeFollowsGrypeSettings(t *testing.T) {
	f := newFake(t, builtAgo(200*time.Hour))
	t.Setenv("GRYPE_DB_MAX_ALLOWED_BUILT_AGE", "240h")
	if ds, _ := f.s.dbStatus(context.Background(), f.dbDir); !ds.Valid {
		t.Fatal("a DB within GRYPE_DB_MAX_ALLOWED_BUILT_AGE is not valid")
	}
	t.Setenv("GRYPE_DB_MAX_ALLOWED_BUILT_AGE", "")
	if ds, _ := f.s.dbStatus(context.Background(), f.dbDir); ds.Valid {
		t.Fatal("a DB built 200h ago is valid")
	}
	t.Setenv("GRYPE_DB_VALIDATE_AGE", "false")
	if ds, _ := f.s.dbStatus(context.Background(), f.dbDir); !ds.Valid {
		t.Fatal("GRYPE_DB_VALIDATE_AGE=false did not turn the age check off")
	}
}

func TestUpdateDBDownloadsWhenTooOld(t *testing.T) {
	f := newFake(t, builtAgo(121*time.Hour))
	if f.s.HasDB() {
		t.Fatal("a DB older than grype's maximum age counts as a DB")
	}
	if updated, err := f.s.UpdateDB(context.Background(), 36*time.Hour); !updated || err != nil {
		t.Fatalf("updated=%v err=%v", updated, err)
	}
	if f.live() != f.next {
		t.Fatal("the old DB was not replaced")
	}
}

func TestDBStatusFallsBackToGrypeOnUnreadableMetadata(t *testing.T) {
	f := newFake(t, "")
	var logs bytes.Buffer
	f.s.log = slog.New(slog.NewTextHandler(&logs, nil))
	dir := filepath.Join(f.dbDir, "6")
	writeDB(t, dir, liveBuilt, 6)
	// a schema change grype might make: db_metadata renamed
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "vulnerability.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("ALTER TABLE db_metadata RENAME TO metadata"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	f.write("status", `{"schemaVersion":"v7.0.0","built":"2026-11-27T06:22:11Z","valid":true}`)

	want := dbStatus{SchemaVersion: "v7.0.0", Built: "2026-11-27T06:22:11Z", Valid: true}
	for i := 0; i < 2; i++ {
		if ds, err := f.s.dbStatus(context.Background(), f.dbDir); err != nil || ds != want {
			t.Fatalf("dbStatus = %+v, %v; want grype's answer %+v", ds, err, want)
		}
	}
	if n := f.statusCalls(); n != 2 {
		t.Fatalf("grype db status ran %d times, want 2", n)
	}
	if n := strings.Count(logs.String(), "level=WARN"); n != 1 {
		t.Fatalf("%d warnings, want 1:\n%s", n, logs.String())
	}
}

func TestParseDBTime(t *testing.T) {
	for _, v := range []string{"2026-11-27 06:22:11+00:00", "2026-11-27 09:22:11.5+03:00", "2026-11-27T06:22:11Z"} {
		got, err := parseDBTime(v)
		if err != nil || got.UTC().Truncate(time.Second).Format(time.RFC3339) != "2026-11-27T06:22:11Z" {
			t.Fatalf("parseDBTime(%q) = %v, %v", v, got, err)
		}
	}
}
