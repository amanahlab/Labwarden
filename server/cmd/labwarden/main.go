// Command labwarden runs the LabWarden dashboard server.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	_ "time/tzdata" // TZ works in images without zoneinfo

	"github.com/coronas2k/labwarden/agent"
	"github.com/coronas2k/labwarden/server/internal/api"
	"github.com/coronas2k/labwarden/server/internal/eol"
	"github.com/coronas2k/labwarden/server/internal/jobs"
	"github.com/coronas2k/labwarden/server/internal/notify"
	"github.com/coronas2k/labwarden/server/internal/registry"
	"github.com/coronas2k/labwarden/server/internal/sboms"
	"github.com/coronas2k/labwarden/server/internal/scanner"
	"github.com/coronas2k/labwarden/server/internal/store"
	"github.com/coronas2k/labwarden/web"
)

var version = "dev"

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(healthcheck())
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

// imageChecks reads the LABWARDEN_IMAGE_CHECK* settings. A nil checker
// turns the checks off (air-gapped installs).
func imageChecks(log *slog.Logger) (jobs.ImageChecker, time.Duration, error) {
	every, err := time.ParseDuration(env("LABWARDEN_IMAGE_CHECK_INTERVAL", "24h"))
	if err != nil || every < time.Hour {
		return nil, 0, errors.New("LABWARDEN_IMAGE_CHECK_INTERVAL: want a duration of at least 1h, such as 24h")
	}
	if env("LABWARDEN_IMAGE_CHECK", "true") != "true" {
		log.Info("image update checks are off")
		return nil, every, nil
	}
	var extra []string
	for _, r := range strings.Split(os.Getenv("LABWARDEN_IMAGE_REGISTRIES"), ",") {
		if r = strings.TrimSpace(r); r != "" {
			extra = append(extra, r)
		}
	}
	c, err := registry.NewChecker(registry.Options{Registries: extra, DockerConfig: os.Getenv("DOCKER_CONFIG"),
		UserAgent: "labwarden/" + version, Log: log})
	if err != nil {
		return nil, 0, err
	}
	// Host names only: never the credentials.
	log.Info("image update checks", "every", every.String(), "registries", c.Registries(), "with_credentials", c.Credentials())
	return c, every, nil
}

// prepareTempDir makes sure TMPDIR exists. The image points it at <data>/tmp
// (large downloads, read-only root), which outlives the container: what a
// killed run left there is cleared. A TMPDIR anywhere else is never emptied.
func prepareTempDir(dataDir string) error {
	tmp := os.TempDir()
	own, err := filepath.Abs(filepath.Join(dataDir, "tmp"))
	if err != nil {
		return err
	}
	if abs, err := filepath.Abs(tmp); err == nil && abs == own {
		if err := os.RemoveAll(own); err != nil {
			return err
		}
	}
	return os.MkdirAll(tmp, 0o700)
}

func run(log *slog.Logger) error {
	dataDir := env("LABWARDEN_DATA", "./data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return err
	}
	if err := prepareTempDir(dataDir); err != nil {
		return err
	}
	st, err := store.Open(filepath.Join(dataDir, "labwarden.db"))
	if err != nil {
		return err
	}
	defer st.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	fetcher, err := eol.NewFetcher()
	if err != nil {
		return err
	}
	cycles, err := eol.Embedded()
	if err != nil {
		return err
	}
	if err := st.SeedEOLCycles(ctx, cycles); err != nil {
		return err
	}

	if tok := os.Getenv("LABWARDEN_INGEST_TOKEN"); tok != "" {
		if err := st.ImportToken(ctx, "bootstrap (LABWARDEN_INGEST_TOKEN)", tok); err != nil {
			return err
		}
	}
	key, err := sessionKey(filepath.Join(dataDir, "session.key"))
	if err != nil {
		return err
	}
	authOff := env("LABWARDEN_AUTH_DISABLED", "false") == "true"
	// Never log the password itself: only where to find it.
	adminPw, fromFile, err := resolveAdminPassword(dataDir, os.Getenv("LABWARDEN_ADMIN_PASSWORD"), authOff)
	if err != nil {
		return err
	}
	if fromFile {
		p := filepath.Join(dataDir, adminPasswordFile)
		log.Info("admin password is in " + p + "; show it with: docker compose exec labwarden cat " + p)
	}
	if err := api.CheckAuthConfig(adminPw, authOff); err != nil {
		return err
	}
	proxies, err := api.ParseTrustedProxies(os.Getenv("LABWARDEN_TRUSTED_PROXIES"))
	if err != nil {
		return err
	}
	maxMB, _ := strconv.ParseInt(env("LABWARDEN_MAX_REPORT_MB", "256"), 10, 64)

	metricsMode := env("LABWARDEN_METRICS", "off")
	if metricsMode != "off" && metricsMode != "bearer" {
		return errors.New(`LABWARDEN_METRICS must be "off" or "bearer"`)
	}
	metricsToken := os.Getenv("LABWARDEN_METRICS_TOKEN")
	if metricsToken != "" {
		if len(metricsToken) < 16 {
			return errors.New("LABWARDEN_METRICS_TOKEN must be at least 16 characters")
		}
		if strings.HasPrefix(metricsToken, "vxr_") {
			return errors.New("LABWARDEN_METRICS_TOKEN must not use the managed vxr_ API token prefix")
		}
	}

	var groups []string
	for _, g := range strings.Split(os.Getenv("LABWARDEN_NOTIFY_GROUPS"), ",") {
		if g = strings.TrimSpace(g); g != "" {
			groups = append(groups, g)
		}
	}
	window, err := time.ParseDuration(env("LABWARDEN_NOTIFY_WINDOW", "60s"))
	if err != nil {
		return errors.New("LABWARDEN_NOTIFY_WINDOW: want a duration of at least 30s, such as 60s")
	}
	nt, err := notify.New(notify.Config{
		URL:         os.Getenv("LABWARDEN_NOTIFY_URL"),
		Format:      env("LABWARDEN_NOTIFY_FORMAT", "json"),
		MinSeverity: env("LABWARDEN_NOTIFY_MIN_SEVERITY", "Critical"),
		KEV:         env("LABWARDEN_NOTIFY_KEV", "true") == "true",
		PublicURL:   os.Getenv("LABWARDEN_PUBLIC_URL"),
		Groups:      groups,
		FixableOnly: env("LABWARDEN_NOTIFY_FIXABLE_ONLY", "false") == "true",
		Window:      window,
		Operational: env("LABWARDEN_NOTIFY_OP", "false") == "true",
		Digest:      env("LABWARDEN_NOTIFY_DIGEST", "off"),
		DigestAt:    env("LABWARDEN_NOTIFY_DIGEST_AT", "07:30"),
	}, st, log)
	if err != nil {
		return err
	}
	st.SetNotificationsEnabled(nt.Enabled())

	sb, err := sboms.New(filepath.Join(dataDir, "sboms"))
	if err != nil {
		return err
	}
	sc := scanner.New(env("LABWARDEN_GRYPE_BIN", "grype"), env("LABWARDEN_SYFT_BIN", "syft"), sb, st, log)
	sc.Init(ctx)
	workers, _ := strconv.Atoi(env("LABWARDEN_SCAN_WORKERS", "2"))
	maxQueued, _ := strconv.Atoi(env("LABWARDEN_QUEUE_MAX", "1000"))
	checker, checkEvery, err := imageChecks(log)
	if err != nil {
		return err
	}
	jobConfig := jobs.Config{
		Path:         filepath.Join(dataDir, "queue.db"),
		ScanWorkers:  workers,
		Scheduler:    env("LABWARDEN_SCHEDULER", "true") == "true",
		DBUpdateAt:   env("LABWARDEN_DB_UPDATE_AT", "03:00"),
		SBOMs:        sb,
		MaxQueued:    maxQueued,
		MaxReportMB:  maxMB,
		MinFreeBytes: 1 << 30,

		ImageChecker:    checker,
		ImageCheckEvery: checkEvery,

		Notifier: nt,
	}
	if fetcher != nil {
		jobConfig.FetchEOL = fetcher.Fetch
	}
	q, err := jobs.Open(ctx, jobConfig, st, sc, log)
	if err != nil {
		return err
	}
	sc.OnSBOMStored(q.EnqueueIndexPackages)
	if err := q.Start(ctx); err != nil {
		return err
	}
	defer func() {
		// Running scans get the grace period, then are cancelled and re-run after the next start.
		sctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := q.Stop(sctx); err != nil {
			log.Error("stop jobs", "err", err)
		}
	}()
	stopHousekeeping := startHousekeeping(ctx, st, log, authOff)
	defer stopHousekeeping()

	srv := api.New(api.Config{
		Version: version, AdminPassword: adminPw, SessionKey: key,
		CookieSecure: env("LABWARDEN_COOKIE_SECURE", "false") == "true", MaxReportMB: maxMB,
		TrustedProxies: proxies, PublicURL: os.Getenv("LABWARDEN_PUBLIC_URL"),
		MetricsMode: metricsMode, MetricsToken: metricsToken, SBOMs: sb,
	}, st, sc, q, nt, log, web.FS(), agent.FS)

	_ = st.AddEvent(ctx, store.Event{Level: "info", Source: "system", Message: "LabWarden " + version + " started"})
	httpSrv := &http.Server{
		Addr:              env("LABWARDEN_ADDR", ":8080"),
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ReadTimeout:       5 * time.Minute, // large reports over slow links
		WriteTimeout:      5 * time.Minute,
		IdleTimeout:       2 * time.Minute,
	}
	certFile, keyFile := os.Getenv("LABWARDEN_TLS_CERT"), os.Getenv("LABWARDEN_TLS_KEY")
	if (certFile == "") != (keyFile == "") {
		return errors.New("set both LABWARDEN_TLS_CERT and LABWARDEN_TLS_KEY, or neither")
	}
	if certFile != "" {
		certs, err := newCertReloader(certFile, keyFile, log)
		if err != nil {
			return err
		}
		go certs.watch(ctx, time.Minute)
		httpSrv.TLSConfig = tlsConfig(certs)
	}
	errc := make(chan error, 1)
	go func() {
		log.Info("listening", "addr", httpSrv.Addr, "version", version, "tls", certFile != "")
		if certFile != "" {
			errc <- httpSrv.ListenAndServeTLS("", "")
			return
		}
		errc <- httpSrv.ListenAndServe()
	}()
	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return httpSrv.Shutdown(shutdown)
}

// sessionKey loads or creates the key that fingerprints the admin password
// for sessions (see api.passwordFingerprint), so sessions survive restarts.
func sessionKey(path string) ([]byte, error) {
	if b, err := os.ReadFile(path); err == nil && len(b) >= 32 {
		return b, nil
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, os.WriteFile(path, b, 0o600)
}

// startHousekeeping runs housekeeping in a tracked goroutine and returns a
// stop function that cancels it and waits for it to exit before st.Close().
func startHousekeeping(ctx context.Context, st *store.Store, log *slog.Logger, authOff bool) func() {
	hkCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		housekeeping(hkCtx, st, log, authOff)
	}()
	return func() {
		cancel()
		wg.Wait()
	}
}

// housekeeping keeps one trend point per day, bounds the event log and drops
// ended sessions. With authentication off it says so every hour, so it is
// not forgotten.
func housekeeping(ctx context.Context, st *store.Store, log *slog.Logger, authOff bool) {
	keep, _ := strconv.Atoi(env("LABWARDEN_EVENT_RETENTION", "50000"))
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	dirty := time.NewTicker(30 * time.Second)
	defer dirty.Stop()
	runHourly := func() {
		if authOff {
			log.Warn("LABWARDEN_AUTH_DISABLED=true: the dashboard is open to anyone who can reach it")
		}
		if err := st.RefreshDaily(ctx); err != nil && ctx.Err() == nil {
			log.Error("refresh daily stats", "err", err)
		}
		if err := st.PruneEvents(ctx, keep); err != nil && ctx.Err() == nil {
			log.Error("prune events", "err", err)
		}
		if err := st.PruneSessions(ctx, api.SessionIdleTimeout); err != nil && ctx.Err() == nil {
			log.Error("prune sessions", "err", err)
		}
		if n, err := st.PruneExpiredTriage(ctx, 30); err != nil && ctx.Err() == nil {
			log.Error("prune expired triage rules", "err", err)
		} else if n > 0 {
			log.Info("pruned expired triage rules", "count", n)
		}
		if err := st.Optimize(ctx); err != nil && ctx.Err() == nil {
			log.Error("optimize sqlite stats", "err", err)
		}
	}
	runHourly()
	for {
		select {
		case <-ctx.Done():
			return
		case <-dirty.C:
			if err := st.RefreshDailyIfDirty(ctx); err != nil && ctx.Err() == nil {
				log.Error("refresh daily stats", "err", err)
			}
		case <-t.C:
			runHourly()
		}
	}
}
