// Package store persists hosts, scans, findings and logs in SQLite.
package store

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	sqlite "modernc.org/sqlite"
)

var initSQLiteOnce sync.Once

// Store wraps a single-writer SQLite database plus a reader pool.
type Store struct {
	w *sql.DB // single connection: all writes serialize here
	r *sql.DB // read pool (WAL lets readers run during writes)

	dailyDirty    atomic.Bool
	dailyMu       sync.Mutex
	notifyEnabled atomic.Bool

	onIngest func(IngestMeta, *IngestResult)
}

// SetNotificationsEnabled controls whether IngestReport writes fresh findings
// to notify_pending. Enabled by default; main sets it from the notifier config.
func (s *Store) SetNotificationsEnabled(on bool) { s.notifyEnabled.Store(on) }

func (s *Store) markDailyDirty() { s.dailyDirty.Store(true) }

// RefreshDailyIfDirty recomputes today's stats_daily row when a mutation has
// marked it stale, coalescing concurrent callers.
func (s *Store) RefreshDailyIfDirty(ctx context.Context) error {
	if !s.dailyDirty.Load() {
		return nil
	}
	s.dailyMu.Lock()
	defer s.dailyMu.Unlock()
	if !s.dailyDirty.Load() {
		return nil
	}
	return s.refreshDailyLocked(ctx)
}

// tryRefreshDailyIfDirty attempts a non-blocking refresh when no other refresh
// is already running; callers fall back to cached stats_daily rows otherwise.
func (s *Store) tryRefreshDailyIfDirty(ctx context.Context) {
	if !s.dailyDirty.Load() || !s.dailyMu.TryLock() {
		return
	}
	defer s.dailyMu.Unlock()
	if !s.dailyDirty.Load() {
		return
	}
	_ = s.refreshDailyLocked(ctx)
}

func sqliteDSN(path string, readOnly bool) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	q := url.Values{}
	q.Set("_busy_timeout", "10000")
	q.Set("_dqs", "false")
	q.Set("_defensive", "true")
	q.Add("_pragma", "temp_store(MEMORY)")
	if readOnly {
		q.Set("mode", "ro")
		q.Set("_query_only", "1")
		q.Add("_pragma", "cache_size(-8000)")
	} else {
		q.Set("_journal_mode", "WAL")
		q.Set("_foreign_keys", "1")
		q.Set("_synchronous", "NORMAL")
		q.Set("_txlock", "immediate")
		q.Add("_pragma", "cache_size(-16000)")
	}
	u := url.URL{Scheme: "file", Path: filepath.ToSlash(abs), RawQuery: q.Encode()}
	return u.String(), nil
}

func Open(path string) (*Store, error) {
	initSQLiteOnce.Do(func() {
		_, _ = sqlite.Fdatasync(true)
	})

	wDSN, err := sqliteDSN(path, false)
	if err != nil {
		return nil, err
	}
	w, err := sql.Open("sqlite", wDSN)
	if err != nil {
		return nil, err
	}
	w.SetMaxOpenConns(1)
	w.SetMaxIdleConns(1)
	if err := migrate(w); err != nil {
		w.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	_, _ = w.Exec(`PRAGMA optimize`)
	rDSN, err := sqliteDSN(path, true)
	if err != nil {
		w.Close()
		return nil, err
	}
	r, err := sql.Open("sqlite", rDSN)
	if err != nil {
		w.Close()
		return nil, err
	}
	r.SetMaxOpenConns(8)
	r.SetMaxIdleConns(8)
	if err := r.Ping(); err != nil {
		r.Close()
		w.Close()
		return nil, err
	}
	st := &Store{w: w, r: r}
	st.notifyEnabled.Store(true)
	return st, nil
}

func (s *Store) Close() error {
	s.r.Close()
	_, _ = s.w.Exec(`PRAGMA optimize`)
	_, _ = s.w.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	return s.w.Close()
}

func (s *Store) Ping(ctx context.Context) error { return s.r.PingContext(ctx) }

// Optimize refreshes SQLite planner statistics when needed.
func (s *Store) Optimize(ctx context.Context) error {
	_, err := s.w.ExecContext(ctx, `PRAGMA optimize`)
	return err
}

func migrate(db *sql.DB) error {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY)`); err != nil {
		return err
	}
	var cur int
	if err := db.QueryRow(`SELECT COALESCE(MAX(version),0) FROM schema_migrations`).Scan(&cur); err != nil {
		return err
	}
	for i, m := range migrations {
		v := i + 1
		if v <= cur {
			continue
		}
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(m); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %d: %w", v, err)
		}
		if _, err := tx.Exec(`INSERT INTO schema_migrations(version) VALUES (?)`, v); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

func now() string { return time.Now().UTC().Format(time.RFC3339) }

func nullStr(s string) sql.NullString { return sql.NullString{String: s, Valid: s != ""} }
