package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ---- read-only api tokens ----
//
// An api token (vxr_…) authenticates the GET allowlist in requireRead. It can
// never mutate and cannot reach the sensitive GET endpoints (sessions,
// credentials, tokens, events, system). Only a SHA-256 hash is stored; the
// plaintext is shown once at creation.

const apiTokenPrefix = "vxr_"

type APIToken struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Prefix    string `json:"prefix"`
	CreatedAt string `json:"created_at"`
	LastUsed  string `json:"last_used"`
	LastIP    string `json:"last_ip"`
	ExpiresAt string `json:"expires_at"` // "" = never
	RevokedAt string `json:"revoked_at"`
}

// CreateAPIToken creates a read-only api token that expires after ttl
// (0: never) and returns the stored token and its plaintext value.
func (s *Store) CreateAPIToken(ctx context.Context, name string, ttl time.Duration) (*APIToken, string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, "", fmt.Errorf("%w: name is required", ErrInvalid)
	}
	if len(name) > 64 {
		return nil, "", fmt.Errorf("%w: name is too long", ErrInvalid)
	}
	if ttl < 0 {
		return nil, "", fmt.Errorf("%w: expiry must not be negative", ErrInvalid)
	}
	plain, err := newSecret(apiTokenPrefix)
	if err != nil {
		return nil, "", err
	}
	t := APIToken{Name: name, Prefix: plain[:8], CreatedAt: now()}
	if ttl > 0 {
		t.ExpiresAt = stamp(time.Now().UTC().Add(ttl))
	}
	err = s.w.QueryRowContext(ctx, `INSERT INTO api_tokens(name, prefix, hash, created_at, expires_at) VALUES (?,?,?,?,?)
		RETURNING id`, t.Name, t.Prefix, hashToken(plain), t.CreatedAt, nullStr(t.ExpiresAt)).Scan(&t.ID)
	return &t, plain, err
}

func (s *Store) ListAPITokens(ctx context.Context) ([]APIToken, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT id, name, prefix, created_at, COALESCE(last_used,''), last_ip,
		COALESCE(expires_at,''), COALESCE(revoked_at,'') FROM api_tokens ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []APIToken{}
	for rows.Next() {
		var t APIToken
		if err := rows.Scan(&t.ID, &t.Name, &t.Prefix, &t.CreatedAt, &t.LastUsed, &t.LastIP, &t.ExpiresAt, &t.RevokedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// RevokeAPIToken stops an api token from reading anything. It returns
// ErrNotFound for an unknown id; revoking twice keeps the first time.
func (s *Store) RevokeAPIToken(ctx context.Context, id int64) error {
	res, err := s.w.ExecContext(ctx, `UPDATE api_tokens SET revoked_at=COALESCE(revoked_at, ?) WHERE id=?`, now(), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// VerifyAPIToken returns the token plain belongs to, or ErrUnauthorized when
// it is unknown, revoked or expired. Like ValidSession it records use on the
// single writer at most once a minute per token, so high-frequency or
// multi-address scrapers never contend on it.
func (s *Store) VerifyAPIToken(ctx context.Context, plain, ip string) (*APIToken, error) {
	var t APIToken
	var lastUsed, expires, revoked sql.NullString
	err := s.r.QueryRowContext(ctx, `SELECT id, name, prefix, created_at, last_used, last_ip, expires_at, revoked_at
		FROM api_tokens WHERE hash=?`, hashToken(plain)).
		Scan(&t.ID, &t.Name, &t.Prefix, &t.CreatedAt, &lastUsed, &t.LastIP, &expires, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUnauthorized
	}
	if err != nil {
		return nil, err
	}
	if revoked.Valid || (expires.Valid && expires.String <= now()) {
		return nil, ErrUnauthorized
	}
	t.LastUsed = lastUsed.String
	nowTime := time.Now().UTC()
	touch := !lastUsed.Valid || lastUsed.String == ""
	if !touch {
		if last, err := time.Parse(time.RFC3339, lastUsed.String); err != nil || nowTime.Sub(last) >= time.Minute {
			touch = true
		}
	}
	if touch {
		ts := stamp(nowTime)
		cutoff := stamp(nowTime.Add(-time.Minute))
		// Best-effort telemetry: enforce the minute bound at update time and
		// never fail an otherwise valid read if the writer is busy.
		if res, err := s.w.ExecContext(ctx, `UPDATE api_tokens SET last_used=?, last_ip=?
			WHERE id=? AND (last_used IS NULL OR last_used='' OR last_used<=?)`, ts, ip, t.ID, cutoff); err == nil {
			if n, _ := res.RowsAffected(); n > 0 {
				t.LastUsed, t.LastIP = ts, ip
			}
		}
	}
	return &t, nil
}
