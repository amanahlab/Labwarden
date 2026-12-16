package store

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestEnrollOncePerHost(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	_, tok, err := s.CreateToken(ctx, "lab", time.Hour, 0)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := s.Enroll(ctx, tok, "vm-1", "10.0.0.5")
	if err != nil {
		t.Fatal(err)
	}
	if host, err := s.VerifyCredential(ctx, cred, "10.0.0.5"); err != nil || host != "vm-1" {
		t.Fatalf("credential = %q, %v; want vm-1", host, err)
	}
	if _, err := s.VerifyCredential(ctx, tok, ""); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("enrollment token used as a credential: %v, want ErrUnauthorized", err)
	}
	if _, err := s.Enroll(ctx, tok, "vm-1", ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("second enrollment: %v, want ErrConflict", err)
	}

	// Once the credential is reset, the host can enroll again; the old one is dead.
	if err := s.RevokeCredential(ctx, "vm-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.VerifyCredential(ctx, cred, ""); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("revoked credential: %v, want ErrUnauthorized", err)
	}
	if _, err := s.Enroll(ctx, tok, "vm-1", ""); err != nil {
		t.Fatalf("enroll after reset: %v", err)
	}
	if err := s.RevokeCredential(ctx, "no-such-host"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoke without a credential: %v, want ErrNotFound", err)
	}
	creds, err := s.ListCredentials(ctx)
	if err != nil || len(creds) != 1 || creds[0].Host != "vm-1" || creds[0].EnrolledBy != "lab" {
		t.Fatalf("credentials = %+v, %v", creds, err)
	}
}

func TestEnrollmentTokenLimits(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)

	_, once, _ := s.CreateToken(ctx, "once", 0, 1)
	if _, err := s.Enroll(ctx, once, "a", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Enroll(ctx, once, "b", ""); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("used-up token: %v, want ErrUnauthorized", err)
	}

	expired, expiredPlain, _ := s.CreateToken(ctx, "expired", time.Hour, 0)
	if _, err := s.w.ExecContext(ctx, `UPDATE tokens SET expires_at=? WHERE id=?`, stamp(time.Now().Add(-time.Minute)), expired.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Enroll(ctx, expiredPlain, "c", ""); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expired token: %v, want ErrUnauthorized", err)
	}

	revoked, revokedPlain, _ := s.CreateToken(ctx, "revoked", 0, 0)
	if err := s.RevokeToken(ctx, revoked.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Enroll(ctx, revokedPlain, "d", ""); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("revoked token: %v, want ErrUnauthorized", err)
	}
	if _, err := s.Enroll(ctx, "vxe_unknown", "e", ""); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("unknown token: %v, want ErrUnauthorized", err)
	}
}

// Revoking the bootstrap token must survive the restart that imports it again.
func TestRevokedBootstrapTokenStaysRevoked(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	const boot = "vxe_bootstrap_token_0123456789"
	if err := s.ImportToken(ctx, "bootstrap", boot); err != nil {
		t.Fatal(err)
	}
	toks, _ := s.ListTokens(ctx)
	if err := s.RevokeToken(ctx, toks[0].ID); err != nil {
		t.Fatal(err)
	}
	if err := s.ImportToken(ctx, "bootstrap", boot); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Enroll(ctx, boot, "vm-1", ""); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("revoked bootstrap token after re-import: %v, want ErrUnauthorized", err)
	}
}

func TestCentralHostCannotEnroll(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	if _, err := s.Heartbeat(ctx, IngestMeta{Host: "registry", Kind: "central"}); err != nil {
		t.Fatal(err)
	}
	_, tok, _ := s.CreateToken(ctx, "lab", 0, 0)
	if _, err := s.Enroll(ctx, tok, "registry", ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("enroll central host: %v, want ErrConflict", err)
	}
}

// A central target cannot take the name of an agent host (#9).
func TestCentralTargetRefusesAgentHostName(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	_, tok, _ := s.CreateToken(ctx, "lab", 0, 0)
	if _, err := s.Enroll(ctx, tok, "vm-1", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateCentralTarget(ctx, CentralTarget{Ref: "alpine:3.20", HostName: "vm-1"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("central target named after an enrolled host: %v, want ErrConflict", err)
	}
	// A host row an agent wrote still counts once its credential is reset.
	if _, err := s.Heartbeat(ctx, IngestMeta{Host: "vm-2", Kind: "docker"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateCentralTarget(ctx, CentralTarget{Ref: "alpine:3.20", HostName: "vm-2"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("central target named after an agent host row: %v, want ErrConflict", err)
	}
	// Central host names, including one already scanned centrally, stay usable.
	if _, err := s.CreateCentralTarget(ctx, CentralTarget{Ref: "alpine:3.20"}); err != nil {
		t.Fatalf("default host name: %v", err)
	}
	if _, err := s.Heartbeat(ctx, IngestMeta{Host: "registry", Kind: "central"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateCentralTarget(ctx, CentralTarget{Ref: "nginx:1.27", HostName: "registry"}); err != nil {
		t.Fatalf("existing central host: %v", err)
	}
	targets, err := s.ListCentralTargets(ctx)
	if err != nil || len(targets) != 2 {
		t.Fatalf("targets = %+v, %v; want only the two central ones", targets, err)
	}
}

// An agent cannot enroll under the host name of a central target, even
// before its first scan has created the host row (#9).
func TestEnrollRefusesCentralTargetName(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	if _, err := s.CreateCentralTarget(ctx, CentralTarget{Ref: "alpine:3.20", HostName: "registry"}); err != nil {
		t.Fatal(err)
	}
	_, tok, _ := s.CreateToken(ctx, "lab", 0, 1)
	if _, err := s.Enroll(ctx, tok, "registry", ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("enroll under a central target's name: %v, want ErrConflict", err)
	}
	// The refused enrollment did not spend the single-use token.
	if _, err := s.Enroll(ctx, tok, "vm-1", ""); err != nil {
		t.Fatalf("enroll another host: %v", err)
	}
}

func TestDeleteHostEndsCredential(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	_, tok, _ := s.CreateToken(ctx, "lab", 0, 0)
	cred, err := s.Enroll(ctx, tok, "vm-1", "")
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.Heartbeat(ctx, IngestMeta{Host: "vm-1", Kind: "vm"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteHost(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.VerifyCredential(ctx, cred, ""); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("credential of a deleted host: %v, want ErrUnauthorized", err)
	}
}

// Tokens created before enrollment existed have only the original columns;
// they must list and enroll like a non-expiring token.
func TestTokenFromBeforeEnrollmentEnrolls(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	const old = "vx_an_old_ingest_token_0123456789"
	if _, err := s.w.ExecContext(ctx, `INSERT INTO tokens(name, prefix, hash, created_at) VALUES('old', 'vx_an_o', ?, ?)`,
		hashToken(old), now()); err != nil {
		t.Fatal(err)
	}
	list, err := s.ListTokens(ctx)
	if err != nil || len(list) != 1 || list[0].ExpiresAt != "" || list[0].RevokedAt != "" || list[0].MaxUses != 0 {
		t.Fatalf("tokens = %+v, %v", list, err)
	}
	if _, err := s.Enroll(ctx, old, "vm-1", ""); err != nil {
		t.Fatalf("enroll with an old token: %v", err)
	}
}

// Enroll runs in one write transaction on the single writer connection, so
// racing enrollments cannot both pass the one-credential-per-host check or
// overspend a token (#12).
func TestConcurrentEnroll(t *testing.T) {
	const n = 20
	ctx := context.Background()
	race := func(enroll func(i int) error) (ok int, errs []error) {
		start := make(chan struct{})
		var wg sync.WaitGroup
		var mu sync.Mutex
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				err := enroll(i)
				mu.Lock()
				defer mu.Unlock()
				if err == nil {
					ok++
				} else {
					errs = append(errs, err)
				}
			}(i)
		}
		close(start)
		wg.Wait()
		return ok, errs
	}

	t.Run("same host", func(t *testing.T) {
		s := openTest(t)
		_, tok, _ := s.CreateToken(ctx, "lab", 0, 0)
		ok, errs := race(func(int) error { _, err := s.Enroll(ctx, tok, "vm-1", ""); return err })
		if ok != 1 {
			t.Fatalf("%d enrollments of one host succeeded, want 1", ok)
		}
		for _, err := range errs {
			if !errors.Is(err, ErrConflict) {
				t.Fatalf("losing enrollment: %v, want ErrConflict", err)
			}
		}
		creds, err := s.ListCredentials(ctx)
		if err != nil || len(creds) != 1 {
			t.Fatalf("credentials = %+v, %v; want one", creds, err)
		}
	})

	t.Run("single-use token", func(t *testing.T) {
		s := openTest(t)
		_, tok, _ := s.CreateToken(ctx, "once", 0, 1)
		ok, errs := race(func(i int) error { _, err := s.Enroll(ctx, tok, fmt.Sprintf("vm-%d", i), ""); return err })
		if ok != 1 {
			t.Fatalf("%d enrollments with a single-use token succeeded, want 1", ok)
		}
		for _, err := range errs {
			if !errors.Is(err, ErrUnauthorized) {
				t.Fatalf("losing enrollment: %v, want ErrUnauthorized", err)
			}
		}
		toks, err := s.ListTokens(ctx)
		if err != nil || len(toks) != 1 || toks[0].Uses != 1 {
			t.Fatalf("tokens = %+v, %v; want one token used once", toks, err)
		}
	})
}

func TestVerifyCredentialThrottlesWritesAndSurvivesBusyWriter(t *testing.T) {
	ctx := t.Context()
	s := openTest(t)
	_, tok, err := s.CreateToken(ctx, "lab", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := s.Enroll(ctx, tok, "vm-throttle", "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	// First verify records last_used.
	if host, err := s.VerifyCredential(ctx, cred, "192.0.2.1"); err != nil || host != "vm-throttle" {
		t.Fatalf("first verify = (%q, %v)", host, err)
	}

	// Hold the sole writer connection; a repeat verify within 1 minute from the
	// same IP must NOT touch s.w at all (WaitCount must stay unchanged).
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	beforeWaits := s.w.Stats().WaitCount
	shortCtx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	host, err := s.VerifyCredential(shortCtx, cred, "192.0.2.1")
	cancel()
	if err != nil || host != "vm-throttle" {
		tx.Rollback()
		t.Fatalf("throttled verify = (%q, %v)", host, err)
	}
	if afterWaits := s.w.Stats().WaitCount; afterWaits != beforeWaits {
		tx.Rollback()
		t.Fatalf("throttled VerifyCredential queued on writer: WaitCount %d -> %d", beforeWaits, afterWaits)
	}
	tx.Rollback()

	// Changing IP updates last_ip immediately even within 1 minute.
	if host, err := s.VerifyCredential(ctx, cred, "192.0.2.99"); err != nil || host != "vm-throttle" {
		t.Fatalf("verify new ip = (%q, %v)", host, err)
	}
	creds, err := s.ListCredentials(ctx)
	if err != nil || len(creds) != 1 || creds[0].LastIP != "192.0.2.99" {
		t.Fatalf("creds after IP change = %+v, %v", creds, err)
	}

	// Aging last_used past 1 minute causes the next verify to refresh it.
	if _, err := s.w.ExecContext(ctx, `UPDATE agent_credentials SET last_used = ? WHERE host = ?`,
		stamp(time.Now().Add(-5*time.Minute)), "vm-throttle"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.VerifyCredential(ctx, cred, "192.0.2.99"); err != nil {
		t.Fatal(err)
	}
	creds, _ = s.ListCredentials(ctx)
	if used, err := time.Parse(time.RFC3339, creds[0].LastUsed); err != nil || time.Since(used) > time.Minute {
		t.Fatalf("last_used not refreshed after 5m: %q (%v)", creds[0].LastUsed, err)
	}
}
